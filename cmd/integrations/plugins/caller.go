package plugins

import (
	"errors"
	"fmt"
	"strings"

	"github.com/winhowes/AuthTranslator/app/auth"
	_ "github.com/winhowes/AuthTranslator/app/auth/plugins"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/jwt"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/token"
)

const callerCredentials = "-caller-token, -caller-jwt-key or -caller-jwks-url"

func (f *presetFlags) callerFlags() {
	f.secret("caller-token", "caller token reference, e.g. env:CALLER_TOKEN (default scheme Bearer)")
	f.String("websocket-cookie", "", "also accept the caller credential in this browser cookie during a WebSocket upgrade")
	f.Func("websocket-origin", "trusted page origin for -websocket-cookie, e.g. https://app.example (repeatable)", func(origin string) error {
		f.webSocketOrigins = append(f.webSocketOrigins, origin)
		return nil
	})
	f.String("caller-id", "", "caller ID shared by holders of -caller-token")
	f.secret("caller-jwt-key", "JWT verification key reference, e.g. file:/keys/issuer.pem")
	f.String("caller-jwks-url", "", "issuer's public key set URL")
	f.String("caller-algorithm", "", "required for JWT verification, e.g. RS256")
	f.String("caller-issuer", "", "expected JWT issuer")
	f.String("caller-audience", "", "expected JWT audience")
	f.String("caller-claim", "", "JWT claim to require as the caller ID (default sub when present)")
	f.String("caller-scope-claim", "", "JWT claim containing granted scopes (default scope)")
	f.Func("caller-scope", "required caller JWT scope (repeatable)", func(value string) error {
		f.callerScopes = append(f.callerScopes, strings.Split(value, " ")...)
		return nil
	})
	f.Func("caller-require", "require an exact JWT claim, e.g. token_use=access (repeatable)", func(value string) error {
		f.callerRequirements = append(f.callerRequirements, value)
		return nil
	})
	f.String("caller-header", "", "read the raw caller credential from this header, e.g. X-API-Key")
	f.String("caller-prefix", "", "prefix before the caller credential, e.g. 'Token '")
}

// Keep incoming constraints separate from scopes and audiences requested
// on the outbound OAuth grant.
func (f *presetFlags) jwtOptions(params map[string]any, values map[string]string, hasJWT bool) error {
	for _, name := range []string{"algorithm", "issuer", "audience", "claim", "scope-claim", "scope", "require"} {
		value, set := values["caller-"+name]
		if !set {
			continue
		}
		if !hasJWT {
			return fmt.Errorf("-caller-%s requires -caller-jwt-key or -caller-jwks-url", name)
		}
		switch name {
		case "claim":
			params["caller_claim"] = value
		case "scope-claim":
			params["scope_claim"] = value
		case "scope":
			params["required_scopes"] = f.callerScopes
		case "require":
			expected := make(map[string]string, len(f.callerRequirements))
			for _, pair := range f.callerRequirements {
				k, v, ok := strings.Cut(pair, "=")
				if _, duplicate := expected[k]; !ok || duplicate || k == "" || v == "" {
					return errors.New("use -caller-require name=value once per claim")
				}
				expected[k] = v
			}
			params["required_claims"] = expected
		default:
			params[name] = value
		}
	}
	return nil
}

func (f *presetFlags) configureCaller(values map[string]string) error {
	static, hasToken := values["caller-token"]
	key, hasKey := values["caller-jwt-key"]
	keysURL, hasURL := values["caller-jwks-url"]
	hasJWT := hasKey || hasURL
	if hasToken && hasJWT || hasKey && hasURL {
		return errors.New("choose " + callerCredentials)
	}
	if f.webhookFlag != "" {
		if _, hasWebhook := values[f.webhookFlag]; hasWebhook == (hasToken || hasJWT) {
			return fmt.Errorf("choose %s for API calls or -%s for signed webhooks", callerCredentials, f.webhookFlag)
		}
	}
	params := make(map[string]any)
	if cookie, set := values["websocket-cookie"]; set || len(f.webSocketOrigins) != 0 {
		if (!hasJWT && !hasToken) || cookie == "" || len(f.webSocketOrigins) == 0 {
			return errors.New("use -websocket-cookie and -websocket-origin with " + callerCredentials)
		}
		params["websocket_cookie"] = cookie
		params["websocket_origins"] = f.webSocketOrigins
	}
	for _, name := range []string{"header", "prefix"} {
		if v, set := values["caller-"+name]; set {
			params[name] = v
		}
	}
	if err := f.jwtOptions(params, values, hasJWT); err != nil {
		return err
	}
	if id, set := values["caller-id"]; set {
		if !hasToken {
			return errors.New("-caller-id requires -caller-token. Use -caller-claim for a verified JWT")
		}
		params["caller_id"] = id
	}
	var verifier authplugins.IncomingAuthPlugin
	switch {
	case hasJWT:
		if values["caller-algorithm"] == "" {
			return errors.New("set -caller-algorithm for JWT verification")
		}
		if hasKey {
			params["secrets"] = []string{key}
		} else {
			params["jwks_url"] = keysURL
		}
		// As for static tokens, an explicit custom header means raw
		// credentials unless the operator also supplies a prefix.
		if _, header := params["header"]; header {
			params["prefix"] = values["caller-prefix"]
		}
		verifier = &jwt.JWTAuth{}
	case hasToken:
		params["secrets"] = []string{static}
		verifier = &token.TokenAuth{}
	default:
		if len(params) > 0 {
			return errors.New("-caller-header and -caller-prefix require " + callerCredentials)
		}
		return nil
	}
	if _, err := verifier.ParseParams(params); err != nil {
		return fmt.Errorf("invalid caller %s settings: %w", verifier.Name(), err)
	}
	f.caller = []AuthPluginConfig{{Type: verifier.Name(), Params: params}}
	return nil
}

// ValidateCaller checks delegation and caller credentials after merging
// an update with any retained caller options. Use the same declarations as
// the proxy, without loading credentials or contacting a provider.
func ValidateCaller(route Integration) error {
	var needID, needToken bool
	for _, out := range route.OutgoingAuth {
		needID = needID || out.Type == "jwt" && out.Params["subject_from_caller"] == true
		needToken = needToken || out.Type == "oauth2" && out.Params["subject_token_from_caller"] == true
	}
	for _, step := range route.IncomingAuth {
		managed := step.Type == "jwt" || step.Type == "token" || authplugins.HasParam(step.Params, "websocket_cookie")
		if !needID && !needToken && !managed {
			continue
		}
		plugin := authplugins.GetIncoming(step.Type)
		if plugin == nil {
			// Custom verifiers may be linked only into the proxy.
			return nil
		}
		cfg, err := plugin.ParseParams(step.Params)
		if err != nil {
			return fmt.Errorf("check the existing %s caller settings before updating authentication", step.Type)
		}
		if authplugins.CanIdentify(plugin, cfg) {
			needID = false
		}
		if reader, ok := cfg.(authplugins.FieldReader); ok && reader.IncomingFields().ProvidesVerifiedToken {
			needToken = false
		}
	}
	if needToken {
		return errors.New("-exchange-caller requires a verified caller token, use -caller-jwt-key or -caller-jwks-url or retain an existing token verifier")
	}
	if needID {
		return errors.New("-subject-from-caller requires a caller ID, use -caller-id with -caller-token or verify a caller JWT")
	}
	return nil
}
