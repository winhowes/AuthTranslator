package plugins

import (
	"errors"
	"fmt"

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
	f.secret("caller-jwt-key", "JWT verification key reference, e.g. file:/keys/issuer.pem (caller ID from sub)")
	f.String("caller-jwks-url", "", "issuer's public key set URL, requires -caller-issuer and -caller-audience")
	f.String("caller-algorithm", "", "required for JWT verification, e.g. RS256")
	f.String("caller-issuer", "", "expected JWT issuer")
	f.String("caller-audience", "", "expected JWT audience")
	f.String("caller-header", "", "read the raw caller credential from this header, e.g. X-API-Key")
	f.String("caller-prefix", "", "prefix before the caller credential, e.g. 'Token '")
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
	for _, name := range []string{"algorithm", "issuer", "audience"} {
		if v, set := values["caller-"+name]; set {
			if !hasJWT {
				return fmt.Errorf("-caller-%s requires -caller-jwt-key or -caller-jwks-url", name)
			}
			params[name] = v
		}
	}
	if id, set := values["caller-id"]; set {
		if !hasToken {
			return errors.New("-caller-id requires -caller-token. A verified JWT supplies its own subject")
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

// ValidateCaller checks delegation and browser credentials after merging
// an update with any retained caller options. Use the same declarations as
// the proxy, without loading credentials or contacting a provider.
func ValidateCaller(route Integration) error {
	var needID, needToken bool
	for _, out := range route.OutgoingAuth {
		needID = needID || out.Type == "jwt" && out.Params["subject_from_caller"] == true
		needToken = needToken || out.Type == "oauth2" && out.Params["subject_token_from_caller"] == true
	}
	for _, step := range route.IncomingAuth {
		if !needID && !needToken && !authplugins.HasParam(step.Params, "websocket_cookie") {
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
