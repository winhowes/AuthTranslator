package plugins

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/winhowes/AuthTranslator/app/auth"
	_ "github.com/winhowes/AuthTranslator/app/auth/plugins"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/jwt"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/oauth2"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/token"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

const callerCredentials = "-caller-token, -caller-jwt-key, -caller-jwks-url or -caller-introspection-url"

var callerSources = []string{"caller-token", "caller-jwt-key", "caller-jwks-url", "caller-introspection-url"}

// The same list drives flag registration, help and parameter mapping.
// No upstream client credentials are used for introspection.
type providerOption struct {
	name, usage string
	secret      bool
}

var providerOptions = []providerOption{
	{"caller-client-id", "introspection client ID", false},
	{"caller-client-secret", "introspection secret reference, e.g. env:CHECK_SECRET", true},
	{"caller-client-auth", "client authentication method (default basic)", false},
	{"caller-tls-ca", "provider CA bundle reference", true},
	{"caller-tls-cert", "provider client certificate reference", true},
	{"caller-tls-key", "provider client key reference", true},
}

func (f *presetFlags) callerFlags() {
	f.secret("caller-token", "bearer token reference, e.g. env:CALLER_TOKEN")
	f.String("websocket-cookie", "", "accept the caller credential in this cookie on upgrade")
	f.Func("websocket-origin", "trusted page origin, e.g. https://app.example (repeatable)", func(origin string) error {
		f.webSocketOrigins = append(f.webSocketOrigins, origin)
		return nil
	})
	f.String("caller-id", "", "caller ID shared by holders of -caller-token")
	f.secret("caller-jwt-key", "JWT verification key reference, e.g. file:/keys/issuer.pem")
	f.String("caller-jwks-url", "", "issuer's public key set URL")
	f.String("caller-introspection-url", "", "OAuth token introspection endpoint")
	for _, opt := range providerOptions {
		if opt.secret {
			f.secret(opt.name, opt.usage)
		} else {
			f.String(opt.name, "", opt.usage)
		}
	}
	f.String("caller-algorithm", "", "required for JWT verification, e.g. RS256")
	f.String("caller-issuer", "", "expected issuer of the caller token")
	f.String("caller-audience", "", "expected token audience")
	f.String("caller-claim", "", "claim required as the caller ID (default sub)")
	f.String("caller-scope-claim", "", "claim containing granted scopes (default scope)")
	f.Func("caller-scope", "required caller scope (repeatable)", func(value string) error {
		f.callerScopes = append(f.callerScopes, strings.Split(value, " ")...)
		return nil
	})
	f.Func("caller-require", "exact claim, e.g. token_use=access (repeatable)", func(value string) error {
		f.callerRequirements = append(f.callerRequirements, value)
		return nil
	})
	f.String("caller-header", "", "raw credential header, e.g. X-API-Key")
	f.String("caller-prefix", "", "prefix before the caller credential, e.g. 'Token '")
}

// Keep incoming constraints separate from scopes and audiences requested
// on the outbound OAuth grant.
func (f *presetFlags) claimOptions(params map[string]any, values map[string]string, verifiedClaims bool) error {
	for _, name := range []string{"issuer", "audience", "claim", "scope-claim", "scope", "require"} {
		value, set := values["caller-"+name]
		if !set {
			continue
		}
		if !verifiedClaims {
			return fmt.Errorf("-caller-%s requires -caller-jwt-key, -caller-jwks-url or -caller-introspection-url", name)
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

func (f *presetFlags) callerSource(values map[string]string) (string, error) {
	var source string
	for _, name := range callerSources {
		if _, set := values[name]; set {
			if source != "" {
				return "", errors.New("choose " + callerCredentials)
			}
			source = name
		}
	}
	if f.webhookFlag != "" {
		if _, hook := values[f.webhookFlag]; hook == (source != "") {
			return "", fmt.Errorf("choose %s for API calls or -%s for signed webhooks", callerCredentials, f.webhookFlag)
		}
	}
	return source, nil
}

func (f *presetFlags) configureCaller(values map[string]string) error {
	source, err := f.callerSource(values)
	if err != nil {
		return err
	}
	hasJWT := source == "caller-jwt-key" || source == "caller-jwks-url"
	introspect := source == "caller-introspection-url"
	params := make(map[string]any)
	if cookie, set := values["websocket-cookie"]; set || len(f.webSocketOrigins) != 0 {
		if source == "" || cookie == "" || len(f.webSocketOrigins) == 0 {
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
	if err := f.claimOptions(params, values, hasJWT || introspect); err != nil {
		return err
	}
	if id, set := values["caller-id"]; set {
		if source != "caller-token" {
			return errors.New("-caller-id requires -caller-token. Use -caller-claim for JWT or introspection")
		}
		params["caller_id"] = id
	}
	if _, set := values["caller-algorithm"]; set && !hasJWT {
		return errors.New("-caller-algorithm requires -caller-jwt-key or -caller-jwks-url")
	}
	for _, opt := range providerOptions {
		if value, set := values[opt.name]; set {
			if !introspect {
				if !strings.HasPrefix(opt.name, "caller-tls-") {
					return fmt.Errorf("-%s requires -caller-introspection-url", opt.name)
				}
				if source != "caller-jwks-url" {
					return fmt.Errorf("-%s requires -caller-introspection-url or -caller-jwks-url", opt.name)
				}
			}
			params[strings.ReplaceAll(strings.TrimPrefix(opt.name, "caller-"), "-", "_")] = value
		}
	}
	var verifier authplugins.IncomingAuthPlugin
	switch {
	case hasJWT:
		if values["caller-algorithm"] == "" {
			return errors.New("set -caller-algorithm for JWT verification")
		}
		params["algorithm"] = values["caller-algorithm"]
		if source == "caller-jwt-key" {
			params["secrets"] = []string{values[source]}
		} else {
			params["jwks_url"] = values[source]
		}
		verifier = &jwt.JWTAuth{}
	case introspect:
		params["introspection_url"] = values[source]
		verifier = &oauth2.Introspection{}
	case source == "caller-token":
		params["secrets"] = []string{values[source]}
		verifier = &token.TokenAuth{}
	default:
		if len(params) > 0 {
			return errors.New("-caller-header and -caller-prefix require " + callerCredentials)
		}
		return nil
	}
	// All CLI sources treat a custom header as raw unless the user gave
	// an explicit prefix. The token plugin already owns this default.
	if _, header := params["header"]; header && source != "caller-token" {
		params["prefix"] = values["caller-prefix"]
	}
	if _, err := verifier.ParseParams(params); err != nil {
		if introspect {
			return fmt.Errorf("invalid introspection settings (use -caller-client-id and -caller-client-secret or a client certificate): %w", err)
		}
		return fmt.Errorf("invalid caller %s settings: %w", verifier.Name(), err)
	}
	f.caller = []AuthPluginConfig{{Type: verifier.Name(), Params: params}}
	return nil
}

// ValidateCaller checks delegation and caller credentials after merging
// an update with any retained caller options. Use the same declarations as
// the proxy, without loading credentials or contacting a provider.
func ValidateCaller(route Integration) error {
	needID := route.CredentialSelection == secrets.Sticky
	var needToken bool
	if err := route.validateSelection(); err != nil {
		return err
	}
	for _, out := range route.OutgoingAuth {
		needID = needID || out.Type == "jwt" && out.Params["subject_from_caller"] == true
		needToken = needToken || out.Type == "oauth2" && out.Params["subject_token_from_caller"] == true
	}
	for _, step := range route.IncomingAuth {
		managed := step.Type == "jwt" || step.Type == "token" || step.Type == "oauth2" || authplugins.HasParam(step.Params, "websocket_cookie")
		if !needID && !needToken && !managed && route.CredentialSelection != secrets.StickyHeader {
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
		if reader, ok := cfg.(authplugins.FieldReader); ok {
			fields := reader.IncomingFields()
			if fields.ProvidesVerifiedToken {
				needToken = false
			}
			if route.CredentialSelection == secrets.StickyHeader && slices.ContainsFunc(fields.Headers, func(name string) bool { return strings.EqualFold(name, "X-AT-Affinity") }) {
				return errors.New("sticky_header needs X-AT-Affinity, choose a different caller header")
			}
		}
	}
	if needToken {
		return errors.New("-exchange-caller requires a verified caller token, use -caller-jwt-key, -caller-jwks-url or -caller-introspection-url")
	}
	if needID {
		if route.CredentialSelection == secrets.Sticky {
			return errors.New("sticky credentials require a caller ID, verify a JWT or OAuth token, set -caller-id or use sticky_header for a shared login")
		}
		return errors.New("-subject-from-caller requires a caller ID, use -caller-id with -caller-token or verify a JWT or OAuth token")
	}
	return nil
}
