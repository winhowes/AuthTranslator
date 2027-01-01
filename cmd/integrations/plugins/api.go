package plugins

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/jwt"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/oauth2"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/token"
	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

func init() {
	Register("token", tokenAPI)
	Register("jwt", jwtAPI)
	Register("oauth2", oauthAPI)
}

// Custom APIs use the same caller flags as the service presets. Forward
// only explicit options so the plugin owns defaults, including the prefix.
type apiFlags struct {
	*presetFlags
	plugin      authplugins.OutgoingAuthPlugin
	destination string
	params      map[string]any
}

func newAPIFlags(plugin authplugins.OutgoingAuthPlugin) *apiFlags {
	f := &apiFlags{presetFlags: newPresetFlags(plugin.Name()), plugin: plugin, params: make(map[string]any)}
	f.StringVar(&f.destination, "destination", "", "upstream HTTP, HTTPS, WS or WSS URL, including any base path")
	f.option("header", "upstream credential header (default Authorization)")
	f.option("prefix", "upstream credential prefix, use -prefix= for a raw value")
	return f
}

func (f *apiFlags) option(name, usage string) {
	key := strings.ReplaceAll(name, "-", "_")
	f.Func(name, usage, func(value string) error {
		f.params[key] = value
		return nil
	})
}

// A single target stays a scalar. Repeating a flag keeps all targets in
// the order the operator specified, for a JWT audience or an OAuth form.
func (f *apiFlags) targets(name, usage string) {
	var values []string
	f.Func(name, usage+" (repeatable)", func(value string) error {
		values = append(values, value)
		if len(values) == 1 {
			f.params[name] = value
		} else {
			f.params[name] = values
		}
		return nil
	})
}

func (f *apiFlags) route() (Integration, error) {
	if f.destination == "" {
		return Integration{}, errors.New("-destination is required")
	}
	u, err := url.Parse(f.destination)
	if err != nil || !endpoint.ValidDestination(u) {
		return Integration{}, errors.New("invalid -destination, use an HTTP, HTTPS, WS or WSS URL without credentials or a fragment")
	}
	parsed, err := f.plugin.ParseParams(f.params)
	if err != nil {
		return Integration{}, fmt.Errorf("invalid %s settings: %w", f.plugin.Name(), err)
	}
	if writer, ok := parsed.(authplugins.FieldWriter); ok {
		for _, header := range writer.OutgoingFields().Headers {
			if !authplugins.ValidOutgoingHeader(header) {
				return Integration{}, errors.New("invalid or reserved upstream -header")
			}
		}
	}
	return f.build(Integration{
		Name: f.name, Destination: f.destination,
		OutgoingAuth: []AuthPluginConfig{{Type: f.plugin.Name(), Params: f.params}},
	}, nil)
}

func tokenAPI(args []string) (Integration, error) {
	f := newAPIFlags(&token.TokenAuthOut{})
	ref := f.apiToken()
	if err := f.parse(args); err != nil {
		return Integration{}, err
	}
	if *ref == "" {
		return Integration{}, errors.New("-token is required")
	}
	f.params["secrets"] = []string{*ref}
	return f.route()
}

func jwtAPI(args []string) (Integration, error) {
	f := newAPIFlags(&jwt.JWTAuthOut{})
	key := f.secret("signing-key", "signing key reference, e.g. file:/run/secrets/key.pem")
	f.option("algorithm", "JWT signing algorithm (default HS256)")
	f.option("key-id", "key ID for the signed header")
	f.option("issuer", "issuer claim")
	f.option("subject", "fixed subject claim")
	fromCaller := f.Bool("subject-from-caller", false, "set the subject from the verified caller ID")
	f.targets("audience", "intended recipient")
	f.option("ttl", "token lifetime, e.g. 2m (default 5m)")
	if err := f.parse(args); err != nil {
		return Integration{}, err
	}
	if *key == "" {
		return Integration{}, errors.New("-signing-key is required")
	}
	f.params["secrets"] = []string{*key}
	if *fromCaller {
		f.params["subject_from_caller"] = true
	}
	return f.route()
}

func oauthAPI(args []string) (Integration, error) {
	f := newAPIFlags(&oauth2.OAuth2{})
	f.option("token-url", "OAuth token endpoint URL")
	exchange := f.Bool("exchange-caller", false, "exchange the verified caller token for a delegated access token")
	f.option("subject-token-type", "token type URI for -exchange-caller (default OAuth access token)")
	f.option("client-id", "OAuth client ID")
	f.option("client-auth", "client auth (body, basic, client_secret_jwt, tls_client_auth, self_signed_tls_client_auth or none)")
	refs := map[string]*string{
		"client_secret": f.secret("client-secret", "client secret reference, e.g. env:CLIENT_SECRET"),
		"refresh_token": f.secret("refresh-token", "refresh token reference to use instead of client credentials"),
		"tls_ca":        f.secret("tls-ca", "PEM CA bundle reference for the token endpoint"),
		"tls_cert":      f.secret("tls-cert", "client certificate reference for the token endpoint"),
		"tls_key":       f.secret("tls-key", "client key reference for the token endpoint"),
	}
	var scopes []string
	f.Func("scope", "space-separated scopes (repeatable)", func(value string) error {
		scopes = append(scopes, value)
		return nil
	})
	f.targets("audience", "requested audience")
	f.targets("resource", "resource URI")
	if err := f.parse(args); err != nil {
		return Integration{}, err
	}
	if len(scopes) != 0 {
		f.params["scope"] = strings.Join(scopes, " ")
	}
	if *exchange {
		f.params["grant_type"] = "token_exchange"
		f.params["subject_token_from_caller"] = true
	}
	for key, ref := range refs {
		if *ref != "" {
			f.params[key] = *ref
		}
	}
	return f.route()
}
