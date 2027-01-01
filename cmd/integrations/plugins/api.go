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
	f.option("audience", "intended recipient")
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
	f.option("client-id", "OAuth client ID")
	f.option("client-auth", "client authentication method (body, basic, client_secret_jwt or none)")
	clientSecret := f.secret("client-secret", "client secret reference, e.g. env:CLIENT_SECRET")
	refresh := f.secret("refresh-token", "refresh token reference to use instead of client credentials")
	f.option("scope", "space-separated scopes")
	f.option("audience", "requested audience")
	f.option("resource", "resource URI")
	if err := f.parse(args); err != nil {
		return Integration{}, err
	}
	if *clientSecret != "" {
		f.params["client_secret"] = *clientSecret
	}
	if *refresh != "" {
		f.params["refresh_token"] = *refresh
	}
	return f.route()
}
