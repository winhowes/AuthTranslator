package googleoidc

import (
	"context"
	"fmt"
	"net/http"

	jose "github.com/golang-jwt/jwt/v5"
	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/internal/jwks"
)

// All Google audiences use the same signing keys.
var signingKeys = jwks.New("https://www.googleapis.com/oauth2/v3/certs", "RS256")

// inParams configures validation of incoming Google OIDC tokens.
type inParams struct {
	authplugins.WebSocketSource
	Audience string `json:"audience"`
	Header   string `json:"header"`
	Prefix   string `json:"prefix"`
	verifier *authplugins.JWTVerifier
}

// GoogleOIDCAuth validates Google issued ID tokens from incoming requests.
type GoogleOIDCAuth struct{}

func (p *inParams) IncomingFields() authplugins.IncomingFields {
	return authplugins.IncomingFields{Headers: []string{p.Header}, Cookie: p.WebSocketCookie, CredentialPrefix: p.Prefix, ProvidesVerifiedToken: true}
}

func (g *GoogleOIDCAuth) Name() string { return "google_oidc" }

func (g *GoogleOIDCAuth) RequiredParams() []string { return []string{"audience"} }

func (g *GoogleOIDCAuth) OptionalParams() []string {
	return []string{"header", "prefix", "websocket_cookie", "websocket_origins"}
}

func (g *GoogleOIDCAuth) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[inParams](m)
	if err != nil {
		return nil, err
	}
	if p.Audience == "" {
		return nil, fmt.Errorf("missing audience")
	}
	if err := authplugins.BearerHeader(&p.Header, &p.Prefix, m); err != nil {
		return nil, err
	}
	if err := p.PrepareWebSocket(m, p.Header); err != nil {
		return nil, err
	}
	p.verifier = authplugins.NewJWTVerifier("RS256", jose.WithAudience(p.Audience), jose.WithExpirationRequired())
	return p, nil
}

func (g *GoogleOIDCAuth) Authenticate(ctx context.Context, r *http.Request, params interface{}) bool {
	authplugins.ClearVerifiedToken(r)
	cfg, ok := params.(*inParams)
	if !ok || cfg == nil || cfg.verifier == nil {
		return false
	}
	token, ok := cfg.Credential(r, cfg.Header, cfg.Prefix)
	if !ok {
		return false
	}
	claims, err := cfg.verifier.Verify(token, func(t *jose.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, fmt.Errorf("invalid Google ID token header")
		}
		return signingKeys.Lookup(ctx, kid)
	})
	if err != nil || !authplugins.ConfirmCertificate(r, claims.MapClaims, false) {
		return false
	}
	issuer, err := claims.GetIssuer()
	if err != nil || (issuer != "https://accounts.google.com" && issuer != "accounts.google.com") {
		return false
	}
	sub, err := claims.GetSubject()
	if err != nil || !authplugins.ValidCallerID(sub) {
		return false
	}
	authplugins.SetVerifiedToken(r, cfg, token, sub)
	return true
}

// Identify reuses the verified subject, avoiding a second RSA verification
// and a potential second fetch when the provider rotates signing keys.
func (g *GoogleOIDCAuth) Identify(r *http.Request, params interface{}) (string, bool) {
	cfg, ok := params.(*inParams)
	if !ok || cfg == nil {
		return "", false
	}
	token, ok := cfg.Credential(r, cfg.Header, cfg.Prefix)
	if !ok {
		return "", false
	}
	return authplugins.VerifiedSubject(r, cfg, token)
}

// StripAuth removes the Authorization header from the request.
func (g *GoogleOIDCAuth) StripAuth(r *http.Request, params interface{}) {
	cfg, ok := params.(*inParams)
	if !ok || cfg == nil {
		return
	}
	cfg.IncomingFields().Strip(r)
}

func init() { authplugins.RegisterIncoming(&GoogleOIDCAuth{}) }
