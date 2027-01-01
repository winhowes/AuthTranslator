package oauth2

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	jose "github.com/golang-jwt/jwt/v5"
	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
)

// Introspection validates an incoming OAuth access token with its issuer.
// A positive result is scoped to this request so revocation can take effect
// on the next request and Identify requires no second network round trip.
type Introspection struct{}

type incomingParams struct {
	clientParams
	IntrospectionURL string   `json:"introspection_url"`
	Header           string   `json:"header"`
	Prefix           string   `json:"prefix"`
	Issuer           string   `json:"issuer"`
	Audience         string   `json:"audience"`
	CallerClaim      string   `json:"caller_claim"`
	RequiredScopes   []string `json:"required_scopes"`
	validator        *jose.Validator
}

func (*Introspection) Name() string             { return "oauth2" }
func (*Introspection) RequiredParams() []string { return []string{"introspection_url"} }
func (*Introspection) OptionalParams() []string {
	return []string{"client_id", "client_secret", "client_auth", "client_assertion", "header", "prefix", "issuer", "audience", "caller_claim", "required_scopes"}
}

func (*Introspection) ParseParams(m map[string]any) (any, error) {
	p, err := authplugins.ParseParams[incomingParams](m)
	if err != nil {
		return nil, err
	}
	if !validEndpoint(p.IntrospectionURL) {
		return nil, errors.New("invalid introspection_url: HTTPS required outside loopback")
	}
	if err := authplugins.BearerHeader(&p.Header, &p.Prefix, m); err != nil {
		return nil, err
	}
	if p.ClientAuth == "" {
		p.ClientAuth = "basic"
	}
	if p.ClientAuth == "none" || (p.ClientAuth == "body" && p.ClientSecret == "") {
		return nil, errors.New("introspection requires client authentication")
	}
	if err := p.clientParams.prepare(p.IntrospectionURL); err != nil {
		return nil, err
	}
	if p.CallerClaim == "" {
		p.CallerClaim = "sub"
	}
	for _, scope := range p.RequiredScopes {
		if !validScope(scope) {
			return nil, errors.New("invalid required scope")
		}
	}
	opts := []jose.ParserOption{jose.WithIssuedAt()}
	if p.Issuer != "" {
		opts = append(opts, jose.WithIssuer(p.Issuer))
	}
	if p.Audience != "" {
		opts = append(opts, jose.WithAudience(p.Audience))
	}
	p.validator = jose.NewValidator(opts...)
	return p, nil
}

func (*Introspection) Authenticate(ctx context.Context, r *http.Request, params any) bool {
	authplugins.ClearVerifiedToken(r)
	p, ok := params.(*incomingParams)
	if !ok || p == nil {
		return false
	}
	token, ok := authplugins.Credential(r, p.Header, p.Prefix)
	if !ok || !credentials.ValidToken(token) {
		return false
	}
	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := p.newRequest(ctx, p.IntrospectionURL, form)
	if err != nil {
		return false
	}
	claims, err := post(req)
	if _, failed := claims["error"]; err != nil || claims["active"] != true || failed {
		return false
	}
	if !authplugins.ValidNumericDates(claims) {
		return false
	}
	if err := p.validator.Validate(jose.MapClaims(claims)); err != nil {
		return false
	}
	if kind, exists := claims["token_type"]; exists {
		if name, ok := kind.(string); !ok || !strings.EqualFold(name, "Bearer") {
			return false
		}
	}
	if len(p.RequiredScopes) > 0 {
		scope, _ := claims["scope"].(string)
		granted := strings.Split(scope, " ")
		for _, want := range p.RequiredScopes {
			if !slices.Contains(granted, want) {
				return false
			}
		}
	}
	id, ok := claims[p.CallerClaim].(string)
	if !ok || !authplugins.ValidCallerID(id) {
		return false
	}
	authplugins.SetVerifiedToken(r, p, token, id)
	return true
}

func (*Introspection) Identify(r *http.Request, params any) (string, bool) {
	p, ok := params.(*incomingParams)
	if !ok || p == nil {
		return "", false
	}
	token, ok := authplugins.Credential(r, p.Header, p.Prefix)
	if !ok {
		return "", false
	}
	return authplugins.VerifiedSubject(r, p, token)
}

func (*Introspection) StripAuth(r *http.Request, params any) {
	if p, ok := params.(*incomingParams); ok && p != nil {
		r.Header.Del(p.Header)
	}
}

func init() { authplugins.RegisterIncoming(&Introspection{}) }
