package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/jwt"
	"golang.org/x/net/http/httpguts"
)

const (
	bearerGrant     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	exchangeGrant   = "urn:ietf:params:oauth:grant-type:token-exchange"
	accessTokenType = "urn:ietf:params:oauth:token-type:access_token"
)

type oauth2Params struct {
	clientParams
	TokenURL               string            `json:"token_url"`
	GrantType              string            `json:"grant_type"`
	RefreshToken           string            `json:"refresh_token"`
	Scope                  string            `json:"scope"`
	Scopes                 []string          `json:"scopes"`
	Audience               string            `json:"audience"`
	Header                 string            `json:"header"`
	Prefix                 string            `json:"prefix"`
	ExtraParams            map[string]string `json:"extra_params"`
	Assertion              *assertionConfig  `json:"assertion"`
	SubjectToken           string            `json:"subject_token"`
	SubjectTokenFromCaller bool              `json:"subject_token_from_caller"`
	SubjectTokenType       string            `json:"subject_token_type"`
	RequestedTokenType     string            `json:"requested_token_type"`

	grantSigner *jwt.Signer
	cache       accessCache
	rotation    *rotation
}

type tokenResponse struct {
	AccessToken  string          `json:"access_token"`
	TokenType    string          `json:"token_type"`
	ExpiresIn    json.RawMessage `json:"expires_in"`
	RefreshToken string          `json:"refresh_token"`
	Error        string          `json:"error"`
}

// OAuth2 obtains access tokens to attach to requests to a configured upstream.
type OAuth2 struct{}

func (o *OAuth2) Name() string             { return "oauth2" }
func (o *OAuth2) RequiredParams() []string { return []string{"token_url"} }
func (o *OAuth2) OptionalParams() []string {
	return []string{"grant_type", "client_id", "client_secret", "refresh_token", "scope", "scopes", "audience", "client_auth", "client_assertion", "header", "prefix", "extra_params", "assertion", "subject_token", "subject_token_from_caller", "subject_token_type", "requested_token_type"}
}

func (o *OAuth2) ParseParams(m map[string]any) (any, error) {
	p, err := authplugins.ParseParams[oauth2Params](m)
	if err != nil {
		return nil, err
	}
	if p.TokenURL == "" {
		return nil, errors.New("missing token_url")
	}
	if !validEndpoint(p.TokenURL) {
		return nil, errors.New("invalid token_url: HTTPS required outside loopback")
	}
	if p.GrantType == "" {
		if p.RefreshToken != "" {
			p.GrantType = "refresh_token"
		} else {
			p.GrantType = "client_credentials"
		}
	}
	if p.ClientAuth == "" {
		p.ClientAuth = "body"
	}
	if err := authplugins.BearerHeader(&p.Header, &p.Prefix, m); err != nil {
		return nil, err
	}
	if len(p.Scopes) > 0 {
		if p.Scope != "" {
			return nil, errors.New("use either scope or scopes")
		}
		for _, s := range p.Scopes {
			if !validScope(s) {
				return nil, errors.New("invalid scope")
			}
		}
		p.Scope = strings.Join(p.Scopes, " ")
	}
	if p.Scope != "" {
		for _, s := range strings.Split(p.Scope, " ") {
			if !validScope(s) {
				return nil, errors.New("invalid scope")
			}
		}
	}
	for k := range p.ExtraParams {
		key := strings.ToLower(strings.TrimSpace(k))
		switch key {
		case "":
			return nil, errors.New("extra_params cannot contain empty keys")
		case "grant_type", "client_id", "client_secret", "client_assertion", "client_assertion_type", "refresh_token", "scope", "audience", "assertion", "subject_token", "subject_token_type", "requested_token_type", "actor_token", "code", "code_verifier", "password", "username":
			return nil, fmt.Errorf("extra_params cannot override %q", key)
		}
	}
	if err := p.prepareGrant(); err != nil {
		return nil, err
	}
	if err := p.clientParams.prepare(p.TokenURL); err != nil {
		return nil, err
	}
	if p.GrantType == "refresh_token" {
		p.rotation = rotationFor(rotationKey{p.TokenURL, p.ClientID, p.RefreshToken})
	}
	return p, nil
}

func validScope(s string) bool {
	if s == "" {
		return false
	}
	for _, ch := range s {
		if ch < '!' || ch > '~' || ch == '"' || ch == '\\' {
			return false
		}
	}
	return true
}

func (p *oauth2Params) prepareGrant() error {
	switch p.GrantType {
	case "client_credentials":
		if p.ClientID == "" || (p.ClientSecret == "" && p.ClientAuth != "private_key_jwt") {
			return errors.New("client_credentials grant requires client_id and client_secret or private_key_jwt")
		}
	case "refresh_token":
		if p.RefreshToken == "" {
			return errors.New("refresh_token grant requires refresh_token")
		}
	case "jwt_bearer", bearerGrant:
		p.GrantType = bearerGrant
		if p.Assertion == nil || p.Assertion.Issuer == "" || p.Assertion.Subject == "" {
			return errors.New("jwt_bearer grant requires assertion issuer and subject")
		}
		a := p.Assertion
		if len(a.Audience) == 0 {
			a.Audience = []string{p.TokenURL}
		}
		signer, err := jwt.NewSigner(a.Secrets, a.SigningOptions)
		if err != nil {
			return err
		}
		p.grantSigner = signer
	case "token_exchange", exchangeGrant:
		p.GrantType = exchangeGrant
		if p.SubjectTokenFromCaller == (p.SubjectToken != "") {
			return errors.New("token_exchange requires exactly one of subject_token or subject_token_from_caller")
		}
		if p.SubjectTokenType == "" {
			p.SubjectTokenType = accessTokenType
		}
	default:
		return errors.New("unsupported grant_type")
	}
	if p.GrantType != "refresh_token" && p.RefreshToken != "" {
		return errors.New("refresh_token requires a refresh_token grant")
	}
	if p.GrantType != bearerGrant && p.Assertion != nil {
		return errors.New("assertion requires jwt_bearer grant")
	}
	if p.GrantType != exchangeGrant && (p.SubjectToken != "" || p.SubjectTokenFromCaller || p.SubjectTokenType != "" || p.RequestedTokenType != "") {
		return errors.New("token exchange fields require token_exchange grant")
	}
	return nil
}

func (p *oauth2Params) SecretRefs() []string {
	refs := p.clientParams.SecretRefs()
	for _, ref := range []string{p.RefreshToken, p.SubjectToken} {
		if ref != "" {
			refs = append(refs, ref)
		}
	}
	if p.Assertion != nil {
		refs = append(refs, p.Assertion.Secrets...)
	}
	return refs
}

func (o *OAuth2) AddAuth(ctx context.Context, r *http.Request, params any) error {
	cfg, ok := params.(*oauth2Params)
	if !ok || cfg == nil {
		return errors.New("invalid OAuth config")
	}
	var access string
	if cfg.SubjectTokenFromCaller {
		// Never cache one caller's delegated access token for another caller.
		token, err := fetchToken(ctx, cfg, "")
		if err != nil {
			return err
		}
		access = token.accessToken
	} else {
		var err error
		access, err = cfg.cache.get(ctx, func() (cachedToken, error) {
			if cfg.rotation != nil {
				return cfg.refreshToken(ctx)
			}
			return fetchToken(ctx, cfg, "")
		})
		if err != nil {
			return err
		}
	}
	r.Header.Set(cfg.Header, cfg.Prefix+access)
	return nil
}

// Invalidate drops only the cached bearer token actually sent on a request
// rejected by the upstream. It does not disturb the rotating refresh token.
func (*OAuth2) Invalidate(r *http.Request, params any) {
	cfg, ok := params.(*oauth2Params)
	if !ok || cfg == nil || cfg.SubjectTokenFromCaller {
		return
	}
	cache := &cfg.cache
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.token.accessToken != "" && r.Header.Get(cfg.Header) == cfg.Prefix+cache.token.accessToken {
		cache.token = cachedToken{}
	}
}

func fetchToken(ctx context.Context, cfg *oauth2Params, refreshToken string) (cachedToken, error) {
	form := url.Values{}
	form.Set("grant_type", cfg.GrantType)
	if cfg.Scope != "" {
		form.Set("scope", cfg.Scope)
	}
	if cfg.Audience != "" {
		form.Set("audience", cfg.Audience)
	}
	for k, v := range cfg.ExtraParams {
		form.Set(k, v)
	}
	switch cfg.GrantType {
	case "refresh_token":
		form.Set("refresh_token", refreshToken)
	case bearerGrant:
		assertion, err := cfg.grantSigner.Sign(ctx, "")
		if err != nil {
			return cachedToken{}, errors.New("cannot sign OAuth grant assertion")
		}
		form.Set("assertion", assertion)
	case exchangeGrant:
		var token string
		if cfg.SubjectTokenFromCaller {
			var ok bool
			token, ok = authplugins.VerifiedToken(ctx)
			if !ok {
				return cachedToken{}, errors.New("token exchange requires a verified caller token")
			}
		} else {
			var err error
			token, err = credential(ctx, cfg.SubjectToken, "subject_token")
			if err != nil {
				return cachedToken{}, err
			}
		}
		form.Set("subject_token", token)
		form.Set("subject_token_type", cfg.SubjectTokenType)
		if cfg.RequestedTokenType != "" {
			form.Set("requested_token_type", cfg.RequestedTokenType)
		}
	}
	var tr tokenResponse
	now := time.Now()
	if err := cfg.post(ctx, cfg.TokenURL, form, &tr); err != nil {
		return cachedToken{}, err
	}
	if tr.Error != "" {
		return cachedToken{}, errors.New("OAuth token request failed")
	}
	// A successful grant can consume a single-use refresh token before
	// we discover that its accompanying access token is unusable.
	rotated := cachedToken{refreshToken: tr.RefreshToken}
	if tr.AccessToken == "" {
		return rotated, errors.New("empty access token")
	}
	if (tr.TokenType != "" && !strings.EqualFold(tr.TokenType, "Bearer")) || !httpguts.ValidHeaderFieldValue(tr.AccessToken) || strings.ContainsAny(tr.AccessToken, " \t") {
		return rotated, errors.New("expected a bearer access token")
	}
	// Count time spent in transit against the lifetime, but compute the
	// refresh margin from what remains so a slow response can still be shared.
	exp := now.Add(parseExpiresIn(tr.ExpiresIn))
	received := time.Now()
	if !received.Before(exp) {
		return rotated, errors.New("invalid or expired OAuth token lifetime")
	}
	return cachedToken{accessToken: tr.AccessToken, refreshToken: tr.RefreshToken, exp: exp, refreshAt: tokenRefreshTime(received, exp)}, nil
}

func parseExpiresIn(raw json.RawMessage) time.Duration {
	if len(raw) == 0 {
		return time.Minute
	}
	var n json.Number
	if json.Unmarshal(raw, &n) != nil {
		return 0
	}
	seconds, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil || seconds <= 0 || seconds > math.MaxInt64/int64(time.Second) {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

func init() { authplugins.RegisterOutgoing(&OAuth2{}) }
