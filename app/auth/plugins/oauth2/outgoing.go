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

	jose "github.com/golang-jwt/jwt/v5"
	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/jwt"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	rotationstore "github.com/winhowes/AuthTranslator/app/internal/rotation"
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
	Audience               jose.ClaimStrings `json:"audience"`
	Resource               jose.ClaimStrings `json:"resource"`
	Header                 string            `json:"header"`
	Prefix                 string            `json:"prefix"`
	ExtraParams            map[string]string `json:"extra_params"`
	Assertion              *assertionConfig  `json:"assertion"`
	SubjectToken           string            `json:"subject_token"`
	SubjectTokenFromCaller bool              `json:"subject_token_from_caller"`
	SubjectTokenType       string            `json:"subject_token_type"`
	ActorToken             string            `json:"actor_token"`
	ActorTokenType         string            `json:"actor_token_type"`
	RequestedTokenType     string            `json:"requested_token_type"`

	grantSigner *jwt.Signer
	cache       credentials.Cache
	rotation    *rotation
	store       *rotationstore.Store
	accessStore credentials.AccessStore
}

// OAuth2 obtains access tokens to attach to requests to a configured upstream.
type OAuth2 struct{}

func (p *oauth2Params) OutgoingFields() authplugins.OutgoingFields {
	fields := authplugins.OutgoingFields{Headers: []string{p.Header}, RequiresVerifiedToken: p.SubjectTokenFromCaller}
	if p.rotation != nil {
		fields.RefreshStore = p.store.Name()
	}
	if !p.SubjectTokenFromCaller {
		fields.AccessCache = "memory"
		if p.shareAccess() {
			fields.AccessCache = "redis"
		}
	}
	return fields
}

func (p *oauth2Params) SetRefreshStore(store *rotationstore.Store) {
	p.store = store
}

func (p *oauth2Params) SetAccessStore(store credentials.AccessStore) {
	p.accessStore = store
}

// A process-local rotation chain cannot safely be resumed by a peer.
func (p *oauth2Params) shareAccess() bool {
	return p.accessStore != nil && (p.rotation == nil || p.store != nil)
}

func (o *OAuth2) Name() string             { return "oauth2" }
func (o *OAuth2) RequiredParams() []string { return []string{"token_url"} }
func (o *OAuth2) OptionalParams() []string {
	return []string{
		"grant_type", "client_id", "client_secret", "refresh_token", "scope", "scopes", "audience", "resource",
		"client_auth", "client_assertion", "tls_ca", "tls_cert", "tls_key", "header", "prefix", "extra_params", "assertion",
		"subject_token", "subject_token_from_caller", "subject_token_type", "actor_token", "actor_token_type", "requested_token_type",
	}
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
	p.defaultAuth("body")
	if err := authplugins.BearerHeader(&p.Header, &p.Prefix, m); err != nil {
		return nil, err
	}
	if err := p.prepareScopes(); err != nil {
		return nil, err
	}
	for _, audience := range p.Audience {
		if audience == "" {
			return nil, errors.New("empty audience")
		}
	}
	for _, resource := range p.Resource {
		// RFC 8707 resource indicators are identifiers, not endpoints to contact.
		u, err := url.Parse(resource)
		if err != nil || !u.IsAbs() || strings.ContainsAny(resource, "# \t\r\n") {
			return nil, errors.New("resource must be an absolute URI without a fragment")
		}
	}
	for k := range p.ExtraParams {
		key := strings.ToLower(strings.TrimSpace(k))
		switch key {
		case "":
			return nil, errors.New("extra_params cannot contain empty keys")
		case "resource":
			if len(p.Resource) != 0 {
				return nil, errors.New("extra_params cannot override resource")
			}
		case "grant_type", "client_id", "client_secret", "client_assertion", "client_assertion_type", "refresh_token", "scope", "audience", "assertion", "subject_token", "subject_token_type", "requested_token_type", "actor_token", "actor_token_type", "code", "code_verifier", "password", "username":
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

// Accept extra ASCII spaces in configuration while preserving scope order
// and case on the wire. A spaces-only string must not request the issuer default.
func (p *oauth2Params) prepareScopes() error {
	scopes := p.Scopes
	if p.Scope != "" {
		if len(scopes) != 0 {
			return errors.New("use either scope or scopes")
		}
		scopes = strings.FieldsFunc(p.Scope, func(r rune) bool { return r == ' ' })
		if len(scopes) == 0 {
			return errors.New("invalid scope")
		}
	}
	for _, scope := range scopes {
		if !authplugins.ValidScope(scope) {
			return errors.New("invalid scope")
		}
	}
	p.Scope = strings.Join(scopes, " ")
	return nil
}

func validTokenType(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.IsAbs() && u.User == nil && !strings.ContainsAny(value, " \t\r\n")
}

func (p *oauth2Params) prepareGrant() error {
	switch p.GrantType {
	case "client_credentials":
		if p.ClientID == "" || (p.ClientSecret == "" && p.ClientAuth != "private_key_jwt" && !p.certificateAuth()) {
			return errors.New("client_credentials requires client_id and client_secret, private_key_jwt or TLS client authentication")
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
		if p.ActorToken == "" && p.ActorTokenType != "" {
			return errors.New("actor_token_type requires actor_token")
		}
		if p.ActorToken != "" && p.ActorTokenType == "" {
			p.ActorTokenType = accessTokenType
		}
		for _, kind := range []string{p.SubjectTokenType, p.ActorTokenType, p.RequestedTokenType} {
			if kind != "" && !validTokenType(kind) {
				return errors.New("token exchange types must be absolute URIs")
			}
		}
		if p.RequestedTokenType == "urn:ietf:params:oauth:token-type:refresh_token" {
			return errors.New("cannot request a refresh token as a bearer credential")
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
	if p.GrantType != exchangeGrant && (p.SubjectToken != "" || p.SubjectTokenFromCaller || p.SubjectTokenType != "" ||
		p.ActorToken != "" || p.ActorTokenType != "" || p.RequestedTokenType != "") {
		return errors.New("token exchange fields require token_exchange grant")
	}
	return nil
}

func (p *oauth2Params) SecretRefs() []string {
	refs := p.clientParams.SecretRefs()
	for _, ref := range []string{p.RefreshToken, p.SubjectToken, p.ActorToken} {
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
	var header string
	var err error
	switch {
	case cfg.SubjectTokenFromCaller:
		// Never cache one caller's delegated access token for another caller.
		var token issuedToken
		token, err = fetchToken(ctx, cfg, "")
		header = cfg.Prefix + token.accessToken
	case cfg.shareAccess():
		header, err = cfg.cache.GetSharedHeader(ctx, cfg.Prefix, cfg.accessStore, func() (credentials.AccessGrant, error) {
			return cfg.sharedGrant(ctx)
		})
	default:
		header, err = cfg.cache.GetHeader(ctx, cfg.Prefix, func() (string, time.Time, error) {
			var token issuedToken
			var err error
			if cfg.rotation != nil {
				token, err = cfg.refreshToken(ctx)
			} else {
				token, err = fetchToken(ctx, cfg, "")
			}
			return token.accessToken, token.exp, err
		})
	}
	if err != nil {
		return err
	}
	// Cancellation can race the final handoff, including on an uncached
	// exchange. Never attach a token to a canceled request.
	if err := ctx.Err(); err != nil {
		return err
	}
	r.Header.Set(cfg.Header, header)
	return nil
}

// Invalidate drops only the cached bearer token actually sent on a request
// rejected by the upstream. It does not disturb the rotating refresh token.
func (*OAuth2) Invalidate(r *http.Request, params any) {
	cfg, ok := params.(*oauth2Params)
	if !ok || cfg == nil || cfg.SubjectTokenFromCaller {
		return
	}
	cfg.cache.Invalidate(r.Header.Get(cfg.Header), cfg.Prefix)
}

func fetchToken(ctx context.Context, cfg *oauth2Params, refreshToken string) (issuedToken, error) {
	grant, err := cfg.resolveGrant(ctx)
	if err != nil {
		return issuedToken{}, err
	}
	return grant.fetch(ctx, refreshToken)
}

func (g *preparedGrant) fetch(ctx context.Context, refreshToken string) (issuedToken, error) {
	cfg := g.cfg
	exchange, err := g.request(ctx, refreshToken)
	if err != nil {
		return issuedToken{}, err
	}
	if cfg.GrantType != "refresh_token" {
		return requestToken(exchange, cfg)
	}
	return sendRefresh(ctx, exchange, cfg)
}

func sendRefresh(ctx context.Context, exchange providerRequest, cfg *oauth2Params) (issuedToken, error) {
	// A single-use grant can be consumed as soon as the POST arrives.
	// Keep queueing and secret resolution cancelable, then give the
	// exchange its own deadline and share its outcome with all waiters.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), credentials.ProviderTimeout)
	defer cancel()
	exchange.request = exchange.request.WithContext(ctx)
	token, err := requestToken(exchange, cfg)
	if err != nil {
		return token, credentials.DetachedError{Err: err}
	}
	return token, nil
}

func requestToken(req providerRequest, cfg *oauth2Params) (issuedToken, error) {
	// Bound the lifetime conservatively from dispatch. Time spent in
	// transit still counts, including a slow response body.
	started := time.Now()
	fields, err := req.post()
	if err != nil {
		// Explicit refusals (including rate limits and temporary provider
		// failures) retain the grant. A gateway can lose a successful reply.
		var status credentials.StatusError
		unknown := !errors.As(err, &status) || status < 300 ||
			status == http.StatusBadGateway || status == http.StatusGatewayTimeout
		return issuedToken{uncertain: unknown}, err
	}
	if _, failed := fields["error"]; failed {
		return issuedToken{}, errors.New("OAuth token request failed")
	}
	// A successful grant can consume a single-use refresh token before
	// we discover that its accompanying access token is unusable.
	rawRefresh, hasRefresh := fields["refresh_token"]
	refresh, ok := rawRefresh.(string)
	if hasRefresh && !ok {
		return issuedToken{uncertain: true}, errors.New("invalid OAuth refresh token")
	}
	rotated := issuedToken{refreshToken: refresh}
	access, _ := fields["access_token"].(string)
	if access == "" {
		return rotated, errors.New("empty access token")
	}
	rawKind, hasKind := fields["token_type"]
	kind, _ := rawKind.(string)
	if !credentials.ValidToken(access) || (hasKind || cfg.GrantType == exchangeGrant) && !strings.EqualFold(kind, "Bearer") {
		return rotated, errors.New("expected a bearer access token")
	}
	if cfg.GrantType == exchangeGrant {
		want := cfg.RequestedTokenType
		if want == "" {
			want = accessTokenType
		}
		if issued, _ := fields["issued_token_type"].(string); issued != want {
			return issuedToken{}, errors.New("invalid OAuth exchange token type")
		}
	}
	exp := started.Add(parseExpiresIn(fields))
	if !time.Now().Before(exp) {
		return rotated, errors.New("invalid or expired OAuth token lifetime")
	}
	return issuedToken{accessToken: access, refreshToken: refresh, exp: exp}, nil
}

func parseExpiresIn(fields map[string]any) time.Duration {
	raw, ok := fields["expires_in"]
	if !ok {
		return time.Minute
	}
	var value string
	switch n := raw.(type) {
	case json.Number:
		value = n.String()
	case string:
		value = n
	default:
		return 0
	}
	seconds, err := strconv.ParseUint(value, 10, 63)
	if err != nil || seconds == 0 || seconds > math.MaxInt64/uint64(time.Second) {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

func init() { authplugins.RegisterOutgoing(&OAuth2{}) }
