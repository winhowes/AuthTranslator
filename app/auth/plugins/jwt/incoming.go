package jwt

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/golang-jwt/jwt/v5"
	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/internal/jwks"
	"github.com/winhowes/AuthTranslator/app/secrets"
	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

type inParams struct {
	authplugins.WebSocketSource
	Secrets                   []string `json:"secrets"`
	JWKSURL                   string   `json:"jwks_url"`
	Algorithm                 string   `json:"algorithm"`
	Audience                  string   `json:"audience"`
	Issuer                    string   `json:"issuer"`
	Header                    string   `json:"header"`
	Prefix                    string   `json:"prefix"`
	RequireExp                *bool    `json:"require_exp"`
	RequireCertificateBinding bool     `json:"require_certificate_binding"`
	Leeway                    string   `json:"leeway"`

	verifier  *authplugins.JWTVerifier
	keys      keyCache
	published *jwks.Set
}

type JWTAuth struct{}

func (p *inParams) IncomingFields() authplugins.IncomingFields {
	return authplugins.IncomingFields{
		Headers: []string{p.Header}, Cookie: p.WebSocketCookie, CredentialPrefix: p.Prefix, ProvidesVerifiedToken: true,
		RequiresClientCertificate: p.RequireCertificateBinding,
	}
}

func (j *JWTAuth) Name() string             { return "jwt" }
func (j *JWTAuth) RequiredParams() []string { return []string{"algorithm"} }
func (j *JWTAuth) OptionalParams() []string {
	return []string{"secrets", "jwks_url", "audience", "issuer", "header", "prefix", "websocket_cookie", "websocket_origins", "require_certificate_binding", "require_exp", "leeway"}
}

func (j *JWTAuth) ParseParams(m map[string]any) (any, error) {
	p, err := authplugins.ParseParams[inParams](m)
	if err != nil {
		return nil, err
	}
	if err := authplugins.BearerHeader(&p.Header, &p.Prefix, m); err != nil {
		return nil, err
	}
	if err := p.PrepareWebSocket(m, p.Header); err != nil {
		return nil, err
	}
	if methods[p.Algorithm] == nil {
		return nil, errors.New("an explicit supported JWT algorithm is required")
	}
	if err := p.prepareKeys(m); err != nil {
		return nil, err
	}
	var options []jose.ParserOption
	if p.Audience != "" {
		options = append(options, jose.WithAudience(p.Audience))
	}
	if p.Issuer != "" {
		options = append(options, jose.WithIssuer(p.Issuer))
	}
	if p.RequireExp == nil || *p.RequireExp {
		options = append(options, jose.WithExpirationRequired())
	}
	if p.Leeway != "" {
		d, err := time.ParseDuration(p.Leeway)
		if err != nil || d < 0 {
			return nil, errors.New("invalid JWT leeway")
		}
		options = append(options, jose.WithLeeway(d))
	}
	p.verifier = authplugins.NewJWTVerifier(p.Algorithm, options...)
	return p, nil
}

// A provider may sign tokens for many applications with the same keys.
// Bind a remote key set to one issuer, recipient and asymmetric method.
func (p *inParams) prepareKeys(params map[string]any) error {
	if !authplugins.HasParam(params, "jwks_url") && len(p.Secrets) > 0 {
		return nil
	}
	if p.JWKSURL == "" || authplugins.HasParam(params, "secrets") {
		return errors.New("choose either secrets or jwks_url for JWT verification")
	}
	if IsHMAC(p.Algorithm) {
		return errors.New("jwks_url requires an asymmetric JWT algorithm")
	}
	if strings.TrimSpace(p.Issuer) == "" || strings.TrimSpace(p.Audience) == "" {
		return errors.New("set the expected issuer and audience with jwks_url")
	}
	u, err := url.Parse(p.JWKSURL)
	if err != nil || !credentials.ValidEndpoint(u) || !endpoint.ValidAuthority(u, strings.TrimSuffix(u.Hostname(), ".")) || strings.Contains(p.JWKSURL, "#") {
		return errors.New("jwks_url requires an HTTPS or loopback HTTP endpoint without credentials or a fragment")
	}
	p.published = jwks.New(p.JWKSURL, p.Algorithm)
	return nil
}

func (j *JWTAuth) Authenticate(ctx context.Context, r *http.Request, p any) bool {
	authplugins.ClearVerifiedToken(r)
	cfg, ok := p.(*inParams)
	if !ok || cfg == nil || cfg.verifier == nil {
		return false
	}
	raw, ok := cfg.Credential(r, cfg.Header, cfg.Prefix)
	if !ok {
		return false
	}
	// Avoid a remote key lookup when proof is mandatory
	// and the connection cannot satisfy it. Recheck at confirmation time.
	if cfg.RequireCertificateBinding && authplugins.VerifiedClientCertificate(r) == nil {
		return false
	}
	claims, err := cfg.verifier.Verify(raw, func(t *jose.Token) (any, error) {
		return cfg.verificationKeys(ctx, t.Header)
	})
	if err != nil || !authplugins.ConfirmCertificate(r, claims.MapClaims, cfg.RequireCertificateBinding) {
		return false
	}
	subject, err := claims.GetSubject()
	_, hasSubject := claims.MapClaims["sub"]
	if err != nil || (hasSubject && !authplugins.ValidCallerID(subject)) {
		return false
	}
	authplugins.SetVerifiedToken(r, cfg, raw, subject)
	return true
}

func (cfg *inParams) verificationKeys(ctx context.Context, header map[string]any) (any, error) {
	if cfg.published != nil {
		value, supplied := header["kid"]
		id, ok := value.(string)
		if supplied && (!ok || id == "") {
			return nil, errors.New("invalid JWT key ID")
		}
		return cfg.published.Lookup(ctx, id)
	}
	if len(cfg.Secrets) == 1 {
		return cfg.verificationKey(ctx, cfg.Secrets[0])
	}
	keys := jose.VerificationKeySet{Keys: make([]jose.VerificationKey, 0, len(cfg.Secrets))}
	for _, ref := range cfg.Secrets {
		if key, err := cfg.verificationKey(ctx, ref); err == nil {
			keys.Keys = append(keys.Keys, key)
		}
	}
	return keys, nil
}

func (cfg *inParams) verificationKey(ctx context.Context, ref string) (any, error) {
	material, err := secrets.LoadSecret(ctx, ref)
	if err != nil {
		return nil, errors.New("cannot load JWT verification key")
	}
	return cfg.keys.get(cfg.Algorithm, material, false, len(cfg.Secrets))
}

func (j *JWTAuth) Identify(r *http.Request, p any) (string, bool) {
	cfg, ok := p.(*inParams)
	if !ok || cfg == nil {
		return "", false
	}
	raw, ok := cfg.Credential(r, cfg.Header, cfg.Prefix)
	if !ok {
		return "", false
	}
	return authplugins.VerifiedSubject(r, cfg, raw)
}

func (j *JWTAuth) StripAuth(r *http.Request, p any) {
	if cfg, ok := p.(*inParams); ok && cfg != nil {
		cfg.IncomingFields().Strip(r)
	}
}

func init() { authplugins.RegisterIncoming(&JWTAuth{}) }
