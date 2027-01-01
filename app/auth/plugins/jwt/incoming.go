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
	"github.com/winhowes/AuthTranslator/app/internal/tlsconfig"
	"github.com/winhowes/AuthTranslator/app/secrets"
	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

type inParams struct {
	authplugins.WebSocketSource
	authplugins.CallerClaims
	tlsconfig.Provider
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
	return []string{
		"secrets", "jwks_url", "tls_ca", "tls_cert", "tls_key", "issuer", "audience", "require_exp", "leeway",
		"header", "prefix", "websocket_cookie", "websocket_origins",
		"caller_claim", "required_claims", "scope_claim", "required_scopes", "require_certificate_binding",
	}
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
	if err := p.PrepareClaims(m); err != nil {
		return nil, err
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
// Bind remote keys to the issuer, a recipient check and one asymmetric method.
func (p *inParams) prepareKeys(params map[string]any) error {
	if !authplugins.HasParam(params, "jwks_url") && len(p.Secrets) > 0 {
		if authplugins.HasParam(params, "tls_ca") || authplugins.HasParam(params, "tls_cert") || authplugins.HasParam(params, "tls_key") {
			return errors.New("provider TLS settings require jwks_url")
		}
		return nil
	}
	if p.JWKSURL == "" || authplugins.HasParam(params, "secrets") {
		return errors.New("choose either secrets or jwks_url for JWT verification")
	}
	if IsHMAC(p.Algorithm) {
		return errors.New("jwks_url requires an asymmetric JWT algorithm")
	}
	hasRecipient := strings.TrimSpace(p.Audience) != "" || strings.TrimSpace(p.RequiredClaims["client_id"]) != ""
	if strings.TrimSpace(p.Issuer) == "" || !hasRecipient {
		return errors.New("set issuer and audience with jwks_url, or pin required_claims.client_id for tokens without aud")
	}
	u, err := url.Parse(p.JWKSURL)
	if err != nil || !credentials.ValidEndpoint(u) || !endpoint.ValidAuthority(u, strings.TrimSuffix(u.Hostname(), ".")) || strings.Contains(p.JWKSURL, "#") {
		return errors.New("jwks_url requires an HTTPS or loopback HTTP endpoint without credentials or a fragment")
	}
	if err := p.ConfigureTLS(p.JWKSURL); err != nil {
		return err
	}
	p.published = jwks.NewWithClient(p.JWKSURL, p.Algorithm, p.TLSClient)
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
	// A pinned client ID can identify a grant that has no audience.
	// It never substitutes for checking an audience the issuer supplied.
	if cfg.published != nil && cfg.Audience == "" {
		if _, present := claims.MapClaims["aud"]; present {
			return false
		}
	}
	caller, ok := cfg.CheckCaller(claims.MapClaims)
	if !ok {
		return false
	}
	authplugins.SetVerifiedToken(r, cfg, raw, caller)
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
