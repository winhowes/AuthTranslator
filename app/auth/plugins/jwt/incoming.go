package jwt

import (
	"context"
	"errors"
	"net/http"
	"time"

	jose "github.com/golang-jwt/jwt/v5"
	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

type inParams struct {
	Secrets    []string `json:"secrets"`
	Algorithm  string   `json:"algorithm"`
	Audience   string   `json:"audience"`
	Issuer     string   `json:"issuer"`
	Header     string   `json:"header"`
	Prefix     string   `json:"prefix"`
	RequireExp *bool    `json:"require_exp"`
	Leeway     string   `json:"leeway"`

	parser *jose.Parser
	keys   keyCache
}

type JWTAuth struct{}

func (j *JWTAuth) Name() string             { return "jwt" }
func (j *JWTAuth) RequiredParams() []string { return []string{"secrets", "algorithm"} }
func (j *JWTAuth) OptionalParams() []string {
	return []string{"audience", "issuer", "header", "prefix", "require_exp", "leeway"}
}

func (j *JWTAuth) ParseParams(m map[string]any) (any, error) {
	p, err := authplugins.ParseParams[inParams](m)
	if err != nil {
		return nil, err
	}
	if len(p.Secrets) == 0 {
		return nil, errors.New("missing secrets")
	}
	if err := authplugins.BearerHeader(&p.Header, &p.Prefix, m); err != nil {
		return nil, err
	}
	if methods[p.Algorithm] == nil {
		return nil, errors.New("an explicit supported JWT algorithm is required")
	}
	options := []jose.ParserOption{jose.WithValidMethods([]string{p.Algorithm}), jose.WithStrictDecoding(), jose.WithIssuedAt()}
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
	p.parser = jose.NewParser(options...)
	return p, nil
}

func (j *JWTAuth) Authenticate(ctx context.Context, r *http.Request, p any) bool {
	authplugins.ClearVerifiedToken(r)
	cfg, ok := p.(*inParams)
	if !ok || cfg == nil || cfg.parser == nil {
		return false
	}
	raw, ok := authplugins.Credential(r, cfg.Header, cfg.Prefix)
	if !ok {
		return false
	}
	var claims authplugins.JWTClaims
	token, err := cfg.parser.ParseWithClaims(raw, &claims, func(token *jose.Token) (any, error) {
		if !authplugins.ValidNumericDates(claims.MapClaims) {
			return nil, errors.New("invalid JWT date")
		}
		if _, critical := token.Header["crit"]; critical {
			return nil, errors.New("unsupported critical JWT headers")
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
	})
	if err != nil || !token.Valid {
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
	raw, ok := authplugins.Credential(r, cfg.Header, cfg.Prefix)
	if !ok {
		return "", false
	}
	return authplugins.VerifiedSubject(r, cfg, raw)
}

func (j *JWTAuth) StripAuth(r *http.Request, p any) {
	if cfg, ok := p.(*inParams); ok && cfg != nil {
		r.Header.Del(cfg.Header)
	}
}

func init() { authplugins.RegisterIncoming(&JWTAuth{}) }
