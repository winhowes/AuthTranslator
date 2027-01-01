package jwt

import (
	"context"
	"errors"
	"net/http"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/metrics"
)

type outParams struct {
	SigningOptions
	Secrets           []string `json:"secrets"`
	Header            string   `json:"header"`
	Prefix            string   `json:"prefix"`
	SubjectFromCaller bool     `json:"subject_from_caller"`
	signer            *Signer
}

type JWTAuthOut struct{}

func (p *outParams) OutgoingFields() authplugins.OutgoingFields {
	return authplugins.OutgoingFields{CredentialRefs: p.Secrets, Headers: []string{p.Header}, RequiresCallerID: p.SubjectFromCaller}
}

func (j *JWTAuthOut) Name() string             { return "jwt" }
func (j *JWTAuthOut) RequiredParams() []string { return []string{"secrets"} }
func (j *JWTAuthOut) OptionalParams() []string {
	return []string{"header", "prefix", "algorithm", "key_id", "issuer", "subject", "subject_from_caller", "audience", "ttl", "claims"}
}

func (j *JWTAuthOut) ParseParams(m map[string]any) (any, error) {
	p, err := authplugins.ParseParams[outParams](m)
	if err != nil {
		return nil, err
	}
	if err := authplugins.BearerHeader(&p.Header, &p.Prefix, m); err != nil {
		return nil, err
	}
	if p.SubjectFromCaller && p.Subject != "" {
		return nil, errors.New("subject and subject_from_caller cannot both be set")
	}
	p.signer, err = NewSigner(p.Secrets, p.SigningOptions)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (j *JWTAuthOut) AddAuth(ctx context.Context, r *http.Request, p any) error {
	cfg, ok := p.(*outParams)
	if !ok || cfg == nil || cfg.signer == nil {
		return errors.New("invalid JWT config")
	}
	var subject string
	if cfg.SubjectFromCaller {
		subject = metrics.Caller(ctx)
		if subject == "" || subject == "*" {
			return authplugins.ErrCallerRequired
		}
	}
	tok, err := cfg.signer.Sign(ctx, subject)
	if err != nil {
		return err
	}
	r.Header.Set(cfg.Header, cfg.Prefix+tok)
	return nil
}

func init() { authplugins.RegisterOutgoing(&JWTAuthOut{}) }
