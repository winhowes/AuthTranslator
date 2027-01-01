package basic

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

type outParams = inParams

// BasicAuthOut sets HTTP Basic credentials on outbound requests.
type BasicAuthOut struct{}

func (p *inParams) OutgoingFields() authplugins.OutgoingFields {
	return authplugins.OutgoingFields{CredentialRefs: p.Secrets, Headers: []string{p.Header}}
}

func (b *BasicAuthOut) Name() string             { return "basic" }
func (b *BasicAuthOut) RequiredParams() []string { return []string{"secrets"} }
func (b *BasicAuthOut) OptionalParams() []string { return []string{"header", "prefix"} }

func (b *BasicAuthOut) ParseParams(m map[string]interface{}) (interface{}, error) {
	return (&BasicAuth{}).ParseParams(m)
}

func (b *BasicAuthOut) AddAuth(ctx context.Context, r *http.Request, p interface{}) error {
	cfg, ok := p.(*outParams)
	if !ok || cfg == nil || len(cfg.Secrets) == 0 {
		return fmt.Errorf("invalid config")
	}
	enc, err := secrets.PrepareSecret(ctx, cfg.Secrets, func(cred string) (string, error) {
		if _, valid := splitCredentials([]byte(cred)); !valid {
			return "", fmt.Errorf("invalid basic credentials")
		}
		return base64.StdEncoding.EncodeToString([]byte(cred)), nil
	})
	if err != nil {
		return err
	}
	r.Header.Set(cfg.Header, cfg.Prefix+enc)
	return nil
}

func init() { authplugins.RegisterOutgoing(&BasicAuthOut{}) }
