package token

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
	"golang.org/x/net/http/httpguts"
)

// TokenAuthOut adds a token header to outbound requests.
type outParams struct {
	Secrets []string `json:"secrets"`
	Header  string   `json:"header"`
	Prefix  string   `json:"prefix"`
}

type TokenAuthOut struct{}

func (p *outParams) OutgoingFields() authplugins.OutgoingFields {
	return authplugins.OutgoingFields{Headers: []string{p.Header}}
}

func (t *TokenAuthOut) Name() string { return "token" }
func (t *TokenAuthOut) RequiredParams() []string {
	return []string{"secrets", "header"}
}
func (t *TokenAuthOut) OptionalParams() []string { return []string{"prefix"} }

func (t *TokenAuthOut) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[outParams](m)
	if err != nil {
		return nil, err
	}
	if len(p.Secrets) == 0 || !httpguts.ValidHeaderFieldName(p.Header) || !httpguts.ValidHeaderFieldValue(p.Prefix) {
		return nil, fmt.Errorf("missing secrets or invalid header or prefix")
	}
	return p, nil
}

func (t *TokenAuthOut) AddAuth(ctx context.Context, r *http.Request, p interface{}) error {
	cfg, ok := p.(*outParams)
	if !ok || cfg == nil || len(cfg.Secrets) == 0 {
		return fmt.Errorf("invalid config")
	}
	token, err := secrets.LoadRandomSecret(ctx, cfg.Secrets)
	if err != nil {
		return err
	}
	if strings.TrimSpace(token) == "" || !httpguts.ValidHeaderFieldValue(token) {
		return fmt.Errorf("empty or invalid outgoing token")
	}
	r.Header.Set(cfg.Header, cfg.Prefix+token)
	return nil
}

func init() { authplugins.RegisterOutgoing(&TokenAuthOut{}) }
