package token

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
	"golang.org/x/net/http/httpguts"
)

// TokenAuth checks that the caller supplied one of the configured tokens.
type inParams struct {
	Secrets []string `json:"secrets"`
	Header  string   `json:"header"`
	Prefix  string   `json:"prefix"`
}

type TokenAuth struct{}

func (t *TokenAuth) Name() string { return "token" }
func (t *TokenAuth) RequiredParams() []string {
	return []string{"secrets", "header"}
}
func (t *TokenAuth) OptionalParams() []string { return []string{"prefix"} }

func (t *TokenAuth) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[inParams](m)
	if err != nil {
		return nil, err
	}
	if len(p.Secrets) == 0 || !httpguts.ValidHeaderFieldName(p.Header) || !httpguts.ValidHeaderFieldValue(p.Prefix) {
		return nil, fmt.Errorf("missing secrets or invalid header or prefix")
	}
	return p, nil
}

func (t *TokenAuth) Authenticate(ctx context.Context, r *http.Request, p interface{}) bool {
	cfg, ok := p.(*inParams)
	if !ok || cfg == nil {
		return false
	}
	values := r.Header.Values(cfg.Header)
	if len(values) != 1 {
		return false
	}
	tokenValue, ok := strings.CutPrefix(values[0], cfg.Prefix)
	if !ok || strings.TrimSpace(tokenValue) == "" {
		return false
	}
	for _, ref := range cfg.Secrets {
		token, err := secrets.LoadSecret(ctx, ref)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(tokenValue), []byte(token)) == 1 {
			return true
		}
	}
	return false
}

// StripAuth removes the token header from the request.
func (t *TokenAuth) StripAuth(r *http.Request, p interface{}) {
	cfg, ok := p.(*inParams)
	if !ok || cfg == nil {
		return
	}
	r.Header.Del(cfg.Header)
}

func init() { authplugins.RegisterIncoming(&TokenAuth{}) }
