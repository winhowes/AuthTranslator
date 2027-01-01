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
type TokenAuthOut struct{}

func (p *params) OutgoingFields() authplugins.OutgoingFields {
	return authplugins.OutgoingFields{CredentialRefs: p.Secrets, Headers: []string{p.Header}}
}

func (t *TokenAuthOut) Name() string             { return "token" }
func (t *TokenAuthOut) RequiredParams() []string { return []string{"secrets"} }
func (t *TokenAuthOut) OptionalParams() []string { return []string{"header", "prefix"} }

func (t *TokenAuthOut) ParseParams(m map[string]any) (any, error) {
	if authplugins.HasParam(m, "websocket_cookie") || authplugins.HasParam(m, "websocket_origins") {
		return nil, fmt.Errorf("WebSocket cookies apply only to incoming tokens")
	}
	if authplugins.HasParam(m, "caller_id") {
		return nil, fmt.Errorf("caller_id applies only to incoming tokens")
	}
	p, err := parseParams(m)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (t *TokenAuthOut) AddAuth(ctx context.Context, r *http.Request, p interface{}) error {
	cfg, ok := p.(*params)
	if !ok || cfg == nil || len(cfg.Secrets) == 0 {
		return fmt.Errorf("invalid config")
	}
	token, err := secrets.PrepareSecret(ctx, cfg.Secrets, func(token string) (string, error) {
		if strings.TrimSpace(token) == "" || !httpguts.ValidHeaderFieldValue(token) {
			return "", fmt.Errorf("empty or invalid outgoing token")
		}
		return token, nil
	})
	if err != nil {
		return err
	}
	r.Header.Set(cfg.Header, cfg.Prefix+token)
	return nil
}

func init() { authplugins.RegisterOutgoing(&TokenAuthOut{}) }
