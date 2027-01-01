package token

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// TokenAuth checks that the caller supplied one of the configured tokens.
type TokenAuth struct{}

func (p *params) IncomingFields() authplugins.IncomingFields {
	return authplugins.IncomingFields{Headers: []string{p.Header}, Cookie: p.WebSocketCookie, CredentialPrefix: p.Prefix}
}

func (t *TokenAuth) Name() string             { return "token" }
func (t *TokenAuth) RequiredParams() []string { return []string{"secrets"} }
func (t *TokenAuth) OptionalParams() []string {
	return []string{"header", "prefix", "websocket_cookie", "websocket_origins", "caller_id"}
}

func (t *TokenAuth) ParseParams(m map[string]any) (any, error) {
	p, err := parseParams(m)
	if err != nil {
		return nil, err
	}
	if err := p.PrepareWebSocket(m, p.Header); err != nil {
		return nil, err
	}
	if authplugins.HasParam(m, "caller_id") && !authplugins.ValidCallerID(p.CallerID) {
		return nil, errors.New("caller_id requires a nonempty, named identity")
	}
	return p, nil
}

func (p *params) FixedCallerID() string { return p.CallerID }

func (t *TokenAuth) Authenticate(ctx context.Context, r *http.Request, p interface{}) bool {
	cfg, ok := p.(*params)
	if !ok || cfg == nil {
		return false
	}
	values := r.Header[cfg.Header]
	tokenValue, ok := authplugins.ParseHeaderCredential(values, cfg.Prefix)
	if cfg.WebSocketCookie != "" && len(values) == 0 {
		tokenValue, ok = cfg.CookieToken(r)
	}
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
	cfg, ok := p.(*params)
	if !ok || cfg == nil {
		return
	}
	cfg.IncomingFields().Strip(r)
}

func init() { authplugins.RegisterIncoming(&TokenAuth{}) }
