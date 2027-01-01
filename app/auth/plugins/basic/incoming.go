package basic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"

	"golang.org/x/net/http/httpguts"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// BasicAuth validates HTTP Basic credentials from the request header.
type inParams struct {
	Secrets []string `json:"secrets"`
	Header  string   `json:"header"`
	Prefix  string   `json:"prefix"`
}

type BasicAuth struct{}

func (p *inParams) IncomingFields() authplugins.IncomingFields {
	return authplugins.IncomingFields{Headers: []string{p.Header}, CredentialPrefix: p.Prefix}
}

func (b *BasicAuth) Name() string             { return "basic" }
func (b *BasicAuth) RequiredParams() []string { return []string{"secrets"} }
func (b *BasicAuth) OptionalParams() []string { return []string{"header", "prefix"} }

func (b *BasicAuth) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[inParams](m)
	if err != nil {
		return nil, err
	}
	if len(p.Secrets) == 0 {
		return nil, fmt.Errorf("missing secrets")
	}
	if p.Header == "" {
		p.Header = "Authorization"
	}
	if !authplugins.HasParam(m, "prefix") {
		p.Prefix = "Basic "
	}
	if !httpguts.ValidHeaderFieldName(p.Header) || !httpguts.ValidHeaderFieldValue(p.Prefix) {
		return nil, fmt.Errorf("invalid basic header or prefix")
	}
	return p, nil
}

type identityKey struct{}
type identity struct {
	config   *inParams
	username string
	digest   [sha256.Size]byte
}

// Basic credentials are a user-id, a colon, then the password. Only the
// first colon is a separator. Control characters are never allowed.
func splitCredentials(raw []byte) (string, bool) {
	user, _, ok := bytes.Cut(raw, []byte(":"))
	if !ok || bytes.IndexFunc(raw, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return "", false
	}
	return string(user), true
}

func (b *BasicAuth) Authenticate(ctx context.Context, r *http.Request, p interface{}) bool {
	if r.Context().Value(identityKey{}) != nil {
		*r = *r.WithContext(context.WithValue(r.Context(), identityKey{}, identity{}))
	}
	cfg, ok := p.(*inParams)
	if !ok || cfg == nil {
		return false
	}
	encoded, ok := authplugins.Credential(r, cfg.Header, cfg.Prefix)
	if !ok {
		return false
	}
	creds, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return false
	}
	user, ok := splitCredentials(creds)
	if !ok || !authplugins.ValidCallerID(user) {
		return false
	}
	for _, ref := range cfg.Secrets {
		secret, err := secrets.LoadSecret(ctx, ref)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare(creds, []byte(secret)) == 1 {
			// Bind the identity to this exact request credential without
			// retaining the password or supplying a bearer token for exchange.
			proof := identity{cfg, user, sha256.Sum256([]byte(encoded))}
			*r = *r.WithContext(context.WithValue(r.Context(), identityKey{}, proof))
			return true
		}
	}
	return false
}

func (b *BasicAuth) Identify(r *http.Request, p interface{}) (string, bool) {
	cfg, ok := p.(*inParams)
	proof, _ := r.Context().Value(identityKey{}).(identity)
	if !ok || cfg == nil || proof.config != cfg {
		return "", false
	}
	encoded, ok := authplugins.Credential(r, cfg.Header, cfg.Prefix)
	if !ok || proof.digest != sha256.Sum256([]byte(encoded)) {
		return "", false
	}
	return proof.username, true
}

// StripAuth removes the Basic auth header from the request.
func (b *BasicAuth) StripAuth(r *http.Request, p interface{}) {
	cfg, ok := p.(*inParams)
	if !ok || cfg == nil {
		return
	}
	cfg.IncomingFields().Strip(r)
}

func init() { authplugins.RegisterIncoming(&BasicAuth{}) }
