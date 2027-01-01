package urlpath

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// inParams configures URL path secret validation.
type inParams struct {
	Secrets []string `json:"secrets"`
}

type URLPathAuth struct{}

func (u *URLPathAuth) Name() string             { return "url_path" }
func (u *URLPathAuth) RequiredParams() []string { return []string{"secrets"} }
func (u *URLPathAuth) OptionalParams() []string { return nil }

func (u *URLPathAuth) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[inParams](m)
	if err != nil {
		return nil, err
	}
	if len(p.Secrets) == 0 {
		return nil, fmt.Errorf("missing secrets")
	}
	return p, nil
}

func (u *URLPathAuth) Authenticate(ctx context.Context, r *http.Request, p interface{}) bool {
	cfg, ok := p.(*inParams)
	if !ok || cfg == nil {
		return false
	}
	// Match one complete segment, preserving the original escaping of
	// preceding segments even when the path contains an encoded slash.
	raw := r.URL.EscapedPath()
	cut := strings.LastIndexByte(raw, '/')
	if cut < 0 {
		return false
	}
	token, _ := url.PathUnescape(raw[cut+1:])
	if !authplugins.ValidPathSegment(token) {
		return false
	}
	for _, ref := range cfg.Secrets {
		sec, err := secrets.LoadSecret(ctx, ref)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(sec)) == 1 {
			prefix := raw[:cut]
			if prefix == "" {
				prefix = "/"
			}
			r.URL.Path, _ = url.PathUnescape(prefix)
			r.URL.RawPath = prefix
			r.RequestURI = r.URL.RequestURI()
			return true
		}
	}
	return false
}

func init() { authplugins.RegisterIncoming(&URLPathAuth{}) }
