package urlpath

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// outParams configures URL path secret attachment.
type outParams struct {
	Secrets []string `json:"secrets"`
}

func (p *outParams) OutgoingFields() authplugins.OutgoingFields {
	return authplugins.OutgoingFields{CredentialRefs: p.Secrets}
}

type URLPathAuthOut struct{}

func (u *URLPathAuthOut) Name() string             { return "url_path" }
func (u *URLPathAuthOut) RequiredParams() []string { return []string{"secrets"} }
func (u *URLPathAuthOut) OptionalParams() []string { return nil }

func (u *URLPathAuthOut) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[outParams](m)
	if err != nil {
		return nil, err
	}
	if len(p.Secrets) == 0 {
		return nil, fmt.Errorf("missing secrets")
	}
	return p, nil
}

func (u *URLPathAuthOut) AddAuth(ctx context.Context, r *http.Request, p interface{}) error {
	cfg, ok := p.(*outParams)
	if !ok || cfg == nil || len(cfg.Secrets) == 0 {
		return fmt.Errorf("invalid config")
	}
	sec, err := secrets.PrepareSecret(ctx, cfg.Secrets, func(sec string) (string, error) {
		if !authplugins.ValidPathSegment(sec) {
			return "", fmt.Errorf("invalid URL credential segment")
		}
		return sec, nil
	})
	if err != nil {
		return err
	}
	raw := r.URL.EscapedPath()
	if !strings.HasSuffix(raw, "/") {
		r.URL.Path += "/"
		raw += "/"
	}
	r.URL.Path += sec
	r.URL.RawPath = raw + url.PathEscape(sec)
	r.RequestURI = r.URL.RequestURI()
	return nil
}

func init() { authplugins.RegisterOutgoing(&URLPathAuthOut{}) }
