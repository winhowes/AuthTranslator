package findreplace

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/http/httpguts"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// Targets are explicit. Never rewrite a resolved origin or field names.
type outParams struct {
	FindSecret    string   `json:"find_secret"`
	ReplaceSecret string   `json:"replace_secret"`
	Headers       []string `json:"headers"`
	Query         []string `json:"query"`
	Path          bool     `json:"path"`
	Body          bool     `json:"body"`
	keys          map[string]bool
}

func (p *outParams) SecretRefs() []string { return []string{p.FindSecret, p.ReplaceSecret} }

type FindReplace struct{}

func (f *FindReplace) Name() string             { return "find_replace" }
func (f *FindReplace) RequiredParams() []string { return []string{"find_secret", "replace_secret"} }
func (f *FindReplace) OptionalParams() []string { return []string{"headers", "query", "path", "body"} }

func validHeader(h string) bool {
	switch h {
	case "Host", "Origin", "Connection", "Upgrade", "Keep-Alive", "Transfer-Encoding", "Te", "Trailer", "Content-Length", "Content-Type", "Content-Encoding", "Forwarded", "X-Real-Ip":
		return false
	}
	return httpguts.ValidHeaderFieldName(h) && !strings.HasPrefix(h, "X-At-") && !strings.HasPrefix(h, "Proxy-") && !strings.HasPrefix(h, "X-Forwarded-") && !strings.HasPrefix(h, "Sec-Websocket-")
}

func (f *FindReplace) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[outParams](m)
	if err != nil {
		return nil, err
	}
	if p.FindSecret == "" || p.ReplaceSecret == "" {
		return nil, errors.New("missing secrets")
	}
	if !p.Body && !p.Path && len(p.Query)+len(p.Headers) == 0 {
		return nil, errors.New("select one or more find_replace targets")
	}
	seen := make(map[string]bool)
	for i, h := range p.Headers {
		h = http.CanonicalHeaderKey(h)
		if !validHeader(h) || seen[h] {
			return nil, errors.New("invalid, repeated or reserved replacement header")
		}
		p.Headers[i] = h
		seen[h] = true
	}
	p.keys = make(map[string]bool, len(p.Query))
	for _, key := range p.Query {
		if key == "" || p.keys[key] {
			return nil, errors.New("empty or duplicate query field")
		}
		p.keys[key] = true
	}
	return p, nil
}

type substitution struct {
	find, replacement string
	remaining         int
}

// Cap total inserted metadata before allocating expanded values. The body
// has its own size limit, and unselected fields take no substitution budget.
func (s *substitution) replace(input string) (string, error) {
	n := strings.Count(input, s.find)
	if n == 0 {
		return input, nil
	}
	if len(s.replacement) > s.remaining/n {
		return "", errors.New("replacement metadata too large")
	}
	s.remaining -= len(s.replacement) * n
	return strings.ReplaceAll(input, s.find, s.replacement), nil
}

func (s *substitution) path(u *url.URL) error {
	parts := strings.Split(u.EscapedPath(), "/")
	for i, part := range parts {
		decoded, _ := url.PathUnescape(part)
		if !strings.Contains(decoded, s.find) {
			continue
		}
		value, err := s.replace(decoded)
		if err != nil || !authplugins.ValidPathSegment(value) {
			return errors.New("invalid path replacement")
		}
		parts[i] = url.PathEscape(value)
	}
	u.RawPath = strings.Join(parts, "/")
	u.Path, _ = url.PathUnescape(u.RawPath)
	return nil
}

func (s *substitution) query(u *url.URL, keys map[string]bool) error {
	fields := strings.Split(u.RawQuery, "&")
	for i, field := range fields {
		name, raw, hasValue := strings.Cut(field, "=")
		key, err := url.QueryUnescape(name)
		if err != nil {
			return errors.New("invalid query key")
		}
		if !hasValue || !keys[key] {
			continue
		}
		decoded, err := url.QueryUnescape(raw)
		if err != nil {
			return errors.New("invalid query value")
		}
		if !strings.Contains(decoded, s.find) {
			continue
		}
		value, err := s.replace(decoded)
		if err != nil {
			return err
		}
		fields[i] = name + "=" + url.QueryEscape(value)
	}
	u.RawQuery = strings.Join(fields, "&")
	return nil
}

func (f *FindReplace) AddAuth(ctx context.Context, r *http.Request, params interface{}) error {
	cfg, ok := params.(*outParams)
	if !ok || cfg == nil || cfg.FindSecret == "" || cfg.ReplaceSecret == "" {
		return errors.New("invalid config")
	}
	find, err := secrets.LoadSecret(ctx, cfg.FindSecret)
	if err != nil {
		return err
	}
	repl, err := secrets.LoadValue(ctx, cfg.ReplaceSecret)
	if err != nil {
		return err
	}

	s := substitution{find, repl, http.DefaultMaxHeaderBytes}
	var u url.URL
	if cfg.Path || len(cfg.keys) > 0 {
		if r.URL == nil {
			return errors.New("missing request URL")
		}
		u = *r.URL
	}
	if cfg.Path {
		if err := s.path(&u); err != nil {
			return err
		}
	}
	if len(cfg.keys) > 0 {
		if err := s.query(&u, cfg.keys); err != nil {
			return err
		}
	}
	updates := make(http.Header)
	for _, key := range cfg.Headers {
		if len(r.Header.Values(key)) > 1 {
			return errors.New("ambiguous replacement header")
		}
		for _, v := range r.Header.Values(key) {
			value, err := s.replace(v)
			if err != nil || !httpguts.ValidHeaderFieldValue(value) {
				return errors.New("invalid header replacement")
			}
			updates[key] = append(updates[key], value)
		}
	}
	if cfg.Body && r.Body != nil && r.Body != http.NoBody {
		if len(r.Header.Values("Content-Encoding")) != 0 {
			return errors.New("cannot replace an encoded body")
		}
		if err := authplugins.ReplaceBody(r, []byte(find), []byte(repl)); err != nil {
			return err
		}
	}
	if cfg.Path || len(cfg.keys) > 0 {
		*r.URL = u
		r.RequestURI = u.RequestURI()
	}
	for k, values := range updates {
		r.Header[k] = values
	}
	return nil
}

func init() { authplugins.RegisterOutgoing(&FindReplace{}) }
