package findreplace

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func TestFindReplaceAddAuth(t *testing.T) {
	r := &http.Request{
		URL:    &url.URL{Scheme: "http", Host: "host", Path: "/PLACE", RawQuery: "q=PLACE"},
		Header: http.Header{"H-PLACE": []string{"val PLACE"}},
		Body:   io.NopCloser(strings.NewReader("body PLACE")),
		Host:   "host",
	}
	p := FindReplace{}
	t.Setenv("FIND", "PLACE")
	t.Setenv("REP", "SECRET")
	cfg, err := p.ParseParams(map[string]interface{}{"find_secret": "env:FIND", "replace_secret": "env:REP"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if r.URL.Path != "/SECRET" || r.URL.RawQuery != "q=SECRET" {
		t.Fatalf("unexpected url %s?%s", r.URL.Path, r.URL.RawQuery)
	}
	if v := r.Header.Get("H-SECRET"); v != "val SECRET" {
		t.Fatalf("unexpected header value %s", v)
	}
	if _, ok := r.Header["H-PLACE"]; ok {
		t.Fatal("old header still present")
	}
	body, _ := io.ReadAll(r.Body)
	if string(body) != "body SECRET" {
		t.Fatalf("unexpected body %q", string(body))
	}
}

func TestFindReplaceAddAuthLiteralFind(t *testing.T) {
	r := &http.Request{
		URL:    &url.URL{Scheme: "http", Host: "host", Path: "/__PLACE__", RawQuery: "q=__PLACE__"},
		Header: http.Header{"__PLACE__-Header": []string{"body __PLACE__"}},
		Body:   io.NopCloser(strings.NewReader("__PLACE__ payload")),
		Host:   "host",
	}
	p := FindReplace{}
	t.Setenv("REP", "SECRET")
	cfg, err := p.ParseParams(map[string]interface{}{"find_secret": "dangerousLiteral:__PLACE__", "replace_secret": "env:REP"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}

	if r.URL.Path != "/SECRET" || r.URL.RawQuery != "q=SECRET" {
		t.Fatalf("unexpected url %s?%s", r.URL.Path, r.URL.RawQuery)
	}
	if v := r.Header.Get("SECRET-Header"); v != "body SECRET" {
		t.Fatalf("unexpected header value %s", v)
	}
	if _, ok := r.Header["__PLACE__-Header"]; ok {
		t.Fatal("old header still present")
	}
	body, _ := io.ReadAll(r.Body)
	if string(body) != "SECRET payload" {
		t.Fatalf("unexpected body %q", string(body))
	}
}

func TestFindReplaceAddAuthNoMatch(t *testing.T) {
	r := &http.Request{URL: &url.URL{Path: "/foo"}, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("bar"))}
	p := FindReplace{}
	t.Setenv("F", "x")
	t.Setenv("R", "y")
	cfg, err := p.ParseParams(map[string]interface{}{"find_secret": "env:F", "replace_secret": "env:R"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if r.URL.Path != "/foo" || r.URL.RawQuery != "" {
		t.Fatalf("url changed: %s?%s", r.URL.Path, r.URL.RawQuery)
	}
	if len(r.Header) != 0 {
		t.Fatalf("headers changed: %v", r.Header)
	}
	b, _ := io.ReadAll(r.Body)
	if string(b) != "bar" {
		t.Fatalf("body changed: %q", string(b))
	}
}

func TestFindReplaceAddAuthUpdatesCachedBody(t *testing.T) {
	r := &http.Request{
		URL:    &url.URL{Path: "/"},
		Header: http.Header{},
		Body:   io.NopCloser(strings.NewReader("body PLACE")),
	}
	p := FindReplace{}
	t.Setenv("FIND", "PLACE")
	t.Setenv("REP", "SECRET")
	cfg, err := p.ParseParams(map[string]interface{}{"find_secret": "env:FIND", "replace_secret": "env:REP"})
	if err != nil {
		t.Fatal(err)
	}
	if body, err := authplugins.GetBody(r); err != nil || string(body) != "body PLACE" {
		t.Fatalf("cached body setup failed: %q %v", string(body), err)
	}

	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}

	cached, err := authplugins.GetBody(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(cached) != "body SECRET" {
		t.Fatalf("cached body not updated: %q", string(cached))
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "body SECRET" {
		t.Fatalf("request body not updated: %q", string(body))
	}
}

func TestFindReplaceAddAuthPreservesMaxBodySize(t *testing.T) {
	old := authplugins.MaxBodySize
	authplugins.MaxBodySize = int64(len("body SECRET") - 1)
	defer func() { authplugins.MaxBodySize = old }()

	r := &http.Request{
		URL:    &url.URL{Path: "/"},
		Header: http.Header{},
		Body:   io.NopCloser(strings.NewReader("body PLACE")),
	}
	p := FindReplace{}
	t.Setenv("FIND", "PLACE")
	t.Setenv("REP", "SECRET")
	cfg, err := p.ParseParams(map[string]interface{}{"find_secret": "env:FIND", "replace_secret": "env:REP"})
	if err != nil {
		t.Fatal(err)
	}

	if err := p.AddAuth(context.Background(), r, cfg); err != authplugins.ErrBodyTooLarge {
		t.Fatalf("expected ErrBodyTooLarge, got %v", err)
	}
}

func TestFindReplaceAddAuthRawPathAndNilBody(t *testing.T) {
	r := &http.Request{
		URL: &url.URL{ // RawPath should also be rewritten
			Scheme:   "PLACE",
			Host:     "PLACE.example.com",
			Path:     "/foo/PLACE",
			RawPath:  "/foo/%2FPLACE",
			RawQuery: "x=PLACE",
		},
		Header: http.Header{"PLACE-Header": []string{"PLACE"}},
		Body:   nil,
		Host:   "PLACE.example.com",
	}
	p := FindReplace{}
	t.Setenv("FIND", "PLACE")
	t.Setenv("REP", "SECRET")
	cfg, err := p.ParseParams(map[string]interface{}{"find_secret": "env:FIND", "replace_secret": "env:REP"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}

	if r.URL.Scheme != "SECRET" || r.URL.Host != "SECRET.example.com" {
		t.Fatalf("unexpected url scheme/host %s://%s", r.URL.Scheme, r.URL.Host)
	}
	if r.URL.Path != "/foo/SECRET" || r.URL.RawPath != "/foo/%2FSECRET" {
		t.Fatalf("unexpected path/rawpath %s %s", r.URL.Path, r.URL.RawPath)
	}
	if r.URL.RawQuery != "x=SECRET" || r.RequestURI != r.URL.RequestURI() {
		t.Fatalf("unexpected query/requestURI %s %s", r.URL.RawQuery, r.RequestURI)
	}
	if v := r.Header.Get("SECRET-Header"); v != "SECRET" {
		t.Fatalf("unexpected header %q", v)
	}
	if r.Body != nil {
		t.Fatal("expected body to remain nil")
	}
}

type failPlugin struct{}

func (failPlugin) Prefix() string                               { return "fail" }
func (failPlugin) Load(context.Context, string) (string, error) { return "", io.EOF }

type errReadCloser struct{}

func (errReadCloser) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (errReadCloser) Close() error             { return nil }

func TestFindReplaceEdgeCases(t *testing.T) {
	secrets.Register(failPlugin{})
	p := FindReplace{}
	t.Setenv("EDGE_FIND", "a")
	t.Setenv("EDGE_REPLACE", "b")
	cfg := &outParams{FindSecret: "env:EDGE_FIND", ReplaceSecret: "env:EDGE_REPLACE"}

	// invalid params type
	r := &http.Request{URL: &url.URL{Path: "/"}, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}
	if err := p.AddAuth(context.Background(), r, struct{}{}); err == nil {
		t.Fatal("expected error")
	}
	// missing secrets
	if err := p.AddAuth(context.Background(), r, &outParams{}); err == nil {
		t.Fatal("expected error")
	}
	// secret load error
	badCfg := &outParams{FindSecret: "fail:x", ReplaceSecret: "env:EDGE_REPLACE"}
	if err := p.AddAuth(context.Background(), r, badCfg); err == nil {
		t.Fatal("expected error")
	}
	badCfg = &outParams{FindSecret: "env:EDGE_FIND", ReplaceSecret: "fail:x"}
	if err := p.AddAuth(context.Background(), r, badCfg); err == nil {
		t.Fatal("expected error")
	}
	// body read error
	r.Body = errReadCloser{}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
}

func TestFindReplaceParseParams(t *testing.T) {
	p := FindReplace{}
	t.Setenv("F", "a")
	t.Setenv("R", "b")
	cfg, err := p.ParseParams(map[string]interface{}{"find_secret": "env:F", "replace_secret": "env:R"})
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg.(*outParams); c.FindSecret != "env:F" || c.ReplaceSecret != "env:R" {
		t.Fatalf("unexpected cfg %#v", c)
	}
	if _, err := p.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error")
	}
	if _, err := p.ParseParams(map[string]interface{}{"find_secret": 1, "replace_secret": "env:R"}); err == nil {
		t.Fatal("expected type error")
	}
	if _, err := p.ParseParams(map[string]interface{}{"find_secret": "env:F", "replace_secret": "env:R", "extra": true}); err == nil {
		t.Fatal("expected unknown field error")
	}
}

func TestFindReplaceMethods(t *testing.T) {
	p := FindReplace{}
	if p.Name() != "find_replace" {
		t.Fatalf("unexpected name %s", p.Name())
	}
	rp := p.RequiredParams()
	if len(rp) != 2 || rp[0] != "find_secret" || rp[1] != "replace_secret" {
		t.Fatalf("unexpected required params %v", rp)
	}
	if op := p.OptionalParams(); op != nil {
		t.Fatalf("unexpected optional params %v", op)
	}
}

func TestFindReplaceRejectsEmptyNeedleAndOversizedInput(t *testing.T) {
	old := authplugins.MaxBodySize
	authplugins.MaxBodySize = 16
	t.Cleanup(func() { authplugins.MaxBodySize = old })
	t.Setenv("EMPTY_NEEDLE", "")
	p := FindReplace{}
	cfg := &outParams{FindSecret: "env:EMPTY_NEEDLE", ReplaceSecret: "dangerousLiteral:ok"}
	r := &http.Request{URL: &url.URL{Path: "/unchanged"}, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", 1024)))}
	if err := p.AddAuth(t.Context(), r, cfg); err == nil || r.URL.Path != "/unchanged" {
		t.Fatal("empty needle was accepted")
	}
	cfg.FindSecret = "dangerousLiteral:xx"
	cfg.ReplaceSecret = "dangerousLiteral:y"
	if err := p.AddAuth(t.Context(), r, cfg); err != authplugins.ErrBodyTooLarge {
		t.Fatalf("oversized input: %v", err)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 1024 {
		t.Fatalf("original body not restored: %d, %v", len(body), err)
	}
}

func TestFindReplaceCanDelete(t *testing.T) {
	p := FindReplace{}
	cfg := &outParams{FindSecret: "dangerousLiteral:delete", ReplaceSecret: "dangerousLiteral:"}
	r := &http.Request{URL: &url.URL{Path: "/delete"}, Body: io.NopCloser(strings.NewReader("keepdelete"))}
	if err := p.AddAuth(t.Context(), r, cfg); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r.Body)
	if err != nil || string(b) != "keep" || r.URL.Path != "/" {
		t.Fatal("did not delete placeholder")
	}
}
