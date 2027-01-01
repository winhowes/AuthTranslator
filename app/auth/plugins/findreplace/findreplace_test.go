package findreplace

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func allTargets(find, replacement string) map[string]any {
	return map[string]any{
		"find_secret": find, "replace_secret": replacement,
		"body": true, "path": true, "query": []string{"q", "x"}, "headers": []string{"X-Value"},
	}
}

func TestFindReplaceAddAuth(t *testing.T) {
	r := &http.Request{
		URL:    &url.URL{Scheme: "http", Host: "host", Path: "/PLACE", RawQuery: "q=PLACE"},
		Header: http.Header{"X-Value": []string{"val PLACE"}},
		Body:   io.NopCloser(strings.NewReader("body PLACE")),
		Host:   "host",
	}
	p := FindReplace{}
	t.Setenv("FIND", "PLACE")
	t.Setenv("REP", "SECRET")
	cfg, err := p.ParseParams(allTargets("env:FIND", "env:REP"))
	if err != nil {
		t.Fatal(err)
	}
	if fields := cfg.(*outParams).OutgoingFields(); len(fields.Headers) != 1 || fields.Headers[0] != "X-Value" || !fields.ChangesBody {
		t.Fatalf("wrong declared output: %+v", fields)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if r.URL.Path != "/SECRET" || r.URL.RawQuery != "q=SECRET" {
		t.Fatalf("unexpected url %s?%s", r.URL.Path, r.URL.RawQuery)
	}
	if v := r.Header.Get("X-Value"); v != "val SECRET" {
		t.Fatalf("unexpected header value %s", v)
	}
	if len(r.Header) != 1 {
		t.Fatal("added an unexpected header")
	}
	body, _ := io.ReadAll(r.Body)
	if string(body) != "body SECRET" {
		t.Fatalf("unexpected body %q", string(body))
	}
}

func TestFindReplaceAddAuthLiteralFind(t *testing.T) {
	r := &http.Request{
		URL:    &url.URL{Scheme: "http", Host: "host", Path: "/__PLACE__", RawQuery: "q=__PLACE__"},
		Header: http.Header{"X-Value": []string{"body __PLACE__"}},
		Body:   io.NopCloser(strings.NewReader("__PLACE__ payload")),
		Host:   "host",
	}
	p := FindReplace{}
	t.Setenv("REP", "SECRET")
	cfg, err := p.ParseParams(allTargets("dangerousLiteral:__PLACE__", "env:REP"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}

	if r.URL.Path != "/SECRET" || r.URL.RawQuery != "q=SECRET" {
		t.Fatalf("unexpected url %s?%s", r.URL.Path, r.URL.RawQuery)
	}
	if v := r.Header.Get("X-Value"); v != "body SECRET" {
		t.Fatalf("unexpected header value %s", v)
	}
	if len(r.Header) != 1 {
		t.Fatal("added an unexpected header")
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
	cfg, err := p.ParseParams(allTargets("env:F", "env:R"))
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
	cfg, err := p.ParseParams(allTargets("env:FIND", "env:REP"))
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
	cfg, err := p.ParseParams(allTargets("env:FIND", "env:REP"))
	if err != nil {
		t.Fatal(err)
	}

	if err := p.AddAuth(context.Background(), r, cfg); !errors.Is(err, authplugins.ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge, got %v", err)
	}
}

func TestFindReplaceAddAuthRawPathAndNilBody(t *testing.T) {
	r := &http.Request{
		URL: &url.URL{ // RawPath should also be rewritten
			Scheme:   "PLACE",
			Host:     "PLACE.example.com",
			Path:     "/foo//PLACE",
			RawPath:  "/foo%2F/PLACE",
			RawQuery: "x=PLACE",
		},
		Header: http.Header{"X-Value": []string{"PLACE"}},
		Body:   nil,
		Host:   "PLACE.example.com",
	}
	p := FindReplace{}
	t.Setenv("FIND", "PLACE")
	t.Setenv("REP", "SECRET")
	cfg, err := p.ParseParams(allTargets("env:FIND", "env:REP"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}

	if r.URL.Scheme != "PLACE" || r.URL.Host != "PLACE.example.com" || r.Host != "PLACE.example.com" {
		t.Fatalf("unexpected url scheme/host %s://%s", r.URL.Scheme, r.URL.Host)
	}
	if r.URL.Path != "/foo//SECRET" || r.URL.RawPath != "/foo%2F/SECRET" {
		t.Fatalf("unexpected path/rawpath %s %s", r.URL.Path, r.URL.RawPath)
	}
	if r.URL.RawQuery != "x=SECRET" || r.RequestURI != r.URL.RequestURI() {
		t.Fatalf("unexpected query/requestURI %s %s", r.URL.RawQuery, r.RequestURI)
	}
	if v := r.Header.Get("X-Value"); v != "SECRET" {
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
	cfg := &outParams{Body: true, FindSecret: "env:EDGE_FIND", ReplaceSecret: "env:EDGE_REPLACE"}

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
	badCfg := &outParams{Body: true, FindSecret: "fail:x", ReplaceSecret: "env:EDGE_REPLACE"}
	if err := p.AddAuth(context.Background(), r, badCfg); err == nil {
		t.Fatal("expected error")
	}
	badCfg = &outParams{Body: true, FindSecret: "env:EDGE_FIND", ReplaceSecret: "fail:x"}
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
	cfg, err := p.ParseParams(allTargets("env:F", "env:R"))
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg.(*outParams); c.FindSecret != "env:F" || c.ReplaceSecret != "env:R" {
		t.Fatalf("unexpected cfg %#v", c)
	}
	if _, err := p.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error")
	}
	if _, err := p.ParseParams(map[string]interface{}{"body": true, "path": true, "query": []string{"q", "x"}, "headers": []string{"X-Value"}, "find_secret": 1, "replace_secret": "env:R"}); err == nil {
		t.Fatal("expected type error")
	}
	if _, err := p.ParseParams(map[string]interface{}{"body": true, "path": true, "query": []string{"q", "x"}, "headers": []string{"X-Value"}, "find_secret": "env:F", "replace_secret": "env:R", "extra": true}); err == nil {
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
	if op := p.OptionalParams(); len(op) != 4 {
		t.Fatalf("unexpected optional params %v", op)
	}
}

func TestFindReplaceRejectsEmptyNeedleAndOversizedInput(t *testing.T) {
	old := authplugins.MaxBodySize
	authplugins.MaxBodySize = 16
	t.Cleanup(func() { authplugins.MaxBodySize = old })
	t.Setenv("EMPTY_NEEDLE", "")
	p := FindReplace{}
	cfg := &outParams{Body: true, FindSecret: "env:EMPTY_NEEDLE", ReplaceSecret: "dangerousLiteral:ok"}
	r := &http.Request{URL: &url.URL{Path: "/unchanged"}, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", 1024)))}
	if err := p.AddAuth(t.Context(), r, cfg); err == nil || r.URL.Path != "/unchanged" {
		t.Fatal("empty needle was accepted")
	}
	cfg.FindSecret = "dangerousLiteral:xx"
	cfg.ReplaceSecret = "dangerousLiteral:y"
	if err := p.AddAuth(t.Context(), r, cfg); !errors.Is(err, authplugins.ErrBodyTooLarge) {
		t.Fatalf("oversized input: %v", err)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 1024 {
		t.Fatalf("original body not restored: %d, %v", len(body), err)
	}
}

func TestFindReplaceCanDelete(t *testing.T) {
	p := FindReplace{}
	cfg := &outParams{Body: true, FindSecret: "dangerousLiteral:delete", ReplaceSecret: "dangerousLiteral:"}
	r := &http.Request{URL: &url.URL{Path: "/delete"}, Body: io.NopCloser(strings.NewReader("keepdelete"))}
	if err := p.AddAuth(t.Context(), r, cfg); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r.Body)
	if err != nil || string(b) != "keep" || r.URL.Path != "/delete" {
		t.Fatal("did not delete placeholder")
	}
}

func TestFindReplaceTargetValidation(t *testing.T) {
	plugin := FindReplace{}
	for _, fields := range []map[string]any{
		{}, {"query": []string{""}}, {"query": []string{"a", "a"}},
		{"headers": []string{"Bad Header"}}, {"headers": []string{"X-Token", "x-token"}},
		{"headers": []string{"connection"}}, {"headers": []string{"Host"}},
		{"headers": []string{"X-AT-Destination"}}, {"headers": []string{"sec-WebSocket-Key"}},
		{"headers": []string{"Proxy-Authorization"}}, {"headers": []string{"X-Forwarded-For"}},
	} {
		fields["find_secret"] = "env:TESTF"
		fields["replace_secret"] = "env:TESTR"
		if _, err := plugin.ParseParams(fields); err == nil {
			t.Errorf("accepted invalid target %v", fields)
		}
	}
}

func TestFindReplaceOnlySelectedValues(t *testing.T) {
	plugin := FindReplace{}
	cfg, err := plugin.ParseParams(map[string]any{
		"find_secret": "dangerousLiteral:KEY", "replace_secret": "dangerousLiteral:a&b=2+#?",
		"headers": []string{"X-Token"}, "query": []string{"token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if refs := cfg.(*outParams).SecretRefs(); len(refs) != 2 || refs[0] != "dangerousLiteral:KEY" || refs[1] != "dangerousLiteral:a&b=2+#?" {
		t.Fatal("missing config secret references")
	}
	u, err := url.Parse("https://KEY.example/KEY/%2F?unrelated=KEY&to%6Ben=K%45Y&token=free%20text&flag")
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{URL: u, Host: u.Host, Body: errReadCloser{}, Header: make(http.Header)}
	r.Header.Set("X-Token", "Bearer KEY")
	r.Header.Set("X-KEY", "KEY")
	r.Header.Set("Authorization", "KEY")
	if err := plugin.AddAuth(t.Context(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if r.URL.Host != "KEY.example" || r.Host != "KEY.example" || r.URL.EscapedPath() != "/KEY/%2F" || r.Header.Get("X-KEY") != "KEY" || r.Header.Get("Authorization") != "KEY" {
		t.Fatal("unselected field changed")
	}
	if r.URL.RawQuery != "unrelated=KEY&to%6Ben=a%26b%3D2%2B%23%3F&token=free%20text&flag" || r.Header.Get("X-Token") != "Bearer a&b=2+#?" {
		t.Fatalf("unexpected query %s", r.URL.RawQuery)
	}
	if r.RequestURI != r.URL.RequestURI() {
		t.Fatal("stale RequestURI")
	}
	r.Header.Set("X-Token", "unchanged")
	if err := plugin.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("X-Token") != "unchanged" {
		t.Error("non-matching header changed")
	}
}

func TestFindReplaceInvalidDataIsAtomic(t *testing.T) {
	plugin := FindReplace{}
	for _, tc := range []struct{ path, raw, key, repl string }{
		{"/KEY", "token=KEY", "KEY", ".."},
		{"/KEY", "token=KEY", "KEY", "path/other"},
		{"/KEY", "%zz=KEY", "KEY", "test"},
		{"/KEY", "token=%zz", "KEY", "test"},
		{"/plain", "token=KEY", "KEY", "a\rb"},
		{"/plain", "token=KEYKEY", "KEY", strings.Repeat("A", http.DefaultMaxHeaderBytes/2+1)},
	} {
		cfg, err := plugin.ParseParams(map[string]any{
			"find_secret": "dangerousLiteral:KEY", "replace_secret": "dangerousLiteral:" + tc.repl,
			"path": true, "headers": []string{"X-Token"}, "query": []string{"token"},
		})
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{URL: &url.URL{Path: tc.path, RawQuery: tc.raw}, Header: make(http.Header)}
		r.Header.Set("X-Token", tc.key)
		if err := plugin.AddAuth(t.Context(), r, cfg); err == nil {
			t.Fatalf("accepted invalid metadata %s %s", tc.path, tc.raw)
		}
		if r.URL.Path != tc.path || r.URL.RawQuery != tc.raw || r.Header.Get("X-Token") != tc.key {
			t.Fatal("partially updated request")
		}
	}
}

func BenchmarkFindReplaceHeaderOnly(b *testing.B) {
	plugin := FindReplace{}
	cfg, err := plugin.ParseParams(map[string]any{
		"find_secret": "dangerousLiteral:NEEDLE", "replace_secret": "dangerousLiteral:sample",
		"headers": []string{"X-Auth"},
	})
	if err != nil {
		b.Fatal(err)
	}
	body := strings.Repeat("x", 1<<20)
	b.ReportAllocs()
	for b.Loop() {
		r := &http.Request{URL: &url.URL{}, Header: http.Header{"X-Auth": {"NEEDLE"}}, Body: io.NopCloser(strings.NewReader(body))}
		if err := plugin.AddAuth(b.Context(), r, cfg); err != nil {
			b.Fatal(err)
		}
	}
}

func TestFindReplaceRejectsUnsafeTargets(t *testing.T) {
	p := FindReplace{}
	cfg, err := p.ParseParams(allTargets("dangerousLiteral:k", "dangerousLiteral:v"))
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range []*http.Request{
		{},
		{URL: &url.URL{}, Header: http.Header{"X-Value": {"k", "k"}}},
		{URL: &url.URL{}, Header: http.Header{"Content-Encoding": {"gzip"}}, Body: errReadCloser{}},
	} {
		if err := p.AddAuth(t.Context(), req, cfg); err == nil {
			t.Error("expected invalid input to be rejected")
		}
	}
}

func TestFindReplaceIdentityEncoding(t *testing.T) {
	p := FindReplace{}
	cfg, err := p.ParseParams(map[string]any{"find_secret": "dangerousLiteral:before", "replace_secret": "dangerousLiteral:after", "body": true})
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{Header: http.Header{"Content-Encoding": {"identity"}}, Body: io.NopCloser(strings.NewReader("before"))}
	if err := p.AddAuth(t.Context(), req, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(req.Body)
	if err != nil || string(got) != "after" {
		t.Fatalf("body %q, error %v", got, err)
	}
}
