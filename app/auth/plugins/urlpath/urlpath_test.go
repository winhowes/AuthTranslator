package urlpath

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func TestURLPathOutgoingAddAuth(t *testing.T) {
	r := &http.Request{URL: &url.URL{Path: "/api"}}
	p := URLPathAuthOut{}
	t.Setenv("URL_SEC1", "secret")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:URL_SEC1"}})
	if err != nil {
		t.Fatal(err)
	}
	if refs := cfg.(*outParams).OutgoingFields().CredentialRefs; len(refs) != 1 || refs[0] != "env:URL_SEC1" {
		t.Fatal("outgoing URL credential missing from the selection pool")
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.URL.Path; got != "/api/secret" {
		t.Fatalf("expected '/api/secret', got %s", got)
	}
}

func TestURLPathIncomingAuth(t *testing.T) {
	r := &http.Request{URL: &url.URL{Path: "/api/secret"}}
	p := URLPathAuth{}
	t.Setenv("URL_SEC2", "secret")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:URL_SEC2"}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}
	if got := r.URL.Path; got != "/api" {
		t.Fatalf("expected path '/api', got %s", got)
	}
}

func TestURLPathIncomingAuthFail(t *testing.T) {
	r := &http.Request{URL: &url.URL{Path: "/api/bad"}}
	p := URLPathAuth{}
	t.Setenv("URL_SEC3", "secret")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:URL_SEC3"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail")
	}
}

func TestURLPathPluginOptionalParams(t *testing.T) {
	in := URLPathAuth{}
	out := URLPathAuthOut{}
	if got := in.OptionalParams(); got != nil && len(got) != 0 {
		t.Fatalf("unexpected optional params: %v", got)
	}
	if got := out.OptionalParams(); got != nil && len(got) != 0 {
		t.Fatalf("unexpected optional params: %v", got)
	}
}
func TestURLPathTrailingSlash(t *testing.T) {
	r := &http.Request{URL: &url.URL{Path: "/api/"}}
	p := URLPathAuthOut{}
	t.Setenv("URL_SEC4", "s")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:URL_SEC4"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.URL.Path; got != "/api/s" {
		t.Fatalf("expected '/api/s', got %s", got)
	}
	if r.RequestURI != r.URL.RequestURI() {
		t.Fatalf("request URI not updated")
	}
}

func TestURLPathParseParamsError(t *testing.T) {
	in := URLPathAuth{}
	if _, err := in.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error for missing secrets")
	}
}

// failPlugin simulates a failing secrets provider.
type failPlugin struct{}

func (failPlugin) Prefix() string                               { return "fail" }
func (failPlugin) Load(context.Context, string) (string, error) { return "", errors.New("fail") }

func TestURLPathRequiredParams(t *testing.T) {
	in := URLPathAuth{}
	out := URLPathAuthOut{}
	if got := in.RequiredParams(); len(got) != 1 || got[0] != "secrets" {
		t.Fatalf("unexpected required params: %v", got)
	}
	if got := out.RequiredParams(); len(got) != 1 || got[0] != "secrets" {
		t.Fatalf("unexpected required params: %v", got)
	}
}

func TestURLPathOutgoingParseParamsError(t *testing.T) {
	out := URLPathAuthOut{}
	if _, err := out.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error for missing secrets")
	}
}

func TestURLPathOutgoingEdgeCases(t *testing.T) {
	secrets.Register(failPlugin{})
	p := URLPathAuthOut{}
	// invalid params type
	r := &http.Request{URL: &url.URL{Path: "/api"}}
	if err := p.AddAuth(context.Background(), r, struct{}{}); err == nil {
		t.Fatal("expected error")
	}
	if r.URL.Path != "/api" {
		t.Fatalf("path changed for invalid params: %s", r.URL.Path)
	}
	// missing secrets
	r = &http.Request{URL: &url.URL{Path: "/api"}}
	if err := p.AddAuth(context.Background(), r, &outParams{}); err == nil {
		t.Fatal("expected error")
	}
	if r.URL.Path != "/api" {
		t.Fatalf("path changed for empty secrets: %s", r.URL.Path)
	}
	// secret loading error
	r = &http.Request{URL: &url.URL{Path: "/api"}}
	cfg := &outParams{Secrets: []string{"fail:oops"}}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
	if r.URL.Path != "/api" {
		t.Fatalf("path changed on load failure: %s", r.URL.Path)
	}
}

func TestURLPathIncomingEdgeCases(t *testing.T) {
	secrets.Register(failPlugin{})
	p := URLPathAuth{}
	// invalid params type
	r := &http.Request{URL: &url.URL{Path: "/api/secret"}}
	if p.Authenticate(context.Background(), r, struct{}{}) {
		t.Fatal("expected false for invalid params")
	}
	if r.URL.Path != "/api/secret" {
		t.Fatalf("path changed for invalid params: %s", r.URL.Path)
	}
	// secret loading error
	r = &http.Request{URL: &url.URL{Path: "/api/secret"}}
	cfg := &inParams{Secrets: []string{"fail:oops"}}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected false for secret error")
	}
	if r.URL.Path != "/api/secret" {
		t.Fatalf("path changed on failure: %s", r.URL.Path)
	}
}

func TestURLPathParseParamsUnknownField(t *testing.T) {
	in := URLPathAuth{}
	if _, err := in.ParseParams(map[string]interface{}{
		"secrets": []string{"env:S"},
		"extra":   1,
	}); err == nil {
		t.Fatal("expected error for unknown field")
	}
	out := URLPathAuthOut{}
	if _, err := out.ParseParams(map[string]interface{}{
		"secrets": []string{"env:S"},
		"extra":   1,
	}); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestURLPathParseParamsTypeMismatch(t *testing.T) {
	in := URLPathAuth{}
	if _, err := in.ParseParams(map[string]interface{}{"secrets": "bad"}); err == nil {
		t.Fatal("expected type error")
	}
	out := URLPathAuthOut{}
	if _, err := out.ParseParams(map[string]interface{}{"secrets": "bad"}); err == nil {
		t.Fatal("expected type error")
	}
}

func TestURLPathPreservesEscapedSegments(t *testing.T) {
	t.Setenv("URL_ESCAPE", "a?#%+b")
	in, out := URLPathAuth{}, URLPathAuthOut{}
	opts := map[string]any{"secrets": []string{"env:URL_ESCAPE"}}
	ic, _ := in.ParseParams(opts)
	oc, _ := out.ParseParams(opts)
	for _, start := range []string{"/a%2Fb", "/a%2f", "/a%20b", ""} {
		u, err := url.Parse("https://test.example" + start + "?key=1")
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{URL: u}
		if err := out.AddAuth(t.Context(), r, oc); err != nil {
			t.Fatal(err)
		}
		if r.RequestURI != start+"/"+url.PathEscape("a?#%+b")+"?key=1" {
			t.Errorf("wrong escaped path %s", r.RequestURI)
		}
		if !in.Authenticate(t.Context(), r, ic) {
			t.Fatal("round trip failed")
		}
		if start == "" {
			start = "/"
		}
		if r.RequestURI != start+"?key=1" || u.EscapedPath() != start || u.RawPath != start {
			t.Errorf("failed to strip to %q: %s", start, r.RequestURI)
		}
	}
}

func TestURLPathRejectsAmbiguousCredential(t *testing.T) {
	in, out := URLPathAuth{}, URLPathAuthOut{}
	opts := map[string]any{"secrets": []string{"dangerousLiteral:a/b"}}
	ic, _ := in.ParseParams(opts)
	oc, _ := out.ParseParams(opts)
	for _, target := range []string{"noslash", "/a/b", "/a%2Fb", "/a/"} {
		u, _ := url.Parse(target)
		r := &http.Request{URL: u}
		if in.Authenticate(t.Context(), r, ic) {
			t.Error("accepted multiple segments")
		}
		if err := out.AddAuth(t.Context(), r, oc); err == nil || u.String() != target {
			t.Error("changed path for invalid secret")
		}
	}
	cfg, err := out.ParseParams(map[string]any{"secrets": []string{"dangerousLiteral:a/b", "dangerousLiteral:valid"}})
	if err != nil {
		t.Fatal(err)
	}
	for range 16 {
		u, _ := url.Parse("/start?x=1")
		r := &http.Request{URL: u}
		if err := out.AddAuth(t.Context(), r, cfg); err != nil || r.RequestURI != "/start/valid?x=1" {
			t.Fatal("wrong URL after selection", err)
		}
	}
}
