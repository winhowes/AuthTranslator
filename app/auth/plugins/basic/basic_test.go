package basic

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"testing"

	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func TestBasicOutgoingAddAuth(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	p := BasicAuthOut{}
	t.Setenv("CREDS", "user:pass")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:CREDS"}})
	if err != nil {
		t.Fatal(err)
	}
	if fields := cfg.(*inParams).OutgoingFields(); len(fields.Headers) != 1 || fields.Headers[0] != "Authorization" {
		t.Fatalf("wrong declared output: %+v", fields)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))
	if got := r.Header.Get("Authorization"); got != expected {
		t.Fatalf("expected %q, got %s", expected, got)
	}
}

func TestBasicOutgoingAddAuthMissingSecret(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	p := BasicAuthOut{}
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:MISSING"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
	if got := r.Header.Get("Authorization"); got != "" {
		t.Fatalf("expected empty header, got %s", got)
	}
}

func TestBasicIncomingAuth(t *testing.T) {
	cred := base64.StdEncoding.EncodeToString([]byte("user:pass"))
	r := &http.Request{Header: http.Header{"Authorization": []string{"Basic " + cred}}}
	p := BasicAuth{}
	t.Setenv("CREDS", "user:pass")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:CREDS"}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}

	if id, ok := p.Identify(r, cfg); !ok || id != "user" {
		t.Fatalf("unexpected identifier %s", id)
	}
	p.StripAuth(r, cfg)
	if h := r.Header.Get("Authorization"); h != "" {
		t.Fatalf("expected header stripped, got %s", h)
	}
}

func TestBasicIncomingAuthFail(t *testing.T) {
	cred := base64.StdEncoding.EncodeToString([]byte("user:wrong"))
	r := &http.Request{Header: http.Header{"Authorization": []string{"Basic " + cred}}}
	p := BasicAuth{}
	t.Setenv("CREDS", "user:pass")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:CREDS"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail")
	}
}

func TestBasicIdentify(t *testing.T) {
	cred := base64.StdEncoding.EncodeToString([]byte("user:pass"))
	r := &http.Request{Header: http.Header{"Authorization": []string{"Basic " + cred}}}
	p := BasicAuth{}
	t.Setenv("CREDS", "user:pass")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:CREDS"}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}
	id, ok := p.Identify(r, cfg)
	if !ok || id != "user" {
		t.Fatalf("unexpected id %s", id)
	}
}

func TestBasicPluginOptionalParams(t *testing.T) {
	in := BasicAuth{}
	out := BasicAuthOut{}
	if got := in.OptionalParams(); len(got) != 2 || got[0] != "header" || got[1] != "prefix" {
		t.Fatalf("unexpected optional params: %v", got)
	}
	if got := out.OptionalParams(); len(got) != 2 || got[0] != "header" || got[1] != "prefix" {
		t.Fatalf("unexpected optional params: %v", got)
	}
}
func TestBasicParseParamsDefaultsAndError(t *testing.T) {
	p := BasicAuth{}
	// defaults when header and prefix not provided
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:S"}})
	if err != nil {
		t.Fatal(err)
	}
	in := cfg.(*inParams)
	if in.Header != "Authorization" || in.Prefix != "Basic " {
		t.Fatalf("unexpected defaults: %v", in)
	}
	// error when secrets missing
	if _, err := p.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error for missing secrets")
	}
}

func TestBasicIdentifyFailures(t *testing.T) {
	p := BasicAuth{}
	t.Setenv("S", "user:pass")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:S"}})
	if err != nil {
		t.Fatal(err)
	}
	// invalid base64
	r := &http.Request{Header: http.Header{"Authorization": []string{"Basic $$"}}}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("auth should fail")
	}
	if id, ok := p.Identify(r, cfg); ok || id != "" {
		t.Fatalf("unexpected id %s", id)
	}
	// missing username
	cred := base64.StdEncoding.EncodeToString([]byte(":pass"))
	r = &http.Request{Header: http.Header{"Authorization": []string{"Basic " + cred}}}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("auth should fail")
	}
	if id, ok := p.Identify(r, cfg); ok || id != "" {
		t.Fatalf("expected empty id, got %s", id)
	}
}

// failPlugin simulates a failing secrets provider for error paths.
type failPlugin struct{}

func (failPlugin) Prefix() string { return "fail" }
func (failPlugin) Load(context.Context, string) (string, error) {
	return "", errors.New("fail")
}

func TestBasicCustomHeaderAndPrefix(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	out := BasicAuthOut{}
	t.Setenv("C", "u:p")
	ocfg, err := out.ParseParams(map[string]interface{}{
		"secrets": []string{"env:C"},
		"header":  "X-Auth",
		"prefix":  "Pre ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := out.AddAuth(context.Background(), r, ocfg); err != nil {
		t.Fatal(err)
	}
	enc := base64.StdEncoding.EncodeToString([]byte("u:p"))
	expected := "Pre " + enc
	if got := r.Header.Get("X-Auth"); got != expected {
		t.Fatalf("expected %s, got %s", expected, got)
	}

	in := BasicAuth{}
	icfg, err := in.ParseParams(map[string]interface{}{
		"secrets": []string{"env:C"},
		"header":  "X-Auth",
		"prefix":  "Pre ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !in.Authenticate(context.Background(), r, icfg) {
		t.Fatal("expected authentication to succeed")
	}
	if id, ok := in.Identify(r, icfg); !ok || id != "u" {
		t.Fatalf("unexpected id %s", id)
	}
}

func TestBasicAddAuthInvalidParams(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	out := BasicAuthOut{}
	if err := out.AddAuth(context.Background(), r, nil); err == nil {
		t.Fatal("expected error")
	}
	if h := r.Header.Get("Authorization"); h != "" {
		t.Fatalf("expected empty header, got %s", h)
	}
	if err := out.AddAuth(context.Background(), r, struct{}{}); err == nil {
		t.Fatal("expected error")
	}
	if h := r.Header.Get("Authorization"); h != "" {
		t.Fatalf("expected empty header, got %s", h)
	}
}

func TestBasicAuthenticateIdentifyInvalidParams(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	in := BasicAuth{}
	if in.Authenticate(context.Background(), r, nil) {
		t.Fatal("expected false for nil params")
	}
	if id, ok := in.Identify(r, nil); ok || id != "" {
		t.Fatalf("unexpected id %s", id)
	}
	if in.Authenticate(context.Background(), r, struct{}{}) {
		t.Fatal("expected false for wrong type")
	}
	if id, ok := in.Identify(r, struct{}{}); ok || id != "" {
		t.Fatalf("unexpected id %s", id)
	}
}

func TestBasicAddAuthSecretError(t *testing.T) {
	secrets.Register(failPlugin{})
	r := &http.Request{Header: http.Header{}}
	out := BasicAuthOut{}
	cfg := &outParams{Secrets: []string{"fail:o"}, Header: "Authorization"}
	if err := out.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
	if h := r.Header.Get("Authorization"); h != "" {
		t.Fatalf("expected empty header, got %s", h)
	}
}

func TestBasicParseParamsUnknownField(t *testing.T) {
	p := BasicAuth{}
	if _, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:S"}, "unknown": true}); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestBasicOutgoingAddAuthMultipleSecrets(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	p := BasicAuthOut{}
	t.Setenv("C1", "u1:p1")
	t.Setenv("C2", "u2:p2")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:C1", "env:C2"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	got := r.Header.Get("Authorization")
	exp1 := "Basic " + base64.StdEncoding.EncodeToString([]byte("u1:p1"))
	exp2 := "Basic " + base64.StdEncoding.EncodeToString([]byte("u2:p2"))
	if got != exp1 && got != exp2 {
		t.Fatalf("unexpected header %s", got)
	}
}

func TestBasicIncomingPrefixMismatch(t *testing.T) {
	cred := base64.StdEncoding.EncodeToString([]byte("u:p"))
	r := &http.Request{Header: http.Header{"Authz": []string{"Basic " + cred}}}
	p := BasicAuth{}
	t.Setenv("C", "u:p")
	cfg, _ := p.ParseParams(map[string]interface{}{"secrets": []string{"env:C"}})
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail")
	}
	if id, ok := p.Identify(r, cfg); ok || id != "" {
		t.Fatalf("unexpected id %s", id)
	}
}

func TestBasicOutParseParamsMissingSecrets(t *testing.T) {
	o := BasicAuthOut{}
	if _, err := o.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error for missing secrets")
	}
}
func TestBasicPluginNamesAndRequiredParams(t *testing.T) {
	in := BasicAuth{}
	out := BasicAuthOut{}
	if in.Name() != "basic" || out.Name() != "basic" {
		t.Fatalf("unexpected names %s %s", in.Name(), out.Name())
	}
	if req := in.RequiredParams(); len(req) != 1 || req[0] != "secrets" {
		t.Fatalf("unexpected required params %v", req)
	}
	if req := out.RequiredParams(); len(req) != 1 || req[0] != "secrets" {
		t.Fatalf("unexpected required params %v", req)
	}
}

func TestBasicParseParamsUnknownFieldExtra(t *testing.T) {
	in := BasicAuth{}
	if _, err := in.ParseParams(map[string]interface{}{"secrets": []string{"env:S"}, "extra": true}); err == nil {
		t.Fatal("expected error for unknown field")
	}
	out := BasicAuthOut{}
	if _, err := out.ParseParams(map[string]interface{}{"secrets": []string{"env:S"}, "extra": true}); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestBasicAuthenticateSecretError(t *testing.T) {
	secrets.Register(failPlugin{})
	cred := base64.StdEncoding.EncodeToString([]byte("u:p"))
	r := &http.Request{Header: http.Header{"Authorization": []string{"Basic " + cred}}}
	p := BasicAuth{}
	cfg := &inParams{Secrets: []string{"fail:o"}, Header: "Authorization", Prefix: "Basic "}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail")
	}
}
func TestBasicStripAuthInvalidParams(t *testing.T) {
	r := &http.Request{Header: http.Header{"Authorization": []string{"x"}}}
	b := BasicAuth{}
	b.StripAuth(r, nil)
	if r.Header.Get("Authorization") == "" {
		t.Fatal("header should remain when params invalid")
	}
	b.StripAuth(r, struct{}{})
	if r.Header.Get("Authorization") == "" {
		t.Fatal("header should remain when params wrong type")
	}
}

func TestBasicRequiresOneVerifiedCredential(t *testing.T) {
	in := BasicAuth{}
	params := map[string]any{"secrets": []string{"env:BASIC_TEST_VERIFIED"}}
	t.Setenv("BASIC_TEST_VERIFIED", "user:p:ss")
	cfg, err := in.ParseParams(params)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := in.ParseParams(params)
	r := &http.Request{Header: make(http.Header)}
	value := "bAsIc   " + base64.StdEncoding.EncodeToString([]byte("user:p:ss"))
	r.Header.Set("Authorization", value)
	if _, ok := in.Identify(r, cfg); ok {
		t.Fatal("unverified credentials identified")
	}
	r.Header.Add("Authorization", value)
	if in.Authenticate(t.Context(), r, cfg) {
		t.Fatal("accepted duplicate credentials")
	}
	r.Header.Set("Authorization", value)
	if !in.Authenticate(t.Context(), r, cfg) {
		t.Fatal("case-insensitive Basic scheme failed")
	}
	if id, ok := in.Identify(r, cfg); !ok || id != "user" {
		t.Fatal("lost verified identity")
	}
	if _, ok := in.Identify(r, other); ok {
		t.Fatal("shared identity between configurations")
	}
	r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("other:p:ss")))
	if _, ok := in.Identify(r, cfg); ok {
		t.Fatal("accepted a replaced header")
	}
	if in.Authenticate(t.Context(), r, cfg) {
		t.Fatal("accepted wrong password")
	}
	r.Header.Set("Authorization", value)
	if _, ok := in.Identify(r, cfg); ok {
		t.Fatal("a failed authentication left a stale identity")
	}
	for _, creds := range []string{"*:p", "missing", "user:\n", " user:p", ":pass", "\xff:p"} {
		cfg := &inParams{Header: "Authorization", Prefix: "Basic ", Secrets: []string{"dangerousLiteral:" + creds}}
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(creds)))
		if in.Authenticate(t.Context(), r, cfg) {
			t.Fatalf("accepted invalid identity %q", creds)
		}
	}
}

func TestBasicValidatesHeaderAndSecret(t *testing.T) {
	out := BasicAuthOut{}
	for key, value := range map[string]string{"header": "invalid header", "prefix": "a\rb"} {
		if _, err := out.ParseParams(map[string]any{key: value, "secrets": []string{"env:unused"}}); err == nil {
			t.Fatal("invalid header accepted")
		}
	}
	cfg, err := out.ParseParams(map[string]any{"secrets": []string{"dangerousLiteral:invalid"}})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: make(http.Header)}
	if err := out.AddAuth(t.Context(), r, cfg); err == nil || len(r.Header) != 0 {
		t.Fatal("invalid secret emitted")
	}
	cfg, err = out.ParseParams(map[string]any{"secrets": []string{"dangerousLiteral:invalid", "dangerousLiteral:user:valid"}})
	if err != nil {
		t.Fatal(err)
	}
	for range 16 {
		if err := out.AddAuth(t.Context(), r, cfg); err != nil {
			t.Fatal(err)
		}
		if user, pass, ok := r.BasicAuth(); !ok || user != "user" || pass != "valid" {
			t.Fatal("did not select valid credentials")
		}
	}
}

func TestBasicExplicitPrefixCase(t *testing.T) {
	t.Setenv("MIXED_CASE_BASIC", "user:password")
	in, out := BasicAuth{}, BasicAuthOut{}
	encoded := base64.StdEncoding.EncodeToString([]byte("user:password"))
	for _, prefix := range []string{"", "Custom ", "basic "} {
		opts := map[string]any{"Secrets": []string{"env:MIXED_CASE_BASIC"}, "Header": "X-Client", "PreFix": prefix}
		cfg, err := out.ParseParams(opts)
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{Header: http.Header{}}
		if err := out.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("X-Client") != prefix+encoded {
			t.Fatalf("ignored explicit prefix %q: %v", prefix, err)
		}
		if prefix == "basic " {
			r.Header.Set("X-Client", "BASIC   "+encoded)
		}
		if !in.Authenticate(t.Context(), r, cfg) {
			t.Fatalf("rejected prefix %q", prefix)
		}
		if prefix == "Custom " {
			r.Header.Set("X-Client", "custom "+encoded)
			if in.Authenticate(t.Context(), r, cfg) {
				t.Fatal("matched a different custom prefix")
			}
		}
	}
}
