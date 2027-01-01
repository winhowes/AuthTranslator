package token

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func TestTokenOutgoingPrefix(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	p := TokenAuthOut{}
	t.Setenv("TOK", "secret")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:TOK"}, "header": "Authorization", "prefix": "Bearer "})
	if err != nil {
		t.Fatal(err)
	}
	if fields := cfg.(*params).OutgoingFields(); len(fields.Headers) != 1 || fields.Headers[0] != "Authorization" {
		t.Fatalf("wrong declared output: %+v", fields)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer secret" {
		t.Fatalf("expected 'Bearer secret', got %s", got)
	}
}

func TestTokenOutgoingMissingSecret(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	p := TokenAuthOut{}
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:MISS"}, "header": "H"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
	if got := r.Header.Get("H"); got != "" {
		t.Fatalf("expected empty header, got %s", got)
	}
}

func TestTokenIncomingPrefix(t *testing.T) {
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer secret"}}}
	p := TokenAuth{}
	t.Setenv("TOK", "secret")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:TOK"}, "header": "Authorization", "prefix": "Bearer "})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed with prefix")
	}
	p.StripAuth(r, cfg)
	if h := r.Header.Get("Authorization"); h != "" {
		t.Fatalf("expected header stripped, got %s", h)
	}
}

func TestTokenIncomingConfiguredPrefixMissingInHeader(t *testing.T) {
	r := &http.Request{Header: http.Header{"Authorization": []string{"secret"}}}
	p := TokenAuth{}
	t.Setenv("TOK", "secret")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:TOK"}, "header": "Authorization", "prefix": "Bearer "})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail when configured prefix is missing from header")
	}
}

func TestTokenIncomingPrefixMismatch(t *testing.T) {
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer secret"}}}
	p := TokenAuth{}
	t.Setenv("TOK", "secret")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:TOK"}, "header": "Authorization"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail when prefix not configured")
	}
}

func TestWebSocketCookieDirection(t *testing.T) {
	m := map[string]any{"secrets": []string{"env:KEY"}, "websocket_cookie": "session"}
	if _, err := (&TokenAuth{}).ParseParams(m); err == nil {
		t.Fatal("accepted unscoped cookie")
	}
	m["websocket_origins"] = []string{"https://app.example"}
	if _, err := (&TokenAuthOut{}).ParseParams(m); err == nil {
		t.Fatal("accepted outgoing cookie")
	}
	t.Setenv("KEY", "client")
	plugin := &TokenAuth{}
	cfg, err := plugin.ParseParams(m)
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Method: "GET", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{
		"Upgrade": {"WebSocket"}, "Origin": {"https://app.example"}, "Cookie": {"site=blue; session=client"},
	}}
	if !plugin.Authenticate(t.Context(), r, cfg) {
		t.Fatal("expected authenticated session")
	}
	plugin.StripAuth(r, cfg)
	if r.Header.Get("Cookie") != "site=blue" || plugin.Authenticate(t.Context(), r, cfg) {
		t.Fatal("failed to remove cookie")
	}
}

func TestTokenPluginOptionalParams(t *testing.T) {
	in := TokenAuth{}
	out := TokenAuthOut{}
	if got := in.OptionalParams(); !slices.Equal(got, []string{"header", "prefix", "websocket_cookie", "websocket_origins", "caller_id"}) {
		t.Fatalf("unexpected optional params: %v", got)
	}
	if got := out.OptionalParams(); !slices.Equal(got, []string{"header", "prefix"}) {
		t.Fatalf("unexpected optional params: %v", got)
	}
}
func TestTokenParseParamsDefaultsAndError(t *testing.T) {
	in := TokenAuth{}
	_, err := in.ParseParams(map[string]interface{}{"secrets": []string{"env:X"}, "header": "H"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := in.ParseParams(map[string]interface{}{"header": "H"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestTokenAddAuthDefaultPrefix(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	p := TokenAuthOut{}
	t.Setenv("T", "tok")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:T"}, "header": "H"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("H"); got != "tok" {
		t.Fatalf("expected token, got %s", got)
	}
}

func TestTokenAuthenticatePrefixMismatch(t *testing.T) {
	r := &http.Request{Header: http.Header{"H": []string{"pre tok"}}}
	in := TokenAuth{}
	t.Setenv("T", "tok")
	cfg, err := in.ParseParams(map[string]interface{}{"secrets": []string{"env:T"}, "header": "H", "prefix": "pre "})
	if err != nil {
		t.Fatal(err)
	}
	if !in.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected success")
	}
	cfg2, _ := in.ParseParams(map[string]interface{}{"secrets": []string{"env:T"}, "header": "H"})
	if in.Authenticate(context.Background(), r, cfg2) {
		t.Fatal("expected fail without prefix")
	}
}

func TestTokenAddAuthWrongConfigType(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	p := TokenAuthOut{}
	// pass wrong config type; should not panic or set header
	if err := p.AddAuth(context.Background(), r, struct{}{}); err == nil {
		t.Fatal("expected error")
	}
	if val := r.Header.Get("Authorization"); val != "" {
		t.Fatalf("expected no header set, got %s", val)
	}
}

func TestTokenAuthenticateWrongConfigType(t *testing.T) {
	r := &http.Request{Header: http.Header{"H": []string{"tok"}}}
	p := TokenAuth{}
	if p.Authenticate(context.Background(), r, 5) {
		t.Fatal("expected authentication to fail with wrong config")
	}
}

func TestTokenAddAuthMultipleSecrets(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	p := TokenAuthOut{}
	t.Setenv("TOK1", "a")
	t.Setenv("TOK2", "b")
	cfg, err := p.ParseParams(map[string]interface{}{
		"secrets": []string{"env:TOK1", "env:TOK2"},
		"header":  "H",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	got := r.Header.Get("H")
	if got != "a" && got != "b" {
		t.Fatalf("expected one of the secrets, got %s", got)
	}
}

func TestTokenAuthenticateMultipleSecrets(t *testing.T) {
	r := &http.Request{Header: http.Header{"H": []string{"good"}}}
	p := TokenAuth{}
	t.Setenv("BAD", "bad")
	t.Setenv("GOOD", "good")
	cfg, err := p.ParseParams(map[string]interface{}{
		"secrets": []string{"env:BAD", "env:GOOD"},
		"header":  "H",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed with second secret")
	}
}

func TestTokenAuthenticateNoHeader(t *testing.T) {
	p := TokenAuth{}
	t.Setenv("TOK", "tok")
	cfg, _ := p.ParseParams(map[string]interface{}{"secrets": []string{"env:TOK"}, "header": "H"})
	r := &http.Request{Header: http.Header{}}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected failure with missing header")
	}
}

func TestTokenHeaderDefaults(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	t.Setenv("TOKEN_DEFAULT", "opaque")
	in, out := &TokenAuth{}, &TokenAuthOut{}
	for _, tc := range []struct {
		name                  string
		options               map[string]any
		header, request, want string
	}{
		{"implicit bearer", nil, "Authorization", "bEaReR   opaque", "Bearer opaque"},
		{"bare authorization", map[string]any{"PREFIX": ""}, "Authorization", "opaque", "opaque"},
		{"explicit raw header", map[string]any{"header": "Authorization"}, "Authorization", "opaque", "opaque"},
		{"custom header", map[string]any{"header": "x-KEY"}, "X-Key", "opaque", "opaque"},
		{"explicit bearer", map[string]any{"header": "Authorization", "prefix": "Bearer "}, "Authorization", "BEARER  opaque", "Bearer opaque"},
		{"custom scheme", map[string]any{"prefix": "Key "}, "Authorization", "Key opaque", "Key opaque"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := map[string]any{"secrets": []string{"env:TOKEN_DEFAULT"}}
			for k, v := range tc.options {
				params[k] = v
			}
			parsed, err := in.ParseParams(params)
			if err != nil {
				t.Fatal(err)
			}
			r := &http.Request{Header: http.Header{}}
			r.Header.Set(tc.header, tc.request)
			if id, ok := authplugins.AuthenticateRequest(in, r, parsed); !ok || id != "" {
				t.Fatal("expected an authenticated shared token")
			}
			in.StripAuth(r, parsed)
			if len(r.Header) != 0 {
				t.Fatal("caller header not stripped")
			}
			parsed, err = out.ParseParams(params)
			if err != nil {
				t.Fatal(err)
			}
			if err := out.AddAuth(t.Context(), r, parsed); err != nil || r.Header.Get(tc.header) != tc.want {
				t.Errorf("incorrect output header: %v", err)
			}
		})
	}
}

func TestNamedToken(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	t.Setenv("TOKEN_NAMED", "a value")
	p := &TokenAuth{}
	params := map[string]any{"secrets": []string{"env:TOKEN_NAMED"}, "caller_id": "worker", "header": "X-Key", "prefix": "Key "}
	cfg, err := p.ParseParams(params)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		v    []string
		want string
	}{
		{[]string{"Key a value"}, "worker"},
		{[]string{"key a value"}, ""},
		{[]string{"Key wrong"}, ""},
		{[]string{"Key a value", "Key a value"}, ""},
	} {
		r := &http.Request{Header: http.Header{"X-Key": tc.v}}
		id, ok := authplugins.AuthenticateRequest(p, r, cfg)
		if id != tc.want || ok != (tc.want != "") {
			t.Errorf("unexpected caller %q, %t", id, ok)
		}
		if _, ok := authplugins.VerifiedToken(r.Context(), "worker"); ok {
			t.Fatal("made a static credential available for exchange")
		}
	}
	for _, id := range []any{"*", " public ", "a\nb", "", nil} {
		params["caller_id"] = id
		if _, err := p.ParseParams(params); err == nil {
			t.Errorf("accepted caller_id=%q", id)
		}
	}
}

func TestTokenAuthenticateBadToken(t *testing.T) {
	p := TokenAuth{}
	t.Setenv("EXPECTED_TOKEN", "good")
	cfg, _ := p.ParseParams(map[string]interface{}{"secrets": []string{"env:EXPECTED_TOKEN"}, "header": "H"})
	r := &http.Request{Header: http.Header{"H": []string{"bad"}}}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected auth to fail with wrong token")
	}
}

func TestTokenOutgoingParseParamsError(t *testing.T) {
	p := TokenAuthOut{}
	if _, err := p.ParseParams(map[string]interface{}{"header": "H"}); err == nil {
		t.Fatal("expected error for missing secrets")
	}
	if _, err := p.ParseParams(map[string]any{"secrets": []string{"env:X"}, "caller_id": "admin"}); err == nil {
		t.Fatal("caller_id does not apply to outgoing tokens")
	}
}

func TestTokenAuthRequiredParams(t *testing.T) {
	in := TokenAuth{}
	out := TokenAuthOut{}
	if got := in.RequiredParams(); len(got) != 1 || got[0] != "secrets" {
		t.Fatalf("unexpected required params %v", got)
	}
	if got := out.RequiredParams(); len(got) != 1 || got[0] != "secrets" {
		t.Fatalf("unexpected required params %v", got)
	}
}

func TestTokenAddAuthNoSecrets(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	p := TokenAuthOut{}
	cfg := &params{Header: "H"}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
	if val := r.Header.Get("H"); val != "" {
		t.Fatalf("expected no header set, got %s", val)
	}
}

func TestTokenAuthenticateSecretError(t *testing.T) {
	r := &http.Request{Header: http.Header{"H": []string{"tok"}}}
	p := TokenAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:MISSING"}, "header": "H"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail due to secret load error")
	}
}

func TestTokenParseParamsUnknownField(t *testing.T) {
	in := TokenAuth{}
	if _, err := in.ParseParams(map[string]interface{}{
		"secrets": []string{"env:X"},
		"header":  "H",
		"extra":   true,
	}); err == nil {
		t.Fatal("expected error for unknown field")
	}
	out := TokenAuthOut{}
	if _, err := out.ParseParams(map[string]interface{}{
		"secrets": []string{"env:X"},
		"header":  "H",
		"extra":   true,
	}); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestTokenParseParamsTypeMismatch(t *testing.T) {
	in := TokenAuth{}
	if _, err := in.ParseParams(map[string]interface{}{
		"secrets": "bad",
		"header":  "H",
	}); err == nil {
		t.Fatal("expected type mismatch error")
	}
	out := TokenAuthOut{}
	if _, err := out.ParseParams(map[string]interface{}{
		"secrets": "bad",
		"header":  "H",
	}); err == nil {
		t.Fatal("expected type mismatch error")
	}
}
func TestTokenStripAuthInvalidParams(t *testing.T) {
	r := &http.Request{Header: http.Header{"H": []string{"tok"}}}
	p := TokenAuth{}
	p.StripAuth(r, nil)
	if r.Header.Get("H") == "" {
		t.Fatal("header should remain when params nil")
	}
	p.StripAuth(r, struct{}{})
	if r.Header.Get("H") == "" {
		t.Fatal("header should remain when params wrong type")
	}
}

func TestTokenRejectsEmptyOrAmbiguousCredentials(t *testing.T) {
	t.Setenv("EMPTY_TOKEN", "")
	t.Setenv("VALID_TOKEN", "valid")
	t.Setenv("INVALID_TOKEN", "malformed\n")
	in, out := TokenAuth{}, TokenAuthOut{}
	for _, prefix := range []string{"", "Bearer "} {
		for _, tc := range []struct {
			ref    string
			values []string
		}{
			{"env:EMPTY_TOKEN", nil},
			{"env:EMPTY_TOKEN", []string{prefix}},
			{"env:VALID_TOKEN", []string{prefix + "valid", prefix + "other"}},
		} {
			cfg := &params{Header: "Authorization", Prefix: prefix, Secrets: []string{tc.ref}}
			r := &http.Request{Header: http.Header{"Authorization": tc.values}}
			if in.Authenticate(t.Context(), r, cfg) {
				t.Errorf("accepted %v", tc)
			}
		}
	}
	for _, ref := range []string{"env:EMPTY_TOKEN", "env:INVALID_TOKEN"} {
		cfg := &params{Header: "Authorization", Prefix: "Bearer ", Secrets: []string{ref}}
		r := &http.Request{Header: http.Header{}}
		if err := out.AddAuth(t.Context(), r, cfg); err == nil || len(r.Header) != 0 {
			t.Errorf("accepted %s", ref)
		}
	}
	for _, params := range []map[string]any{
		{"header": "bad name", "secrets": []string{"env:VALID_TOKEN"}},
		{"prefix": "bad\n", "secrets": []string{"env:VALID_TOKEN"}},
		{"header": "", "secrets": []string{"env:VALID_TOKEN"}},
		{"header": "Auth", "secrets": []string{"env:VALID_TOKEN"}, "prefix": "bad\n"},
	} {
		if _, err := in.ParseParams(params); err == nil {
			t.Error("invalid incoming header allowed")
		}
		if _, err := out.ParseParams(params); err == nil {
			t.Error("invalid outgoing header allowed")
		}
	}
}

func BenchmarkTokenAuth(b *testing.B) {
	secrets.ClearCache()
	b.Cleanup(secrets.ClearCache)
	key := strings.Repeat("k", 64)
	b.Setenv("TOKEN_BENCH", key)
	p := &TokenAuth{}
	for _, tc := range []struct{ header, prefix string }{
		{"Authorization", "Bearer "},
		{"X-Api-Key", ""},
	} {
		b.Run(tc.header, func(b *testing.B) {
			cfg, err := p.ParseParams(map[string]any{"secrets": []string{"env:TOKEN_BENCH"}, "header": tc.header, "prefix": tc.prefix})
			if err != nil {
				b.Fatal(err)
			}
			r := &http.Request{Header: http.Header{}}
			r.Header.Set(tc.header, tc.prefix+key)
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := authplugins.AuthenticateRequest(p, r, cfg); !ok {
					b.Fatal("valid token rejected")
				}
			}
		})
	}
}

func BenchmarkStripToken(b *testing.B) {
	p := &TokenAuth{}
	cfg, err := p.ParseParams(map[string]any{"secrets": []string{"env:KEY"}})
	if err != nil {
		b.Fatal(err)
	}
	r := &http.Request{Header: http.Header{"X-Keep": {"ok"}}}
	values := []string{"Bearer token"}
	b.ReportAllocs()
	for b.Loop() {
		r.Header["Authorization"] = values
		p.StripAuth(r, cfg)
	}
	if len(r.Header) != 1 {
		b.Fatal("unstripped header")
	}
}
