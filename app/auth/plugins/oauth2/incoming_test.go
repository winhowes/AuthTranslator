package oauth2

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
)

func TestIntrospectionValidation(t *testing.T) {
	p := Introspection{}
	if p.Name() != "oauth2" || !slices.Equal(p.RequiredParams(), []string{"introspection_url"}) || !slices.Contains(p.OptionalParams(), "required_scopes") {
		t.Fatal("missing plugin metadata")
	}
	if authplugins.GetIncoming(p.Name()) == nil {
		t.Fatal("plugin not registered")
	}
	base := map[string]any{"introspection_url": "https://auth.example/introspect", "client_id": "resource", "client_secret": "env:OAUTH_RS"}
	for _, bad := range []map[string]any{
		{"unknown": true}, {"websocket_cookie": "sid"}, {"introspection_url": "http://untrusted.example/token"},
		{"introspection_url": "https://user:pass@auth.example"}, {"introspection_url": "https://auth.example/#fragment"},
		{"header": "bad header"}, {"client_auth": "none"}, {"client_auth": "body", "client_secret": ""},
		{"client_id": ""}, {"required_scopes": []string{"read all"}},
	} {
		m := maps.Clone(base)
		maps.Copy(m, bad)
		if _, err := p.ParseParams(m); err == nil {
			t.Fatalf("accepted bad parameters %v", bad)
		}
	}
	params, err := p.ParseParams(base)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(params.(*incomingParams).SecretRefs(), []string{"env:OAUTH_RS"}) {
		t.Fatal("missing client secret reference")
	}
	r := &http.Request{Header: http.Header{}}
	for _, cfg := range []any{nil, params} {
		if p.Authenticate(t.Context(), r, cfg) {
			t.Fatal("accepted missing credentials")
		}
		if _, ok := p.Identify(r, cfg); ok {
			t.Fatal("identified missing credentials")
		}
		p.StripAuth(r, cfg)
	}
}

func TestIntrospectionRequiresClientCredential(t *testing.T) {
	resetCache()
	t.Setenv("UNAVAILABLE_INTROSPECTION_KEY", "")
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("submitted caller token without the configured client credential")
		return nil, nil
	})})
	p := Introspection{}
	cfg, err := p.ParseParams(map[string]any{
		"introspection_url": "https://auth.example/introspect",
		"client_id":         "resource", "client_secret": "env:UNAVAILABLE_INTROSPECTION_KEY",
	})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{"Authorization": {"Bearer caller"}}}
	if p.Authenticate(t.Context(), r, cfg) {
		t.Fatal("accepted an unverified caller")
	}
}

func TestIntrospectionCallerAndRevocation(t *testing.T) {
	resetCache()
	t.Setenv("OAUTH_RS", "s: +&")
	var calls int
	response := map[string]any{
		"active": true, "scope": "write read profile", "iss": "issuer", "aud": []string{"other", "api"}, "token_type": "bearer",
		"exp": time.Now().Add(time.Hour).Unix(), "sub": "alice", "client_id": "service",
	}
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != "https://auth.example/introspect" {
			t.Fatalf("unexpected introspection request %s %s", r.Method, r.URL)
		}
		id, password, ok := r.BasicAuth()
		if !ok || id != "proxy%3Aclient" || password != "s%3A+%2B%26" {
			t.Fatal("expected form-encoded client credentials")
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		assertForm(t, r, "token", "opaque+/=")
		assertForm(t, r, "token_type_hint", "access_token")
		body, err := json.Marshal(response)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})})
	in := Introspection{}
	m := map[string]any{
		"introspection_url": "https://auth.example/introspect", "client_id": "proxy:client", "client_secret": "env:OAUTH_RS",
		"issuer": "issuer", "audience": "api", "required_scopes": []string{"read", "write"},
	}
	cfg, err := in.ParseParams(m)
	if err != nil {
		t.Fatal(err)
	}
	request := func() *http.Request { return &http.Request{Header: http.Header{"Authorization": {"Bearer opaque+/="}}} }
	r := request()
	if _, ok := in.Identify(r, cfg); ok {
		t.Fatal("identity available without introspection")
	}
	if !in.Authenticate(t.Context(), r, cfg) {
		t.Fatal("valid access token rejected")
	}
	if id, ok := in.Identify(r, cfg); !ok || id != "alice" || calls != 1 {
		t.Fatalf("id %q, calls %d", id, calls)
	}
	in.StripAuth(r, cfg)
	if r.Header.Get("Authorization") != "" {
		t.Error("caller token not removed")
	}
	m["websocket_cookie"] = "session"
	m["websocket_origins"] = []string{"https://app.example"}
	browser, err := in.ParseParams(m)
	if err != nil {
		t.Fatal(err)
	}
	open := &http.Request{Method: "GET", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{
		"Upgrade": {"websocket"}, "Origin": {"https://other.example"}, "Cookie": {"session=opaque+/="},
	}}
	if in.Authenticate(t.Context(), open, browser) || calls != 1 {
		t.Fatal("introspected an untrusted origin")
	}
	open.Header.Set("Origin", "https://app.example")
	if !in.Authenticate(t.Context(), open, browser) {
		t.Fatal("rejected browser token")
	}
	if id, ok := in.Identify(open, browser); !ok || id != "alice" || calls != 2 {
		t.Fatal("unexpected browser identity or duplicate introspection")
	}
	in.StripAuth(open, browser)
	if token, ok := authplugins.VerifiedToken(open.Context(), "alice"); !ok || token != "opaque+/=" || open.Header.Get("Cookie") != "" {
		t.Fatal("incorrect delegation after cookie removal")
	}
	m["caller_claim"] = "client_id"
	m["scope_claim"] = "scp"
	m["required_claims"] = map[string]string{"tenant": "example"}
	response["tenant"] = "example"
	response["scp"] = []string{"read", "write"}
	clientCfg, err := in.ParseParams(m)
	if err != nil {
		t.Fatal(err)
	}
	r = request()
	if !in.Authenticate(t.Context(), r, clientCfg) {
		t.Fatal("expected client to authenticate")
	}
	if id, ok := in.Identify(r, clientCfg); !ok || id != "service" {
		t.Fatal("custom client identity not honored")
	}
	response["scp"] = []string{"read"}
	if in.Authenticate(t.Context(), r, clientCfg) {
		t.Fatal("used a different scope claim")
	}
	response["scp"] = "read write"
	response["tenant"] = "wrong"
	if in.Authenticate(t.Context(), r, clientCfg) {
		t.Fatal("ignored exact claim requirement")
	}
	if _, ok := authplugins.VerifiedToken(r.Context(), "service"); ok {
		t.Fatal("reused identity after failure")
	}
	valid := maps.Clone(response)
	for _, change := range []map[string]any{
		{"active": false}, {"active": "true"}, {"active": nil}, {"error": "denied"}, {"iss": "other"}, {"aud": "elsewhere"},
		{"exp": time.Now().Unix()}, {"exp": "not-a-date"}, {"nbf": time.Now().Add(time.Hour).Unix()},
		{"token_type": "DPoP"}, {"scope": "read write:all"}, {"scope": nil}, {"sub": 42}, {"sub": "*"}, {"sub": "a\nb"},
	} {
		response = maps.Clone(valid)
		maps.Copy(response, change)
		if in.Authenticate(t.Context(), request(), cfg) {
			t.Fatalf("accepted invalid response %v", change)
		}
	}
}

func TestIntrospectionScopeMembership(t *testing.T) {
	resetCache()
	t.Setenv("INTROSPECT_PASSWORD", "secret")
	var body string
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return oauthResponse(body), nil
	})})
	p := Introspection{}
	many := make([]string, 129)
	for i := range many {
		many[i] = fmt.Sprintf("permission:%d", i)
	}
	for _, tc := range []struct {
		required []string
		granted  string
		want     bool
	}{
		{nil, "", true},
		{[]string{"read"}, "write  read ", true},
		{[]string{"read"}, "READ read:all", false},
		{[]string{"read", "read"}, "read", true},
		{[]string{"read", "write"}, "read read read", false},
		{[]string{"read", "write"}, "write\tread", false},
		{[]string{"read", "write"}, "read read write", true},
		{many, strings.Join(many, " "), true},
		{many, strings.Join(many[1:], " ") + " permission:1", false},
	} {
		cfg, err := p.ParseParams(map[string]any{"introspection_url": "https://issuer.example/check", "client_id": "rs", "client_secret": "env:INTROSPECT_PASSWORD", "required_scopes": tc.required})
		if err != nil {
			t.Fatal(err)
		}
		body = fmt.Sprintf(`{"active":true,"sub":"user","scope":%q}`, tc.granted)
		r := &http.Request{Header: http.Header{"Authorization": {"Bearer opaque"}}}
		if p.Authenticate(t.Context(), r, cfg) != tc.want {
			t.Errorf("unexpected scope decision for %d requirements and %q", len(tc.required), tc.granted)
		}
	}
}

func BenchmarkOAuth2IntrospectionScopes(b *testing.B) {
	resetCache()
	b.Setenv("INTROSPECT_PASSWORD", "secret")
	p := Introspection{}
	required := make([]string, 32)
	for i := range required {
		required[i] = fmt.Sprintf("scope:%02d", i)
	}
	long := strings.Repeat("scope:xy ", 8192)
	for _, tc := range []struct {
		name     string
		required []string
		granted  string
		want     bool
	}{
		{"small", required[:2], "scope:01 scope:02 scope:00", true},
		{"first", required[:1], "scope:00 " + long, true},
		{"late", required, long + strings.Join(required, " "), true},
		{"missing", required, long + strings.Join(required[1:], " "), false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			cfg, err := p.ParseParams(map[string]any{"introspection_url": "https://issuer.example/check", "client_id": "rs", "client_secret": "env:INTROSPECT_PASSWORD", "required_scopes": tc.required})
			if err != nil {
				b.Fatal(err)
			}
			body := fmt.Sprintf(`{"active":true,"sub":"user","scope":%q}`, tc.granted)
			withTestClient(b, &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return oauthResponse(body), nil
			})})
			h := http.Header{"Authorization": {"Bearer opaque"}}
			b.ReportAllocs()
			for b.Loop() {
				r := &http.Request{Header: h}
				if p.Authenticate(b.Context(), r, cfg) != tc.want {
					b.Fatal("wrong scope decision")
				}
			}
		})
	}
}

func TestIntrospectionRequiresSingleUnambiguousResponse(t *testing.T) {
	resetCache()
	t.Setenv("INTROSPECT_PASSWORD", "secret")
	p := Introspection{}
	cfg, err := p.ParseParams(map[string]any{"introspection_url": "https://issuer.example/check", "client_id": "rs", "client_secret": "env:INTROSPECT_PASSWORD"})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	var body string
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		calls++
		return oauthResponse(body), nil
	})})
	r := &http.Request{Header: http.Header{"Authorization": {"Bearer one,two"}}}
	body = `{"active":true,"sub":"user"}`
	if p.Authenticate(t.Context(), r, cfg) || calls != 0 {
		t.Fatal("ambiguous bearer sent to issuer")
	}
	r.Header.Set("Authorization", "Bearer single")
	if !p.Authenticate(t.Context(), r, cfg) {
		t.Fatal("legitimate response rejected")
	}
	for _, v := range []string{
		`{"active":false,"active":true,"sub":"user"}`, `{"active":true,"sub":"user","s\u0075b":"other"}`,
		`{"active":true,"sub":"user","nbf":1e400}`, `{"active":true,"sub":"user","iat":1e400}`,
		`{"active":true,"sub":"user","exp":1e80}`, `{"active":true,"sub":"user","nbf":1e80}`,
		`{"active":true,"sub":"user","iat":-1e80}`,
		`{"active":true,"sub":"user","error":null}`, `{"active":true,"sub":"user"}{}`,
		"{\"active\":true,\"sub\":\"in\xffvalid\"}",
		`{"active":true,"sub":"a\ud800"}`, `{"active":true,"sub":"a\udfff"}`,
		`{"active":true,"sub":"user","attrs":{"id":1,"\u0069d":2}}`,
	} {
		body = v
		if p.Authenticate(t.Context(), r, cfg) {
			t.Errorf("accepted response %q", v)
		}
		if _, ok := authplugins.VerifiedToken(r.Context(), "user"); ok {
			t.Error("verified token survived failure")
		}
	}
}

func TestIntrospectionCertificateBinding(t *testing.T) {
	resetCache()
	t.Setenv("OAUTH_RS", "secret")
	leaf := &x509.Certificate{Raw: []byte("verified leaf")}
	other := &x509.Certificate{Raw: []byte("another verified leaf")}
	sum := sha256.Sum256(leaf.Raw)
	response := map[string]any{"active": true, "sub": "worker"}
	calls := 0
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		body, _ := json.Marshal(response)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})})
	plugin := Introspection{}
	for _, required := range []bool{false, true} {
		cfg, err := plugin.ParseParams(map[string]any{
			"client_id": "proxy", "client_secret": "env:OAUTH_RS",
			"introspection_url": "https://auth.example/introspect", "require_certificate_binding": required,
		})
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{Header: http.Header{"Authorization": {"Bearer opaque"}}}
		calls = 0
		delete(response, "cnf")
		if plugin.Authenticate(t.Context(), r, cfg) == required {
			t.Fatal("incorrect policy for ordinary access token")
		}
		if required && calls != 0 || !required && calls != 1 {
			t.Fatal("unexpected number of introspections", calls)
		}
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		if plugin.Authenticate(t.Context(), r, cfg) == required {
			t.Fatal("ordinary token with TLS identity")
		}
		response["cnf"] = map[string]any{"x5t#S256": base64.RawURLEncoding.EncodeToString(sum[:])}
		for _, cert := range []*x509.Certificate{leaf, other} {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
			if plugin.Authenticate(t.Context(), r, cfg) != (cert == leaf) {
				t.Fatal("caller proof mismatch")
			}
			if id, ok := plugin.Identify(r, cfg); ok != (cert == leaf) || ok && id != "worker" {
				t.Fatal("incorrect verified subject")
			}
		}
	}
}
