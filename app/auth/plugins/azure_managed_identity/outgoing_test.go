package azuremanagedidentity

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestAzureManagedIdentityAddAuth(t *testing.T) {

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata") != "true" {
			t.Errorf("missing metadata header")
		}
		if q := r.URL.Query().Get("resource"); q != "api://res" {
			t.Fatalf("unexpected resource %s", q)
		}
		fmt.Fprint(w, `{"access_token":"tok123","expires_in":"3600"}`)
	}))
	defer ts.Close()

	oldHost := MetadataHost
	MetadataHost = ts.URL
	defer func() { MetadataHost = oldHost }()

	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	p := AzureManagedIdentity{}
	cfg, err := p.ParseParams(map[string]interface{}{"resource": "api://res"})
	if err != nil {
		t.Fatal(err)
	}
	if fields := cfg.(*azureManagedIdentityParams).OutgoingFields(); len(fields.Headers) != 1 || fields.Headers[0] != "Authorization" {
		t.Fatalf("wrong declared output: %+v", fields)
	}

	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer tok123" {
		t.Fatalf("unexpected header %s", got)
	}
}

func TestAzureManagedIdentityCustomHeaderAndPrefix(t *testing.T) {

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"access_token":"tok","expires_in":120}`)
	}))
	defer ts.Close()

	oldHost := MetadataHost
	MetadataHost = ts.URL
	defer func() { MetadataHost = oldHost }()

	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	p := AzureManagedIdentity{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"resource":  "api://res",
		"header":    "X-Auth",
		"prefix":    "Token ",
		"client_id": "client1",
	})
	if err != nil {
		t.Fatal(err)
	}

	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("X-Auth"); got != "Token tok" {
		t.Fatalf("unexpected header %s", got)
	}
}

func TestAzureManagedIdentityAddAuthFailure(t *testing.T) {

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprint(w, "bad")
	}))
	defer ts.Close()

	oldHost := MetadataHost
	MetadataHost = ts.URL
	defer func() { MetadataHost = oldHost }()

	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	p := AzureManagedIdentity{}
	cfg, err := p.ParseParams(map[string]interface{}{"resource": "api://fail"})
	if err != nil {
		t.Fatal(err)
	}

	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
	if got := r.Header.Get("Authorization"); got != "" {
		t.Fatalf("expected empty header, got %s", got)
	}
}

func TestAzureManagedIdentityCache(t *testing.T) {

	var hits int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		fmt.Fprint(w, `{"access_token":"tok","expires_in":3600}`)
	}))
	defer ts.Close()

	oldHost := MetadataHost
	MetadataHost = ts.URL
	defer func() { MetadataHost = oldHost }()

	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	p := AzureManagedIdentity{}
	cfg, err := p.ParseParams(map[string]interface{}{"resource": "api://res"})
	if err != nil {
		t.Fatal(err)
	}

	r1 := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r1, cfg); err != nil {
		t.Fatal(err)
	}
	r2 := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r2, cfg); err != nil {
		t.Fatal(err)
	}

	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("expected single fetch, got %d", got)
	}
}

func TestAzureManagedIdentityParseParamsMissingResource(t *testing.T) {

	p := AzureManagedIdentity{}
	if _, err := p.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestAzureManagedIdentityAddAuthWrongParams(t *testing.T) {

	p := AzureManagedIdentity{}
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, 5); err == nil {
		t.Fatal("expected error")
	}
}

func TestAzureManagedIdentityUsesExpiresOn(t *testing.T) {

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expiresOn := time.Now().Add(2 * time.Hour).Unix()
		fmt.Fprintf(w, `{"access_token":"tok","expires_on":"%d"}`, expiresOn)
	}))
	defer ts.Close()

	oldHost := MetadataHost
	MetadataHost = ts.URL
	defer func() { MetadataHost = oldHost }()

	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	p := AzureManagedIdentity{}
	cfg, err := p.ParseParams(map[string]interface{}{"resource": "api://res"})
	if err != nil {
		t.Fatal(err)
	}

	// First call populates cache.
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}

	if r.Header.Get("Authorization") != "Bearer tok" {
		t.Fatal("missing token")
	}
	tok, exp, err := fetchToken(t.Context(), "api://res", "")
	if err != nil {
		t.Fatal(err)
	}
	if tok != "tok" {
		t.Fatalf("unexpected token %s", tok)
	}
	if time.Until(exp) < time.Hour {
		t.Fatalf("expected long-lived expiry, got %s", exp)
	}
}

func TestAzureManagedIdentityParamLists(t *testing.T) {
	p := AzureManagedIdentity{}
	if got := p.RequiredParams(); len(got) != 1 || got[0] != "resource" {
		t.Fatalf("unexpected required params: %v", got)
	}
	wantOpt := []string{"client_id", "header", "prefix"}
	if got := p.OptionalParams(); len(got) != len(wantOpt) {
		t.Fatalf("unexpected optional params length: %v", got)
	} else {
		for i, v := range wantOpt {
			if got[i] != v {
				t.Fatalf("unexpected optional param %q at %d", got[i], i)
			}
		}
	}
}

func TestAzureManagedIdentityParseParamsInvalidType(t *testing.T) {
	p := AzureManagedIdentity{}
	if _, err := p.ParseParams(map[string]interface{}{"resource": 5}); err == nil {
		t.Fatal("expected parse error for invalid type")
	}
}

func TestFetchTokenEmptyAccessToken(t *testing.T) {

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"expires_in": 60}`)
	}))
	defer ts.Close()

	oldHost := MetadataHost
	MetadataHost = ts.URL
	defer func() { MetadataHost = oldHost }()

	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	if _, _, err := fetchToken(context.Background(), "api://res", ""); err == nil {
		t.Fatal("expected error for empty token")
	}
}

func TestParseExpiryLifetime(t *testing.T) {
	start := time.Unix(100, 0)
	for _, tc := range []struct {
		absolute string
		relative string
		want     int64
	}{
		{"", "", 0},
		{"150", "120", 150},
		{"300", "30", 130},
		{"300", "0", 0},
		{"", "60", 160},
	} {
		exp := parseExpiry(start, tc.absolute, tc.relative)
		if tc.want == 0 && !exp.IsZero() || tc.want != 0 && exp.Unix() != tc.want {
			t.Fatalf("expiry of %+v was %s", tc, exp)
		}
	}
}

func TestManagedIdentityRequiresTrustedEndpoint(t *testing.T) {
	t.Setenv("IDENTITY_ENDPOINT", "http://metadata.example.org/token")
	t.Setenv("IDENTITY_HEADER", "private")
	if _, _, err := fetchToken(t.Context(), "https://resource.example", ""); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatalf("expected rejection before sending a credential: %v", err)
	}
}

func TestParseExpiryDateString(t *testing.T) {
	// App Service managed identity responses return expires_on as a date string
	// (MM/DD/YYYY HH:MM:SS +/-HH:MM) per Microsoft docs.
	exp := parseExpiry(time.Now(), "04/24/2020 17:20:42 +00:00", "")
	if exp.Year() != 2020 || exp.Month() != time.April || exp.Day() != 24 {
		t.Fatalf("unexpected parsed expiry: %s", exp)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFetchTokenTransportError(t *testing.T) {
	oldClient := HTTPClient
	HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("boom")
	})}
	defer func() { HTTPClient = oldClient }()

	if _, _, err := fetchToken(context.Background(), "api://res", ""); err == nil {
		t.Fatal("expected transport error")
	}
}

func TestFetchTokenDecodeError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "{broken")
	}))
	defer ts.Close()

	oldHost := MetadataHost
	MetadataHost = ts.URL
	defer func() { MetadataHost = oldHost }()

	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	if _, _, err := fetchToken(context.Background(), "api://res", ""); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestFetchTokenBadURL(t *testing.T) {
	oldHost := MetadataHost
	MetadataHost = "://bad url"
	defer func() { MetadataHost = oldHost }()

	if _, _, err := fetchToken(context.Background(), "api://res", ""); err == nil {
		t.Fatal("expected url parse error")
	}
}

func TestFetchTokenUsesIdentityEndpoint(t *testing.T) {

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-IDENTITY-HEADER"); got != "secret" {
			t.Fatalf("unexpected identity header %q", got)
		}
		if api := r.URL.Query().Get("api-version"); api != "2019-08-01" {
			t.Fatalf("unexpected api-version %q", api)
		}
		fmt.Fprint(w, `{"access_token":"tok","expires_in":120}`)
	}))
	defer ts.Close()

	t.Setenv("IDENTITY_ENDPOINT", ts.URL+"/token")
	t.Setenv("IDENTITY_HEADER", "secret")

	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	tok, _, err := fetchToken(context.Background(), "api://res", "")
	if err != nil {
		t.Fatalf("fetchToken failed: %v", err)
	}
	if tok != "tok" {
		t.Fatalf("unexpected token %q", tok)
	}
}

func TestFetchTokenMissingIdentityHeader(t *testing.T) {
	t.Setenv("IDENTITY_ENDPOINT", "http://localhost/identity")
	t.Setenv("IDENTITY_HEADER", "")

	if _, _, err := fetchToken(context.Background(), "api://res", ""); err == nil {
		t.Fatal("expected error for missing identity header")
	}
}

func TestFetchTokenMissingMSISecret(t *testing.T) {
	t.Setenv("IDENTITY_ENDPOINT", "")
	t.Setenv("IDENTITY_HEADER", "")
	t.Setenv("MSI_ENDPOINT", "http://localhost/msi/token")
	t.Setenv("MSI_SECRET", "")

	if _, _, err := fetchToken(context.Background(), "api://res", ""); err == nil {
		t.Fatal("expected error for missing MSI secret")
	}
}

func TestFetchTokenUsesMSIEndpoint(t *testing.T) {

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Secret"); got != "msi-secret" {
			t.Fatalf("unexpected MSI secret %q", got)
		}
		if api := r.URL.Query().Get("api-version"); api != "2017-09-01" {
			t.Fatalf("unexpected api-version %q", api)
		}
		fmt.Fprint(w, `{"access_token":"tok","expires_in":120}`)
	}))
	defer ts.Close()

	t.Setenv("MSI_ENDPOINT", ts.URL+"/msi/token")
	t.Setenv("MSI_SECRET", "msi-secret")
	t.Setenv("IDENTITY_ENDPOINT", "")
	t.Setenv("IDENTITY_HEADER", "")

	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	tok, _, err := fetchToken(context.Background(), "api://res", "")
	if err != nil {
		t.Fatalf("fetchToken failed: %v", err)
	}
	if tok != "tok" {
		t.Fatalf("unexpected token %q", tok)
	}
	if got := os.Getenv("IDENTITY_ENDPOINT"); got != "" {
		t.Fatalf("IDENTITY_ENDPOINT should be cleared, got %q", got)
	}
}

func TestAzureMetadataBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := HTTPClient
		defer func() { HTTPClient = old }()
		var hits atomic.Int32
		HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hits.Add(1)
			time.Sleep(25 * time.Millisecond)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"shared","expires_in":30}`))}, nil
		})}
		p := AzureManagedIdentity{}
		cfg, err := p.ParseParams(map[string]any{"resource": "api://burst"})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 64 {
			wg.Go(func() {
				r := &http.Request{Header: http.Header{}}
				if err := p.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("Authorization") != "Bearer shared" {
					t.Error("missing credential", err)
				}
			})
		}
		wg.Wait()
		if n := hits.Load(); n != 1 {
			t.Fatalf("64 calls made %d provider requests", n)
		}
	})
}

func TestManagedIdentityLifetimeAndInvalidation(t *testing.T) {
	p := AzureManagedIdentity{}
	if _, err := p.ParseParams(map[string]any{"resource": "api://res", "header": "bad header"}); err == nil {
		t.Fatal("accepted an invalid header")
	}
	old := HTTPClient
	defer func() { HTTPClient = old }()
	var hits int
	HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hits++
		body := fmt.Sprintf(`{"access_token":"token-%d","expires_on":%d}`, hits, time.Now().Add(time.Hour).Unix())
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	cfg, err := p.ParseParams(map[string]any{"resource": "api://res", "header": "X-ID", "prefix": ""})
	if err != nil {
		t.Fatal(err)
	}
	first := &http.Request{Header: http.Header{}}
	next := &http.Request{Header: http.Header{}}
	get := func(r *http.Request, want string) {
		t.Helper()
		if err := p.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("X-ID") != want {
			t.Fatal("wrong managed identity credential", err)
		}
	}
	get(first, "token-1")
	p.Invalidate(first, cfg)
	get(next, "token-2")
	p.Invalidate(first, cfg)
	get(next, "token-2")
	if hits != 2 {
		t.Fatalf("unexpected number of provider calls: %d", hits)
	}
}

func TestManagedIdentityEndpointQuery(t *testing.T) {
	old := HTTPClient
	defer func() { HTTPClient = old }()
	const endpoint = "https://local.example/token?route=a%2Bb&route=b%26c&Resource=old&api-version=old&clientid=old&client_id=old&object_id=old"
	const resource = "api://a/b?scope=a+b&k=v"
	t.Setenv("IDENTITY_HEADER", "modern")
	t.Setenv("MSI_SECRET", "legacy")
	for _, tc := range []struct{ env, header, secret, api, param string }{
		{"IDENTITY_ENDPOINT", "X-Identity-Header", "modern", "2019-08-01", "client_id"},
		{"MSI_ENDPOINT", "Secret", "legacy", "2017-09-01", "clientid"},
	} {
		t.Setenv("IDENTITY_ENDPOINT", "")
		t.Setenv(tc.env, endpoint)
		HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			want := url.Values{"route": {"a+b", "b&c"}, "resource": {resource}, "api-version": {tc.api}, tc.param: {"selected"}}
			if r.URL.Path != "/token" || r.URL.Query().Encode() != want.Encode() || r.Header.Get(tc.header) != tc.secret {
				t.Errorf("incorrect %s request %q", tc.env, r.URL)
			}
			body := `{"access_token":"opaque","ACCESS_TOKEN":"other","token_type":"beAreR","expires_in":"3600"}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		if got, exp, err := fetchToken(t.Context(), resource, "selected"); err != nil || got != "opaque" || !exp.After(time.Now()) {
			t.Errorf("%s returned wrong token or expiry: %v", tc.env, err)
		}
	}
	t.Setenv("IDENTITY_ENDPOINT", "https://local.example/token?mi_res_id=selected")
	if req, err := metadataRequest(t.Context(), resource, ""); err != nil || req.URL.Query().Get("mi_res_id") != "selected" {
		t.Errorf("lost the endpoint's default identity selector: %v", err)
	}
	t.Setenv("IDENTITY_ENDPOINT", "https://local.example/token?key=%never-log-this")
	HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("sent credentials with a malformed endpoint query")
		return nil, nil
	})}
	if _, _, err := fetchToken(t.Context(), resource, ""); err == nil || strings.Contains(err.Error(), "never-log") {
		t.Fatalf("missing or unsafe metadata error: %v", err)
	}
}

func TestManagedIdentityProviderFailures(t *testing.T) {
	t.Setenv("IDENTITY_ENDPOINT", "https://provider.example/identity")
	t.Setenv("IDENTITY_HEADER", "never-log-me")
	old := HTTPClient
	defer func() { HTTPClient = old }()
	p := AzureManagedIdentity{}
	cfg, err := p.ParseParams(map[string]any{"resource": "api://example"})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		status int
		body   string
	}{
		{http.StatusTemporaryRedirect, "never-log-me"},
		{http.StatusForbidden, "never-log-me"},
		{http.StatusOK, `{"access_token":"secret"}`},
		{http.StatusOK, `{"access_token":"secret","expires_in":60,"token_type":"PoP"}`},
		{http.StatusOK, `{"access_token":"secret","expires_in":60,"token_type":null}`},
		{http.StatusOK, `{"access_token":"secret","expires_in":60,"error":"rejected"}`},
		{http.StatusOK, `{"access_token":"secret","expires_in":60,"access_\u0074oken":"other"}`},
		{http.StatusOK, `{"access_token":"secret\ud800","expires_in":60}`},
		{http.StatusOK, `{"access_token":"secret","expires_in":0}`},
		{http.StatusOK, `{"access_token":"secret","expires_in":9223372036854775807}`},
		{http.StatusOK, `{"access_token":"secret","expires_on":"unknown"}`},
		{http.StatusOK, `{"access_token":"secret","expires_in":{},"expires_on":4102444800}`},
		{http.StatusOK, `{"access_token":"secret","expires_on":"1"}`},
		{http.StatusOK, `{"access_token":"secret\r\nbad","expires_in":60}`},
		{http.StatusOK, `{"access_token":"secret","expires_in":60}{}`},
		{http.StatusOK, strings.Repeat(" ", 1<<20) + `{"access_token":"secret"}`},
	} {
		HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "provider.example" || r.Header.Get("X-Identity-Header") != "never-log-me" {
				t.Fatal("metadata request went to the wrong endpoint")
			}
			return &http.Response{StatusCode: test.status, Header: http.Header{"Location": {"https://other.example/redirect"}}, Body: io.NopCloser(strings.NewReader(test.body))}, nil
		})}
		r := &http.Request{Header: http.Header{}}
		err := p.AddAuth(t.Context(), r, cfg)
		if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "never-log-me") || r.Header.Get("Authorization") != "" {
			t.Fatalf("unsafe provider error: %v", err)
		}
	}
}
