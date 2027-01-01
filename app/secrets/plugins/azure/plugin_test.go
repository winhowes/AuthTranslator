package plugins

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type azureRewriteTransport struct {
	rt     http.RoundTripper
	scheme string
	host   string
}

type errorRoundTripper struct{}

func (errorRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("network error")
}

type tokenThenError struct{ done bool }

func (t *tokenThenError) RoundTrip(r *http.Request) (*http.Response, error) {
	if !t.done {
		t.done = true
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		fmt.Fprint(rec, `{"access_token":"tok"}`)
		return rec.Result(), nil
	}
	return nil, fmt.Errorf("net err")
}

func (t *azureRewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = t.scheme
	req.URL.Host = t.host
	return t.rt.RoundTrip(req)
}

func setAzureTestClient(ts *httptest.Server) func() {
	oldDef := http.DefaultClient
	old := HTTPClient
	u, _ := url.Parse(ts.URL)
	c := &http.Client{Transport: &azureRewriteTransport{rt: ts.Client().Transport, scheme: u.Scheme, host: u.Host}}
	http.DefaultClient = c
	HTTPClient = c
	return func() {
		http.DefaultClient = oldDef
		HTTPClient = old
	}
}

func TestAzureKMSLoad(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/tenant/oauth2/v2.0/token":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"tok","ACCESS_TOKEN":"other","token_type":"bearer"}`)
		case r.Method == "GET" && r.URL.Path == "/secrets/foo":
			if r.Header.Get("Authorization") != "Bearer tok" {
				t.Errorf("missing auth header")
			}
			if r.URL.Query().Get("api-version") != "2026-04-01" {
				t.Errorf("wrong api version %s", r.URL.RawQuery)
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"value":"secret","Value":"other"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	restore := setAzureTestClient(ts)
	defer restore()

	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "sec")

	p := azureKMSPlugin{}
	got, err := p.Load(context.Background(), "https://sample.vault.azure.net/secrets/foo")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "secret" {
		t.Fatalf("expected secret, got %s", got)
	}
}

func TestAzureKMSLoadError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "fail", http.StatusInternalServerError)
	}))
	defer ts.Close()
	restore := setAzureTestClient(ts)
	defer restore()

	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "sec")

	p := azureKMSPlugin{}
	if _, err := p.Load(context.Background(), "https://sample.vault.azure.net/secrets/foo"); err == nil {
		t.Fatal("expected error")
	}
}

func TestAzureKMSSecretStatusError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"tok"}`)
			return
		}
		http.Error(w, "bad", http.StatusInternalServerError)
	}))
	defer ts.Close()
	restore := setAzureTestClient(ts)
	defer restore()

	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "sec")

	p := azureKMSPlugin{}
	if _, err := p.Load(context.Background(), "https://sample.vault.azure.net/secrets/foo"); err == nil {
		t.Fatal("expected error")
	}
}

func TestAzureKMSMissingCreds(t *testing.T) {
	p := azureKMSPlugin{}
	if _, err := p.Load(context.Background(), "https://sample.vault.azure.net/secrets/foo"); err == nil {
		t.Fatal("expected error for missing credentials")
	}
}

func TestAzureKMSTokenDecodeError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			w.Write([]byte("badjson"))
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()
	restore := setAzureTestClient(ts)
	defer restore()

	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "sec")

	p := azureKMSPlugin{}
	if _, err := p.Load(context.Background(), "https://sample.vault.azure.net/secrets/foo"); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestAzureKMSSecretDecodeError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/tenant/oauth2/v2.0/token":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"tok"}`)
		case r.Method == "GET" && r.URL.Path == "/secrets/foo":
			w.Write([]byte("notjson"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	restore := setAzureTestClient(ts)
	defer restore()

	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "sec")

	p := azureKMSPlugin{}
	if _, err := p.Load(context.Background(), "https://sample.vault.azure.net/secrets/foo"); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestAzureKMSTokenRequestFailure(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "fail", http.StatusInternalServerError)
	}))
	defer ts.Close()
	restore := setAzureTestClient(ts)
	defer restore()

	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "sec")

	p := azureKMSPlugin{}
	if _, err := p.Load(context.Background(), "https://sample.vault.azure.net/secrets/foo"); err == nil {
		t.Fatal("expected error")
	}
}

func TestAzureKMSBadURL(t *testing.T) {
	var rt tokenThenError
	c := &http.Client{Transport: &rt}
	old := HTTPClient
	HTTPClient = c
	defer func() { HTTPClient = old }()

	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "sec")

	p := azureKMSPlugin{}
	if _, err := p.Load(context.Background(), "http://[::1"); err == nil {
		t.Fatal("expected error for bad url")
	}
}

func TestAzureKMSTokenRequestNetworkError(t *testing.T) {
	old := HTTPClient
	HTTPClient = &http.Client{Transport: errorRoundTripper{}}
	defer func() { HTTPClient = old }()

	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "sec")

	p := azureKMSPlugin{}
	if _, err := p.Load(context.Background(), "https://sample.vault.azure.net/secrets/foo"); err == nil {
		t.Fatal("expected network error")
	}
}

func TestAzureKMSSecretNetworkError(t *testing.T) {
	var rt tokenThenError
	c := &http.Client{Transport: &rt}
	old := HTTPClient
	HTTPClient = c
	defer func() { HTTPClient = old }()

	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "sec")

	p := azureKMSPlugin{}
	if _, err := p.Load(context.Background(), "https://sample.vault.azure.net/secrets/foo"); err == nil {
		t.Fatal("expected network error")
	}
}

func TestAzureKMSTokenRequestBadNewRequest(t *testing.T) {
	oldReq := newRequest
	newRequest = func(method, url string, body io.Reader) (*http.Request, error) {
		if method == http.MethodPost {
			return nil, fmt.Errorf("bad req")
		}
		return oldReq(method, url, body)
	}
	defer func() { newRequest = oldReq }()

	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "sec")

	p := azureKMSPlugin{}
	if _, err := p.Load(context.Background(), "https://sample.vault.azure.net/secrets/foo"); err == nil {
		t.Fatal("expected request error")
	}
}

func TestAzureValidatesDestinationBeforeAuthentication(t *testing.T) {
	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "private")
	old := newRequest
	t.Cleanup(func() { newRequest = old })
	newRequest = func(string, string, io.Reader) (*http.Request, error) {
		t.Fatal("invalid vault destination triggered authentication")
		return nil, nil
	}
	for _, url := range []string{
		"http://sample.vault.azure.net/secrets/private", "https://private.example.org/secrets/foo",
		"https://sample.vault.azure.net.example.org/secrets/private", "https://sample.vault.azure.net/secrets/foo?private",
		"https://private@sample.vault.azure.net/secrets/foo", "https://sample.vault.azure.net/keys/private",
	} {
		if _, err := (&azureKMSPlugin{}).Load(t.Context(), url); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("unexpected destination error %v", err)
		}
	}
}

func TestAzureSecretRequestConstruction(t *testing.T) {
	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "private")
	old, oldClient := newRequest, HTTPClient
	t.Cleanup(func() { newRequest = old; HTTPClient = oldClient })
	HTTPClient = &http.Client{Transport: &tokenThenError{}}
	newRequest = func(method, url string, body io.Reader) (*http.Request, error) {
		if method == http.MethodGet {
			return nil, fmt.Errorf("private")
		}
		return old(method, url, body)
	}
	_, err := (&azureKMSPlugin{}).Load(t.Context(), "https://sample.vault.azure.net/secrets/foo/version")
	if err == nil || !strings.Contains(err.Error(), "Key Vault request") || strings.Contains(err.Error(), "private") {
		t.Fatalf("unexpected request error: %v", err)
	}
}

type azureTransport func(*http.Request) (*http.Response, error)

func (f azureTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func setAzureIdentity(t testing.TB) {
	t.Helper()
	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "secret")
}

func TestAzureProviderCredentials(t *testing.T) {
	setAzureIdentity(t)
	old := HTTPClient
	t.Cleanup(func() { HTTPClient = old })
	lifetime := `,"expires_in":"3600"`
	grants, reads := 0, 0
	HTTPClient = &http.Client{Transport: azureTransport(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		if r.URL.Host == "login.microsoftonline.com" {
			grants++
			fmt.Fprintf(rec, `{"access_token":"issued-%d"%s}`, grants, lifetime)
		} else {
			reads++
			if got := r.Header.Get("Authorization"); got != fmt.Sprintf("Bearer issued-%d", grants) {
				t.Errorf("stale credential %q", got)
			}
			fmt.Fprint(rec, `{"value":"result"}`)
		}
		return rec.Result(), nil
	})}
	p := azureKMSPlugin{}
	load := func() {
		t.Helper()
		if got, err := p.Load(t.Context(), "https://sample.vault.azure.net/secrets/foo"); err != nil || got != "result" {
			t.Fatalf("unexpected read result: %v", err)
		}
	}
	load()
	for _, env := range []string{"AZURE_CLIENT_SECRET", "AZURE_CLIENT_ID", "AZURE_TENANT_ID"} {
		t.Setenv(env, "rotated")
		before := grants
		load()
		load()
		if grants != before+1 {
			t.Errorf("expected one refresh after changing %s", env)
		}
	}
	p.ClearProviderTokens()
	lifetime = ""
	before := grants
	load()
	load()
	if grants != before+2 {
		t.Fatal("cached a token with no lifetime")
	}
	before = reads
	for _, invalid := range []string{`,"expires_in":-1`, `,"expires_in":0`, `,"expires_in":18446744073709551615`, `,"expires_in":"bad"`, `,"token_type":"DPoP"`} {
		lifetime = invalid
		if got, err := p.Load(t.Context(), "https://sample.vault.azure.net/secrets/foo"); err == nil || got != "" || strings.Contains(err.Error(), "issued") {
			t.Errorf("unsafe result for %s", invalid)
		}
	}
	if reads != before {
		t.Error("forwarded an invalid token")
	}
}

func BenchmarkAzureVaultRead(b *testing.B) {
	setAzureIdentity(b)
	old := HTTPClient
	b.Cleanup(func() { HTTPClient = old })
	n := 0
	HTTPClient = &http.Client{Transport: azureTransport(func(r *http.Request) (*http.Response, error) {
		body := `{"value":"secret"}`
		if r.URL.Host == "login.microsoftonline.com" {
			n++
			body = `{"access_token":"test","expires_in":3600}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	p := azureKMSPlugin{}
	b.ReportAllocs()
	for b.Loop() {
		if got, err := p.Load(b.Context(), "https://sample.vault.azure.net/secrets/foo"); err != nil || got != "secret" {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(n), "tokens")
}
