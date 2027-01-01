package plugins

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type gcpRewriteTransport struct {
	rt     http.RoundTripper
	scheme string
	host   string
}

func (t *gcpRewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = t.scheme
	req.URL.Host = t.host
	return t.rt.RoundTrip(req)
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
		json.NewEncoder(rec).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		return rec.Result(), nil
	}
	return nil, fmt.Errorf("net err")
}

func setGCPTestClient(ts *httptest.Server) func() {
	oldDef := http.DefaultClient
	old := HTTPClient
	u, _ := url.Parse(ts.URL)
	c := &http.Client{Transport: &gcpRewriteTransport{rt: ts.Client().Transport, scheme: u.Scheme, host: u.Host}}
	http.DefaultClient = c
	HTTPClient = c
	return func() {
		http.DefaultClient = oldDef
		HTTPClient = old
	}
}

func TestGCPKMSLoad(t *testing.T) {
	plaintext := base64.StdEncoding.EncodeToString([]byte("secret"))
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			if r.Header.Get("Metadata-Flavor") != "Google" {
				t.Errorf("missing metadata header")
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		case strings.HasSuffix(r.URL.Path, ":decrypt"):
			if r.Header.Get("Authorization") != "Bearer tok" {
				t.Errorf("missing auth header")
			}
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), "cipher") {
				t.Errorf("missing ciphertext in body")
			}
			fmt.Fprintf(w, `{"plaintext":%q,"Plaintext":"d3Jvbmc="}`, plaintext)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	restore := setGCPTestClient(ts)
	defer restore()

	p := gcpKMSPlugin{}
	got, err := p.Load(context.Background(), "projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "secret" {
		t.Fatalf("expected secret, got %s", got)
	}
}

func TestGCPKMSLoadError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "fail", http.StatusInternalServerError)
	}))
	defer ts.Close()
	restore := setGCPTestClient(ts)
	defer restore()

	p := gcpKMSPlugin{}
	if _, err := p.Load(context.Background(), "projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher"); err == nil {
		t.Fatal("expected error")
	}
}

func TestGCPKMSInvalidID(t *testing.T) {
	p := gcpKMSPlugin{}
	if _, err := p.Load(context.Background(), "invalid"); err == nil {
		t.Fatal("expected error for invalid id")
	}
}

func TestGCPKMSTokenDecodeError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			w.Write([]byte("notjson"))
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()
	restore := setGCPTestClient(ts)
	defer restore()

	p := gcpKMSPlugin{}
	if _, err := p.Load(context.Background(), "projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher"); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestGCPKMSDecryptDecodeError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		case strings.HasSuffix(r.URL.Path, ":decrypt"):
			w.Write([]byte("badjson"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	restore := setGCPTestClient(ts)
	defer restore()

	p := gcpKMSPlugin{}
	if _, err := p.Load(context.Background(), "projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher"); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestGCPKMSInvalidPlaintext(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		case strings.HasSuffix(r.URL.Path, ":decrypt"):
			json.NewEncoder(w).Encode(map[string]string{"plaintext": "!bad"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	restore := setGCPTestClient(ts)
	defer restore()

	p := gcpKMSPlugin{}
	if _, err := p.Load(context.Background(), "projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher"); err == nil {
		t.Fatal("expected base64 error")
	}
}

func TestGCPKMSDecryptFail(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		case strings.HasSuffix(r.URL.Path, ":decrypt"):
			http.Error(w, "fail", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	restore := setGCPTestClient(ts)
	defer restore()

	p := gcpKMSPlugin{}
	if _, err := p.Load(context.Background(), "projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher"); err == nil {
		t.Fatal("expected error")
	}
}

func TestGCPKMSTokenRequestError(t *testing.T) {
	oldDef := http.DefaultClient
	old := HTTPClient
	c := &http.Client{Transport: errorRoundTripper{}}
	http.DefaultClient = c
	HTTPClient = c
	defer func() {
		http.DefaultClient = oldDef
		HTTPClient = old
	}()

	p := gcpKMSPlugin{}
	if _, err := p.Load(context.Background(), "projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher"); err == nil {
		t.Fatal("expected error")
	}
}

func TestGCPKMSCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := gcpKMSPlugin{}
	if _, err := p.Load(ctx, "projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher"); err != context.Canceled {
		t.Fatalf("metadata call ignored cancellation: %v", err)
	}
}

func TestGCPKMSDecryptRequestCreateError(t *testing.T) {
	oldReq := httpNewRequest
	httpNewRequest = func(method, url string, body io.Reader) (*http.Request, error) {
		return nil, fmt.Errorf("bad req")
	}
	defer func() { httpNewRequest = oldReq }()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
	}))
	defer ts.Close()
	restore := setGCPTestClient(ts)
	defer restore()

	p := gcpKMSPlugin{}
	if _, err := p.Load(context.Background(), "projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher"); err == nil {
		t.Fatal("expected error")
	}
}

func TestGCPKMSDecryptNetworkError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	rt := &tokenThenError{}
	failing := &http.Client{Transport: &gcpRewriteTransport{rt: rt, scheme: u.Scheme, host: u.Host}}
	oldDef := http.DefaultClient
	old := HTTPClient
	http.DefaultClient = failing
	HTTPClient = failing
	defer func() { http.DefaultClient = oldDef; HTTPClient = old }()

	p := gcpKMSPlugin{}
	if _, err := p.Load(context.Background(), "projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher"); err == nil {
		t.Fatal("expected error")
	}
}

func TestGCPKMSMarshalError(t *testing.T) {
	oldM := jsonMarshal
	jsonMarshal = func(v any) ([]byte, error) { return nil, fmt.Errorf("bad") }
	defer func() { jsonMarshal = oldM }()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
	}))
	defer ts.Close()
	restore := setGCPTestClient(ts)
	defer restore()

	p := gcpKMSPlugin{}
	if _, err := p.Load(context.Background(), "projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher"); err == nil {
		t.Fatal("expected error")
	}
}

type contextTransport func(*http.Request) (*http.Response, error)

func (f contextTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGCPKMSRequestBoundaries(t *testing.T) {
	type key struct{}
	ctx := context.WithValue(t.Context(), key{}, "marker")
	old := HTTPClient
	t.Cleanup(func() { HTTPClient = old })
	calls := 0
	HTTPClient = &http.Client{Transport: contextTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Context().Value(key{}) != "marker" {
			t.Fatal("lost context")
		}
		resp := httptest.NewRecorder()
		switch calls {
		case 1:
			if r.URL.Host != "metadata.google.internal" || r.Header.Get("Authorization") != "" {
				t.Fatal("metadata request was misdirected")
			}
			fmt.Fprint(resp, `{"access_token":"private","expires_in":60}`)
		case 2:
			if r.URL.Host != "cloudkms.googleapis.com" || r.Header.Get("Authorization") != "Bearer private" {
				t.Fatal("wrong KMS endpoint or credential")
			}
			resp.Header().Set("Location", "https://other.example/private")
			resp.WriteHeader(307)
			fmt.Fprint(resp, "private")
		default:
			t.Fatal("unexpected request")
		}
		return resp.Result(), nil
	})}
	p := gcpKMSPlugin{}
	for _, id := range []string{"invalid:private", "projects/p/locations/l/keyRings/r/cryptoKeys/k?private:x", "projects/p/locations/l/keyRings/r/cryptoKeys/k:private"} {
		if _, err := p.Load(ctx, id); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("expected a redacted error, got %v", err)
		}
	}
	if calls != 2 {
		t.Fatalf("got %d requests", calls)
	}
}

func BenchmarkGoogleKMSRead(b *testing.B) {
	old := HTTPClient
	b.Cleanup(func() { HTTPClient = old })
	n := 0
	HTTPClient = &http.Client{Transport: contextTransport(func(req *http.Request) (*http.Response, error) {
		body := `{"plaintext":"c2VjcmV0"}`
		if req.URL.Host == "metadata.google.internal" {
			n++
			body = `{"access_token":"test","expires_in":3600}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	p := gcpKMSPlugin{}
	b.ReportAllocs()
	for b.Loop() {
		if got, err := p.Load(b.Context(), "projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher"); err != nil || got != "secret" {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(n), "tokens")
}
