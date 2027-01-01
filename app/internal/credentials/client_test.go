package credentials

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProviderBoundaries(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
		cancel bool
	}{
		{"success", 200, "valid", false},
		{"redirect", 307, "secret", false},
		{"failure", 503, "secret", false},
		{"oversize", 200, strings.Repeat("a", 1<<20) + "secret", false},
		{"canceled", 0, "", true},
		{"unavailable", 0, "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, "GET", "https://provider.example/token?secret", nil)
			if err != nil {
				t.Fatal(err)
			}
			if test.cancel {
				cancel()
			}
			client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != "provider.example" {
					t.Fatal("followed redirect")
				}
				if test.status == 0 {
					return nil, errors.New("secret")
				}
				return &http.Response{StatusCode: test.status, Header: http.Header{"Location": {"https://other.example/token"}, "Cache-Control": {"max-age=60"}}, Body: io.NopCloser(strings.NewReader(test.body))}, nil
			})}
			b, h, err := Request(client, req)
			if test.name == "success" {
				if err != nil || string(b) != "valid" || h.Get("Cache-Control") != "max-age=60" {
					t.Fatal("bad successful response", err)
				}
			} else if err == nil || strings.Contains(err.Error(), "secret") || b != nil || h != nil {
				t.Fatal("unsafe provider error")
			}
			if test.cancel && !errors.Is(err, context.Canceled) {
				t.Fatal("lost cancellation")
			}
			if client.CheckRedirect != nil {
				t.Fatal("modified shared HTTP client")
			}
		})
	}
}

func TestValidEndpoint(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://example.org/path?signature=token": true, "http://127.0.0.1:1234": true,
		"http://LOCALHOST": true, "http://localhost.:8080": true, "http://[::1]": true,
		"http://localhost.example": false, "http://example.org": false,
		"ftp://127.0.0.1": false, "https://user:pass@example.org": false,
		"https://example.org/#fragment": false, "https://:443": false,
	} {
		u, err := url.Parse(raw)
		if err != nil || ValidEndpoint(u) != want {
			t.Errorf("validity of %s, want %t (parse error %v)", raw, want, err)
		}
	}
}

func TestLoopbackOnly(t *testing.T) {
	for address, ok := range map[string]bool{
		"127.0.0.1:80": true, "127.0.1.2:6379": true, "[::1]:8000": true,
		"[::ffff:127.0.0.1]:443": true, "localhost:80": false, "invalid": false,
		"0.0.0.0:80": false, "192.0.2.1:6379": false, "[2001:db8::1]:443": false,
	} {
		err := LoopbackOnly("tcp", address, nil)
		if (err == nil) != ok || err != nil && strings.Contains(err.Error(), address) {
			t.Errorf("loopback check for %s: %v", address, err)
		}
	}
}

func TestLoopbackProviderConnections(t *testing.T) {
	// A shared transport should pool local connections, while preserving
	// the requested authority for virtual hosts and signed requests.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Peer", r.RemoteAddr)
		io.WriteString(w, r.Host)
	}))
	defer srv.Close()
	local := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	client := &http.Client{Timeout: 2 * time.Second}
	var peer string
	for range 2 {
		req, _ := http.NewRequest(http.MethodGet, local, nil)
		body, hdr, err := Request(client, req)
		if err != nil || string(body) != req.Host || hdr.Get("Peer") == "" ||
			peer != "" && hdr.Get("Peer") != peer {
			t.Fatal("local request or connection reuse failed", err)
		}
		peer = hdr.Get("Peer")
	}
	if client.Transport != nil || loopbackTransport.Proxy != nil {
		t.Fatal("modified shared client or inherited proxy")
	}
	req, _ := http.NewRequest(http.MethodGet, local, nil)
	client.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("custom"))}, nil
	})
	if body, _, err := Request(client, req); err != nil || string(body) != "custom" {
		t.Fatal("overrode custom transport")
	}
}

func TestGoogleAccessToken(t *testing.T) {
	for _, tc := range []struct {
		body string
		ok   bool
	}{
		{`{"access_token":"opaque","expires_in":5,"token_type":"Bearer"}`, true},
		{`{"access_token":"opaque","ACCESS_TOKEN":"other","expires_in":5}`, true},
		{`{"access_token":"secret","access_\u0074oken":"other","expires_in":5}`, false},
		{`{"access_token":"secret\ud800","expires_in":5}`, false},
		{`{"access_token":"secret","expires_in":5,"token_type":""}`, false},
		{`{"access_token":"secret","expires_in":5,"error":{"message":"private"}}`, false},
		{`{"access_token":"secret","expires_in":0}`, false},
		{`{"access_token":"secret","expires_in":-3}`, false},
		{`{"access_token":"secret","expires_in":9223372036854775807}`, false},
		{`{"access_token":"secret","expires_in":52,"token_type":"Basic"}`, false},
		{`{"access_token":"secret","expires_in":22}{}`, false},
		{`{"access_token":"secret,other","expires_in":42}`, false},
	} {
		client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})}
		token, expiry, err := GoogleAccessToken(t.Context(), client, GoogleMetadataHost)
		if tc.ok {
			if err != nil || token != "opaque" || !expiry.After(time.Now()) {
				t.Fatalf("bad token result %q %v", token, err)
			}
		} else if err == nil || token != "" || !expiry.IsZero() || strings.Contains(err.Error(), "secret") {
			t.Fatalf("invalid response: %v", err)
		}
	}
	if _, _, err := GoogleAccessToken(t.Context(), http.DefaultClient, ":"); err == nil {
		t.Fatal("accepted invalid metadata URL")
	}
	if _, _, err := GoogleAccessToken(t.Context(), &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("private")
	})}, GoogleMetadataHost); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatalf("expected generic transport error, got %v", err)
	}
	synctest.Test(t, func(t *testing.T) {
		client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			time.Sleep(2 * time.Second)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"old","expires_in":1}`))}, nil
		})}
		if _, _, err := GoogleAccessToken(t.Context(), client, GoogleMetadataHost); err == nil {
			t.Fatal("accepted a token past its lifetime")
		}
	})
}

func TestMetadataTransport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	c := &http.Client{Timeout: time.Second}
	data, _, err := MetadataRequest(c, req)
	if string(data) != "ok" || err != nil || c.Transport != nil || metadataTransport.Proxy != nil {
		t.Fatalf("expected a direct request without mutating the client: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, "http://metadata.invalid/", nil)
	if _, _, err := MetadataRequest(c, req); !errors.Is(err, context.Canceled) || c.Transport != nil {
		t.Fatal("lost cancellation or modified the shared client", err)
	}
}

func TestCancellationDuringBodyRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://provider.example", nil)
	client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("private"))}, nil
	})}
	if data, h, err := Request(client, req); data != nil || h != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
}
