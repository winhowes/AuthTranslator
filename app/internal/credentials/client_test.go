package credentials

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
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
		"http://LOCALHOST": true, "http://[::1]": true, "http://example.org": false,
		"ftp://127.0.0.1": false, "https://user:pass@example.org": false,
		"https://example.org/#fragment": false, "https://:443": false,
	} {
		u, err := url.Parse(raw)
		if err != nil || ValidEndpoint(u) != want {
			t.Errorf("validity of %s, want %t (parse error %v)", raw, want, err)
		}
	}
}
