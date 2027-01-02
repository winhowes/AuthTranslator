package oauth2

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	jose "github.com/golang-jwt/jwt/v5"
	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	rotationstore "github.com/winhowes/AuthTranslator/app/internal/rotation"
	"github.com/winhowes/AuthTranslator/app/metrics"
	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func resetCache() {
	rotations.Clear()
	secrets.ClearCache()
}

func withTestClient(t testing.TB, client *http.Client) {
	t.Helper()
	oldClient := HTTPClient
	HTTPClient = client
	t.Cleanup(func() {
		HTTPClient = oldClient
		resetCache()
	})
}

func TestOAuth2RefreshTokenAddAuth(t *testing.T) {
	resetCache()
	t.Setenv("CLIENT_SECRET", "secret")
	t.Setenv("REFRESH_TOKEN", "refresh-1")

	var hits int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Method != http.MethodPost {
			t.Fatalf("unexpected method %s", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
			t.Fatalf("unexpected content type %q", ct)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		assertForm(t, r, "grant_type", "refresh_token")
		assertForm(t, r, "client_id", "client")
		assertForm(t, r, "client_secret", "secret")
		assertForm(t, r, "refresh_token", "refresh-1")
		assertForm(t, r, "scope", "read write")
		assertForm(t, r, "audience", "https://api.example.com")
		assertForm(t, r, "resource", "https://resource.example.com")
		fmt.Fprint(w, `{"access_token":"access-1","expires_in":3600,"refresh_token":"refresh-2"}`)
	}))
	defer ts.Close()
	withTestClient(t, ts.Client())

	p := OAuth2{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"token_url":     ts.URL,
		"grant_type":    "refresh_token",
		"client_id":     "client",
		"client_secret": "env:CLIENT_SECRET",
		"refresh_token": "env:REFRESH_TOKEN",
		"scope":         "read write",
		"audience":      "https://api.example.com",
		"extra_params": map[string]string{
			"resource": "https://resource.example.com",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fields := cfg.(*oauth2Params).OutgoingFields(); len(fields.Headers) != 1 || fields.Headers[0] != "Authorization" {
		t.Fatalf("wrong declared output: %+v", fields)
	}

	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer access-1" {
		t.Fatalf("unexpected auth header %q", got)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("expected one token request, got %d", got)
	}
}

func TestOAuth2CachesAccessToken(t *testing.T) {
	resetCache()
	t.Setenv("CLIENT_SECRET", "secret")

	var hits int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		fmt.Fprint(w, `{"access_token":"cached","expires_in":3600}`)
	}))
	defer ts.Close()
	withTestClient(t, ts.Client())

	p := OAuth2{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"token_url":     ts.URL,
		"client_id":     "client",
		"client_secret": "env:CLIENT_SECRET",
	})
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		r := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(context.Background(), r, cfg); err != nil {
			t.Fatal(err)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer cached" {
			t.Fatalf("unexpected auth header %q", got)
		}
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("expected cached token to be reused, got %d token requests", got)
	}
}

// Use an in-memory endpoint so synctest can advance to the refresh window
// and expiry without changing the cache's private state.
func useTokenEndpoint(t *testing.T, serve http.HandlerFunc) {
	t.Helper()
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		serve(w, r)
		return w.Result(), nil
	})})
}

func TestOAuth2RefreshesEarlyAndUsesRotatedRefreshToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetCache()
		t.Setenv("REFRESH_TOKEN", "refresh-1")

		var hits int32
		useTokenEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			switch atomic.AddInt32(&hits, 1) {
			case 1:
				assertForm(t, r, "refresh_token", "refresh-1")
				fmt.Fprint(w, `{"access_token":"old","expires_in":30,"refresh_token":"refresh-2"}`)
			case 2:
				assertForm(t, r, "refresh_token", "refresh-2")
				fmt.Fprint(w, `{"access_token":"new","expires_in":3600}`)
			default:
				t.Fatalf("unexpected token request %d", hits)
			}
		})

		p := OAuth2{}
		cfg, err := p.ParseParams(map[string]interface{}{
			"token_url":     "https://auth.example/token",
			"refresh_token": "env:REFRESH_TOKEN",
			"client_auth":   "none",
			"client_id":     "public-client",
		})
		if err != nil {
			t.Fatal(err)
		}
		parsed := cfg.(*oauth2Params)
		if parsed.GrantType != "refresh_token" {
			t.Fatalf("expected refresh_token default grant, got %q", parsed.GrantType)
		}

		r1 := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(context.Background(), r1, cfg); err != nil {
			t.Fatal(err)
		}
		if got := r1.Header.Get("Authorization"); got != "Bearer old" {
			t.Fatalf("unexpected first header %q", got)
		}

		r2 := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(context.Background(), r2, cfg); err != nil {
			t.Fatal(err)
		}
		if got := r2.Header.Get("Authorization"); got != "Bearer old" {
			t.Fatalf("short-lived token should be cached before refresh window, got %q", got)
		}
		if got := atomic.LoadInt32(&hits); got != 1 {
			t.Fatalf("expected short-lived token to be cached, got %d token requests", got)
		}

		time.Sleep(27 * time.Second)

		r3 := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(context.Background(), r3, cfg); err != nil {
			t.Fatal(err)
		}
		if got := r3.Header.Get("Authorization"); got != "Bearer new" {
			t.Fatalf("unexpected refreshed header %q", got)
		}
	})
}

func TestOAuth2SerializesConcurrentRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetCache()
		t.Setenv("REFRESH_TOKEN", "refresh-1")

		var hits int32
		useTokenEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Error(err)
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			switch hit := atomic.AddInt32(&hits, 1); hit {
			case 1:
				if got := r.Form.Get("refresh_token"); got != "refresh-1" {
					t.Errorf("expected first refresh token %q, got %q", "refresh-1", got)
				}
				fmt.Fprint(w, `{"access_token":"old","expires_in":30,"refresh_token":"refresh-2"}`)
			case 2:
				if got := r.Form.Get("refresh_token"); got != "refresh-2" {
					t.Errorf("expected rotated refresh token %q, got %q", "refresh-2", got)
				}
				time.Sleep(25 * time.Millisecond)
				fmt.Fprint(w, `{"access_token":"new","expires_in":3600,"refresh_token":"refresh-3"}`)
			default:
				http.Error(w, fmt.Sprintf("unexpected concurrent refresh %d", hit), http.StatusBadRequest)
			}
		})

		p := OAuth2{}
		cfg, err := p.ParseParams(map[string]interface{}{
			"token_url":     "https://auth.example/token",
			"grant_type":    "refresh_token",
			"refresh_token": "env:REFRESH_TOKEN",
			"client_auth":   "none",
		})
		if err != nil {
			t.Fatal(err)
		}

		first := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(context.Background(), first, cfg); err != nil {
			t.Fatal(err)
		}
		if got := first.Header.Get("Authorization"); got != "Bearer old" {
			t.Fatalf("unexpected first token %q", got)
		}

		time.Sleep(27 * time.Second)

		const workers = 8
		errs := make(chan error, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				r := &http.Request{Header: http.Header{}}
				if err := p.AddAuth(context.Background(), r, cfg); err != nil {
					errs <- err
					return
				}
				if got := r.Header.Get("Authorization"); got != "Bearer new" {
					errs <- fmt.Errorf("unexpected auth header %q", got)
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		if got := atomic.LoadInt32(&hits); got != 2 {
			t.Fatalf("expected exactly two token endpoint calls, got %d", got)
		}
	})
}

func TestOAuth2PreRefreshFailureUsesCachedToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetCache()
		t.Setenv("CLIENT_SECRET", "secret")

		var hits int32
		useTokenEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
			switch atomic.AddInt32(&hits, 1) {
			case 1:
				fmt.Fprint(w, `{"access_token":"cached","expires_in":3600}`)
			default:
				http.Error(w, "temporary token endpoint failure", http.StatusServiceUnavailable)
			}
		})

		p := OAuth2{}
		cfg, err := p.ParseParams(map[string]interface{}{
			"token_url":     "https://auth.example/token",
			"client_id":     "client",
			"client_secret": "env:CLIENT_SECRET",
		})
		if err != nil {
			t.Fatal(err)
		}

		first := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(context.Background(), first, cfg); err != nil {
			t.Fatal(err)
		}
		if got := first.Header.Get("Authorization"); got != "Bearer cached" {
			t.Fatalf("unexpected first token %q", got)
		}

		time.Sleep(3540 * time.Second)

		fallback := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(context.Background(), fallback, cfg); err != nil {
			t.Fatalf("expected cached token fallback, got %v", err)
		}
		if got := fallback.Header.Get("Authorization"); got != "Bearer cached" {
			t.Fatalf("expected cached token fallback, got %q", got)
		}
		if got := atomic.LoadInt32(&hits); got != 2 {
			t.Fatalf("expected failed pre-refresh attempt, got %d token requests", got)
		}

		time.Sleep(time.Minute)

		expired := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(context.Background(), expired, cfg); err == nil {
			t.Fatal("expected refresh error after cached token expiry")
		}
		if got := expired.Header.Get("Authorization"); got != "" {
			t.Fatalf("expected no header after expired-token refresh failure, got %q", got)
		}
	})
}

func TestOAuth2ClientCredentialsBasicAuth(t *testing.T) {
	resetCache()
	t.Setenv("CLIENT_SECRET", "secret")

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "client" || pass != "secret" {
			t.Fatalf("unexpected basic auth user=%q pass=%q ok=%v", user, pass, ok)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		assertForm(t, r, "grant_type", "client_credentials")
		if got := r.Form.Get("client_secret"); got != "" {
			t.Fatalf("client_secret should not be sent in body for basic auth, got %q", got)
		}
		fmt.Fprint(w, `{"access_token":"access-basic","expires_in":"3600"}`)
	}))
	defer ts.Close()
	withTestClient(t, ts.Client())

	p := OAuth2{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"token_url":     ts.URL,
		"grant_type":    "client_credentials",
		"client_id":     "client",
		"client_secret": "env:CLIENT_SECRET",
		"client_auth":   "basic",
		"header":        "X-Token",
		"prefix":        "Token ",
	})
	if err != nil {
		t.Fatal(err)
	}

	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("X-Token"); got != "Token access-basic" {
		t.Fatalf("unexpected auth header %q", got)
	}
}

func TestOAuth2ParseParamsValidation(t *testing.T) {
	tests := []struct {
		name   string
		params map[string]interface{}
		want   string
	}{
		{
			name:   "missing token url",
			params: map[string]interface{}{},
			want:   "missing token_url",
		},
		{
			name: "invalid token url",
			params: map[string]interface{}{
				"token_url": "://bad",
			},
			want: "invalid token_url",
		},
		{
			name: "unsupported grant",
			params: map[string]interface{}{
				"token_url":  "https://auth.example.com/token",
				"grant_type": "password",
			},
			want: "unsupported grant_type",
		},
		{
			name: "missing refresh token",
			params: map[string]interface{}{
				"token_url":  "https://auth.example.com/token",
				"grant_type": "refresh_token",
			},
			want: "requires refresh_token",
		},
		{
			name: "client credentials missing secret",
			params: map[string]interface{}{
				"token_url": "https://auth.example.com/token",
				"client_id": "client",
			},
			want: "requires client_id and client_secret",
		},
		{
			name: "basic missing secret",
			params: map[string]interface{}{
				"token_url":     "https://auth.example.com/token",
				"grant_type":    "refresh_token",
				"refresh_token": "env:REFRESH_TOKEN",
				"client_id":     "client",
				"client_auth":   "basic",
			},
			want: "basic client_auth requires",
		},
		{
			name: "body secret without client id",
			params: map[string]interface{}{
				"token_url":     "https://auth.example.com/token",
				"grant_type":    "refresh_token",
				"refresh_token": "env:REFRESH_TOKEN",
				"client_secret": "env:CLIENT_SECRET",
			},
			want: "client_id is required",
		},
		{
			name: "none with secret",
			params: map[string]interface{}{
				"token_url":     "https://auth.example.com/token",
				"grant_type":    "refresh_token",
				"refresh_token": "env:REFRESH_TOKEN",
				"client_secret": "env:CLIENT_SECRET",
				"client_auth":   "none",
			},
			want: "client_secret cannot be used",
		},
		{
			name: "unsupported client auth",
			params: map[string]interface{}{
				"token_url":     "https://auth.example.com/token",
				"grant_type":    "refresh_token",
				"refresh_token": "env:REFRESH_TOKEN",
				"client_auth":   "signed",
			},
			want: "unsupported client_auth",
		},
		{
			name: "empty extra param key",
			params: map[string]interface{}{
				"token_url":     "https://auth.example.com/token",
				"client_id":     "client",
				"client_secret": "env:CLIENT_SECRET",
				"extra_params": map[string]string{
					" ": "x",
				},
			},
			want: "extra_params cannot contain empty keys",
		},
		{
			name: "extra param override",
			params: map[string]interface{}{
				"token_url":     "https://auth.example.com/token",
				"client_id":     "client",
				"client_secret": "env:CLIENT_SECRET",
				"extra_params": map[string]string{
					"grant_type": "refresh_token",
				},
			},
			want: "extra_params cannot override",
		},
		{
			name: "unknown field",
			params: map[string]interface{}{
				"token_url":     "https://auth.example.com/token",
				"client_id":     "client",
				"client_secret": "env:CLIENT_SECRET",
				"unknown":       true,
			},
			want: "unknown field",
		},
	}

	p := OAuth2{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := p.ParseParams(tt.params); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected error containing %q, got %v", tt.want, err)
			}
		})
	}
}

func TestOAuth2ParamLists(t *testing.T) {
	p := OAuth2{}
	if p.Name() != "oauth2" {
		t.Fatalf("unexpected name %q", p.Name())
	}
	if got := p.RequiredParams(); len(got) != 1 || got[0] != "token_url" {
		t.Fatalf("unexpected required params: %v", got)
	}
	opts := p.OptionalParams()
	for _, want := range []string{"grant_type", "client_id", "client_secret", "refresh_token", "scope", "audience", "resource", "actor_token", "actor_token_type", "client_auth", "header", "prefix", "extra_params"} {
		found := false
		for _, got := range opts {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing optional param %q in %v", want, opts)
		}
	}
}

func TestOAuth2AddAuthInvalidParams(t *testing.T) {
	p := OAuth2{}
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, struct{}{}); err == nil {
		t.Fatal("expected invalid config error")
	}
}

func TestOAuth2SecretLoadErrors(t *testing.T) {
	tests := []struct {
		name   string
		params map[string]interface{}
	}{
		{
			name: "client secret",
			params: map[string]interface{}{
				"token_url":     "https://auth.example.com/token",
				"client_id":     "client",
				"client_secret": "env:MISSING_CLIENT_SECRET",
			},
		},
		{
			name: "refresh token",
			params: map[string]interface{}{
				"token_url":     "https://auth.example.com/token",
				"grant_type":    "refresh_token",
				"refresh_token": "env:MISSING_REFRESH_TOKEN",
				"client_auth":   "none",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetCache()
			p := OAuth2{}
			cfg, err := p.ParseParams(tt.params)
			if err != nil {
				t.Fatal(err)
			}
			r := &http.Request{Header: http.Header{}}
			if err := p.AddAuth(context.Background(), r, cfg); err == nil {
				t.Fatal("expected secret load error")
			}
			if got := r.Header.Get("Authorization"); got != "" {
				t.Fatalf("expected empty auth header, got %q", got)
			}
		})
	}
}

func TestOAuth2FetchTokenRequestBuildError(t *testing.T) {
	_, err := fetchToken(context.Background(), &oauth2Params{
		TokenURL:     "http://[::1",
		GrantType:    "refresh_token",
		clientParams: clientParams{ClientAuth: "none"},
	}, "")
	if err == nil {
		t.Fatal("expected request construction error")
	}
}

func TestOAuth2FetchTokenTransportError(t *testing.T) {
	resetCache()
	oldClient := HTTPClient
	HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("boom")
	})}
	t.Cleanup(func() {
		HTTPClient = oldClient
		resetCache()
	})

	_, err := fetchToken(context.Background(), &oauth2Params{
		TokenURL:     "https://auth.example.com/token",
		GrantType:    "client_credentials",
		clientParams: clientParams{ClientID: "client", ClientSecret: "env:CLIENT_SECRET", ClientAuth: "body"},
	}, "")
	if err == nil || !strings.Contains(err.Error(), "client_secret") || strings.Contains(err.Error(), "CLIENT_SECRET") {
		t.Fatalf("expected client secret load error before transport, got %v", err)
	}

	t.Setenv("CLIENT_SECRET", "secret")
	_, err = fetchToken(context.Background(), &oauth2Params{
		TokenURL:     "https://auth.example.com/token",
		GrantType:    "client_credentials",
		clientParams: clientParams{ClientID: "client", ClientSecret: "env:CLIENT_SECRET", ClientAuth: "body"},
	}, "")
	if err == nil || !strings.Contains(err.Error(), "unavailable") || strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected transport error, got %v", err)
	}
}

func TestOAuth2TokenEndpointErrors(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{name: "bad status", status: http.StatusBadRequest, body: "bad token", want: "credential request failed"},
		{name: "malformed json", status: http.StatusOK, body: "{broken", want: "invalid OAuth endpoint response"},
		{name: "mismatched closing delimiter", status: http.StatusOK, body: "{]", want: "invalid OAuth endpoint response"},
		{name: "empty token", status: http.StatusOK, body: `{"expires_in":3600}`, want: "empty access token"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetCache()
			t.Setenv("CLIENT_SECRET", "secret")
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				fmt.Fprint(w, tt.body)
			}))
			defer ts.Close()
			withTestClient(t, ts.Client())

			p := OAuth2{}
			cfg, err := p.ParseParams(map[string]interface{}{
				"token_url":     ts.URL,
				"client_id":     "client",
				"client_secret": "env:CLIENT_SECRET",
			})
			if err != nil {
				t.Fatal(err)
			}
			r := &http.Request{Header: http.Header{}}
			err = p.AddAuth(context.Background(), r, cfg)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected error containing %q, got %v", tt.want, err)
			}
			if got := r.Header.Get("Authorization"); got != "" {
				t.Fatalf("expected auth header to remain empty, got %q", got)
			}
		})
	}
}

func TestOAuth2SecretRefsAndDefaults(t *testing.T) {
	p := OAuth2{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"token_url":     "https://auth.example.com/token",
		"grant_type":    "refresh_token",
		"client_id":     "client",
		"client_secret": "env:CLIENT_SECRET",
		"refresh_token": "env:REFRESH_TOKEN",
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed := cfg.(*oauth2Params)
	if parsed.Header != "Authorization" || parsed.Prefix != "Bearer " || parsed.ClientAuth != "body" {
		t.Fatalf("unexpected defaults: %+v", parsed)
	}
	refs := parsed.SecretRefs()
	if len(refs) != 2 || refs[0] != "env:CLIENT_SECRET" || refs[1] != "env:REFRESH_TOKEN" {
		t.Fatalf("unexpected refs: %v", refs)
	}
}

func TestOAuth2ProviderJSON(t *testing.T) {
	for _, raw := range []string{
		`null`, `[]`, `{"access_token":"provider-data\ud800"}`,
		`{"provider-data":1,"provider-data":2}`, `{"access_token":"provider-data","expires_in":3e}`,
	} {
		if fields, err := oauthObject([]byte(raw)); err == nil || fields != nil || strings.Contains(err.Error(), "provider-data") {
			t.Error("expected a sanitized provider error")
		}
	}
	fields, err := oauthObject([]byte(`{"id":9007199254740993,"ID":1.200e2,"sub":"\ud83d\ude80\ufffd","ext":[1e400]}`))
	if err != nil || fields["id"] != json.Number("9007199254740993") || fields["ID"] != json.Number("1.200e2") ||
		fields["sub"] != "\U0001f680\ufffd" || fields["ext"].([]any)[0] != json.Number("1e400") {
		t.Errorf("provider fields lost their original values: %#v %v", fields, err)
	}
}

func TestOAuth2DefaultExpiry(t *testing.T) {
	if got := parseExpiresIn(nil); got != time.Minute {
		t.Fatalf("unexpected default expiry: %s", got)
	}
	if got := parseExpiresIn(map[string]any{"expires_in": "120"}); got != 120*time.Second {
		t.Fatalf("unexpected string expiry: %s", got)
	}
	for _, raw := range []string{"-1", "0", "null", "{}", "\"nope\"", "9223372036854775807", "1.5"} {
		fields, err := oauthObject([]byte(`{"expires_in":` + raw + `}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := parseExpiresIn(fields); got != 0 {
			t.Fatalf("invalid lifetime %q accepted: %s", raw, got)
		}
	}
}

func TestOAuth2ClientAuthNoneIncludesClientID(t *testing.T) {
	resetCache()
	t.Setenv("REFRESH_TOKEN", "refresh")

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		assertForm(t, r, "client_id", "public-client")
		assertForm(t, r, "refresh_token", "refresh")
		if auth := r.Header.Get("Authorization"); auth != "" {
			t.Fatalf("expected no client auth header, got %q", auth)
		}
		fmt.Fprint(w, `{"access_token":"public","expires_in":3600}`)
	}))
	defer ts.Close()
	withTestClient(t, ts.Client())

	p := OAuth2{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"token_url":     ts.URL,
		"grant_type":    "refresh_token",
		"refresh_token": "env:REFRESH_TOKEN",
		"client_auth":   "none",
		"client_id":     "public-client",
	})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer public" {
		t.Fatalf("unexpected auth header %q", got)
	}
}

func TestOAuth2FetchTokenResponseCloseOnStatusError(t *testing.T) {
	resetCache()
	t.Setenv("CLIENT_SECRET", "secret")

	body := &closeRecorder{Reader: strings.NewReader("bad")}
	oldClient := HTTPClient
	HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusBadRequest,
			Status:     "400 Bad Request",
			Body:       body,
		}, nil
	})}
	t.Cleanup(func() {
		HTTPClient = oldClient
		resetCache()
	})

	_, err := fetchToken(context.Background(), &oauth2Params{
		TokenURL:     "https://auth.example.com/token",
		GrantType:    "client_credentials",
		clientParams: clientParams{ClientID: "client", ClientSecret: "env:CLIENT_SECRET", ClientAuth: "body"},
	}, "")
	if err == nil {
		t.Fatal("expected status error")
	}
	if !body.closed {
		t.Fatal("expected response body to be closed")
	}
}

func assertForm(t *testing.T, r *http.Request, key, want string) {
	t.Helper()
	if got := r.Form.Get(key); got != want {
		t.Fatalf("expected form %s=%q, got %q", key, want, got)
	}
}

type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

func TestOAuth2GrantValidation(t *testing.T) {
	base := map[string]any{"token_url": "https://issuer.example/token", "client_id": "client", "client_secret": "env:KEY"}
	for _, bad := range []map[string]any{
		{"token_url": "http://issuer.example/token"}, {"token_url": "ftp://example.com"},
		{"token_url": "https://u:p@issuer.example/token"}, {"token_url": "https://issuer.example/#fragment"},
		{"header": "bad header"}, {"prefix": "\r\nInjected: x"}, {"scope": "a", "scopes": []string{"b"}},
		{"scopes": []string{"two words"}}, {"scope": "   "}, {"scope": "bad\n"}, {"scope": "read\twrite"}, {"scope": "read\u00a0write"},
		{"grant_type": "client_credentials", "refresh_token": "env:TOKEN"},
		{"grant_type": "jwt_bearer"}, {"grant_type": "jwt_bearer", "assertion": map[string]any{"issuer": "svc", "subject": "app"}},
		{"assertion": map[string]any{}}, {"grant_type": "token_exchange"}, {"grant_type": exchangeGrant, "subject_token": "env:KEY", "subject_token_from_caller": true},
		{"grant_type": "token_exchange", "subject_token": "env:KEY", "requested_token_type": "not a uri"},
		{"grant_type": "token_exchange", "subject_token": "env:KEY", "subject_token_type": "invalid"},
		{"grant_type": "token_exchange", "subject_token": "env:KEY", "requested_token_type": "urn:ietf:params:oauth:token-type:refresh_token"},
		{"subject_token_type": "unexpected"}, {"client_assertion": map[string]any{}},
		{"grant_type": "refresh_token", "refresh_token": "env:R", "client_auth": "private_key_jwt", "client_id": ""},
		{"client_auth": "private_key_jwt", "client_secret": ""},
		{"client_auth": "private_key_jwt", "client_secret": "", "client_assertion": map[string]any{"algorithm": "HS256", "secrets": []string{"env:S"}}},
		{"client_auth": "private_key_jwt", "client_secret": "", "client_assertion": map[string]any{"algorithm": "HS384", "secrets": []string{"env:K"}}},
		{"client_auth": "private_key_jwt", "client_secret": "", "client_assertion": map[string]any{"algorithm": "HS512", "secrets": []string{"env:K"}}},
		{"client_auth": "client_secret_jwt", "client_assertion": map[string]any{"algorithm": "RS256"}},
		{"client_auth": "client_secret_jwt", "client_assertion": map[string]any{"algorithm": "ES512"}},
		{"client_auth": "client_secret_jwt", "client_assertion": map[string]any{"algorithm": "PS384"}},
		{"client_auth": "client_secret_jwt", "client_assertion": map[string]any{"subject": "not-the-client"}},
		{"client_auth": "client_secret_jwt", "client_assertion": map[string]any{"ttl": "bad"}},
		{"extra_params": map[string]string{" CLIENT_ASSERTION ": "foo"}},
		{"audience": []any{"api", true}},
		{"audience": []string{"api", ""}},
		{"resource": "relative"},
		{"resource": []string{"urn:example:good", "https://example.com/path#fragment"}},
		{"resource": "urn:example:with space"},
		{"resource": "https://example.com/#"},
		{"resource": "urn:example:resource", "extra_params": map[string]string{"resource": "other"}},
		{"actor_token": "env:ACTOR"},
		{"actor_token_type": accessTokenType},
		{"grant_type": exchangeGrant, "subject_token": "env:S", "actor_token_type": accessTokenType},
		{"grant_type": exchangeGrant, "subject_token": "env:S", "actor_token": "env:A", "actor_token_type": "invalid"},
		{"extra_params": map[string]string{"actor_token_type": accessTokenType}},
		{"extra_params": map[string]string{"actor_token": "value"}},
	} {
		m := maps.Clone(base)
		maps.Copy(m, bad)
		if _, err := (&OAuth2{}).ParseParams(m); err == nil {
			t.Errorf("accepted invalid parameters %v", bad)
		}
	}
}

func oauthResponse(body string) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}
}

func TestOAuth2SignedAssertions(t *testing.T) {
	resetCache()
	const endpoint = "https://issuer.example/token"
	secret := strings.Repeat("0123456789abcdef", 4)
	clientAlg := "HS256"
	t.Setenv("GRANT_KEY", secret)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLIENT_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	check := func(raw, alg, iss, sub, aud string, verificationKey any) {
		t.Helper()
		tok, err := jose.Parse(raw, func(*jose.Token) (any, error) { return verificationKey, nil }, jose.WithValidMethods([]string{alg}), jose.WithJSONNumber(), jose.WithIssuer(iss), jose.WithSubject(sub), jose.WithAudience(aud), jose.WithExpirationRequired())
		if err != nil || !tok.Valid || tok.Claims.(jose.MapClaims)["jti"] == nil {
			t.Fatalf("invalid %s assertion: %v", alg, err)
		}
		if iss == "svc" && tok.Claims.(jose.MapClaims)["account"] != json.Number("9007199254740993") {
			t.Error("wrong account in signed grant")
		}
	}
	var calls int
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		assertForm(t, r, "client_id", "client")
		assertForm(t, r, "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		if r.Header.Get("Authorization") != "" || r.Form.Has("client_secret") {
			t.Fatal("multiple client authentication methods")
		}
		if calls == 1 {
			assertForm(t, r, "grant_type", bearerGrant)
			assertForm(t, r, "scope", "read write")
			check(r.Form.Get("assertion"), "HS256", "svc", "worker", endpoint, []byte(secret))
			check(r.Form.Get("client_assertion"), "EdDSA", "client", "client", endpoint, pub)
		} else {
			assertForm(t, r, "grant_type", "client_credentials")
			check(r.Form.Get("client_assertion"), clientAlg, "client", "client", "issuer", []byte(secret))
		}
		return oauthResponse(`{"token_type":"Bearer","access_token":"signed-flow","expires_in":300}`), nil
	})})
	plugin := OAuth2{}
	m := map[string]any{
		"token_url": endpoint, "grant_type": "jwt_bearer", "scopes": []string{"read", "write"},
		"assertion": map[string]any{"secrets": []string{"env:GRANT_KEY"}, "issuer": "svc", "subject": "worker", "ttl": "60s", "claims": map[string]any{"account": int64(9007199254740993)}},
		"client_id": "client", "client_auth": "private_key_jwt",
		"client_assertion": map[string]any{"algorithm": "EdDSA", "secrets": []string{"env:CLIENT_KEY"}, "key_id": "key-1"},
	}
	cfg, err := plugin.ParseParams(m)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.(*oauth2Params).SecretRefs(), []string{"env:CLIENT_KEY", "env:GRANT_KEY"}) {
		t.Fatal("assertion secrets not included")
	}
	access := accessRecords{}
	cfg.(*oauth2Params).SetAccessStore(access.open)
	r := &http.Request{Header: http.Header{}}
	if err := plugin.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("Authorization") != "Bearer signed-flow" {
		t.Fatal("signed assertion failed", err)
	}
	peer, err := plugin.ParseParams(m)
	if err != nil {
		t.Fatal(err)
	}
	peer.(*oauth2Params).SetAccessStore(access.open)
	r.Header.Del("Authorization")
	if err := plugin.AddAuth(t.Context(), r, peer); err != nil || r.Header.Get("Authorization") != "Bearer signed-flow" || calls != 1 {
		t.Fatal("signed grant did not survive a change of replica", err)
	}
	m = map[string]any{
		"token_url": endpoint, "client_id": "client", "client_auth": "client_secret_jwt", "client_secret": "env:GRANT_KEY",
		"client_assertion": map[string]any{"audience": "issuer"}, "header": "X-Access", "prefix": "",
	}
	for i, alg := range []string{"HS256", "HS384", "HS512"} {
		clientAlg = alg
		if i > 0 { // The first request also checks the HS256 default.
			m["client_assertion"] = map[string]any{"audience": "issuer", "algorithm": alg}
		}
		cfg, err = plugin.ParseParams(m)
		if err != nil {
			t.Fatal(err)
		}
		cfg.(*oauth2Params).SetAccessStore(access.open)
		r.Header.Del("X-Access")
		if err := plugin.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("X-Access") != "signed-flow" || calls != i+2 {
			t.Fatalf("%s signed client auth failed: %v", alg, err)
		}
	}
}

func TestOAuth2SigningAndSubjectFailures(t *testing.T) {
	resetCache()
	t.Setenv("SHORT_SECRET", "short")
	for _, m := range []map[string]any{
		{"grant_type": "jwt_bearer", "assertion": map[string]any{"issuer": "svc", "subject": "svc", "secrets": []string{"env:SHORT_SECRET"}}},
		{"client_id": "client", "client_secret": "env:SHORT_SECRET", "client_auth": "client_secret_jwt"},
		{"grant_type": "token_exchange", "subject_token": "env:MISSING_OAUTH_SUBJECT"},
		{"grant_type": "token_exchange", "subject_token_from_caller": true},
	} {
		m["token_url"] = "https://never.example/token"
		p := OAuth2{}
		cfg, err := p.ParseParams(m)
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{Header: http.Header{"Authorization": {"Bearer unverified"}}}
		if err := p.AddAuth(t.Context(), r, cfg); err == nil || r.Header.Get("Authorization") != "Bearer unverified" {
			t.Fatal("expected rejection without mutation")
		}
	}
}

func TestOAuth2TokenExchangeIsolation(t *testing.T) {
	resetCache()
	t.Setenv("WORKLOAD_TOKEN", "workload")
	calls := 0
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		assertForm(t, r, "grant_type", exchangeGrant)
		assertForm(t, r, "subject_token_type", accessTokenType)
		assertForm(t, r, "requested_token_type", accessTokenType)
		assertForm(t, r, "audience", "api")
		return oauthResponse(fmt.Sprintf(`{"access_token":"for-%s","expires_in":60,"issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"}`, r.Form.Get("subject_token"))), nil
	})})
	p := OAuth2{}
	m := map[string]any{"token_url": "https://auth.example/token", "grant_type": "token_exchange", "subject_token_from_caller": true, "requested_token_type": accessTokenType, "audience": "api"}
	cfg, err := p.ParseParams(m)
	if err != nil {
		t.Fatal(err)
	}
	cfg.(*oauth2Params).SetAccessStore(func() credentials.AccessSession {
		t.Fatal("delegated credential reached shared cache")
		return nil
	})
	for _, token := range []string{"a", "b", "a"} {
		r := &http.Request{Header: http.Header{}}
		authplugins.SetVerifiedToken(r, cfg.(*oauth2Params), token, "same-id")
		r = r.WithContext(metrics.WithCaller(r.Context(), "same-id"))
		if err := p.AddAuth(r.Context(), r, cfg); err != nil || r.Header.Get("Authorization") != "Bearer for-"+token {
			t.Fatal("caller isolation failed", err)
		}
	}
	delete(m, "subject_token_from_caller")
	m["subject_token"] = "env:WORKLOAD_TOKEN"
	cfg, err = p.ParseParams(m)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.(*oauth2Params).SecretRefs(), []string{"env:WORKLOAD_TOKEN"}) {
		t.Fatal("missing workload token reference")
	}
	access := accessRecords{}
	for range 2 {
		cfg, err = p.ParseParams(m)
		if err != nil {
			t.Fatal(err)
		}
		cfg.(*oauth2Params).SetAccessStore(access.open)
		r := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("Authorization") != "Bearer for-workload" {
			t.Fatal("static subject exchange failed", err)
		}
	}
	if calls != 4 {
		t.Fatalf("unexpected exchange count %d", calls)
	}
}

func TestOAuth2ExchangeActorsAndTargets(t *testing.T) {
	resetCache()
	t.Setenv("OAUTH_ACTOR", "")
	t.Setenv("OAUTH_SVC", "static-subject")
	p := OAuth2{}
	audiences := []string{"orders & reports", "tenant+1"}
	resources := []string{"https://api.example/path?limit=2&name=%23", "urn:example:orders"}
	options := map[string]any{
		"token_url": "https://issuer.example/token", "grant_type": exchangeGrant,
		"subject_token_from_caller": true, "actor_token": "env:OAUTH_ACTOR",
		"audience": audiences, "resource": resources, "extra_params": map[string]string{"tenant": "tenant+1"},
	}
	cfg, err := p.ParseParams(options)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	actorType := accessTokenType
	var actor, subject string
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		for key, want := range map[string][]string{
			"grant_type": {exchangeGrant}, "subject_token": {subject}, "subject_token_type": {accessTokenType},
			"actor_token": {actor}, "actor_token_type": {actorType}, "audience": audiences, "resource": resources, "tenant": {"tenant+1"},
		} {
			if !slices.Equal(r.PostForm[key], want) {
				t.Errorf("wrong %s form values", key)
			}
		}
		return oauthResponse(`{"access_token":"delegated","token_type":"Bearer","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","expires_in":3600}`), nil
	})})
	auth := func() (http.Header, error) {
		r := &http.Request{Header: http.Header{}}
		authplugins.SetVerifiedToken(r, cfg.(*oauth2Params), subject, "user")
		ctx := metrics.WithCaller(r.Context(), "user")
		return r.Header, p.AddAuth(ctx, r, cfg)
	}
	subject = "one"
	if h, err := auth(); err == nil || err.Error() != "cannot load OAuth actor_token" || len(h) != 0 || calls != 0 {
		t.Fatalf("missing actor should fail before POST without exposing secret references: %v", err)
	}
	check := func() {
		t.Helper()
		if h, err := auth(); err != nil || len(h) != 1 || h.Get("Authorization") != "Bearer delegated" {
			t.Fatalf("unexpected delegated credential: %v", err)
		}
	}
	for _, subject = range []string{"one", "two"} {
		actor = "agent+% &" + subject
		t.Setenv("OAUTH_ACTOR", actor)
		secrets.ClearCache()
		check()
	}
	delete(options, "subject_token_from_caller")
	options["subject_token"] = "env:OAUTH_SVC"
	actorType = "urn:ietf:params:oauth:token-type:jwt"
	options["actor_token_type"] = actorType
	resources = []string{"http://api.example/resource"}
	options["resource"] = resources[0]
	cfg, err = p.ParseParams(options)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.(*oauth2Params).SecretRefs(), []string{"env:OAUTH_SVC", "env:OAUTH_ACTOR"}) {
		t.Error("expected both secret references")
	}
	subject = "static-subject"
	check()
	check()
	if calls != 3 {
		t.Errorf("expected two uncached caller exchanges and one static exchange, got %d", calls)
	}
}

func TestOAuth2EndpointBoundaries(t *testing.T) {
	resetCache()
	const secret = "never-log-this"
	t.Setenv("OAUTH_BOUNDARY", secret)
	p := OAuth2{}
	m := map[string]any{"token_url": "https://auth.example/token", "client_id": "client", "client_secret": "env:OAUTH_BOUNDARY"}
	var response *http.Response
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "auth.example" {
			t.Fatal("followed a redirect")
		}
		if r.Context().Err() != nil {
			return nil, r.Context().Err()
		}
		return response, nil
	})})
	for _, body := range []string{
		`{"error":"never-log-this","access_token":"invalid"}`,
		`{"access_token":"one","access_token":"two"}`, `{"ACCESS_TOKEN":"wrong-case"}`,
		`{"access_token":"valid","refresh_token":123}`, `{"access_token":"valid","token_type":null}`,
		`{"access_token":"one,two"}`, `{"access_token":"x","expires_in":"+1"}`,
		`{"a":1,"a":2}`, `{"a":0,1}`, `{"access_token":}`, `{"a":0`, `[]`, `null`, "\xff", `{"access_token":"invalid","token_type":"DPoP"}`,
		`{"access_token":"header\r\ninjection"}`, `{"access_token":"invalid","expires_in":0}`, `{"access_token":"invalid","expires_in":-5}`,
		`{"access_token":"never-log-this"}{}`, strings.Repeat(" ", 1<<20) + `{"access_token":"too-large"}`,
		"redirect", "provider error",
	} {
		response = oauthResponse(body)
		if body == "redirect" {
			response.StatusCode = http.StatusTemporaryRedirect
			response.Header = http.Header{"Location": {"https://offsite.example/token"}}
		}
		if body == "provider error" {
			response = oauthResponse(secret)
			response.StatusCode = 500
		}
		cfg, err := p.ParseParams(m)
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(t.Context(), r, cfg); err == nil || strings.Contains(err.Error(), secret) || r.Header.Get("Authorization") != "" {
			t.Fatal("unsafe OAuth endpoint failure")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (&clientParams{}).newRequest(ctx, "https://auth.example/token", nil); !errors.Is(err, context.Canceled) {
		t.Fatal("did not propagate cancellation", err)
	}
}

func TestOAuth2RotationAcrossReloads(t *testing.T) {
	resetCache()
	t.Setenv("ROTATION_SEED", "first")
	key := rotationKey{"https://auth.example/rotate", "client", "env:ROTATION_SEED"}
	// Model cleanup of a configuration after a new version has been published.
	empty := weak.Pointer[rotation]{}
	rotations.Store(key, empty)
	var received []string
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		received = append(received, r.Form.Get("refresh_token"))
		return oauthResponse(`{"access_token":"access","refresh_token":"rotated","expires_in":90}`), nil
	})})
	p := OAuth2{}
	parse := func() *oauth2Params {
		cfg, err := p.ParseParams(map[string]any{"token_url": key.endpoint, "client_id": key.clientID, "refresh_token": key.ref})
		if err != nil {
			t.Fatal(err)
		}
		return cfg.(*oauth2Params)
	}
	before := parse()
	removeRotation(rotationEntry{key, empty})
	after := parse()
	if before.rotation != after.rotation {
		t.Fatal("lost rotation state across reload")
	}
	for _, params := range []*oauth2Params{before, after} {
		if err := p.AddAuth(t.Context(), &http.Request{Header: http.Header{}}, params); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("ROTATION_SEED", "replacement")
	secrets.ClearCache()
	if err := p.AddAuth(t.Context(), &http.Request{Header: http.Header{}}, parse()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(received, []string{"first", "rotated", "replacement"}) {
		t.Fatalf("wrong rotation sequence %v", received)
	}
	before.rotation.gate <- struct{}{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := before.refreshToken(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("waiting for rotation ignored cancellation")
	}
	<-before.rotation.gate
}

func TestSlowRotatingProvider(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetCache()
		t.Setenv("SLOW_ROTATION", "first")
		var inputs []string
		withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			inputs = append(inputs, r.Form.Get("refresh_token"))
			if len(inputs) == 1 {
				time.Sleep(1100 * time.Millisecond)
				return oauthResponse(`{"access_token":"expired","expires_in":1,"refresh_token":"second"}`), nil
			}
			time.Sleep(950 * time.Millisecond)
			return oauthResponse(`{"access_token":"usable","expires_in":1,"refresh_token":"third"}`), nil
		})})
		p := OAuth2{}
		cfg, err := p.ParseParams(map[string]any{"token_url": "https://auth.example/slow", "refresh_token": "env:SLOW_ROTATION"})
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(t.Context(), r, cfg); err == nil || r.Header.Get("Authorization") != "" {
			t.Fatal("sent an access token that expired in transit")
		}
		for range 2 {
			if err := p.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("Authorization") != "Bearer usable" {
				t.Fatal("expected the replacement token", err)
			}
		}
		if !slices.Equal(inputs, []string{"first", "second"}) {
			t.Fatalf("lost refresh rotation or refetched immediately: %v", inputs)
		}
	})
}

func TestRotationIndependentOfAccessTokenValidation(t *testing.T) {
	resetCache()
	t.Setenv("ROTATION_ON_ERROR", "original")
	replies := []string{
		`{"error":"invalid_grant","refresh_token":"ignore"}`,
		`{"access_token":"","refresh_token":"one"}`,
		`{"access_token":"proof","token_type":"DPoP","refresh_token":"two"}`,
		`{"access_token":"invalid\r\n","refresh_token":"three"}`,
		`{"access_token":"ok"}`,
	}
	var inputs []string
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, r.Form.Get("refresh_token"))
		return oauthResponse(replies[len(inputs)-1]), nil
	})})
	p := OAuth2{}
	cfg, err := p.ParseParams(map[string]any{"token_url": "https://auth.example/recover", "refresh_token": "env:ROTATION_ON_ERROR"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range replies {
		r := &http.Request{Header: http.Header{}}
		err := p.AddAuth(t.Context(), r, cfg)
		if i == len(replies)-1 {
			if err != nil || r.Header.Get("Authorization") != "Bearer ok" {
				t.Fatal("failed to recover", err)
			}
		} else if err == nil || r.Header.Get("Authorization") != "" {
			t.Fatal("sent an invalid access token")
		}
	}
	if !slices.Equal(inputs, []string{"original", "original", "one", "two", "three"}) {
		t.Fatalf("unexpected refresh progression %v", inputs)
	}
}

func TestOAuth2Invalidation(t *testing.T) {
	resetCache()
	p := OAuth2{}
	r := &http.Request{Header: http.Header{}}
	p.Invalidate(r, nil)
	p.Invalidate(r, &oauth2Params{SubjectTokenFromCaller: true})
	t.Setenv("TOKEN_INVALIDATION", "secret")
	var hits int
	useTokenEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		fmt.Fprintf(w, `{"access_token":"token-%d","expires_in":120}`, hits)
	})
	cfg, err := p.ParseParams(map[string]any{"client_id": "client", "client_secret": "env:TOKEN_INVALIDATION", "token_url": "https://auth.example/token"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Bearer token-1", "Bearer token-2"} {
		if err := p.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("Authorization") != want {
			t.Fatal("unexpected token", err)
		}
		p.Invalidate(r, cfg)
	}
}

func TestOAuth2RotationSurvivesCallerCancellation(t *testing.T) {
	resetCache()
	t.Setenv("RENEW_SEED", "first")
	caller, cancel := context.WithCancel(t.Context())
	defer cancel()
	var received []string
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		received = append(received, r.Form.Get("refresh_token"))
		if len(received) == 1 {
			// Simulate a disconnect once the issuer accepts a single-use token.
			cancel()
			if err := r.Context().Err(); err != nil {
				return nil, err
			}
			return oauthResponse(`{"access_token":"access","refresh_token":"second","expires_in":120}`), nil
		}
		if r.Form.Get("refresh_token") != "second" {
			return oauthResponse(`{"error":"invalid_grant"}`), nil
		}
		return oauthResponse(`{"access_token":"replacement","expires_in":120}`), nil
	})})
	p := OAuth2{}
	cfg, err := p.ParseParams(map[string]any{"token_url": "https://auth.example/renew", "refresh_token": "env:RENEW_SEED"})
	if err != nil {
		t.Fatal(err)
	}
	canceled := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(caller, canceled, cfg); !errors.Is(err, context.Canceled) || canceled.Header.Get("Authorization") != "" {
		t.Fatalf("canceled caller received a credential or incorrect error: %v", err)
	}
	next := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(t.Context(), next, cfg); err != nil || next.Header.Get("Authorization") != "Bearer access" || len(received) != 1 {
		t.Fatalf("lost issued credential across cancellation: %v, grants %v", err, received)
	}
	p.Invalidate(next, cfg)
	if err := p.AddAuth(t.Context(), next, cfg); err != nil || next.Header.Get("Authorization") != "Bearer replacement" || !slices.Equal(received, []string{"first", "second"}) {
		t.Fatalf("lost replacement refresh token: %v, grants %v", err, received)
	}
}

func TestOAuth2RotationIsBoundedAndQueuedCallsCancel(t *testing.T) {
	for name, cancelOwner := range map[string]bool{"owner waits": false, "owner disconnects": true} {
		t.Run(name, func(t *testing.T) {
			testRotationTimeout(t, cancelOwner)
		})
	}
}

func testRotationTimeout(t *testing.T, cancelOwner bool) {
	synctest.Test(t, func(t *testing.T) {
		resetCache()
		t.Setenv("TIMED_SEED", "seed")
		var calls atomic.Int32
		started := make(chan struct{})
		withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if calls.Add(1) != 1 {
				return nil, errors.New("unexpected second refresh")
			}
			close(started)
			if _, ok := r.Context().Deadline(); !ok {
				return nil, errors.New("unbounded provider call")
			}
			<-r.Context().Done()
			return nil, r.Context().Err()
		})})
		p := OAuth2{}
		cfg, err := p.ParseParams(map[string]any{"token_url": "https://auth.example/timed", "refresh_token": "env:TIMED_SEED"})
		if err != nil {
			t.Fatal(err)
		}
		submit := func(ctx context.Context) error {
			return p.AddAuth(ctx, &http.Request{Header: http.Header{}}, cfg)
		}
		alreadyCanceled, cancel := context.WithCancel(t.Context())
		cancel()
		if err := submit(alreadyCanceled); !errors.Is(err, context.Canceled) || calls.Load() != 0 {
			t.Fatal("sent a previously canceled request")
		}
		start := time.Now()
		result := make(chan error, 1)
		owner, disconnect := context.WithCancel(t.Context())
		defer disconnect()
		go func() { result <- submit(owner) }()
		<-started
		live := make(chan error, 12)
		for range cap(live) {
			go func() { live <- submit(t.Context()) }()
		}
		synctest.Wait()
		want := context.DeadlineExceeded
		if cancelOwner {
			disconnect()
			want = context.Canceled
		}
		queued, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if err := submit(queued); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Millisecond {
			t.Fatalf("queued caller failed to cancel promptly: %v", err)
		}
		if err := <-result; !errors.Is(err, want) || time.Since(start) != 5*time.Second || calls.Load() != 1 {
			t.Fatalf("expected a single bounded refresh: %v", err)
		}
		for range cap(live) {
			if err := <-live; !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 1 {
				t.Fatalf("waiters retried a timed out refresh, calls=%d, error=%v", calls.Load(), err)
			}
		}
	})
}

func TestOAuth2OtherGrantsHonorCancellation(t *testing.T) {
	resetCache()
	t.Setenv("REVOKABLE_SECRET", "secret")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		cancel()
		if r.Context().Err() == nil {
			t.Error("client credentials grant detached from request")
		}
		return nil, r.Context().Err()
	})})
	p := OAuth2{}
	cfg, err := p.ParseParams(map[string]any{"token_url": "https://auth.example/cancel", "client_id": "reader", "client_secret": "env:REVOKABLE_SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(ctx, r, cfg); !errors.Is(err, context.Canceled) || r.Header.Get("Authorization") != "" {
		t.Fatalf("canceled grant: %v", err)
	}
}

func TestOAuth2ExchangeChecksIssuedType(t *testing.T) {
	resetCache()
	const jwtType = "urn:ietf:params:oauth:token-type:jwt"
	var body string
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return oauthResponse(body), nil
	})})
	p := OAuth2{}
	for _, test := range []struct {
		want, issued, kind, token string
		valid                     bool
	}{
		{"", accessTokenType, "Bearer", "access", true},
		{"", jwtType, "Bearer", "access", false},
		{"", accessTokenType, "", "access", false},
		{"", accessTokenType, "Bearer", "one,two", false},
		{"", "", "Bearer", "access", false},
		{jwtType, jwtType, "bEaReR", "access", true},
		{jwtType, accessTokenType, "Bearer", "access", false},
		{jwtType, jwtType, "N_A", "access", false},
	} {
		cfg, err := p.ParseParams(map[string]any{"token_url": "https://auth.example/exchange", "grant_type": "token_exchange", "subject_token_from_caller": true, "requested_token_type": test.want})
		if err != nil {
			t.Fatal(err)
		}
		body = fmt.Sprintf(`{"access_token":%q`, test.token)
		if test.issued != "" {
			body += fmt.Sprintf(`,"issued_token_type":%q`, test.issued)
		}
		if test.kind != "" {
			body += fmt.Sprintf(`,"token_type":%q`, test.kind)
		}
		body += "}"
		r := &http.Request{Header: http.Header{}}
		authplugins.SetVerifiedToken(r, cfg.(*oauth2Params), "inbound", "subject")
		r = r.WithContext(metrics.WithCaller(r.Context(), "subject"))
		err = p.AddAuth(r.Context(), r, cfg)
		if (err == nil) != test.valid || !test.valid && r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected exchange for %+v: %v", test, err)
		}
	}
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c cancelOnClose) Close() error {
	c.cancel()
	return c.ReadCloser.Close()
}

func TestCanceledExchangeDoesNotAttachCredential(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// Cancel after the provider has returned a valid response, while the
	// HTTP client is releasing its body and before the upstream handoff.
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		resp := oauthResponse(`{"access_token":"delegated","token_type":"Bearer","issued_token_type":"urn:ietf:params:oauth:token-type:access_token"}`)
		resp.Body = cancelOnClose{resp.Body, cancel}
		return resp, nil
	})})
	p := OAuth2{}
	cfg, err := p.ParseParams(map[string]any{"token_url": "https://auth.example/exchange", "grant_type": "token_exchange", "subject_token_from_caller": true})
	if err != nil {
		t.Fatal(err)
	}
	r := (&http.Request{Header: http.Header{}}).WithContext(metrics.WithCaller(ctx, "subject"))
	authplugins.SetVerifiedToken(r, cfg.(*oauth2Params), "inbound", "subject")
	if err := p.AddAuth(r.Context(), r, cfg); !errors.Is(err, context.Canceled) || r.Header.Get("Authorization") != "" {
		t.Fatalf("canceled exchange: %v", err)
	}
}

func TestOAuth2AssertionOptionNames(t *testing.T) {
	p := OAuth2{}
	for _, input := range []any{
		"not an object",
		map[string]any{"unknown": true},
		map[string]any{"Algorithm": "HS512", "algorithm": "HS256"},
		map[string]any{"TTL": "5s", "ttl": "1h"},
	} {
		if _, err := p.ParseParams(map[string]any{
			"token_url": "https://auth.example/token", "client_auth": "client_secret_jwt", "client_id": "id",
			"client_secret": "env:KEY", "Client_Assertion": input,
		}); err == nil {
			t.Fatalf("accepted ambiguous assertion settings %v", input)
		}
	}
	cfg, err := p.ParseParams(map[string]any{
		"token_url": "https://auth.example/token", "client_auth": "client_secret_jwt", "client_id": "id", "client_secret": "env:KEY",
		"Client_Assertion": map[string]any{"Algorithm": "HS384", "claims": map[string]any{"clientId": "a", "clientID": "b", "large": uint64(9007199254740993)}},
		"Extra_Params":     map[string]string{"tenant": "one", "Tenant": "two"}, "Prefix": "",
	})
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.(*oauth2Params)
	claims := got.ClientAssertion.Claims
	if got.Prefix != "" || got.ClientAssertion.Algorithm != "HS384" || claims["clientId"] != "a" ||
		claims["clientID"] != "b" || claims["large"] != json.Number("9007199254740993") || len(got.ExtraParams) != 2 {
		t.Fatal("lost option or case-sensitive provider values")
	}
}

type slowClientSecret struct{}

func (slowClientSecret) Prefix() string { return "slow-oauth-client" }
func (slowClientSecret) Load(context.Context, string) (string, error) {
	time.Sleep(2 * time.Second)
	return "value", nil
}

func TestOAuthLifetimeExcludesLocalPreparation(t *testing.T) {
	secrets.Register(slowClientSecret{})
	for _, setup := range []string{"secret", "tls", "refresh"} {
		t.Run(setup, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				resetCache()
				t.Setenv("FAST_CLIENT", "value")
				calls := 0
				useTokenEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
					if err := r.ParseForm(); err != nil {
						t.Fatal(err)
					}
					assertForm(t, r, "client_secret", "value")
					calls++
					fmt.Fprint(w, `{"access_token":"fresh","expires_in":1}`)
				})
				plugin := OAuth2{}
				params := map[string]any{"token_url": "https://provider.test/token", "client_id": "one", "client_secret": "slow-oauth-client:secret"}
				if setup == "tls" {
					params["client_secret"] = "env:FAST_CLIENT"
				}
				if setup == "refresh" {
					params["refresh_token"] = "env:FAST_CLIENT"
				}
				raw, err := plugin.ParseParams(params)
				if err != nil {
					t.Fatal(err)
				}
				cfg := raw.(*oauth2Params)
				if setup == "tls" {
					cfg.TLSClient = sync.OnceValues(func() (*http.Client, error) {
						time.Sleep(2 * time.Second)
						return HTTPClient, nil
					})
				}
				for _, delay := range []time.Duration{0, 500 * time.Millisecond} {
					time.Sleep(delay)
					r := &http.Request{Header: make(http.Header)}
					if err := plugin.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("Authorization") != "Bearer fresh" {
						t.Fatalf("fresh token not usable: %v", err)
					}
				}
				if calls != 1 {
					t.Fatalf("provider called %d times", calls)
				}
			})
		})
	}
}

func TestOAuthRefreshCanceledDuringPreparation(t *testing.T) {
	resetCache()
	t.Setenv("BEFORE_SUBMIT", "single-use")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	useTokenEndpoint(t, func(http.ResponseWriter, *http.Request) { t.Fatal("submitted after cancellation") })
	plugin := OAuth2{}
	raw, err := plugin.ParseParams(map[string]any{"token_url": "https://provider.test/token", "refresh_token": "env:BEFORE_SUBMIT"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := raw.(*oauth2Params)
	cfg.TLSClient = func() (*http.Client, error) {
		cancel()
		return HTTPClient, nil
	}
	r := &http.Request{Header: make(http.Header)}
	if err := plugin.AddAuth(ctx, r, cfg); !errors.Is(err, context.Canceled) || len(r.Header) != 0 {
		t.Fatalf("did not cancel before dispatch: %v", err)
	}
}

// Reparse the plugin and reopen its store for each exchange. Neither the
// process-local access token nor the old secret reference can be relied on.
func TestStoredRefreshProgression(t *testing.T) {
	resetCache()
	t.Setenv("FIRST_SEED", "one")
	t.Setenv("SECOND_SEED", "one")
	t.Setenv("NEW_SEED", "new")
	steps := []struct {
		ref, refresh, scope string
		response            string
		status              int
		want                string
	}{
		{"FIRST_SEED", "one", "read", `{"error":"temporarily_unavailable"}`, 503, ""},
		{"FIRST_SEED", "one", "read", `{"access_token":"expired","refresh_token":"two","expires_in":0}`, 200, ""},
		{"SECOND_SEED", "two", "write", `{"access_token":"granted","refresh_token":"three"}`, 200, "Bearer granted"},
		{"FIRST_SEED", "three", "read", `{"access_token":"usable"}`, 200, "Bearer usable"},
		{"FIRST_SEED", "three", "read", `{"error":"invalid_grant","refresh_token":"never"}`, 200, ""},
		{"FIRST_SEED", "three", "read", `{"access_token":"denied","token_type":"DPoP","refresh_token":"four"}`, 200, ""},
		{"NEW_SEED", "new", "read", `{"access_token":"fresh","refresh_token":"different"}`, 200, "Bearer fresh"},
		{"SECOND_SEED", "four", "write", `{"access_token":"another"}`, 200, "Bearer another"},
	}
	var hits atomic.Int32
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(hits.Add(1)) - 1
		if n >= len(steps) {
			t.Error("extra issuer request")
			http.Error(w, "error", 400)
			return
		}
		step := steps[n]
		if r.PostFormValue("refresh_token") != step.refresh || r.PostFormValue("scope") != step.scope {
			t.Errorf("wrong token or scope in step %d", n)
		}
		w.WriteHeader(step.status)
		fmt.Fprint(w, step.response)
	}))
	defer issuer.Close()
	plugin := OAuth2{}
	path := t.TempDir()
	for n, step := range steps {
		s, err := rotationstore.Directory(path, true)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := plugin.ParseParams(map[string]any{"token_url": issuer.URL, "refresh_token": "env:" + step.ref, "scope": step.scope})
		if err != nil {
			t.Fatal(err)
		}
		cfg := parsed.(*oauth2Params)
		cfg.SetRefreshStore(s)
		if cfg.OutgoingFields().RefreshStore != "file" {
			t.Fatal("wrong storage report")
		}
		req := &http.Request{Header: http.Header{}}
		for range 2 {
			err = plugin.AddAuth(t.Context(), req, cfg)
			if (err == nil) != (step.want != "") || req.Header.Get("Authorization") != step.want {
				t.Fatalf("step %d: %v", n, err)
			}
			if err != nil {
				break
			}
		}
		if int(hits.Load()) != n+1 {
			t.Fatal("unexpected provider calls")
		}
	}
}

type interruptedStore struct {
	record             string
	readErr, commitErr bool
}

func (s *interruptedStore) Read(_ context.Context, _ string) (string, error) {
	if s.readErr {
		return "", errors.New("private-backend-message")
	}
	return s.record, nil
}
func (s *interruptedStore) CompareAndSwap(ctx context.Context, _ string, before, after string) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if s.record != before {
		return false, nil
	}
	if s.commitErr && before != "" {
		return false, errors.New("private-backend-message")
	}
	s.record = after
	return true, nil
}

func TestStoredRefreshFailureAndRecovery(t *testing.T) {
	resetCache()
	t.Setenv("SAVED_SEED", "private-bootstrap")
	var log strings.Builder
	prior := authplugins.SetLogger(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { authplugins.SetLogger(prior) })
	var hits atomic.Int32
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch hits.Add(1) {
		case 1:
			if r.PostFormValue("refresh_token") != "private-bootstrap" {
				t.Error("wrong seed")
			}
			fmt.Fprint(w, `{"access_token":"uncommitted","refresh_token":"private-next"}`)
		case 2:
			if r.PostFormValue("refresh_token") != "private-next" {
				t.Error("replayed original credential")
			}
			fmt.Fprint(w, `{"access_token":"committed","refresh_token":"private-last"}`)
		default:
			t.Error("unexpected exchange")
		}
	}))
	defer issuer.Close()
	b := &interruptedStore{readErr: true}
	store := rotationstore.New("test", b)
	plugin := OAuth2{}
	parsed, err := plugin.ParseParams(map[string]any{"token_url": issuer.URL, "refresh_token": "env:SAVED_SEED"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := parsed.(*oauth2Params)
	cfg.SetRefreshStore(store)
	access := accessRecords{}
	cfg.SetAccessStore(access.open)
	try := func(want int32, success bool) {
		t.Helper()
		r := &http.Request{Header: http.Header{}}
		err := plugin.AddAuth(t.Context(), r, cfg)
		if hits.Load() != want || (err == nil) != success {
			t.Fatalf("hit %d: %v", hits.Load(), err)
		}
		if (len(access) != 0) != success {
			t.Fatal("shared token publication did not follow durable commit")
		}
		if success && r.Header.Get("Authorization") != "Bearer committed" {
			t.Fatal("used uncommitted token")
		}
		if !success && (r.Header.Get("Authorization") != "" || strings.Contains(err.Error(), "private-")) {
			t.Fatal("disclosed credential or store error")
		}
	}
	try(0, false)
	b.readErr = false
	b.commitErr = true
	try(1, false)
	b.commitErr = false
	try(2, true)
	b.readErr = true
	try(2, true)
	if strings.Contains(log.String(), "private-") || !strings.Contains(log.String(), "cannot save OAuth refresh state") {
		t.Fatal("unsafe or missing diagnostics")
	}
}

func TestStoredRefreshUnknownOutcome(t *testing.T) {
	resetCache()
	t.Setenv("DROPPED_SEED", "one")
	var hits atomic.Int32
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		r.PostFormValue("refresh_token")
		// The provider consumed the refresh token and disconnected.
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer issuer.Close()
	path := t.TempDir()
	plugin := OAuth2{}
	try := func(ctx context.Context) error {
		s, err := rotationstore.Directory(path, true)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := plugin.ParseParams(map[string]any{"token_url": issuer.URL, "refresh_token": "env:DROPPED_SEED"})
		if err != nil {
			t.Fatal(err)
		}
		parsed.(*oauth2Params).SetRefreshStore(s)
		return plugin.AddAuth(ctx, &http.Request{Header: http.Header{}}, parsed)
	}
	if err := try(t.Context()); err == nil {
		t.Fatal("no refresh result")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if err := try(ctx); err == nil || hits.Load() != 1 {
		t.Fatalf("replayed uncertain grant: %v", err)
	}
}

func TestStoredRefreshCompletesAfterDisconnect(t *testing.T) {
	resetCache()
	t.Setenv("SAVED_CANCEL", "seed")
	caller, cancel := context.WithCancel(t.Context())
	defer cancel()
	seen := []string{}
	useTokenEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.PostFormValue("refresh_token"))
		cancel()
		if r.Context().Err() != nil {
			t.Error("canceled after submission")
		}
		fmt.Fprint(w, `{"access_token":"access","refresh_token":"replacement"}`)
	})
	path := t.TempDir()
	plugin := OAuth2{}
	for _, ctx := range []context.Context{caller, t.Context()} {
		parsed, err := plugin.ParseParams(map[string]any{"token_url": "https://issuer.test/renew", "refresh_token": "env:SAVED_CANCEL"})
		if err != nil {
			t.Fatal(err)
		}
		store, err := rotationstore.Directory(path, true)
		if err != nil {
			t.Fatal(err)
		}
		parsed.(*oauth2Params).SetRefreshStore(store)
		err = plugin.AddAuth(ctx, &http.Request{Header: http.Header{}}, parsed)
		if !errors.Is(err, ctx.Err()) {
			t.Fatal(err)
		}
	}
	if !slices.Equal(seen, []string{"seed", "replacement"}) {
		t.Fatal("lost replacement on cancellation")
	}
}

func TestStoredRefreshDispatchBoundaries(t *testing.T) {
	for _, status := range []int{200, 201, 502, 504} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			resetCache()
			t.Setenv("DISPATCH_SEED", "one")
			var hits int
			withTestClient(t, &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				hits++
				defer req.Body.Close()
				if hits == 1 {
					return nil, errors.New("failed connection")
				}
				// Simulate a transport reopening the body before the first write.
				body, err := req.GetBody()
				if err != nil {
					t.Fatal(err)
				}
				defer body.Close()
				if _, err = io.Copy(io.Discard, body); err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				w.WriteHeader(status)
				fmt.Fprint(w, `{"refresh_token":123}`)
				return w.Result(), nil
			})})
			s, err := rotationstore.Directory(t.TempDir(), true)
			if err != nil {
				t.Fatal(err)
			}
			plugin := OAuth2{}
			parsed, err := plugin.ParseParams(map[string]any{"token_url": "https://issuer.example/token", "refresh_token": "env:DISPATCH_SEED"})
			if err != nil {
				t.Fatal(err)
			}
			cfg := parsed.(*oauth2Params)
			cfg.SetRefreshStore(s)
			for attempt := range 3 {
				err = plugin.AddAuth(t.Context(), &http.Request{Header: http.Header{}}, cfg)
				if err == nil || hits != min(attempt+1, 2) || (attempt == 2) != errors.Is(err, rotationstore.ErrInterrupted) {
					t.Fatalf("attempt=%d issuer calls=%d error=%v", attempt, hits, err)
				}
			}
		})
	}
}

// Sequential replicas with independent plugin and local cache lifetimes.
type accessRecords map[string]string

func (a accessRecords) open() credentials.AccessSession                     { return a }
func (accessRecords) Close()                                                {}
func (a accessRecords) Lookup(_ context.Context, id string) (string, error) { return a[id], nil }
func (a accessRecords) Replace(_ context.Context, id, version, value string, _ time.Duration) (bool, error) {
	raw := a[id]
	if raw[:min(len(raw), credentials.AccessVersionSize)] != version {
		return false, nil
	}
	if value == "" {
		delete(a, id)
	} else {
		a[id] = value
	}
	return true, nil
}

func TestOAuthSharedAccessScopes(t *testing.T) {
	resetCache()
	t.Setenv("OAUTH_SECRET", "client-material")
	t.Setenv("OAUTH_ALIAS", "client-material")
	var requested []string
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requested = append(requested, r.PostFormValue("scope"))
		// Issuers can report a narrower scope. That must not alias a
		// separately requested set or the issuer's default.
		return oauthResponse(fmt.Sprintf(`{"access_token":"result-%d","expires_in":600,"scope":"read"}`, len(requested))), nil
	})})
	plugin := OAuth2{}
	store := accessRecords{}
	request := func(overrides map[string]any, n int) (*oauth2Params, *http.Request) {
		t.Helper()
		params := map[string]any{"token_url": "https://issuer.example/token", "client_id": "jobs", "client_secret": "env:OAUTH_SECRET"}
		maps.Copy(params, overrides)
		parsed, err := plugin.ParseParams(params)
		if err != nil {
			t.Fatal(err)
		}
		cfg := parsed.(*oauth2Params)
		cfg.SetAccessStore(store.open)
		if cfg.OutgoingFields().AccessCache != "redis" {
			t.Fatal("wrong cache mode")
		}
		r := &http.Request{Header: http.Header{}}
		if err := plugin.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get(cfg.Header) != cfg.Prefix+fmt.Sprintf("result-%d", n) {
			t.Fatalf("wanted result %d after %d exchanges: %v", n, len(requested), err)
		}
		return cfg, r
	}
	first, old := request(map[string]any{"scope": "  write   read "}, 1)
	second, late := request(map[string]any{"scopes": []string{"read", "read", "write"}, "client_secret": "env:OAUTH_ALIAS", "header": "X-Credential", "prefix": "Token "}, 1)
	request(map[string]any{"scope": "read"}, 2)
	request(map[string]any{"scope": "Read"}, 3)
	request(map[string]any{"scope": "write"}, 4)
	request(nil, 5)
	request(map[string]any{"scope": "read write"}, 1)
	request(map[string]any{"scopes": []string{}}, 5)
	request(map[string]any{"scope": " read  write "}, 1)
	request(map[string]any{"scope": "  read "}, 2)
	if !slices.Equal(requested, []string{"write read", "read", "Read", "write", ""}) || len(store) != 5 {
		t.Fatalf("wrong on-wire scopes or number of grants: %q", requested)
	}
	plugin.Invalidate(old, first)
	request(map[string]any{"scope": "read write"}, 6)
	plugin.Invalidate(late, second)
	request(map[string]any{"scope": "write read"}, 6)
	request(map[string]any{"scope": "read"}, 2)
	if len(requested) != 6 {
		t.Error("401 crossed scopes or removed a newer token")
	}
	for id, raw := range store {
		for _, term := range []string{"client-material", "OAUTH_SECRET", "result-", "issuer.example", "write"} {
			if strings.Contains(id, term) || strings.Contains(raw, term) {
				t.Fatal("plaintext in cache")
			}
		}
	}
	t.Setenv("OAUTH_SECRET", "new-client-material")
	secrets.ClearCache()
	request(map[string]any{"scope": "read"}, 7)
	request(map[string]any{"scope": "read", "client_secret": "env:OAUTH_ALIAS"}, 2)
}

func TestOAuthSharedGrantIdentity(t *testing.T) {
	resetCache()
	t.Cleanup(resetCache)
	t.Setenv("OAUTH_SECRET", strings.Repeat("s", 64))
	t.Setenv("OAUTH_ALT", strings.Repeat("t", 64))
	t.Setenv("OAUTH_SHARED_SEED", "original")
	t.Setenv("OAUTH_SAME_SEED", "original")
	const endpoint = "https://issuer.example/token"
	plugin := OAuth2{}
	key := func(opts map[string]any) string {
		t.Helper()
		m := map[string]any{"token_url": endpoint, "client_id": "client", "client_secret": "env:OAUTH_SECRET"}
		maps.Copy(m, opts)
		parsed, err := plugin.ParseParams(m)
		if err != nil {
			t.Fatal(err)
		}
		grant, err := parsed.(*oauth2Params).sharedGrant(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return string(grant.Key)
	}
	distinct := func(base map[string]any, variants ...map[string]any) {
		t.Helper()
		seen := map[string]bool{key(base): true}
		for i, opts := range variants {
			variant := maps.Clone(base)
			maps.Copy(variant, opts)
			id := key(variant)
			if seen[id] || len(id) != 32 {
				t.Errorf("colliding grant variant %d", i)
			}
			seen[id] = true
		}
	}
	distinct(map[string]any{},
		map[string]any{"token_url": endpoint + "?tenant=A"}, map[string]any{"client_id": "another"},
		map[string]any{"client_auth": "basic"}, map[string]any{"client_secret": "env:OAUTH_ALT"},
		map[string]any{"audience": "service"}, map[string]any{"audience": []string{"service", "extra"}},
		map[string]any{"resource": "urn:service"}, map[string]any{"resource": []string{"urn:service", "urn:extra"}},
		map[string]any{"extra_params": map[string]string{"tenant": "x&region=z"}},
		map[string]any{"extra_params": map[string]string{"tenant": "x", "region": "z"}},
		map[string]any{"client_auth": "client_secret_jwt"},
		map[string]any{"client_auth": "client_secret_jwt", "client_assertion": map[string]any{"audience": "issuer"}},
		map[string]any{"refresh_token": "env:OAUTH_SHARED_SEED"}, map[string]any{"refresh_token": "env:OAUTH_ALT"})
	if key(map[string]any{"refresh_token": "env:OAUTH_SHARED_SEED"}) != key(map[string]any{"refresh_token": "env:OAUTH_SAME_SEED"}) {
		t.Fatal("refresh alias created a second entry")
	}
	distinct(map[string]any{"grant_type": "token_exchange", "subject_token": "env:OAUTH_SECRET"},
		map[string]any{"subject_token": "env:OAUTH_ALT"}, map[string]any{"actor_token": "env:OAUTH_ALT"},
		map[string]any{"actor_token": "env:OAUTH_SECRET"}, map[string]any{"subject_token_type": "urn:another"},
		map[string]any{"actor_token": "env:OAUTH_ALT", "actor_token_type": "urn:actor"},
		map[string]any{"requested_token_type": "urn:jwt"})
	assertion := func(subject, ref string) map[string]any {
		return map[string]any{"grant_type": "jwt_bearer", "assertion": map[string]any{"issuer": "issuer", "subject": subject, "secrets": []string{ref}}}
	}
	grant := assertion("worker", "env:OAUTH_SECRET")
	distinct(grant, assertion("worker", "env:OAUTH_ALT"), assertion("other", "env:OAUTH_SECRET"))
	if key(grant) != key(grant) {
		t.Fatal("fresh assertion changed the grant identity")
	}
}

func TestOAuthSharedGrantPreparationFailures(t *testing.T) {
	resetCache()
	t.Cleanup(resetCache)
	t.Setenv("OAUTH_SEED", "original")
	t.Setenv("OAUTH_KEY", strings.Repeat("k", 64))
	plugin := OAuth2{}
	parse := func(extra map[string]any) *oauth2Params {
		m := map[string]any{"token_url": "https://issuer.example/token", "client_id": "client"}
		maps.Copy(m, extra)
		raw, err := plugin.ParseParams(m)
		if err != nil {
			t.Fatal(err)
		}
		return raw.(*oauth2Params)
	}
	ctx := t.Context()
	missing := "file:/nonexistent/secret"
	client := parse(map[string]any{"client_secret": missing})
	if _, err := client.sharedGrant(ctx); err == nil {
		t.Fatal("used missing client secret")
	}
	refresh := parse(map[string]any{"refresh_token": missing})
	if _, err := refresh.sharedGrant(ctx); err == nil {
		t.Fatal("used missing refresh token")
	}
	broken := parse(map[string]any{"refresh_token": "env:OAUTH_SEED", "client_secret": missing})
	broken.SetAccessStore(accessRecords{}.open)
	if broken.OutgoingFields().AccessCache != "memory" {
		t.Fatal("shared a memory-only refresh chain")
	}
	broken.SetRefreshStore(rotationstore.New("test", &interruptedStore{}))
	if _, err := broken.refreshToken(ctx); err == nil {
		t.Fatal("reserved with missing client secret")
	}
	signed := parse(map[string]any{"client_auth": "client_secret_jwt", "client_secret": "env:OAUTH_KEY"})
	if _, err := signed.request(ctx, signed.TokenURL, url.Values{}, preparedClient{}); err == nil {
		t.Fatal("sent an unsigned client assertion")
	}
	g := preparedGrant{cfg: &oauth2Params{GrantType: bearerGrant}, form: url.Values{}}
	if _, err := g.request(ctx, ""); err == nil {
		t.Fatal("sent an unsigned grant assertion")
	}
}

func TestCachedAccessProvesRefreshGrantWasUsed(t *testing.T) {
	resetCache()
	t.Setenv("OAUTH_RESTART", "initial")
	calls := 0
	withTestClient(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return oauthResponse(`{"access_token":"granted","refresh_token":"replacement"}`), nil
	})})
	plugin := OAuth2{}
	backend := &interruptedStore{}
	access := accessRecords{}
	newReplica := func() *oauth2Params {
		raw, err := plugin.ParseParams(map[string]any{"token_url": "https://issuer.example/token", "refresh_token": "env:OAUTH_RESTART"})
		if err != nil {
			t.Fatal(err)
		}
		cfg := raw.(*oauth2Params)
		cfg.SetRefreshStore(rotationstore.New("test", backend))
		cfg.SetAccessStore(access.open)
		return cfg
	}
	r := &http.Request{Header: http.Header{}}
	if err := plugin.AddAuth(t.Context(), r, newReplica()); err != nil {
		t.Fatal(err)
	}
	peer := newReplica()
	if err := plugin.AddAuth(t.Context(), r, peer); err != nil || calls != 1 {
		t.Fatal("failed to reuse access token", err)
	}
	backend.record = ""
	plugin.Invalidate(r, peer)
	if err := plugin.AddAuth(t.Context(), &http.Request{Header: http.Header{}}, peer); !errors.Is(err, rotationstore.ErrInvalid) || calls != 1 {
		t.Fatal("attempted to reuse the original grant after losing rotation state", calls, err)
	}
}

// Measure the request path through AddAuth, including the outgoing header.
// The local cache is warm, as it is between shared grant refreshes.
func BenchmarkOAuth2CachedAccess(b *testing.B) {
	var plugin OAuth2
	cfg := &oauth2Params{GrantType: "client_credentials", Header: "Authorization", Prefix: "Bearer "}
	cfg.SetAccessStore(accessRecords{}.open)
	ctx := b.Context()
	access := strings.Repeat("a", 512)
	if _, err := cfg.cache.GetHeader(ctx, cfg.Prefix, func() (string, time.Time, error) { return access, time.Now().Add(time.Hour), nil }); err != nil {
		b.Fatal(err)
	}
	want := "Bearer " + access
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		r := &http.Request{Header: http.Header{}}
		for pb.Next() {
			if err := plugin.AddAuth(ctx, r, cfg); err != nil || r.Header.Get("Authorization") != want {
				b.Error("unexpected outgoing authentication", err)
				return
			}
		}
	})
}
