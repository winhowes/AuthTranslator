package oauth2

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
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
	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func resetCache() {
	rotations.Clear()
	secrets.ClearCache()
}

func withTestClient(t *testing.T, client *http.Client) {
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

func TestOAuth2RefreshesEarlyAndUsesRotatedRefreshToken(t *testing.T) {
	resetCache()
	t.Setenv("REFRESH_TOKEN", "refresh-1")

	var hits int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	}))
	defer ts.Close()
	withTestClient(t, ts.Client())

	p := OAuth2{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"token_url":     ts.URL,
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

	parsed.cache.token.refreshAt = time.Now().Add(-time.Second)

	r3 := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r3, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r3.Header.Get("Authorization"); got != "Bearer new" {
		t.Fatalf("unexpected refreshed header %q", got)
	}
}

func TestOAuth2SerializesConcurrentRefresh(t *testing.T) {
	resetCache()
	t.Setenv("REFRESH_TOKEN", "refresh-1")

	var hits int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	}))
	defer ts.Close()
	withTestClient(t, ts.Client())

	p := OAuth2{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"token_url":     ts.URL,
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

	parsed := cfg.(*oauth2Params)
	parsed.cache.token.refreshAt = time.Now().Add(-time.Second)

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
}

func TestOAuth2PreRefreshFailureUsesCachedToken(t *testing.T) {
	resetCache()
	t.Setenv("CLIENT_SECRET", "secret")

	var hits int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch atomic.AddInt32(&hits, 1) {
		case 1:
			fmt.Fprint(w, `{"access_token":"cached","expires_in":3600}`)
		default:
			http.Error(w, "temporary token endpoint failure", http.StatusServiceUnavailable)
		}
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

	first := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), first, cfg); err != nil {
		t.Fatal(err)
	}
	if got := first.Header.Get("Authorization"); got != "Bearer cached" {
		t.Fatalf("unexpected first token %q", got)
	}

	parsed := cfg.(*oauth2Params)
	parsed.cache.token.refreshAt = time.Now().Add(-time.Second)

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

	parsed.cache.token.exp = time.Now().Add(-time.Second)
	parsed.cache.token.refreshAt = time.Now().Add(-time.Second)

	expired := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), expired, cfg); err == nil {
		t.Fatal("expected refresh error after cached token expiry")
	}
	if got := expired.Header.Get("Authorization"); got != "" {
		t.Fatalf("expected no header after expired-token refresh failure, got %q", got)
	}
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
	for _, want := range []string{"grant_type", "client_id", "client_secret", "refresh_token", "scope", "audience", "client_auth", "header", "prefix", "extra_params"} {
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
		{name: "bad status", status: http.StatusBadRequest, body: "bad token", want: "token request failed"},
		{name: "malformed json", status: http.StatusOK, body: "{broken", want: "invalid OAuth endpoint response"},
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

func TestOAuth2DefaultExpiry(t *testing.T) {
	if got := parseExpiresIn(nil); got != time.Minute {
		t.Fatalf("unexpected default expiry: %s", got)
	}
	if got := parseExpiresIn([]byte(`"120"`)); got != 120*time.Second {
		t.Fatalf("unexpected string expiry: %s", got)
	}
	for _, raw := range []string{"-1", "0", "null", "{}", "\"nope\"", "9223372036854775807", "1.5"} {
		if got := parseExpiresIn([]byte(raw)); got != 0 {
			t.Fatalf("invalid lifetime %q accepted: %s", raw, got)
		}
	}
}

func TestOAuth2TokenRefreshTime(t *testing.T) {
	now := time.Unix(1000, 0)

	if got := tokenRefreshTime(now, now.Add(-time.Second)); !got.Equal(now) {
		t.Fatalf("expired token should refresh now, got %s", got)
	}
	if got := tokenRefreshTime(now, now.Add(time.Nanosecond)); !got.Equal(now.Add(time.Nanosecond)) {
		t.Fatalf("sub-nanosecond skew should refresh at expiry, got %s", got)
	}
	if got := tokenRefreshTime(now, now.Add(30*time.Second)); !got.Equal(now.Add(27 * time.Second)) {
		t.Fatalf("short-lived token refreshAt should use proportional skew, got %s", got)
	}
	if got := tokenRefreshTime(now, now.Add(time.Hour)); !got.Equal(now.Add(59 * time.Minute)) {
		t.Fatalf("long-lived token refreshAt should cap skew, got %s", got)
	}
}

func TestOAuth2TokenUsable(t *testing.T) {
	now := time.Now()
	if tokenUsable(cachedToken{}, now) {
		t.Fatal("empty token should not be usable")
	}
	if tokenUsable(cachedToken{accessToken: "tok", exp: now}, now) {
		t.Fatal("token at expiry should not be usable")
	}
	if !tokenUsable(cachedToken{accessToken: "tok", exp: now.Add(time.Second)}, now) {
		t.Fatal("unexpired token should be usable")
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
		{"scopes": []string{"two words"}}, {"scope": "read  write"}, {"scope": "bad\n"},
		{"grant_type": "client_credentials", "refresh_token": "env:TOKEN"},
		{"grant_type": "jwt_bearer"}, {"grant_type": "jwt_bearer", "assertion": map[string]any{"issuer": "svc", "subject": "app"}},
		{"assertion": map[string]any{}}, {"grant_type": "token_exchange"}, {"grant_type": exchangeGrant, "subject_token": "env:KEY", "subject_token_from_caller": true},
		{"subject_token_type": "unexpected"}, {"client_assertion": map[string]any{}},
		{"grant_type": "refresh_token", "refresh_token": "env:R", "client_auth": "private_key_jwt", "client_id": ""},
		{"client_auth": "private_key_jwt", "client_secret": ""},
		{"client_auth": "private_key_jwt", "client_secret": "", "client_assertion": map[string]any{"algorithm": "HS256", "secrets": []string{"env:S"}}},
		{"client_auth": "client_secret_jwt", "client_assertion": map[string]any{"algorithm": "RS256"}},
		{"client_auth": "client_secret_jwt", "client_assertion": map[string]any{"subject": "not-the-client"}},
		{"client_auth": "client_secret_jwt", "client_assertion": map[string]any{"ttl": "bad"}},
		{"extra_params": map[string]string{" CLIENT_ASSERTION ": "foo"}},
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
	const secret = "0123456789abcdef0123456789abcdef"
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
		tok, err := jose.Parse(raw, func(*jose.Token) (any, error) { return verificationKey, nil }, jose.WithValidMethods([]string{alg}), jose.WithIssuer(iss), jose.WithSubject(sub), jose.WithAudience(aud), jose.WithExpirationRequired())
		if err != nil || !tok.Valid || tok.Claims.(jose.MapClaims)["jti"] == nil {
			t.Fatalf("invalid %s assertion: %v", alg, err)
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
			check(r.Form.Get("client_assertion"), "HS256", "client", "client", "issuer", []byte(secret))
		}
		return oauthResponse(`{"token_type":"Bearer","access_token":"signed-flow","expires_in":300}`), nil
	})})
	plugin := OAuth2{}
	m := map[string]any{
		"token_url": endpoint, "grant_type": "jwt_bearer", "scopes": []string{"read", "write"},
		"assertion": map[string]any{"secrets": []string{"env:GRANT_KEY"}, "issuer": "svc", "subject": "worker", "ttl": "60s"},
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
	r := &http.Request{Header: http.Header{}}
	if err := plugin.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("Authorization") != "Bearer signed-flow" {
		t.Fatal("signed assertion failed", err)
	}
	m = map[string]any{
		"token_url": endpoint, "client_id": "client", "client_auth": "client_secret_jwt", "client_secret": "env:GRANT_KEY",
		"client_assertion": map[string]any{"audience": "issuer"}, "header": "X-Access", "prefix": "",
	}
	cfg, err = plugin.ParseParams(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := plugin.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("X-Access") != "signed-flow" || calls != 2 {
		t.Fatal("signed client auth failed", err)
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
		return oauthResponse(fmt.Sprintf(`{"access_token":"for-%s","expires_in":60}`, r.Form.Get("subject_token"))), nil
	})})
	p := OAuth2{}
	m := map[string]any{"token_url": "https://auth.example/token", "grant_type": "token_exchange", "subject_token_from_caller": true, "requested_token_type": accessTokenType, "audience": "api"}
	cfg, err := p.ParseParams(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"a", "b", "a"} {
		r := &http.Request{Header: http.Header{}}
		authplugins.SetVerifiedToken(r, cfg.(*oauth2Params), token, "same-id")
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
	for range 2 {
		r := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("Authorization") != "Bearer for-workload" {
			t.Fatal("static subject exchange failed", err)
		}
	}
	if calls != 4 {
		t.Fatalf("unexpected exchange count %d", calls)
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
		`{"error":"never-log-this","access_token":"invalid"}`, `{"access_token":"invalid","token_type":"DPoP"}`,
		`{"access_token":"header\r\ninjection"}`, `{"access_token":"invalid","expires_in":0}`, `{"access_token":"invalid","expires_in":-5}`,
		`{"access_token":"never-log-this"}{}`, strings.Repeat(" ", maxEndpointResponse) + `{"access_token":"too-large"}`,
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
	if err := (&clientParams{}).post(ctx, "https://auth.example/token", nil, nil); !errors.Is(err, context.Canceled) {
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

func TestOAuth2CacheWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache accessCache
		started, release := make(chan struct{}), make(chan struct{})
		failure := errors.New("unavailable")
		fetch := func() (cachedToken, error) {
			close(started)
			<-release
			return cachedToken{}, failure
		}
		get := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() { _, err := cache.get(ctx, fetch); done <- err }()
			return done
		}
		first := get(t.Context())
		<-started
		other := get(t.Context())
		ctx, cancel := context.WithCancel(t.Context())
		waiter := get(ctx)
		synctest.Wait()
		cancel()
		if err := <-waiter; err != context.Canceled {
			t.Fatal("waiter remained blocked", err)
		}
		if err := <-get(ctx); err != context.Canceled {
			t.Fatal("canceled context initiated a fetch", err)
		}
		close(release)
		if <-first != failure || <-other != failure {
			t.Fatal("concurrent callers did not share the refresh error")
		}
	})
}

func TestInvalidationDuringRefresh(t *testing.T) {
	p := OAuth2{}
	r := &http.Request{Header: http.Header{"Authorization": {"Bearer old"}}}
	p.Invalidate(r, nil)
	cfg := &oauth2Params{Header: "Authorization", Prefix: "Bearer "}
	cfg.cache.token = cachedToken{accessToken: "new", exp: time.Now().Add(time.Minute)}
	p.Invalidate(r, cfg)
	if cfg.cache.token.accessToken != "new" {
		t.Fatal("delayed response removed newer credential")
	}
	ready, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	failure := errors.New("provider unavailable")
	go func() {
		_, err := cfg.cache.get(t.Context(), func() (cachedToken, error) {
			close(ready)
			<-release
			return cachedToken{}, failure
		})
		done <- err
	}()
	<-ready
	r.Header.Set("Authorization", "Bearer new")
	p.Invalidate(r, cfg)
	close(release)
	if err := <-done; err != failure || cfg.cache.token.accessToken != "" {
		t.Fatal("fallback resurrected a rejected credential", err)
	}
}

func TestRefreshLeaderCancellationIsLocal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache accessCache
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started := make(chan struct{})
		first := make(chan error, 1)
		go func() {
			_, err := cache.get(ctx, func() (cachedToken, error) {
				close(started)
				<-ctx.Done()
				return cachedToken{}, errors.New("unable to resolve credential")
			})
			first <- err
		}()
		<-started
		waiting := make(chan string, 1)
		go func() {
			got, err := cache.get(t.Context(), func() (cachedToken, error) {
				return cachedToken{accessToken: "fresh", exp: time.Now().Add(time.Hour), refreshAt: time.Now().Add(time.Minute)}, nil
			})
			if err != nil {
				t.Error(err)
			}
			waiting <- got
		}()
		synctest.Wait()
		cancel()
		if <-first != context.Canceled || <-waiting != "fresh" {
			t.Fatal("canceled request disrupted a live caller")
		}
	})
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
