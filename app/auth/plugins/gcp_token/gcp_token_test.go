package gcptoken

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestGCPTokenAddAuth(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			t.Errorf("missing metadata header")
		}
		json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 10})
	}))
	defer ts.Close()

	oldHost := MetadataHost
	oldClient := HTTPClient
	MetadataHost = ts.URL
	HTTPClient = ts.Client()
	defer func() {
		MetadataHost = oldHost
		HTTPClient = oldClient
	}()

	p := GCPToken{}
	cfg, err := p.ParseParams(map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if fields := cfg.(*gcpTokenParams).OutgoingFields(); len(fields.Headers) != 1 || fields.Headers[0] != "Authorization" {
		t.Fatalf("wrong declared output: %+v", fields)
	}
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer tok" {
		t.Fatalf("expected token header, got %s", got)
	}
}

func TestGCPTokenParseDefaults(t *testing.T) {
	p := GCPToken{}
	cfg, err := p.ParseParams(map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.(*gcpTokenParams)
	if c.Header != "Authorization" || c.Prefix != "Bearer " {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestGCPTokenWrongConfig(t *testing.T) {
	p := GCPToken{}
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, struct{}{}); err == nil {
		t.Fatal("expected error")
	}
	if r.Header.Get("Authorization") != "" {
		t.Fatalf("expected no header")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGCPTokenHTTPErrors(t *testing.T) {
	p := GCPToken{}
	cfg, _ := p.ParseParams(map[string]any{})

	oldClient := HTTPClient
	HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("fail")
	})}
	defer func() { HTTPClient = oldClient }()

	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error on http failure")
	}
	if r.Header.Get("Authorization") != "" {
		t.Fatalf("expected no header set")
	}
}

func TestGCPTokenStatusError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad", http.StatusInternalServerError)
	}))
	defer ts.Close()

	oldHost := MetadataHost
	oldClient := HTTPClient
	MetadataHost = ts.URL
	HTTPClient = ts.Client()
	defer func() {
		MetadataHost = oldHost
		HTTPClient = oldClient
	}()

	p := GCPToken{}
	cfg, _ := p.ParseParams(map[string]any{})
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected status error")
	}
	if r.Header.Get("Authorization") != "" {
		t.Fatalf("expected no header")
	}
}

func TestGCPTokenDecodeError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("notjson"))
	}))
	defer ts.Close()

	oldHost := MetadataHost
	oldClient := HTTPClient
	MetadataHost = ts.URL
	HTTPClient = ts.Client()
	defer func() {
		MetadataHost = oldHost
		HTTPClient = oldClient
	}()

	p := GCPToken{}
	cfg, _ := p.ParseParams(map[string]any{})
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected decode error")
	}
	if r.Header.Get("Authorization") != "" {
		t.Fatalf("expected no header")
	}
}

func TestGCPTokenRequiredOptional(t *testing.T) {
	p := GCPToken{}
	if p.RequiredParams() != nil {
		t.Fatalf("expected nil required params")
	}
	opts := p.OptionalParams()
	if len(opts) != 2 || opts[0] != "header" || opts[1] != "prefix" {
		t.Fatalf("unexpected optional params: %v", opts)
	}
}

func TestGCPTokenParseParamsError(t *testing.T) {
	p := GCPToken{}
	if _, err := p.ParseParams(map[string]any{"unknown": true}); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestFetchTokenRequestError(t *testing.T) {
	oldHost := MetadataHost
	MetadataHost = ":"
	defer func() { MetadataHost = oldHost }()
	p := GCPToken{}
	cfg, _ := p.ParseParams(nil)
	if err := p.AddAuth(t.Context(), &http.Request{Header: http.Header{}}, cfg); err == nil {
		t.Fatal("expected error from bad url")
	}
}

func TestGCPTokenAddAuthPassesContext(t *testing.T) {
	type ctxKey string
	key := ctxKey("k")

	oldClient := HTTPClient
	defer func() { HTTPClient = oldClient }()
	var seen any
	HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("{\"access_token\":\"tok\",\"expires_in\":10}")),
		}
		seen = r.Context().Value(key)
		return resp, nil
	})}

	ctx := context.WithValue(context.Background(), key, "v")
	p := GCPToken{}
	cfg, err := p.ParseParams(map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(ctx, r, cfg); err != nil {
		t.Fatalf("AddAuth error: %v", err)
	}
	if seen != "v" {
		t.Fatalf("expected context value to propagate, got %v", seen)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer tok" {
		t.Fatalf("expected header to be set, got %s", got)
	}
}

func TestGCPTokenConcurrentCacheAndInvalidation(t *testing.T) {
	var calls atomic.Int32
	previous := HTTPClient
	t.Cleanup(func() { HTTPClient = previous })
	HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/computeMetadata/v1/instance/service-accounts/default/token" || r.Header.Get("Metadata-Flavor") != "Google" {
			t.Error("unexpected metadata request")
		}
		body := fmt.Sprintf(`{"access_token":"token%d","expires_in":20,"token_type":"Bearer"}`, calls.Add(1))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	p := GCPToken{}
	params := map[string]any{"header": "X-Google", "prefix": ""}
	cfg, err := p.ParseParams(params)
	if err != nil {
		t.Fatal(err)
	}
	get := func(cfg any, want string) *http.Request {
		r := &http.Request{Header: make(http.Header)}
		if err := p.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("X-Google") != want {
			t.Errorf("credential mismatch: %v %v", r.Header, err)
		}
		return r
	}
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() { get(cfg, "token1") })
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("got %d metadata calls", calls.Load())
	}
	first := get(cfg, "token1")
	p.Invalidate(first, cfg)
	get(cfg, "token2")
	p.Invalidate(first, cfg)
	get(cfg, "token2")
	next, err := p.ParseParams(params)
	if err != nil {
		t.Fatal(err)
	}
	get(next, "token3")
	if calls.Load() != 3 {
		t.Fatal("configuration reused another token cache")
	}
	if _, err := p.ParseParams(map[string]any{"header": "bad header"}); err == nil {
		t.Fatal("accepted invalid header")
	}
}

func TestGCPTokenRefreshEarly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := HTTPClient
		defer func() { HTTPClient = old }()
		calls := 0
		HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"access_token":"t%d","expires_in":10}`, calls)))}, nil
		})}
		p := GCPToken{}
		cfg, err := p.ParseParams(nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range []struct {
			wait time.Duration
			want string
		}{{0, "Bearer t1"}, {8 * time.Second, "Bearer t1"}, {time.Second, "Bearer t2"}} {
			time.Sleep(step.wait)
			r := &http.Request{Header: make(http.Header)}
			if err := p.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("Authorization") != step.want {
				t.Fatalf("unexpected refresh after %s: %v %v", step.wait, r.Header, err)
			}
		}
	})
}
