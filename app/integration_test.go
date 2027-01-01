package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	_ "github.com/winhowes/AuthTranslator/app/auth/plugins/basic"
	_ "github.com/winhowes/AuthTranslator/app/auth/plugins/google_oidc"
	mtls "github.com/winhowes/AuthTranslator/app/auth/plugins/mtls"
	_ "github.com/winhowes/AuthTranslator/app/auth/plugins/token"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

type outgoingTransportPlugin struct {
	transport *http.Transport
}

func (o *outgoingTransportPlugin) Name() string { return "testtransport" }
func (o *outgoingTransportPlugin) ParseParams(map[string]interface{}) (interface{}, error) {
	return struct{}{}, nil
}
func (o *outgoingTransportPlugin) AddAuth(ctx context.Context, r *http.Request, params interface{}) error {
	return nil
}
func (o *outgoingTransportPlugin) RequiredParams() []string              { return nil }
func (o *outgoingTransportPlugin) OptionalParams() []string              { return nil }
func (o *outgoingTransportPlugin) Transport(interface{}) *http.Transport { return o.transport }

type failingIncomingPlugin struct{}

func (f failingIncomingPlugin) Name() string { return "failing-incoming" }
func (f failingIncomingPlugin) ParseParams(map[string]interface{}) (interface{}, error) {
	return struct{ Missing string }{}, nil
}
func (f failingIncomingPlugin) Authenticate(ctx context.Context, r *http.Request, params interface{}) bool {
	return true
}
func (f failingIncomingPlugin) RequiredParams() []string { return []string{"missing"} }
func (f failingIncomingPlugin) OptionalParams() []string { return nil }

type failingOutgoingPlugin struct{}

func (f failingOutgoingPlugin) Name() string { return "failing-outgoing" }
func (f failingOutgoingPlugin) ParseParams(map[string]interface{}) (interface{}, error) {
	return nil, errors.New("parse failure")
}
func (f failingOutgoingPlugin) AddAuth(ctx context.Context, r *http.Request, params interface{}) error {
	return nil
}
func (f failingOutgoingPlugin) RequiredParams() []string { return nil }
func (f failingOutgoingPlugin) OptionalParams() []string { return nil }

type missingFieldOutgoingPlugin struct{}

func (m missingFieldOutgoingPlugin) Name() string { return "missing-field-out" }
func (m missingFieldOutgoingPlugin) ParseParams(map[string]interface{}) (interface{}, error) {
	return struct{}{}, nil
}
func (m missingFieldOutgoingPlugin) AddAuth(ctx context.Context, r *http.Request, params interface{}) error {
	return nil
}
func (m missingFieldOutgoingPlugin) RequiredParams() []string { return []string{"needed"} }
func (m missingFieldOutgoingPlugin) OptionalParams() []string { return nil }

type secretFailOutgoingPlugin struct{}

func (s secretFailOutgoingPlugin) Name() string { return "secret-fail-out" }
func (s secretFailOutgoingPlugin) ParseParams(map[string]interface{}) (interface{}, error) {
	return struct {
		Secrets []string `json:"secrets"`
	}{Secrets: []string{"bogus:VAL"}}, nil
}
func (s secretFailOutgoingPlugin) AddAuth(ctx context.Context, r *http.Request, params interface{}) error {
	return nil
}
func (s secretFailOutgoingPlugin) RequiredParams() []string { return nil }
func (s secretFailOutgoingPlugin) OptionalParams() []string { return nil }

type providedSecretOutgoingPlugin struct{}

type providedSecretConfig struct {
	Ref string `json:"ref"`
}

func (p *providedSecretConfig) SecretRefs() []string { return []string{p.Ref} }

func (p providedSecretOutgoingPlugin) Name() string { return "provided-secret-out" }
func (p providedSecretOutgoingPlugin) ParseParams(map[string]interface{}) (interface{}, error) {
	return &providedSecretConfig{Ref: "bogus:VAL"}, nil
}
func (p providedSecretOutgoingPlugin) AddAuth(ctx context.Context, r *http.Request, params interface{}) error {
	return nil
}
func (p providedSecretOutgoingPlugin) RequiredParams() []string { return nil }
func (p providedSecretOutgoingPlugin) OptionalParams() []string { return nil }

func TestAddIntegrationMissingParam(t *testing.T) {
	i := &Integration{
		Name:         "test",
		Destination:  "http://example.com",
		InRateLimit:  1,
		OutRateLimit: 1,
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]interface{}{}}},
	}
	if err := AddIntegration(i); err == nil {
		t.Fatal("expected error for missing params")
	}
}

func TestAddIntegrationValid(t *testing.T) {
	i := &Integration{
		Name:         "testvalid",
		Destination:  "http://example.com",
		InRateLimit:  1,
		OutRateLimit: 1,
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]interface{}{"secrets": []string{"env:TOK"}, "header": "X-Auth"}}},
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Cleanup(func() {
		i.inLimiter.Stop()
		i.outLimiter.Stop()
	})
}

func TestAddIntegrationOptionalParam(t *testing.T) {
	i := &Integration{
		Name:         "testoptional",
		Destination:  "http://example.com",
		InRateLimit:  1,
		OutRateLimit: 1,
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]interface{}{"secrets": []string{"env:TOK"}, "header": "X-Auth", "prefix": "Bearer "}}},
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Cleanup(func() {
		i.inLimiter.Stop()
		i.outLimiter.Stop()
	})
}

func TestAddIntegrationUnknownParam(t *testing.T) {
	i := &Integration{
		Name:         "testunknown",
		Destination:  "http://example.com",
		InRateLimit:  1,
		OutRateLimit: 1,
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]interface{}{"secrets": []string{"x"}, "header": "X-Auth", "bogus": "y"}}},
	}
	if err := AddIntegration(i); err == nil {
		t.Fatal("expected error for unknown param")
	}
}

func TestAddIntegrationInvalidDestination(t *testing.T) {
	i := &Integration{
		Name:         "badurl",
		Destination:  "://bad url",
		InRateLimit:  1,
		OutRateLimit: 1,
	}
	if err := AddIntegration(i); err == nil {
		t.Fatal("expected error for invalid destination")
	}
}

func TestAddIntegrationInvalidName(t *testing.T) {
	i := &Integration{
		Name:        "bad|name",
		Destination: "http://example.com",
	}
	if err := AddIntegration(i); err == nil || !strings.Contains(err.Error(), "invalid integration name") {
		t.Fatalf("expected invalid name error, got %v", err)
	}
}

func TestAddIntegrationAllowsDotsAndUnderscores(t *testing.T) {
	i := &Integration{
		Name:         "with.dot_and-name",
		Destination:  "http://example.com",
		InRateLimit:  1,
		OutRateLimit: 1,
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]interface{}{"secrets": []string{"env:TOK"}, "header": "X-Auth"}}},
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Cleanup(func() {
		i.inLimiter.Stop()
		i.outLimiter.Stop()
	})
}

func TestAddIntegrationDuplicateName(t *testing.T) {
	i := &Integration{
		Name:         "testduplicate",
		Destination:  "http://example.com",
		InRateLimit:  1,
		OutRateLimit: 1,
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Cleanup(func() {
		i.inLimiter.Stop()
		i.outLimiter.Stop()
	})
	if err := AddIntegration(i); err == nil {
		t.Fatal("expected error for duplicate name")
	}
}

func TestGetIntegrationCaseInsensitive(t *testing.T) {
	i := &Integration{
		Name:         "MiXeD",
		Destination:  "http://example.com",
		InRateLimit:  1,
		OutRateLimit: 1,
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Cleanup(func() {
		i.inLimiter.Stop()
		i.outLimiter.Stop()
	})

	if _, ok := GetIntegration("mixed"); !ok {
		t.Fatal("lookup by lowercase failed")
	}
	if _, ok := GetIntegration("MIXED"); !ok {
		t.Fatal("lookup by uppercase failed")
	}
}

func TestUpdateIntegration(t *testing.T) {
	i := &Integration{
		Name:         "update",
		Destination:  "http://a.com",
		InRateLimit:  1,
		OutRateLimit: 1,
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("add: %v", err)
	}
	updated := &Integration{
		Name:         "update",
		Destination:  "http://b.com",
		InRateLimit:  2,
		OutRateLimit: 2,
	}
	if err := UpdateIntegration(updated); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, ok := GetIntegration("update")
	if !ok || got.destinationURL.String() != "http://b.com" {
		t.Fatalf("integration not updated")
	}
	t.Cleanup(func() {
		got.inLimiter.Stop()
		got.outLimiter.Stop()
	})
}

func TestUpdateIntegrationCreatesNew(t *testing.T) {
	updated := &Integration{
		Name:         "update-new",
		Destination:  "http://c.com",
		InRateLimit:  1,
		OutRateLimit: 2,
	}
	if err := UpdateIntegration(updated); err != nil {
		t.Fatalf("update new: %v", err)
	}
	got, ok := GetIntegration("update-new")
	if !ok {
		t.Fatalf("integration not created via update")
	}
	t.Cleanup(func() {
		got.inLimiter.Stop()
		got.outLimiter.Stop()
		DeleteIntegration("update-new")
	})
	if got.inLimiter == nil || got.outLimiter == nil {
		t.Fatalf("rate limiters not initialized")
	}
}

func TestResolveRequestDestinationWildcard(t *testing.T) {
	integ := &Integration{Name: "wild", Destination: "https://*.example.com/base"}
	if err := prepareIntegration(integ); err != nil {
		t.Fatalf("prepareIntegration: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://wild.local/request", nil)
	req.Header.Set("X-AT-Destination", "https://foo.example.com")

	dest, err := integ.resolveRequestDestination(req)
	if err != nil {
		t.Fatalf("resolveRequestDestination: %v", err)
	}
	if dest.Host != "foo.example.com" {
		t.Fatalf("unexpected host: %s", dest.Host)
	}
	if dest.Path != "/base" {
		t.Fatalf("unexpected path: %s", dest.Path)
	}
	if dest.Scheme != "https" {
		t.Fatalf("unexpected scheme: %s", dest.Scheme)
	}
}

func TestResolveRequestDestinationWildcardNoScheme(t *testing.T) {
	integ := &Integration{Name: "wild-noscheme", Destination: "https://*.example.com"}
	if err := prepareIntegration(integ); err != nil {
		t.Fatalf("prepareIntegration: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://wild-noscheme", nil)
	req.Header.Set("X-AT-Destination", "//foo.example.com")

	dest, err := integ.resolveRequestDestination(req)
	if err != nil {
		t.Fatalf("resolveRequestDestination: %v", err)
	}
	if dest.Scheme != "https" {
		t.Fatalf("expected scheme fallback to https, got %s", dest.Scheme)
	}
	if dest.Host != "foo.example.com" {
		t.Fatalf("unexpected host: %s", dest.Host)
	}
}

func TestResolveRequestDestinationWildcardErrors(t *testing.T) {
	integ := &Integration{Name: "wild-err", Destination: "https://*.example.com"}
	if err := prepareIntegration(integ); err != nil {
		t.Fatalf("prepareIntegration: %v", err)
	}

	tests := []struct {
		name   string
		header string
	}{
		{name: "missing", header: ""},
		{name: "no_subdomain", header: "https://example.com"},
		{name: "wrong_domain", header: "https://foo.notexample.com"},
		{name: "bad_scheme", header: "http://foo.example.com"},
		{name: "unexpected_port", header: "https://foo.example.com:8080"},
		{name: "user_info", header: "https://user:pass@foo.example.com"},
		{name: "missing_host", header: "https:///path"},
		{name: "wildcard_header", header: "https://*.example.com"},
		{name: "invalid_url", header: "%"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://wild-err", nil)
			if tc.header != "" {
				req.Header.Set("X-AT-Destination", tc.header)
			}
			if _, err := integ.resolveRequestDestination(req); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestResolveRequestDestinationWildcardPort(t *testing.T) {
	integ := &Integration{Name: "wild-port", Destination: "https://*.example.com:8443"}
	if err := prepareIntegration(integ); err != nil {
		t.Fatalf("prepareIntegration: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://wild-port", nil)
	req.Header.Set("X-AT-Destination", "https://foo.example.com")
	dest, err := integ.resolveRequestDestination(req)
	if err != nil {
		t.Fatalf("resolveRequestDestination: %v", err)
	}
	if dest.Host != "foo.example.com:8443" {
		t.Fatalf("unexpected host: %s", dest.Host)
	}

	req = httptest.NewRequest(http.MethodGet, "http://wild-port", nil)
	req.Header.Set("X-AT-Destination", "https://foo.example.com:9443")
	if _, err := integ.resolveRequestDestination(req); err == nil {
		t.Fatal("expected error for mismatched port")
	}

	req = httptest.NewRequest(http.MethodGet, "http://wild-port", nil)
	req.Header.Set("X-AT-Destination", "https://foo.example.com:8443")
	if _, err := integ.resolveRequestDestination(req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolveRequestDestinationStatic(t *testing.T) {
	integ := &Integration{Name: "static", Destination: "https://api.example.com"}
	if err := prepareIntegration(integ); err != nil {
		t.Fatalf("prepareIntegration: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://static", nil)
	dest, err := integ.resolveRequestDestination(req)
	if err != nil {
		t.Fatalf("resolveRequestDestination: %v", err)
	}
	if dest.String() != "https://api.example.com" {
		t.Fatalf("unexpected destination: %s", dest)
	}
}

func TestApplyResolvedDestination(t *testing.T) {
	dest, err := url.Parse("https://backend.example.com:8443/base?token=1")
	if err != nil {
		t.Fatalf("failed to parse destination: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://incoming/request?user=alice", nil)

	applyResolvedDestination(req, dest)

	if got := req.URL.Scheme; got != "https" {
		t.Fatalf("unexpected scheme %q", got)
	}
	if got := req.URL.Host; got != "backend.example.com:8443" {
		t.Fatalf("unexpected url host %q", got)
	}
	if got := req.Host; got != "backend.example.com:8443" {
		t.Fatalf("unexpected request host %q", got)
	}
	if got := req.URL.Path; got != "/base/request" {
		t.Fatalf("unexpected path %q", got)
	}
	if got := req.URL.RawQuery; got != "token=1&user=alice" {
		t.Fatalf("unexpected query %q", got)
	}
}

func TestProxyRewritePreservesSignedTarget(t *testing.T) {
	integ := &Integration{Name: "wilddir", Destination: "https://*.example.com/base?scope=one"}
	if err := prepareIntegration(integ); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "http://wilddir/a%2Fb?b=two", nil)
	req.Header.Set("X-AT-Destination", "https://foo.example.com")
	dest, err := integ.resolveRequestDestination(req)
	if err != nil {
		t.Fatal(err)
	}
	applyResolvedDestination(req, dest)
	req.Header.Set("Authorization", "Bearer signed")
	req.Header.Set("X-Real-IP", "192.0.2.5")
	req.Header.Set("X-Forwarded-Custom", "caller")
	for _, remote := range []string{"[2001:db8::1]:4567", "without-port"} {
		req.RemoteAddr = remote
		out := req.Clone(req.Context())
		integ.proxy.Rewrite(&httputil.ProxyRequest{In: req, Out: out})
		if out.Host != "foo.example.com" || out.URL.String() != "https://foo.example.com/base/a%2Fb?scope=one&b=two" || out.Header.Get("Authorization") != "Bearer signed" {
			t.Fatalf("rewrite changed signed request: %#v", out.URL)
		}
		if out.Header.Get("X-Real-IP") != "" || out.Header.Get("X-Forwarded-Custom") != "" {
			t.Fatal("forwarded untrusted metadata")
		}
		if (remote == "without-port" && out.Header.Get("X-Forwarded-For") != "") || (remote != "without-port" && out.Header.Get("X-Forwarded-For") != "2001:db8::1") {
			t.Error("wrong direct peer")
		}
	}
	resp := &http.Response{StatusCode: http.StatusInternalServerError, Header: http.Header{}, Request: req}
	if err := integ.proxy.ModifyResponse(resp); err != nil {
		t.Fatalf("modify response: %v", err)
	}
	if resp.Header.Get("X-AT-Upstream-Error") != "true" {
		t.Fatalf("expected upstream error header to be set")
	}
}

func TestPrepareIntegrationWildcardValidation(t *testing.T) {
	cases := []struct {
		name        string
		destination string
	}{
		{name: "user_info", destination: "https://user@*.example.com"},
		{name: "scheme_star", destination: "h*tp://*.example.com"},
		{name: "path_star", destination: "https://*.example.com/foo*"},
		{name: "port_star", destination: "https://*.example.com:*"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			integ := &Integration{Name: tc.name, Destination: tc.destination}
			if err := prepareIntegration(integ); err == nil {
				t.Fatalf("expected error for destination %q", tc.destination)
			}
		})
	}
}

func TestPrepareIntegrationWildcardFlags(t *testing.T) {
	integ := &Integration{Name: "flags", Destination: "https://*.Example.COM"}
	if err := prepareIntegration(integ); err != nil {
		t.Fatalf("prepareIntegration: %v", err)
	}
	if !integ.wildcardHost.matches("Team.example.com") || integ.wildcardHost.matches("example.com") {
		t.Fatal("expected a case-insensitive wildcard requiring a subdomain")
	}
	integ.Destination = "https://static.example.com"
	if err := prepareIntegration(integ); err != nil {
		t.Fatal(err)
	}
	if integ.wildcardHost != nil {
		t.Fatal("static destination retained a wildcard")
	}
}

func TestPrepareIntegrationWildcardCatchAll(t *testing.T) {
	integ := &Integration{Name: "catchall", Destination: "https://*/"}
	if err := prepareIntegration(integ); err == nil {
		t.Fatal("unscoped destination was accepted")
	}
}

func TestPrepareIntegrationWildcardPortStar(t *testing.T) {
	integ := &Integration{Name: "portstar", Destination: "https://*.example.com:*"}
	if err := prepareIntegration(integ); err == nil {
		t.Fatal("expected error for wildcard port")
	}
}

func TestPrepareIntegrationWildcardMissingBase(t *testing.T) {
	integ := &Integration{Name: "missingbase", Destination: "https://*./"}
	if err := prepareIntegration(integ); err == nil {
		t.Fatal("expected error for missing base domain")
	}
}

func TestMatchWildcardHost(t *testing.T) {
	tests := []struct {
		name     string
		pattern  string
		host     string
		expected bool
	}{
		{name: "exact", pattern: "api.example.com", host: "api.example.com", expected: true},
		{name: "exact_case", pattern: "API.EXAMPLE.COM", host: "api.example.com", expected: true},
		{name: "wildcard_prefix", pattern: "*.example.com", host: "foo.example.com", expected: true},
		{name: "wildcard_multi", pattern: "*.example.com", host: "foo.bar.example.com", expected: true},
		{name: "wildcard_requires_subdomain", pattern: "*.example.com", host: "example.com", expected: false},
		{name: "wildcard_suffix", pattern: "api.*.example.com", host: "api.foo.example.com", expected: true},
		{name: "wildcard_suffix_miss", pattern: "api.*.example.com", host: "api.example.com", expected: false},
		{name: "prefix_mismatch", pattern: "api.*.example.com", host: "foo.example.com", expected: false},
		{name: "missing_middle_segment", pattern: "api.*.example.com", host: "api.example.org", expected: false},
		{name: "multi_segment_match", pattern: "a*b*c", host: "axbyc", expected: true},
		{name: "catch_all", pattern: "*", host: "example.com", expected: true},
		{name: "missing_middle", pattern: "a*b*c", host: "ac", expected: false},
		{name: "no_pattern", pattern: "", host: "", expected: true},
		{name: "no_pattern_host", pattern: "", host: "example.com", expected: false},
		{name: "missing_subdomain_same_length", pattern: "*.example.com", host: ".example.com", expected: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := compileHostPattern(tc.pattern).matches(tc.host); got != tc.expected {
				t.Fatalf("host pattern %q matched %q = %v, want %v", tc.pattern, tc.host, got, tc.expected)
			}
		})
	}
}

func TestDeleteIntegration(t *testing.T) {
	i := &Integration{
		Name:        "delete",
		Destination: "http://c.com",
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("add: %v", err)
	}
	DeleteIntegration("delete")
	if _, ok := GetIntegration("delete"); ok {
		t.Fatalf("integration not deleted")
	}
}

func TestDeleteIntegrationRemovesAllowlist(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()

	name := "delal"
	i := &Integration{Name: name, Destination: "http://example.com"}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := SetAllowlist(name, []CallerConfig{{ID: "*"}}); err != nil {
		t.Fatalf("set allowlist: %v", err)
	}
	DeleteIntegration(name)
	if got := GetAllowlist(name); len(got) != 0 {
		t.Fatalf("allowlist not removed: %v", got)
	}
}

func TestDeleteIntegrationRemovesDenylist(t *testing.T) {
	denylists.Lock()
	denylists.m = make(map[string]map[string][]CallRule)
	denylists.Unlock()

	name := "deldl"
	i := &Integration{Name: name, Destination: "http://example.com"}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := SetDenylist(name, []DenylistCaller{{
		ID: "*",
		Rules: []CallRule{{
			Path:    "/blocked",
			Methods: map[string]RequestConstraint{"GET": {}},
		}},
	}}); err != nil {
		t.Fatalf("set denylist: %v", err)
	}

	DeleteIntegration(name)

	if got := GetDenylist(name); len(got) != 0 {
		t.Fatalf("denylist not removed: %v", got)
	}
}

func TestIntegrationRateLimitWindow(t *testing.T) {
	i := &Integration{
		Name:            "window",
		Destination:     "http://example.com",
		InRateLimit:     1,
		OutRateLimit:    1,
		RateLimitWindow: "30ms",
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("add: %v", err)
	}
	t.Cleanup(func() {
		DeleteIntegration(i.Name)
	})

	if !i.inLimiter.Allow("a") {
		t.Fatal("first call not allowed")
	}
	if i.inLimiter.Allow("a") {
		t.Fatal("limit should be enforced")
	}
	time.Sleep(40 * time.Millisecond)
	if !i.inLimiter.Allow("a") {
		t.Fatal("limit did not reset after window")
	}
}

func TestIntegrationInvalidWindow(t *testing.T) {
	i := &Integration{
		Name:            "badwindow",
		Destination:     "http://example.com",
		InRateLimit:     1,
		OutRateLimit:    1,
		RateLimitWindow: "0",
	}
	if err := AddIntegration(i); err == nil {
		t.Fatal("expected error for non-positive window")
	}
}

func upstreamCARef(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	path := writeTempFile(t, string(cert))
	t.Cleanup(func() { os.Remove(path) })
	return "file:" + path
}

func TestIntegrationTransportSettings(t *testing.T) {
	ca, _ := generateTLSFiles(t)
	i := &Integration{
		Name:                  "tr",
		Destination:           "https://example.com",
		IdleConnTimeout:       "2s",
		TLSHandshakeTimeout:   "1s",
		ResponseHeaderTimeout: "3s",
		TLSCA:                 "file:" + ca,
		MaxIdleConns:          5,
		MaxIdleConnsPerHost:   3,
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("add: %v", err)
	}
	t.Cleanup(func() {
		DeleteIntegration(i.Name)
	})

	tr, ok := i.proxy.Transport.(upstreamTransport)
	if !ok {
		t.Fatalf("expected upstreamTransport, got %T", i.proxy.Transport)
	}
	if tr.IdleConnTimeout != 2*time.Second || tr.TLSHandshakeTimeout != 1*time.Second || tr.ResponseHeaderTimeout != 3*time.Second {
		t.Fatalf("transport timeouts not applied")
	}
	if tr.MaxIdleConns != 5 || tr.MaxIdleConnsPerHost != 3 {
		t.Fatalf("idle connection limits not applied")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("TLS settings not applied")
	}
}

func TestAddIntegrationInvalidTimeouts(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*Integration)
		msg  string
	}{
		{
			name: "idlebadformat",
			mod:  func(i *Integration) { i.IdleConnTimeout = "bogus" },
			msg:  "invalid idle_conn_timeout",
		},
		{
			name: "idlebadneg",
			mod:  func(i *Integration) { i.IdleConnTimeout = "-1s" },
			msg:  "invalid idle_conn_timeout",
		},
		{
			name: "handbadformat",
			mod:  func(i *Integration) { i.TLSHandshakeTimeout = "bogus" },
			msg:  "invalid tls_handshake_timeout",
		},
		{
			name: "handneg",
			mod:  func(i *Integration) { i.TLSHandshakeTimeout = "-1s" },
			msg:  "invalid tls_handshake_timeout",
		},
		{
			name: "respbadformat",
			mod:  func(i *Integration) { i.ResponseHeaderTimeout = "bogus" },
			msg:  "invalid response_header_timeout",
		},
		{
			name: "respneg",
			mod:  func(i *Integration) { i.ResponseHeaderTimeout = "-1s" },
			msg:  "invalid response_header_timeout",
		},
	}

	for _, tt := range cases {
		i := &Integration{
			Name:        tt.name,
			Destination: "http://example.com",
		}
		tt.mod(i)
		if err := AddIntegration(i); err == nil || !strings.Contains(err.Error(), tt.msg) {
			t.Errorf("%s: expected %s error, got %v", tt.name, tt.msg, err)
		}
	}
}

func TestIntegrationDisableKeepAlives(t *testing.T) {
	i := &Integration{
		Name:              "keep",
		Destination:       "http://example.com",
		InRateLimit:       1,
		OutRateLimit:      1,
		DisableKeepAlives: true,
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("add: %v", err)
	}
	t.Cleanup(func() {
		i.inLimiter.Stop()
		i.outLimiter.Stop()
	})

	tr, ok := i.proxy.Transport.(upstreamTransport)
	if !ok {
		t.Fatalf("expected upstreamTransport, got %T", i.proxy.Transport)
	}
	if !tr.DisableKeepAlives {
		t.Fatalf("DisableKeepAlives not applied")
	}
}

func TestIntegrationPluginTransport(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	t.Setenv("CERT", string(certPEM))
	t.Setenv("KEY", string(keyPEM))

	p := mtls.MTLSAuthOut{}
	cfg, err := p.ParseParams(map[string]interface{}{"cert": "env:CERT", "key": "env:KEY"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	baseTr := p.Transport(cfg)
	if baseTr == nil {
		t.Fatal("missing base transport")
	}
	baseIdleConnTimeout := baseTr.IdleConnTimeout

	i := &Integration{
		Name:              "plug",
		Destination:       "https://example.com",
		TLSCA:             "env:CERT",
		InRateLimit:       1,
		OutRateLimit:      1,
		IdleConnTimeout:   "1s",
		DisableKeepAlives: true,
		OutgoingAuth: []AuthPluginConfig{{
			Type:   "mtls",
			Params: map[string]interface{}{"cert": "env:CERT", "key": "env:KEY"},
		}},
	}
	for _, dest := range []string{"http://example.com", "ws://example.com"} {
		candidate := &Integration{Name: i.Name, Destination: dest, OutgoingAuth: i.OutgoingAuth}
		if err := prepareIntegration(candidate); err == nil || !strings.Contains(err.Error(), "server verification") {
			t.Fatalf("accepted unverified mTLS destination %s: %v", dest, err)
		}
	}
	double := &Integration{Name: i.Name, Destination: "wss://example.com", OutgoingAuth: []AuthPluginConfig{i.OutgoingAuth[0], i.OutgoingAuth[0]}}
	if err := prepareIntegration(double); err == nil || !strings.Contains(err.Error(), "multiple outgoing transports") {
		t.Fatalf("accepted ambiguous client credentials: %v", err)
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("add: %v", err)
	}
	t.Cleanup(func() {
		DeleteIntegration(i.Name)
	})

	tr, ok := i.proxy.Transport.(upstreamTransport)
	if !ok {
		t.Fatalf("expected upstreamTransport, got %T", i.proxy.Transport)
	}
	if tr.Transport == baseTr {
		t.Fatalf("transport not cloned")
	}
	if tr.IdleConnTimeout != time.Second || !tr.DisableKeepAlives {
		t.Fatalf("integration settings not applied")
	}
	if baseTr.IdleConnTimeout != baseIdleConnTimeout {
		t.Fatalf("base transport mutated")
	}
	if tr.TLSClientConfig == nil || len(tr.TLSClientConfig.Certificates) == 0 {
		t.Fatalf("TLS certificates missing")
	}
	if tr.TLSClientConfig.RootCAs == nil || baseTr.TLSClientConfig.RootCAs != nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("private trust roots not isolated on mTLS transport")
	}
	if !reflect.DeepEqual(tr.TLSClientConfig.Certificates, baseTr.TLSClientConfig.Certificates) {
		t.Fatalf("certificates not preserved")
	}
}

func TestAddIntegrationUnknownIncomingAuth(t *testing.T) {
	i := &Integration{
		Name:         "unknowninc",
		Destination:  "http://example.com",
		IncomingAuth: []AuthPluginConfig{{Type: "nope", Params: map[string]interface{}{}}},
	}
	if err := AddIntegration(i); err == nil || !strings.Contains(err.Error(), "unknown incoming auth type") {
		t.Fatalf("expected unknown incoming auth type error, got %v", err)
	}
}

func TestAddIntegrationUnknownOutgoingAuth(t *testing.T) {
	i := &Integration{
		Name:         "unknownout",
		Destination:  "http://example.com",
		OutgoingAuth: []AuthPluginConfig{{Type: "none", Params: map[string]interface{}{}}},
	}
	if err := AddIntegration(i); err == nil || !strings.Contains(err.Error(), "unknown outgoing auth type") {
		t.Fatalf("expected unknown outgoing auth type error, got %v", err)
	}
}

func TestAddIntegrationInvalidSecretRef(t *testing.T) {
	i := &Integration{
		Name:        "badsecret",
		Destination: "http://example.com",
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]interface{}{
			"secrets": []string{"bogus:VAL"},
			"header":  "X-Auth",
		}}},
	}
	if err := AddIntegration(i); err == nil || !strings.Contains(err.Error(), "unknown secret source") {
		t.Fatalf("expected secret validation error, got %v", err)
	}
}

func TestListIntegrationsIncludesAdded(t *testing.T) {
	i1 := &Integration{Name: "listone", Destination: "http://one.com"}
	if err := AddIntegration(i1); err != nil {
		t.Fatalf("add1: %v", err)
	}
	t.Cleanup(func() {
		i1.inLimiter.Stop()
		i1.outLimiter.Stop()
		DeleteIntegration("listone")
	})

	i2 := &Integration{Name: "listtwo", Destination: "http://two.com"}
	if err := AddIntegration(i2); err != nil {
		t.Fatalf("add2: %v", err)
	}
	t.Cleanup(func() {
		i2.inLimiter.Stop()
		i2.outLimiter.Stop()
		DeleteIntegration("listtwo")
	})

	names := map[string]bool{}
	for _, v := range ListIntegrations() {
		names[v.Name] = true
	}
	if !names["listone"] || !names["listtwo"] {
		t.Fatalf("ListIntegrations missing entries: %v", names)
	}
}

func TestGetIntegrationNotFound(t *testing.T) {
	if _, ok := GetIntegration("missing"); ok {
		t.Fatal("expected lookup failure")
	}
}

func TestAddIntegrationDefaultRateLimitWindow(t *testing.T) {
	i := &Integration{
		Name:         "defwin",
		Destination:  "http://example.com",
		InRateLimit:  1,
		OutRateLimit: 1,
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("add: %v", err)
	}
	t.Cleanup(func() {
		i.inLimiter.Stop()
		i.outLimiter.Stop()
		DeleteIntegration("defwin")
	})

	if i.inLimiter.window != time.Minute || i.outLimiter.window != time.Minute {
		t.Fatalf("expected default window 1m, got %v and %v", i.inLimiter.window, i.outLimiter.window)
	}
}

func TestAddIntegrationBadRateLimitWindowParse(t *testing.T) {
	i := &Integration{
		Name:            "badwin",
		Destination:     "http://example.com",
		RateLimitWindow: "notaduration",
	}
	if err := AddIntegration(i); err == nil || !strings.Contains(err.Error(), "invalid rate_limit_window") {
		t.Fatalf("expected rate limit window parse error, got %v", err)
	}
}

func TestAddIntegrationInvalidStrategy(t *testing.T) {
	i := &Integration{
		Name:              "badstrat",
		Destination:       "http://example.com",
		RateLimitStrategy: "bogus",
	}
	if err := AddIntegration(i); err == nil || !strings.Contains(err.Error(), "invalid rate_limit_strategy") {
		t.Fatalf("expected invalid strategy error, got %v", err)
	}
}

func TestAddIntegrationDefaultStrategy(t *testing.T) {
	i := &Integration{
		Name:         "defstrat",
		Destination:  "http://example.com",
		InRateLimit:  1,
		OutRateLimit: 1,
	}
	if err := AddIntegration(i); err != nil {
		t.Fatalf("add: %v", err)
	}
	t.Cleanup(func() {
		i.inLimiter.Stop()
		i.outLimiter.Stop()
		DeleteIntegration("defstrat")
	})
	if i.RateLimitStrategy != "fixed_window" {
		t.Fatalf("expected default strategy fixed_window, got %s", i.RateLimitStrategy)
	}
}

func TestPrepareIntegrationTransportSettings(t *testing.T) {
	ca, _ := generateTLSFiles(t)
	i := &Integration{
		Name:                  "transport",
		Destination:           "https://example.com/base",
		IdleConnTimeout:       "2s",
		TLSHandshakeTimeout:   "3s",
		ResponseHeaderTimeout: "4s",
		TLSCA:                 "file:" + ca,
		DisableKeepAlives:     true,
		MaxIdleConns:          10,
		MaxIdleConnsPerHost:   5,
		RateLimitWindow:       "2s",
		RateLimitStrategy:     "token_bucket",
	}
	if err := prepareIntegration(i); err != nil {
		t.Fatalf("prepareIntegration: %v", err)
	}

	tr, ok := i.proxy.Transport.(upstreamTransport)
	if !ok {
		t.Fatalf("expected upstreamTransport, got %T", i.proxy.Transport)
	}
	if tr.IdleConnTimeout != 2*time.Second || tr.TLSHandshakeTimeout != 3*time.Second || tr.ResponseHeaderTimeout != 4*time.Second {
		t.Fatalf("transport durations not applied: %+v", tr)
	}
	if !tr.DisableKeepAlives || tr.MaxIdleConns != 10 || tr.MaxIdleConnsPerHost != 5 {
		t.Fatalf("transport numeric settings not applied: %+v", tr)
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("TLS settings not applied: %+v", tr.TLSClientConfig)
	}
}

func TestPrepareIntegrationOutgoingTransport(t *testing.T) {
	plugin := &outgoingTransportPlugin{transport: &http.Transport{DisableCompression: true}}
	authplugins.RegisterOutgoing(plugin)

	i := &Integration{
		Name:         "outtransport",
		Destination:  "http://example.com",
		OutgoingAuth: []AuthPluginConfig{{Type: plugin.Name(), Params: map[string]interface{}{}}},
	}
	if err := prepareIntegration(i); err != nil {
		t.Fatalf("prepareIntegration: %v", err)
	}
	tr, ok := i.proxy.Transport.(upstreamTransport)
	if !ok || !tr.DisableCompression {
		t.Fatalf("expected proxy transport override to be cloned: %+v", i.proxy.Transport)
	}
}

func TestPrepareIntegrationTransportTrust(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = roundTripFunc(nil)
	newRoute := func() *Integration { return &Integration{Name: "private", Destination: "https://private.example"} }
	if err := prepareIntegration(newRoute()); err == nil {
		t.Fatal("accepted incompatible default transport")
	}
	http.DefaultTransport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	if err := prepareIntegration(newRoute()); err == nil {
		t.Fatal("accepted a transport that skips verification")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	http.DefaultTransport = &http.Transport{Protocols: protocols}
	ca, _ := generateTLSFiles(t)
	route := newRoute()
	route.TLSCA = "file:" + ca
	if err := prepareIntegration(route); err != nil {
		t.Fatal(err)
	}
	for _, proxy := range []*httputil.ReverseProxy{route.proxy, route.webSocketProxy} {
		cfg := proxy.Transport.(upstreamTransport).TLSClientConfig
		if cfg == nil || cfg.RootCAs == nil || cfg.InsecureSkipVerify {
			t.Fatal("missing upstream trust roots")
		}
	}
	if http.DefaultTransport.(*http.Transport).TLSClientConfig != nil {
		t.Fatal("default transport modified")
	}
	for _, ref := range []string{"file:/nonexistent/sensitive-ca-path", "dangerousLiteral:sensitive-invalid-bundle"} {
		route := newRoute()
		route.TLSCA = ref
		if err := prepareIntegration(route); err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Fatal("missing or invalid CA was accepted or disclosed")
		}
	}
}

func TestPrepareIntegrationAuthValidationErrors(t *testing.T) {
	authplugins.RegisterIncoming(failingIncomingPlugin{})
	authplugins.RegisterOutgoing(failingOutgoingPlugin{})

	badIncoming := &Integration{
		Name:         "authfail-in",
		Destination:  "http://example.com",
		IncomingAuth: []AuthPluginConfig{{Type: "failing-incoming", Params: map[string]interface{}{}}},
	}
	if err := prepareIntegration(badIncoming); err == nil || !strings.Contains(err.Error(), "required param") {
		t.Fatalf("expected missing param error, got %v", err)
	}

	badOutgoing := &Integration{
		Name:         "authfail-out",
		Destination:  "http://example.com",
		OutgoingAuth: []AuthPluginConfig{{Type: "failing-outgoing", Params: map[string]interface{}{}}},
	}
	if err := prepareIntegration(badOutgoing); err == nil || !strings.Contains(err.Error(), "parse failure") {
		t.Fatalf("expected outgoing parse failure, got %v", err)
	}
}

func TestPrepareIntegrationOutgoingValidateRequired(t *testing.T) {
	authplugins.RegisterOutgoing(missingFieldOutgoingPlugin{})
	integ := &Integration{
		Name:         "missing-field-out",
		Destination:  "http://example.com",
		OutgoingAuth: []AuthPluginConfig{{Type: "missing-field-out", Params: map[string]interface{}{}}},
	}
	if err := prepareIntegration(integ); err == nil || !strings.Contains(err.Error(), "required param") {
		t.Fatalf("expected required param error, got %v", err)
	}
}

func TestPrepareIntegrationOutgoingSecretValidation(t *testing.T) {
	authplugins.RegisterOutgoing(secretFailOutgoingPlugin{})
	integ := &Integration{
		Name:         "secret-out",
		Destination:  "http://example.com",
		OutgoingAuth: []AuthPluginConfig{{Type: "secret-fail-out", Params: map[string]interface{}{}}},
	}
	if err := prepareIntegration(integ); err == nil || !strings.Contains(err.Error(), "unknown secret source") {
		t.Fatalf("expected secret validation error, got %v", err)
	}
}

func TestPrepareIntegrationOutgoingProvidedSecretValidation(t *testing.T) {
	authplugins.RegisterOutgoing(providedSecretOutgoingPlugin{})
	integ := &Integration{
		Name:         "provided-secret-out",
		Destination:  "http://example.com",
		OutgoingAuth: []AuthPluginConfig{{Type: "provided-secret-out", Params: map[string]interface{}{}}},
	}
	if err := prepareIntegration(integ); err == nil || !strings.Contains(err.Error(), "unknown secret source") {
		t.Fatalf("expected provided secret validation error, got %v", err)
	}
}

func TestPrepareIntegrationWildcardPortHook(t *testing.T) {
	orig := parseURL
	parseURL = func(string) (*url.URL, error) {
		return &url.URL{Scheme: "https", Host: "*.example.com:*"}, nil
	}
	t.Cleanup(func() { parseURL = orig })

	integ := &Integration{Name: "port-hook", Destination: "https://*.example.com:*"}
	if err := prepareIntegration(integ); err == nil || !strings.Contains(err.Error(), "port") {
		t.Fatalf("expected port error, got %v", err)
	}
}

func TestUpdateIntegrationRespectsWindow(t *testing.T) {
	integ := &Integration{
		Name:              "update-window",
		Destination:       "http://example.com",
		InRateLimit:       1,
		OutRateLimit:      1,
		RateLimitWindow:   "2s",
		RateLimitStrategy: "token_bucket",
	}
	if err := UpdateIntegration(integ); err != nil {
		t.Fatalf("update integration: %v", err)
	}
	got, ok := GetIntegration("update-window")
	if !ok {
		t.Fatalf("integration missing after update")
	}
	t.Cleanup(func() {
		got.inLimiter.Stop()
		got.outLimiter.Stop()
		DeleteIntegration("update-window")
	})
	if got.inLimiter.window != 2*time.Second || got.outLimiter.window != 2*time.Second {
		t.Fatalf("expected 2s window, got %v and %v", got.inLimiter.window, got.outLimiter.window)
	}
}

func TestUpdateIntegrationError(t *testing.T) {
	bad := &Integration{Name: "bad|name", Destination: "http://example.com"}
	if err := UpdateIntegration(bad); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestOAuthIntegrationValidatesNestedReferences(t *testing.T) {
	for _, tc := range []struct {
		incoming bool
		params   map[string]any
	}{
		{true, map[string]any{"introspection_url": "https://oauth.test/check", "client_id": "proxy", "client_secret": "bogus:secret"}},
		{false, map[string]any{"client_id": "service", "tls_cert": "bogus:private", "tls_key": "env:KEY"}},
		{false, map[string]any{"grant_type": "refresh_token", "refresh_token": "bogus:refresh"}},
		{false, map[string]any{"grant_type": "token_exchange", "subject_token": "bogus:subject"}},
		{false, map[string]any{"grant_type": "jwt_bearer", "assertion": map[string]any{"secrets": []string{"bogus:key"}, "issuer": "issuer", "subject": "sub"}}},
		{false, map[string]any{"client_id": "proxy", "client_auth": "private_key_jwt", "client_assertion": map[string]any{"algorithm": "RS256", "secrets": []string{"bogus:pem"}}}},
	} {
		i := &Integration{Name: "invalid-ref", Destination: "https://api.test"}
		auth := []AuthPluginConfig{{Type: "oauth2", Params: tc.params}}
		if tc.incoming {
			i.IncomingAuth = auth
		} else {
			tc.params["token_url"] = "https://oauth.test/token"
			i.OutgoingAuth = auth
		}
		if err := prepareIntegration(i); err == nil || !strings.Contains(err.Error(), "unknown secret source") {
			t.Fatalf("expected secret validation for %v, got %v", tc.params, err)
		}
	}
}

func TestOAuthGrantExamples(t *testing.T) {
	cfg, err := loadConfig("../examples/oauth-grants.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Integrations) != 4 {
		t.Fatalf("unexpected examples: %d", len(cfg.Integrations))
	}
	for n := range cfg.Integrations {
		i := &cfg.Integrations[n]
		if len(i.IncomingAuth) != 1 || len(i.OutgoingAuth) != 1 {
			t.Fatalf("%s missing authentication", i.Name)
		}
		if err := prepareIntegration(i); err != nil {
			t.Errorf("%s: %v", i.Name, err)
		}
	}
}

func TestDestinationAuthorityValidation(t *testing.T) {
	for _, raw := range []string{
		"https://api.example.org:0", "https://api.example.org:65536", "https://api.example.org:",
		"https://[example.org]", "https://a..example.org", "https://-a.example.org",
		"https://" + strings.Repeat("a", 254), "https://*.com", "https://*.co.uk", "https://*example.com", "https://foo.*",
		"https://*.example.org/b/../a", "https://api.example.org/b%5Cpart", "https://example.org/?invalid=%zz",
	} {
		i := Integration{Name: "invalid", Destination: raw}
		if err := prepareIntegration(&i); err == nil {
			t.Errorf("accepted destination %q", raw)
		}
		if err := validateConfig(&Config{Integrations: []Integration{i}}); err == nil {
			t.Errorf("accepted config %q", raw)
		}
	}
	for _, raw := range []string{"https://[2001:db8::1]:443", "http://localhost:8000", "https://team-*.example.org", "wss://*.sub.example.co.uk/v2?fixed=1"} {
		i := Integration{Name: "valid", Destination: raw}
		if err := prepareIntegration(&i); err != nil {
			t.Errorf("rejected valid destination %s: %v", raw, err)
		}
	}
}

func TestDestinationRequiresOneOrigin(t *testing.T) {
	i := Integration{Name: "wild", Destination: "https://*.example.org"}
	if err := prepareIntegration(&i); err != nil {
		t.Fatal(err)
	}
	for _, v := range [][]string{
		{"https://a.example.org", "https://b.example.org"},
		{"https://a.example.org,https://b.example.org"},
		{"https://a.example.org/path"}, {"https://a.example.org/?"}, {"https://a.example.org/#"},
		{"https://a.example.org/?token=sensitive"}, {"https://a.example.org:"},
		{"https://a..example.org"}, {"https://a.example.org#sensitive"},
		{"https://%zzsensitive.example.org"}, {"https://sensitive@a.example.org"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		for _, value := range v {
			r.Header.Add("X-AT-Destination", value)
		}
		if _, err := i.resolveRequestDestination(r); err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Errorf("unexpected result %v", err)
		}
	}
}

func TestDestinationQueryCannotBeOverridden(t *testing.T) {
	i := Integration{Name: "query", Destination: "https://api.example.org/base?channel=team"}
	if err := prepareIntegration(&i); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		raw string
		ok  bool
	}{
		{"", true}, {"tag=one&tag=two", true}, {"q=a%3Bb", true},
		{"channel=team", false}, {"c%68annel=other", false}, {"bad=%zy", false},
		{"raw=unescaped;semi", false}, {strings.Repeat("x&", 9999) + "y", false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.URL.RawQuery = tc.raw
		check := requestCheck{r: r}
		if i.acceptsQuery(&check) != tc.ok {
			t.Errorf("unexpected result for %.60q", tc.raw)
		}
	}
}

func TestOutgoingFieldValidation(t *testing.T) {
	header := func(name string) AuthPluginConfig {
		return AuthPluginConfig{Type: "token", Params: map[string]any{"header": name, "secrets": []string{"env:EXAMPLE"}}}
	}
	bearer := AuthPluginConfig{Type: "jwt", Params: map[string]any{"secrets": []string{"env:JWT_SIGNING"}}}
	sign := AuthPluginConfig{Type: "hmac_signature", Params: map[string]any{"secrets": []string{"env:BODY_KEY"}}}
	body := AuthPluginConfig{Type: "find_replace", Params: map[string]any{"find_secret": "env:SEARCH", "replace_secret": "env:VALUE", "body": true}}
	edit := AuthPluginConfig{Type: "find_replace", Params: map[string]any{"find_secret": "env:SEARCH", "replace_secret": "env:VALUE", "headers": []string{"X-ID"}}}
	for _, tc := range []struct {
		name    string
		plugins []AuthPluginConfig
		valid   bool
	}{
		{"reserved", []AuthPluginConfig{header("Sec-WebSocket-Key")}, false},
		{"forwarding", []AuthPluginConfig{header("X-Forwarded-For")}, false},
		{"default header collision", []AuthPluginConfig{bearer, header("authorization")}, false},
		{"signature collision", []AuthPluginConfig{header("x-SIGNATURE"), sign}, false},
		{"target collision", []AuthPluginConfig{header("x-id"), edit}, false},
		{"late body mutation", []AuthPluginConfig{sign, bearer, body}, false},
		{"distinct destinations", []AuthPluginConfig{body, sign, bearer, edit, header("X-Extra")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := &Integration{Name: "validate-writes", Destination: "https://service.example", OutgoingAuth: tc.plugins}
			if err := prepareIntegration(i); (err == nil) != tc.valid {
				t.Errorf("validation returned %v, want valid=%v", err, tc.valid)
			}
		})
	}
}

func TestUpdateIntegrationSharesInFlightRateLimits(t *testing.T) {
	const name = "shared-window"
	const limit = 19
	fresh := func() *Integration {
		return &Integration{Name: name, Destination: "https://example.org", InRateLimit: limit, OutRateLimit: limit}
	}
	initial := fresh()
	if err := AddIntegration(initial); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(name) })
	const requests = 96
	start := make(chan struct{})
	results := make(chan [2]bool, requests)
	for idx := range requests {
		go func() {
			<-start
			captured := initial
			if idx%2 == 0 {
				captured, _ = GetIntegration(name)
			}
			results <- [2]bool{captured.inLimiter.Allow("caller"), captured.outLimiter.Allow(name)}
		}()
	}
	close(start)
	for range 12 {
		if err := UpdateIntegration(fresh()); err != nil {
			t.Fatal(err)
		}
	}
	var accepted [2]int
	for range requests {
		for index, allowed := range <-results {
			if allowed {
				accepted[index]++
			}
		}
	}
	current, _ := GetIntegration(name)
	if accepted != [2]int{limit, limit} || current.inLimiter.Allow("caller") || current.outLimiter.Allow(name) {
		t.Fatalf("shared windows admitted %v requests, expected %d each", accepted, limit)
	}
	// A stopped limiter must never be revived by an update.
	current.inLimiter.Stop()
	replacement := fresh()
	if err := UpdateIntegration(replacement); err != nil {
		t.Fatal(err)
	}
	if !replacement.inLimiter.Allow("caller") || replacement.outLimiter.Allow(name) {
		t.Fatal("reused a stopped limiter or lost the live limiter")
	}
}

func TestUpstreamCARequiresMatchingHostname(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request reached a server with the wrong hostname")
	}))
	defer srv.Close()
	i := &Integration{Name: "mismatch", Destination: "https://other.invalid", TLSCA: upstreamCARef(t, srv)}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	tr := i.proxy.Transport.(upstreamTransport)
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	rec := httptest.NewRecorder()
	proxyHandler(rec, httptest.NewRequest("GET", "http://mismatch/", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected a failed TLS handshake, got %d", rec.Code)
	}
}

func TestRewriteKeepsInvalidPluginQuerySanitized(t *testing.T) {
	in := httptest.NewRequest(http.MethodGet, "/?ok=1", nil)
	out := in.Clone(in.Context())
	in.URL.RawQuery += "&bad=%"
	rewriteProxyRequest(&httputil.ProxyRequest{In: in, Out: out})
	if out.URL.RawQuery != "ok=1" {
		t.Fatal("restored an invalid query")
	}
}

func queryTarget(t testing.TB, target string) *Integration {
	t.Helper()
	i := &Integration{Name: "q", Destination: "https://api.example.org?" + target}
	if err := prepareIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i.stop)
	return i
}

func checkQueryValidation(t *testing.T, i *Integration, query string) {
	t.Helper()
	target := i.destinationURL.RawQuery
	combined := query
	if target != "" && query != "" {
		combined = target + "&" + query
	}
	_, err := url.ParseQuery(combined)
	incoming, _ := url.ParseQuery(query)
	want := err == nil
	for key := range i.destinationQuery {
		if incoming.Has(key) {
			want = false
		}
	}
	c := requestCheck{r: &http.Request{URL: &url.URL{RawQuery: query}}}
	for _, decoded := range []bool{false, true} {
		if decoded {
			_ = c.parseQuery()
		}
		if got := i.acceptsQuery(&c); got != want {
			t.Errorf("target %.50q, query %.50q, parsed=%t, accepted=%t want %t", target, query, decoded, got, want)
		}
	}
}

func TestCombinedQueryLimits(t *testing.T) {
	t.Setenv("GODEBUG", "")
	checkQueryValidation(t, queryTarget(t, "&&"), strings.Repeat("x&", 9998)+"q")
	t.Setenv("GODEBUG", "urlmaxqueryparams=6")
	i := queryTarget(t, "a&b")
	checkQueryValidation(t, i, "one&two&three&four&five")
	checkQueryValidation(t, i, "one&two")
	checkQueryValidation(t, queryTarget(t, ""), "one&two&three&four&five&six&seven")
	t.Setenv("GODEBUG", "urlmaxqueryparams=0")
	checkQueryValidation(t, queryTarget(t, ""), strings.Repeat("x&", 10001))
	checkQueryValidation(t, queryTarget(t, "mode=read"), strings.Repeat("x&", 10001))
}

func FuzzQueryValidation(f *testing.F) {
	for _, query := range []string{
		"", "&&x=1", ";", "a=b;c", "a%20b=2", "a+b", "key", "%6bey=0", "=x", "&&",
		"%=x", "x=%", "x=%F", "x=%FZ", "x=%zz", "x=%0a%FF", "a%3bb=foo&repeated=1&repeated=2",
	} {
		f.Add(query)
	}
	plain, fixed := queryTarget(f, ""), queryTarget(f, "a+b=1&key=2&=set")
	f.Fuzz(func(t *testing.T, query string) {
		checkQueryValidation(t, plain, query)
		checkQueryValidation(t, fixed, query)
	})
}

func BenchmarkQueryValidation(b *testing.B) {
	for _, tc := range []struct{ name, fixed, query string }{
		{"plain", "", "foo=two&tag=1&tag=2"},
		{"escaped", "", "q=unit%20test&ts=2026-01-02T00%3A00%3A00&tag=one&tag=two"},
		{"fixed", "tenant=one", "q=unit%20test&ts=2026-01-02T00%3A00%3A00&tag=one&tag=two"},
		{"many_fixed", "tenant=one", strings.Repeat("tag=a%2Fb&", 256) + "last"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			i := queryTarget(b, tc.fixed)
			r := &http.Request{URL: &url.URL{RawQuery: tc.query}}
			b.ReportAllocs()
			for b.Loop() {
				if !i.acceptsQuery(&requestCheck{r: r}) {
					b.Fatal("unexpected rejection")
				}
			}
		})
	}
}

func TestIntegrationNameIsValidatedBeforeLowercasing(t *testing.T) {
	const valid = "route-key"
	const lookalike = "route-Key"
	i := Integration{Name: lookalike, Destination: "https://example.test"}
	if validateConfig(&Config{Integrations: []Integration{i}}) == nil || prepareIntegration(&i) == nil {
		t.Fatal("accepted non-ASCII route")
	}
	if _, err := compileAllowlists([]AllowlistEntry{{Integration: lookalike, Callers: []CallerConfig{}}}); err == nil {
		t.Fatal("accepted non-ASCII allowlist key")
	}
	if _, err := compileDenylists([]DenylistEntry{{Integration: lookalike, Callers: []DenylistCaller{}}}); err == nil {
		t.Fatal("accepted non-ASCII denylist key")
	}
	i.Name = valid
	if err := AddIntegration(&i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(valid) })
	if configForRequest(lookalike).integration != nil || configForRequest("route-Key").integration != &i {
		t.Fatal("ambiguous route lookup")
	}
	if err := SetAllowlist(lookalike, nil); err == nil {
		t.Fatal("set an allowlist on the wrong route")
	}
	if err := SetDenylist(lookalike, nil); err == nil {
		t.Fatal("set a denylist on the wrong route")
	}
	DeleteIntegration(lookalike)
	if _, ok := GetIntegration(valid); !ok {
		t.Fatal("deleted the wrong route")
	}
	if _, ok := GetIntegration(lookalike); ok {
		t.Fatal("returned the wrong route")
	}
}

func TestWildcardOriginPortEquivalence(t *testing.T) {
	for _, tc := range []struct {
		base, origin, want string
	}{
		{"https://*.example.org", "https://tenant.example.org:443", "tenant.example.org"},
		{"https://*.example.org", "//tenant.example.org:00443/", "tenant.example.org"},
		{"http://*.example.org", "http://tenant.example.org:80", "tenant.example.org"},
		{"ws://*.example.org", "ws://tenant.example.org:80", "tenant.example.org"},
		{"wss://*.example.org", "wss://tenant.example.org:443", "tenant.example.org"},
		{"wss://*.example.org:0443", "wss://tenant.example.org:443", "tenant.example.org:0443"},
		{"https://*.example.org:8443", "https://tenant.example.org:08443", "tenant.example.org:8443"},
		{"https://*.example.org:8443", "https://tenant.example.org:443", ""},
		{"https://*.example.org", "https://tenant.example.org:80", ""},
		{"wss://*.example.org", "wss://tenant.example.org:0", ""},
		{"http://*.example.org", "http://tenant.example.org:443", ""},
		{"wss://*.example.org", "https://tenant.example.org:443", ""},
		{"ws://*.example.org", "ws://tenant.example.org:443", ""},
		{"https://*.example.org", "https://tenant.example.org.other:443", ""},
	} {
		i := &Integration{Name: "wild", Destination: tc.base + "/base?key=1"}
		if err := prepareIntegration(i); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set(destinationHeader, tc.origin)
		u, err := i.resolveRequestDestination(r)
		if tc.want == "" {
			if err == nil || u != nil {
				t.Errorf("%s accepted %s", tc.base, tc.origin)
			}
		} else if err != nil || u.Host != tc.want || u.Scheme != i.destinationURL.Scheme || u.Path != "/base" || u.RawQuery != "key=1" {
			t.Errorf("%s with %s produced %v, %v", tc.base, tc.origin, u, err)
		}
		if i.destinationURL.String() != i.Destination {
			t.Fatal("mutated shared destination")
		}
	}
}

func TestProviderTLSPreparation(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	params := map[string]any{"client_id": "worker", "client_secret": "env:NOT_NEEDED", "tls_ca": "env:PROVIDER_ROOTS", "token_url": server.URL}
	route := func() *Integration {
		return &Integration{Name: "provider-tls", Destination: "https://example.org", OutgoingAuth: []AuthPluginConfig{{Type: "oauth2", Params: params}}}
	}
	t.Setenv("PROVIDER_ROOTS", "private-material")
	if err := prepareIntegration(route()); err == nil || !strings.Contains(err.Error(), "tls_ca") || strings.Contains(err.Error(), "private-material") {
		t.Fatalf("invalid provider roots: %v", err)
	}
	t.Setenv("PROVIDER_ROOTS", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})))
	i := route()
	if err := prepareIntegration(i); err != nil {
		t.Fatal(err)
	}
	defer i.stop()
	tr := i.proxy.Transport.(upstreamTransport)
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.RootCAs != nil {
		t.Fatal("provider CA leaked to the API transport")
	}
}
