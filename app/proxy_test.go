package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	jose "github.com/golang-jwt/jwt/v5"
	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	_ "github.com/winhowes/AuthTranslator/app/auth/plugins/token"
	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	"github.com/winhowes/AuthTranslator/app/internal/tlsconfig"
	"github.com/winhowes/AuthTranslator/app/metrics"
	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
	builders "github.com/winhowes/AuthTranslator/cmd/integrations/plugins"
)

type captureParams struct {
	ExpectHost string `json:"expect_host"`
}

type capturePlugin struct{}

func (capturePlugin) Name() string { return "test_capture" }

func (capturePlugin) ParseParams(params map[string]interface{}) (interface{}, error) {
	raw, ok := params["expect_host"].(string)
	if !ok || raw == "" {
		return nil, fmt.Errorf("expect_host must be provided")
	}
	return &captureParams{ExpectHost: raw}, nil
}

func (capturePlugin) AddAuth(_ context.Context, r *http.Request, params interface{}) error {
	cfg, ok := params.(*captureParams)
	if !ok {
		return fmt.Errorf("unexpected params type %T", params)
	}
	if r.URL.Host != cfg.ExpectHost {
		return fmt.Errorf("unexpected URL host %s", r.URL.Host)
	}
	if r.Host != cfg.ExpectHost {
		return fmt.Errorf("unexpected request host %s", r.Host)
	}
	if got := r.Header.Get("X-AT-Destination"); got != "" {
		return fmt.Errorf("X-AT-Destination should be stripped before AddAuth, got %q", got)
	}
	captureLastURL = r.URL.String()
	captureAddAuthCount++
	return nil
}

func (capturePlugin) RequiredParams() []string { return []string{"expect_host"} }

func (capturePlugin) OptionalParams() []string { return nil }

type identifyPlugin struct{}

func (identifyPlugin) Name() string { return "identify_test" }

func (identifyPlugin) ParseParams(map[string]interface{}) (interface{}, error) {
	return struct{}{}, nil
}

func (identifyPlugin) Authenticate(context.Context, *http.Request, interface{}) bool { return true }

func (identifyPlugin) Identify(*http.Request, interface{}) (string, bool) {
	return "known-caller", true
}

func (identifyPlugin) RequiredParams() []string { return nil }

func (identifyPlugin) OptionalParams() []string { return nil }

type failingPlugin struct{}

func (failingPlugin) Name() string { return "failing" }

func (failingPlugin) ParseParams(params map[string]interface{}) (interface{}, error) {
	return &struct{}{}, nil
}

func (failingPlugin) AddAuth(context.Context, *http.Request, interface{}) error {
	return fmt.Errorf("provider-private-detail")
}

func (failingPlugin) RequiredParams() []string { return nil }

func (failingPlugin) OptionalParams() []string { return nil }

var (
	captureAddAuthCount int
	captureLastURL      string
)

func init() {
	authplugins.RegisterOutgoing(capturePlugin{})
	authplugins.RegisterOutgoing(failingPlugin{})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type delayedMetricsPlugin struct{}

const requestHookDelay = 125 * time.Millisecond

func (*delayedMetricsPlugin) OnRequest(_ string, r *http.Request) {
	if r.Host == "hook-latency" {
		time.Sleep(requestHookDelay)
	}
}

func (*delayedMetricsPlugin) WriteProm(http.ResponseWriter) {}

type bodyReadingMetricsPlugin struct {
	matchHost string
	err       error
	body      string
	host      string
	path      string
	rawQuery  string
}

func (p *bodyReadingMetricsPlugin) OnRequest(_ string, r *http.Request) {
	if r.Host != p.matchHost {
		return
	}
	p.host = r.Host
	p.path = r.URL.Path
	p.rawQuery = r.URL.RawQuery
	body, err := authplugins.GetBody(r)
	if err != nil {
		p.err = err
		return
	}
	p.body = string(body)
}

func (*bodyReadingMetricsPlugin) WriteProm(http.ResponseWriter) {}

func promCounterValue(t *testing.T, prefix string) float64 {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/_at_internal/metrics", nil)
	rr := httptest.NewRecorder()
	metrics.Handler(rr, req, "", "")

	body := strings.TrimSpace(rr.Body.String())
	if body == "" {
		return 0
	}
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, prefix+" ") {
			continue
		}
		val, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(line, prefix+" ")), 64)
		if err != nil {
			t.Fatalf("parse metric %q: %v", line, err)
		}
		return val
	}
	return 0
}

func TestProxyHandlerPrefersHeader(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	srvHeaderHit := false
	srvHeader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvHeaderHit = true
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srvHeader.Close()

	srvHostHit := false
	srvHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvHostHit = true
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srvHost.Close()

	headerInt := Integration{Name: "header", Destination: srvHeader.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&headerInt); err != nil {
		t.Fatalf("failed to add header integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(headerInt.Name) })

	hostInt := Integration{Name: "host", Destination: srvHost.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&hostInt); err != nil {
		t.Fatalf("failed to add host integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(hostInt.Name) })

	req := httptest.NewRequest(http.MethodGet, "http://host/example", nil)
	req.Host = "host"
	req.Header.Set("X-AT-Int", "header")
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if !srvHeaderHit || srvHostHit {
		t.Fatal("request should be routed to header integration")
	}
	if rr.Code != http.StatusTeapot {
		t.Fatalf("expected status from header integration, got %d", rr.Code)
	}
	if rr.Header().Get("X-AT-Upstream-Error") != "true" {
		t.Fatal("missing upstream error header")
	}
}

func TestProxyHandlerUsesHost(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	hostInt := Integration{Name: "hostonly", Destination: srv.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&hostInt); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(hostInt.Name) })

	req := httptest.NewRequest(http.MethodGet, "http://hostonly/test", nil)
	req.Host = "hostonly"
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected status from host integration, got %d", rr.Code)
	}
}

func TestProxyHandlerLatencyMetricsForProxiedRequest(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	integ := Integration{Name: "latency-ok", Destination: srv.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	req := httptest.NewRequest(http.MethodGet, "http://latency-ok/test", nil)
	req.Host = "latency-ok"
	rr := httptest.NewRecorder()

	beforeRequests := promCounterValue(t, `authtranslator_requests_total{integration="latency-ok"}`)
	beforeUpstream := promCounterValue(t, `authtranslator_upstream_roundtrip_duration_seconds_count{integration="latency-ok"}`)
	beforeTotal := promCounterValue(t, `authtranslator_end_to_end_duration_seconds_count{integration="latency-ok"}`)
	beforePreProxy := promCounterValue(t, `authtranslator_pre_proxy_duration_seconds_count{integration="latency-ok"}`)
	beforeResponseProcessing := promCounterValue(t, `authtranslator_response_processing_duration_seconds_count{integration="latency-ok"}`)

	proxyHandler(rr, req)

	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected status from host integration, got %d", rr.Code)
	}
	if afterRequests := promCounterValue(t, `authtranslator_requests_total{integration="latency-ok"}`); afterRequests != beforeRequests+1 {
		t.Fatalf("expected request metric to increment by 1, got before=%v after=%v", beforeRequests, afterRequests)
	}
	if afterUpstream := promCounterValue(t, `authtranslator_upstream_roundtrip_duration_seconds_count{integration="latency-ok"}`); afterUpstream != beforeUpstream+1 {
		t.Fatalf("expected upstream duration metric to increment by 1, got before=%v after=%v", beforeUpstream, afterUpstream)
	}
	if afterTotal := promCounterValue(t, `authtranslator_end_to_end_duration_seconds_count{integration="latency-ok"}`); afterTotal != beforeTotal+1 {
		t.Fatalf("expected end-to-end duration metric to increment by 1, got before=%v after=%v", beforeTotal, afterTotal)
	}
	if afterPreProxy := promCounterValue(t, `authtranslator_pre_proxy_duration_seconds_count{integration="latency-ok"}`); afterPreProxy != beforePreProxy+1 {
		t.Fatalf("expected pre-proxy duration metric to increment by 1, got before=%v after=%v", beforePreProxy, afterPreProxy)
	}
	if afterResponseProcessing := promCounterValue(t, `authtranslator_response_processing_duration_seconds_count{integration="latency-ok"}`); afterResponseProcessing != beforeResponseProcessing+1 {
		t.Fatalf("expected response processing duration metric to increment by 1, got before=%v after=%v", beforeResponseProcessing, afterResponseProcessing)
	}
}

func TestProxyHandlerPreProxyIncludesMetricsRequestHooks(t *testing.T) {
	// Use an intentionally slower upstream. Each metric should include
	// exactly its own phase regardless of network or scheduler latency.
	synctest.Test(t, func(t *testing.T) {
		const upstreamDelay = 250 * time.Millisecond
		t.Cleanup(metrics.Register(&delayedMetricsPlugin{}))
		integ := &Integration{Name: "hook-latency", Destination: "https://service.example"}
		if err := AddIntegration(integ); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { DeleteIntegration(integ.Name) })
		integ.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			time.Sleep(upstreamDelay)
			return &http.Response{StatusCode: http.StatusAccepted, Request: r, Header: http.Header{}, Body: http.NoBody}, nil
		})
		sum := func(phase string) float64 {
			return promCounterValue(t, `authtranslator_`+phase+`_duration_seconds_sum{integration="hook-latency"}`)
		}
		preProxy, upstream, total := sum("pre_proxy"), sum("upstream_roundtrip"), sum("end_to_end")
		rr := httptest.NewRecorder()
		proxyHandler(rr, httptest.NewRequest(http.MethodGet, "http://hook-latency/test", nil))
		if rr.Code != http.StatusAccepted {
			t.Fatalf("unexpected proxy status %d", rr.Code)
		}
		if got := sum("pre_proxy") - preProxy; got != requestHookDelay.Seconds() {
			t.Errorf("pre-proxy duration %f", got)
		}
		if got := sum("upstream_roundtrip") - upstream; got != upstreamDelay.Seconds() {
			t.Errorf("upstream duration %f", got)
		}
		if got := sum("end_to_end") - total; got != (upstreamDelay + requestHookDelay).Seconds() {
			t.Errorf("end-to-end duration %f", got)
		}
	})
}

func TestProxyHandlerMetricsBodyReadPreservesUpstreamBody(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	plugin := &bodyReadingMetricsPlugin{matchHost: "body-metrics"}
	t.Cleanup(metrics.Register(plugin))

	var upstreamBody, upstreamPath, upstreamQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upstream body: %v", err)
		}
		upstreamBody = string(body)
		upstreamPath = r.URL.Path
		upstreamQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	integ := Integration{Name: "body-metrics", Destination: srv.URL + "/base?static=1", InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	req := httptest.NewRequest(http.MethodPost, "http://body-metrics/submit?foo=bar", strings.NewReader("payload"))
	req.Host = "body-metrics"
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", rr.Code)
	}
	if plugin.err != nil {
		t.Fatalf("metrics body read failed: %v", plugin.err)
	}
	if plugin.host != "body-metrics" || plugin.path != "/submit" || plugin.rawQuery != "foo=bar" {
		t.Fatalf("metrics saw host/path/query %q %q %q", plugin.host, plugin.path, plugin.rawQuery)
	}
	if plugin.body != "payload" {
		t.Fatalf("metrics saw body %q", plugin.body)
	}
	if upstreamBody != "payload" {
		t.Fatalf("upstream saw body %q", upstreamBody)
	}
	if upstreamPath != "/base/submit" || upstreamQuery != "static=1&foo=bar" {
		t.Fatalf("upstream saw path/query %q %q", upstreamPath, upstreamQuery)
	}
}

func TestProxyHandlerHostCaseInsensitive(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	hostInt := Integration{Name: "casehost", Destination: srv.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&hostInt); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(hostInt.Name) })

	req := httptest.NewRequest(http.MethodGet, "http://CASEHOST/test", nil)
	req.Host = "CASEHOST"
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected status from host integration, got %d", rr.Code)
	}
}

func TestProxyHandlerDisableXAtInt(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	*disableXATInt = true
	defer func() { *disableXATInt = false }()

	srvHeaderHit := false
	srvHeader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvHeaderHit = true
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srvHeader.Close()

	srvHostHit := false
	srvHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvHostHit = true
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srvHost.Close()

	headerInt := Integration{Name: "dis-header", Destination: srvHeader.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&headerInt); err != nil {
		t.Fatalf("failed to add header integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(headerInt.Name) })

	hostInt := Integration{Name: "dis-host", Destination: srvHost.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&hostInt); err != nil {
		t.Fatalf("failed to add host integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(hostInt.Name) })

	req := httptest.NewRequest(http.MethodGet, "http://dis-host/example", nil)
	req.Host = "dis-host"
	req.Header.Set("X-AT-Int", "dis-header")
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if !srvHostHit || srvHeaderHit {
		t.Fatal("request should be routed to host integration")
	}
	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected status from host integration, got %d", rr.Code)
	}
}

func TestProxyHandlerDenylistBlocks(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer backend.Close()

	integ := Integration{Name: "deny", Destination: backend.URL, InRateLimit: 0, OutRateLimit: 0}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	if err := SetDenylist("deny", []DenylistCaller{{
		ID: "*",
		Rules: []CallRule{{
			Path: "/blocked",
			Methods: map[string]RequestConstraint{
				"GET": {Headers: map[string][]string{"X-Block": {"yes"}}},
			},
		}},
	}}); err != nil {
		t.Fatalf("failed to set denylist: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://deny/blocked", nil)
	req.Host = "deny"
	req.Header.Set("X-Block", "yes")
	rr := httptest.NewRecorder()
	proxyHandler(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://deny/other", nil)
	req2.Host = "deny"
	rr2 := httptest.NewRecorder()
	proxyHandler(rr2, req2)
	if rr2.Code != http.StatusCreated {
		t.Fatalf("expected upstream status, got %d", rr2.Code)
	}
}

func TestProxyHandlerXAtIntHostAllowed(t *testing.T) {
	*xAtIntHost = "allowedhost"
	defer func() { *xAtIntHost = "" }()

	srvHeaderHit := false
	srvHeader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvHeaderHit = true
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srvHeader.Close()

	srvHostHit := false
	srvHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvHostHit = true
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srvHost.Close()

	headerInt := Integration{Name: "restr-header", Destination: srvHeader.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&headerInt); err != nil {
		t.Fatalf("failed to add header integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(headerInt.Name) })

	hostInt := Integration{Name: "allowedhost", Destination: srvHost.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&hostInt); err != nil {
		t.Fatalf("failed to add host integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(hostInt.Name) })

	req := httptest.NewRequest(http.MethodGet, "http://allowedhost/test", nil)
	req.Host = "allowedhost"
	req.Header.Set("X-AT-Int", "restr-header")
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if !srvHeaderHit || srvHostHit {
		t.Fatal("request should be routed to header integration")
	}
	if rr.Code != http.StatusTeapot {
		t.Fatalf("expected status from header integration, got %d", rr.Code)
	}
}

func TestProxyHandlerXAtIntHostMismatch(t *testing.T) {
	*xAtIntHost = "allowedhost"
	defer func() { *xAtIntHost = "" }()

	srvHeaderHit := false
	srvHeader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvHeaderHit = true
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srvHeader.Close()

	srvHostHit := false
	srvHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvHostHit = true
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srvHost.Close()

	headerInt := Integration{Name: "restr2-header", Destination: srvHeader.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&headerInt); err != nil {
		t.Fatalf("failed to add header integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(headerInt.Name) })

	hostInt := Integration{Name: "otherhost", Destination: srvHost.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&hostInt); err != nil {
		t.Fatalf("failed to add host integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(hostInt.Name) })

	req := httptest.NewRequest(http.MethodGet, "http://otherhost/test", nil)
	req.Host = "otherhost"
	req.Header.Set("X-AT-Int", "restr2-header")
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if !srvHostHit || srvHeaderHit {
		t.Fatal("request should be routed to host integration")
	}
	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected status from host integration, got %d", rr.Code)
	}
}

func TestProxyHandlerRateLimiterUsesIP(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	integ := Integration{Name: "rl-ip", Destination: backend.URL, InRateLimit: 1, OutRateLimit: 10, RateLimitWindow: "2s"}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	req1 := httptest.NewRequest(http.MethodGet, "http://rl-ip/", nil)
	req1.Host = "rl-ip"
	req1.RemoteAddr = "1.2.3.4:1234"
	rr1 := httptest.NewRecorder()
	proxyHandler(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("first request got %d", rr1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://rl-ip/", nil)
	req2.Host = "rl-ip"
	req2.RemoteAddr = "1.2.3.4:5678"
	rr2 := httptest.NewRecorder()
	beforeInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="rl-ip",code="429",reason="caller_rate_limited"}`)
	proxyHandler(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected rate limit rejection, got %d", rr2.Code)
	}
	if rr2.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header")
	}
	if rr2.Header().Get("X-AT-Upstream-Error") != "false" {
		t.Fatal("missing auth error header")
	}
	checkLocalError(t, rr2, "caller rate limited")
	if afterInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="rl-ip",code="429",reason="caller_rate_limited"}`); afterInternal != beforeInternal+1 {
		t.Fatalf("expected caller rate limit metric to increment by 1, got before=%v after=%v", beforeInternal, afterInternal)
	}
}

func TestProxyHandlerRateLimiterNoPort(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	integ := Integration{Name: "rl-np", Destination: backend.URL, InRateLimit: 1, OutRateLimit: 10, RateLimitWindow: "2s"}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	req1 := httptest.NewRequest(http.MethodGet, "http://rl-np/", nil)
	req1.Host = "rl-np"
	req1.RemoteAddr = "1.2.3.4"
	rr1 := httptest.NewRecorder()
	proxyHandler(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("first request got %d", rr1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://rl-np/", nil)
	req2.Host = "rl-np"
	req2.RemoteAddr = "1.2.3.4"
	rr2 := httptest.NewRecorder()
	proxyHandler(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected rate limit rejection, got %d", rr2.Code)
	}
}

func TestProxyHandlerRetryAfterOutLimit(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	integ := Integration{Name: "rl-out", Destination: backend.URL, InRateLimit: 10, OutRateLimit: 1, RateLimitWindow: "2s"}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	req1 := httptest.NewRequest(http.MethodGet, "http://rl-out/", nil)
	req1.Host = "rl-out"
	rr1 := httptest.NewRecorder()
	proxyHandler(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("first request got %d", rr1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://rl-out/", nil)
	req2.Host = "rl-out"
	rr2 := httptest.NewRecorder()
	beforeInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="rl-out",code="429",reason="integration_rate_limited"}`)
	proxyHandler(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected rate limit rejection, got %d", rr2.Code)
	}
	if rr2.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header")
	}
	if rr2.Header().Get("X-AT-Upstream-Error") != "false" {
		t.Fatal("missing auth error header")
	}
	checkLocalError(t, rr2, "integration rate limited")
	if afterInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="rl-out",code="429",reason="integration_rate_limited"}`); afterInternal != beforeInternal+1 {
		t.Fatalf("expected integration rate limit metric to increment by 1, got before=%v after=%v", beforeInternal, afterInternal)
	}
}

func TestProxyHandlerRetryAfterMinimumInLimit(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	integ := Integration{Name: "rl-min-in", Destination: backend.URL, InRateLimit: 1, OutRateLimit: 10, RateLimitWindow: "100ms"}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	req1 := httptest.NewRequest(http.MethodGet, "http://rl-min-in/", nil)
	req1.Host = "rl-min-in"
	req1.RemoteAddr = "4.5.6.7:1111"
	rr1 := httptest.NewRecorder()
	proxyHandler(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("first request got %d", rr1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://rl-min-in/", nil)
	req2.Host = "rl-min-in"
	req2.RemoteAddr = "4.5.6.7:1111"
	rr2 := httptest.NewRecorder()
	proxyHandler(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected rate limit rejection, got %d", rr2.Code)
	}
	if got := rr2.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("expected minimum Retry-After of 1, got %q", got)
	}
	checkLocalError(t, rr2, "caller rate limited")
}

func TestProxyHandlerRetryAfterMinimumOutLimit(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	integ := Integration{Name: "rl-min-out", Destination: backend.URL, InRateLimit: 10, OutRateLimit: 1, RateLimitWindow: "100ms"}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	req1 := httptest.NewRequest(http.MethodGet, "http://rl-min-out/", nil)
	req1.Host = "rl-min-out"
	rr1 := httptest.NewRecorder()
	proxyHandler(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("first request got %d", rr1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://rl-min-out/", nil)
	req2.Host = "rl-min-out"
	rr2 := httptest.NewRecorder()
	proxyHandler(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected rate limit rejection, got %d", rr2.Code)
	}
	if got := rr2.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("expected minimum Retry-After of 1, got %q", got)
	}
	checkLocalError(t, rr2, "integration rate limited")
}

func TestProxyHandlerNotFound(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://missing/", nil)
	req.Host = "missing"
	rr := httptest.NewRecorder()
	beforeRequests := promCounterValue(t, `authtranslator_requests_total{integration="unknown"}`)
	beforeInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="unknown",code="404",reason="integration_not_found"}`)
	proxyHandler(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rr.Code)
	}
	if rr.Header().Get("X-AT-Upstream-Error") != "false" {
		t.Fatal("missing auth error header")
	}
	checkLocalError(t, rr, "integration not found")
	if ct := rr.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("unexpected content type %s", ct)
	}
	if afterInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="unknown",code="404",reason="integration_not_found"}`); afterInternal != beforeInternal+1 {
		t.Fatalf("expected integration not found metric to increment by 1, got before=%v after=%v", beforeInternal, afterInternal)
	}
	if afterRequests := promCounterValue(t, `authtranslator_requests_total{integration="unknown"}`); afterRequests != beforeRequests+1 {
		t.Fatalf("expected unknown request metric to increment by 1, got before=%v after=%v", beforeRequests, afterRequests)
	}
}

func TestProxyHandlerAuthFailure(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	t.Setenv("TOK", "secret")
	integ := Integration{
		Name:         "authfail",
		Destination:  backend.URL,
		InRateLimit:  1,
		OutRateLimit: 1,
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]interface{}{"secrets": []string{"env:TOK"}, "header": "X-Auth"}}},
	}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	req := httptest.NewRequest(http.MethodGet, "http://authfail/", nil)
	req.Host = "authfail"
	req.Header.Set("X-Auth", "wrong")
	rr := httptest.NewRecorder()
	beforeRequests := promCounterValue(t, `authtranslator_requests_total{integration="authfail"}`)
	beforeAuthFailures := promCounterValue(t, `authtranslator_auth_failures_total{integration="authfail"}`)
	beforeInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="authfail",code="401",reason="incoming_auth_failure"}`)
	beforeUpstream := promCounterValue(t, `authtranslator_upstream_roundtrip_duration_seconds_count{integration="authfail"}`)
	beforeTotal := promCounterValue(t, `authtranslator_end_to_end_duration_seconds_count{integration="authfail"}`)
	beforePreProxy := promCounterValue(t, `authtranslator_pre_proxy_duration_seconds_count{integration="authfail"}`)
	beforeResponseProcessing := promCounterValue(t, `authtranslator_response_processing_duration_seconds_count{integration="authfail"}`)
	proxyHandler(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
	if rr.Header().Get("X-AT-Upstream-Error") != "false" {
		t.Fatal("missing auth error header")
	}
	checkLocalError(t, rr, "authentication failed")
	if ct := rr.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("unexpected content type %s", ct)
	}
	if afterAuthFailures := promCounterValue(t, `authtranslator_auth_failures_total{integration="authfail"}`); afterAuthFailures != beforeAuthFailures+1 {
		t.Fatalf("expected auth failure metric to increment by 1, got before=%v after=%v", beforeAuthFailures, afterAuthFailures)
	}
	if afterInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="authfail",code="401",reason="incoming_auth_failure"}`); afterInternal != beforeInternal+1 {
		t.Fatalf("expected incoming auth failure metric to increment by 1, got before=%v after=%v", beforeInternal, afterInternal)
	}
	if afterRequests := promCounterValue(t, `authtranslator_requests_total{integration="authfail"}`); afterRequests != beforeRequests+1 {
		t.Fatalf("expected request metric to increment by 1 for auth failure, got before=%v after=%v", beforeRequests, afterRequests)
	}
	if afterUpstream := promCounterValue(t, `authtranslator_upstream_roundtrip_duration_seconds_count{integration="authfail"}`); afterUpstream != beforeUpstream {
		t.Fatalf("expected upstream duration metric to remain unchanged, got before=%v after=%v", beforeUpstream, afterUpstream)
	}
	if afterTotal := promCounterValue(t, `authtranslator_end_to_end_duration_seconds_count{integration="authfail"}`); afterTotal != beforeTotal+1 {
		t.Fatalf("expected end-to-end duration metric to increment by 1, got before=%v after=%v", beforeTotal, afterTotal)
	}
	if afterPreProxy := promCounterValue(t, `authtranslator_pre_proxy_duration_seconds_count{integration="authfail"}`); afterPreProxy != beforePreProxy+1 {
		t.Fatalf("expected pre-proxy duration metric to increment by 1, got before=%v after=%v", beforePreProxy, afterPreProxy)
	}
	if afterResponseProcessing := promCounterValue(t, `authtranslator_response_processing_duration_seconds_count{integration="authfail"}`); afterResponseProcessing != beforeResponseProcessing {
		t.Fatalf("expected response processing duration metric to remain unchanged, got before=%v after=%v", beforeResponseProcessing, afterResponseProcessing)
	}
}

func TestProxyHandlerIdentifierSetsCallerID(t *testing.T) {
	authplugins.RegisterIncoming(identifyPlugin{})

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	integ := Integration{
		Name:         "identify",
		Destination:  backend.URL,
		InRateLimit:  2,
		OutRateLimit: 2,
		IncomingAuth: []AuthPluginConfig{{Type: "identify_test", Params: map[string]interface{}{}}},
	}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	callers := []CallerConfig{{ID: "known-caller", Rules: []CallRule{{Path: "/", Methods: map[string]RequestConstraint{"GET": {}}}}}}
	if err := SetAllowlist(integ.Name, callers); err != nil {
		t.Fatalf("failed to set allowlist: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://identify/", nil)
	req.Host = "identify"
	rr := httptest.NewRecorder()
	proxyHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	integ.inLimiter.mu.Lock()
	count := integ.inLimiter.requests[integrationRateLimitKey(integ.Name, "known-caller")]
	integ.inLimiter.mu.Unlock()
	if count != 1 {
		t.Fatalf("expected rate limit key for caller, got %d", count)
	}
}

func TestProxyHandlerBadGateway(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	integ := Integration{Name: "badgw", Destination: backend.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	integrations.Lock()
	integrations.m["badgw"].proxy = nil
	integrations.Unlock()
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	req := httptest.NewRequest(http.MethodGet, "http://badgw/", nil)
	req.Host = "badgw"
	rr := httptest.NewRecorder()
	beforeInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="badgw",code="502",reason="no_proxy_configured"}`)
	proxyHandler(rr, req)
	if rr.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", rr.Code)
	}
	if rr.Header().Get("X-AT-Upstream-Error") != "false" {
		t.Fatal("missing auth error header")
	}
	checkLocalError(t, rr, "no proxy configured")
	if ct := rr.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("unexpected content type %s", ct)
	}
	if afterInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="badgw",code="502",reason="no_proxy_configured"}`); afterInternal != beforeInternal+1 {
		t.Fatalf("expected no proxy metric to increment by 1, got before=%v after=%v", beforeInternal, afterInternal)
	}
}

func TestProxyHandlerRewritesHost(t *testing.T) {
	var upstreamHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHost = r.Host
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	integ := Integration{Name: "hostrewrite", Destination: srv.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	req := httptest.NewRequest(http.MethodGet, "http://hostrewrite/", nil)
	req.Host = "hostrewrite"
	rr := httptest.NewRecorder()
	proxyHandler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	u, _ := url.Parse(srv.URL)
	if upstreamHost != u.Host {
		t.Fatalf("expected host %s, got %s", u.Host, upstreamHost)
	}
}

func TestProxyHandlerWildcardMissingDestination(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	integ := Integration{Name: "wild-missing", Destination: "http://*.example.com", InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() {
		integ.inLimiter.Stop()
		integ.outLimiter.Stop()
		DeleteIntegration("wild-missing")
	})

	req := httptest.NewRequest(http.MethodGet, "http://wild-missing/path", nil)
	req.Host = "wild-missing"
	rr := httptest.NewRecorder()
	beforeInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="wild-missing",code="400",reason="invalid_destination"}`)

	proxyHandler(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rr.Code)
	}
	if rr.Header().Get("X-AT-Error-Reason") != "invalid destination" {
		t.Fatalf("unexpected error reason: %s", rr.Header().Get("X-AT-Error-Reason"))
	}
	if afterInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="wild-missing",code="400",reason="invalid_destination"}`); afterInternal != beforeInternal+1 {
		t.Fatalf("expected invalid destination metric to increment by 1, got before=%v after=%v", beforeInternal, afterInternal)
	}
}

func TestProxyHandlerWildcardHostMismatch(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	integ := Integration{Name: "wild-mismatch", Destination: "http://*.example.com", InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() {
		integ.inLimiter.Stop()
		integ.outLimiter.Stop()
		DeleteIntegration("wild-mismatch")
	})

	req := httptest.NewRequest(http.MethodGet, "http://wild-mismatch/path", nil)
	req.Host = "wild-mismatch"
	req.Header.Set("X-AT-Destination", "http://example.com")
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rr.Code)
	}
	if rr.Header().Get("X-AT-Error-Reason") != "invalid destination" {
		t.Fatalf("unexpected error reason: %s", rr.Header().Get("X-AT-Error-Reason"))
	}
}

func TestProxyHandlerWildcardSuccess(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	integ := Integration{Name: "wild-success", Destination: "http://*.example.com/base?static=1", InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() {
		integ.inLimiter.Stop()
		integ.outLimiter.Stop()
		DeleteIntegration("wild-success")
	})

	called := false
	integ.proxy.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		called = true
		if req.URL.Host != "foo.example.com" {
			t.Fatalf("unexpected upstream host: %s", req.URL.Host)
		}
		if req.Host != "foo.example.com" {
			t.Fatalf("unexpected request host: %s", req.Host)
		}
		if req.URL.Path != "/base/test" {
			t.Fatalf("unexpected upstream path: %s", req.URL.Path)
		}
		if req.URL.RawQuery != "static=1&foo=bar" {
			t.Fatalf("unexpected query: %s", req.URL.RawQuery)
		}
		if req.Header.Get("X-AT-Destination") != "" {
			t.Fatal("X-AT-Destination header should be stripped before proxying")
		}
		resp := &http.Response{
			StatusCode: http.StatusNoContent,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}
		return resp, nil
	})

	req := httptest.NewRequest(http.MethodGet, "http://wild-success/test?foo=bar", nil)
	req.Host = "wild-success"
	req.Header.Set("X-AT-Destination", "http://foo.example.com")
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rr.Code)
	}
	if !called {
		t.Fatal("expected transport to be invoked")
	}
}

func TestProxyHandlerWildcardAddAuthSeesResolvedDestination(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	captureAddAuthCount = 0
	captureLastURL = ""

	integ := Integration{
		Name:         "wild-auth",
		Destination:  "http://*.example.com/base?static=1",
		InRateLimit:  1,
		OutRateLimit: 1,
		OutgoingAuth: []AuthPluginConfig{{
			Type:   "test_capture",
			Params: map[string]interface{}{"expect_host": "foo.example.com"},
		}},
	}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() {
		integ.inLimiter.Stop()
		integ.outLimiter.Stop()
		DeleteIntegration("wild-auth")
	})

	integ.proxy.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp := &http.Response{
			StatusCode: http.StatusNoContent,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}
		return resp, nil
	})

	req := httptest.NewRequest(http.MethodGet, "http://wild-auth/test?foo=bar", nil)
	req.Host = "wild-auth"
	req.Header.Set("X-AT-Destination", "http://foo.example.com:80")
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rr.Code)
	}
	if captureAddAuthCount != 1 {
		t.Fatalf("expected AddAuth to be called once, got %d", captureAddAuthCount)
	}
	if captureLastURL != "http://foo.example.com/base/test?static=1&foo=bar" {
		t.Fatalf("unexpected URL seen by AddAuth: %s", captureLastURL)
	}
}

func TestProxyHandlerStaticAddAuthSeesResolvedDestination(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	captureAddAuthCount = 0
	captureLastURL = ""

	upstream, err := url.Parse("http://backend.example.com/base?static=1")
	if err != nil {
		t.Fatalf("parse upstream: %v", err)
	}

	integ := Integration{
		Name:         "static-auth-url",
		Destination:  upstream.String(),
		InRateLimit:  1,
		OutRateLimit: 1,
		OutgoingAuth: []AuthPluginConfig{{
			Type:   "test_capture",
			Params: map[string]interface{}{"expect_host": upstream.Host},
		}},
	}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() {
		integ.inLimiter.Stop()
		integ.outLimiter.Stop()
		DeleteIntegration("static-auth-url")
	})

	called := false
	integ.proxy.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		called = true
		if req.URL.Host != upstream.Host {
			t.Fatalf("unexpected upstream host: %s", req.URL.Host)
		}
		if req.Host != upstream.Host {
			t.Fatalf("unexpected request host: %s", req.Host)
		}
		if req.URL.Path != "/base/test" {
			t.Fatalf("unexpected upstream path: %s", req.URL.Path)
		}
		if req.URL.RawQuery != "static=1&foo=bar" {
			t.Fatalf("unexpected query: %s", req.URL.RawQuery)
		}
		resp := &http.Response{
			StatusCode: http.StatusNoContent,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}
		return resp, nil
	})

	req := httptest.NewRequest(http.MethodGet, "http://static-auth-url/test?foo=bar", nil)
	req.Host = "static-auth-url"
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rr.Code)
	}
	if !called {
		t.Fatal("expected transport to be invoked")
	}
	if captureAddAuthCount != 1 {
		t.Fatalf("expected AddAuth to be called once, got %d", captureAddAuthCount)
	}
	if captureLastURL != "http://backend.example.com/base/test?static=1&foo=bar" {
		t.Fatalf("unexpected URL seen by AddAuth: %s", captureLastURL)
	}
}

func TestProxyHandlerOutgoingAuthError(t *testing.T) {
	var output strings.Builder
	oldLogger := logger
	logger = slog.New(slog.NewTextHandler(&output, nil))
	t.Cleanup(func() { logger = oldLogger })
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	integ := Integration{
		Name:         "fail-auth",
		Destination:  "http://example.com",
		InRateLimit:  1,
		OutRateLimit: 1,
		OutgoingAuth: []AuthPluginConfig{{Type: "failing", Params: map[string]interface{}{}}},
	}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() {
		integ.inLimiter.Stop()
		integ.outLimiter.Stop()
		DeleteIntegration("fail-auth")
	})

	req := httptest.NewRequest(http.MethodGet, "http://fail-auth/", nil)
	req.Host = "fail-auth"
	rr := httptest.NewRecorder()
	beforeAuthFailures := promCounterValue(t, `authtranslator_auth_failures_total{integration="fail-auth"}`)
	beforeInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="fail-auth",code="502",reason="outgoing_auth_failure"}`)

	proxyHandler(rr, req)

	if strings.Contains(output.String()+rr.Body.String(), "provider-private-detail") || !strings.Contains(output.String(), "plugin=failing") {
		t.Fatal("missing plugin context or exposed private error detail")
	}

	if rr.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", rr.Code)
	}
	if rr.Header().Get("X-AT-Error-Reason") != "outgoing authentication failed" {
		t.Fatalf("unexpected error reason %q", rr.Header().Get("X-AT-Error-Reason"))
	}
	if afterAuthFailures := promCounterValue(t, `authtranslator_auth_failures_total{integration="fail-auth"}`); afterAuthFailures != beforeAuthFailures+1 {
		t.Fatalf("expected auth failure metric to increment by 1, got before=%v after=%v", beforeAuthFailures, afterAuthFailures)
	}
	if afterInternal := promCounterValue(t, `authtranslator_internal_responses_total{integration="fail-auth",code="502",reason="outgoing_auth_failure"}`); afterInternal != beforeInternal+1 {
		t.Fatalf("expected outgoing auth failure metric to increment by 1, got before=%v after=%v", beforeInternal, afterInternal)
	}
}

func TestProxyHandlerWildcardPreservesEncodedPath(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	integ := Integration{
		Name:         "wild-encoded",
		Destination:  "http://*.example.com/base",
		InRateLimit:  1,
		OutRateLimit: 1,
	}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	t.Cleanup(func() {
		integ.inLimiter.Stop()
		integ.outLimiter.Stop()
		DeleteIntegration("wild-encoded")
	})

	called := false
	integ.proxy.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		called = true
		if req.URL.Path != "/base/foo/bar" {
			t.Fatalf("unexpected path: %s", req.URL.Path)
		}
		if req.URL.RawPath != "/base/foo%2Fbar" {
			t.Fatalf("unexpected raw path: %s", req.URL.RawPath)
		}
		resp := &http.Response{
			StatusCode: http.StatusNoContent,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}
		return resp, nil
	})

	req := httptest.NewRequest(http.MethodGet, "http://wild-encoded/foo%2Fbar?foo=bar", nil)
	req.Host = "wild-encoded"
	req.Header.Set("X-AT-Destination", "http://foo.example.com")
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rr.Code)
	}
	if !called {
		t.Fatal("expected transport to be invoked")
	}
}

// BenchmarkProxyHandler measures the proxy path without network or log I/O.
// The matching rule and upstream response stay identical as the caller list grows.
func BenchmarkProxyHandler(b *testing.B) {
	old := logger
	logger = slog.New(slog.DiscardHandler)
	b.Cleanup(func() { logger = old })
	for _, size := range []int{1, 1000, 10000} {
		b.Run(fmt.Sprintf("callers=%d", size), func(b *testing.B) {
			integ := &Integration{Name: "bench", Destination: "https://example.com/v1"}
			if err := AddIntegration(integ); err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { DeleteIntegration(integ.Name) })
			integ.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK, Request: r, Header: http.Header{},
					Body: io.NopCloser(strings.NewReader("ok")), ContentLength: 2,
				}, nil
			})
			callers := make([]CallerConfig, size)
			for i := range callers {
				callers[i] = CallerConfig{ID: strconv.Itoa(i), Rules: []CallRule{
					{Path: "/items/*", Methods: map[string]RequestConstraint{"GET": {}}},
				}}
			}
			callers[0].ID = "*"
			if err := SetAllowlist(integ.Name, callers); err != nil {
				b.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodGet, "http://bench/items/1", nil)
			b.ReportAllocs()
			for b.Loop() {
				rec := httptest.NewRecorder()
				proxyHandler(rec, request.Clone(request.Context()))
				if rec.Code != http.StatusOK {
					b.Fatalf("proxy status %d", rec.Code)
				}
			}
		})
	}
}

func TestProxyHeaderCleanupAndStableIntegrationLimit(t *testing.T) {
	t.Setenv("STABLE_SERVICE", "service-secret")
	i := &Integration{Name: "stable-route", Destination: "https://example.com", OutRateLimit: 1,
		OutgoingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{"header": "Authorization", "secrets": []string{"env:STABLE_SERVICE"}}}},
	}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "service-secret" || r.Header.Get("X-AT-Destination") != "" || r.Header.Get("X-AT-Int") != "" || r.Header.Get("X-Transient") != "" {
			t.Error("unexpected hop-by-hop, routing, or credential header")
		}
		return &http.Response{Request: r, Header: http.Header{}, Body: http.NoBody, StatusCode: http.StatusNoContent}, nil
	})
	for _, tc := range []struct {
		route string
		want  int
	}{{"Stable-Route", 204}, {"stable-route", 429}} {
		r := httptest.NewRequest("GET", "https://proxy.example/", nil)
		r.Header.Add("Connection", "keep-alive, Authorization")
		r.Header.Add("Connection", "x-transient")
		r.Header.Set("X-Transient", "caller")
		r.Header.Set("X-AT-Int", tc.route)
		r.Header.Set("X-AT-Destination", "https://unrelated.example")
		w := httptest.NewRecorder()
		proxyHandler(w, r)
		if w.Code != tc.want {
			t.Fatalf("route %s got %d want %d", tc.route, w.Code, tc.want)
		}
	}
}

func TestDelegatedOAuthExample(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"
	t.Setenv("ORDERS_SIGNING_KEY", key)
	t.Setenv("INTROSPECTION_SECRET", "resource")
	t.Setenv("EXCHANGE_SECRET", "exchange")
	var introspections, exchanges atomic.Int32
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, password, ok := r.BasicAuth()
		if !ok || id != "orders-proxy" || r.Method != "POST" || r.ParseForm() != nil {
			t.Error("malformed provider request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/introspect":
			introspections.Add(1)
			if password != "resource" {
				t.Error("wrong introspection credential")
			}
			who := r.PostForm.Get("token")
			if who == "revoked" {
				fmt.Fprint(w, `{"active":false}`)
				return
			}
			fmt.Fprintf(w, `{"active":true,"sub":%q,"iss":"https://identity.example.com","aud":"orders-proxy","scope":"orders.read"}`, who)
		case "/token":
			exchanges.Add(1)
			if password != "exchange" || r.PostForm.Get("audience") != "orders-api" || r.PostForm.Get("scope") != "orders.read" || r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" {
				t.Error("wrong exchange parameters")
			}
			fmt.Fprintf(w, `{"access_token":"exchanged-%s","expires_in":3600,"issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"}`, r.PostForm.Get("subject_token"))
		default:
			t.Errorf("unexpected provider URL %s", r.URL.Path)
		}
	}))
	defer issuer.Close()

	config, err := loadConfig("../examples/delegated.yaml")
	if err != nil {
		t.Fatal(err)
	}
	i := &config.Integrations[0]
	i.IncomingAuth[0].Params["introspection_url"] = issuer.URL + "/introspect"
	i.OutgoingAuth[0].Params["token_url"] = issuer.URL + "/token"
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	var callers []CallerConfig
	for _, id := range []string{"alice", "bob"} {
		callers = append(callers, CallerConfig{ID: id, Rules: []CallRule{{Path: "/list", Methods: map[string]RequestConstraint{"GET": {}}}}})
	}
	if err := SetAllowlist(i.Name, callers); err != nil {
		t.Fatal(err)
	}
	seen := map[any]bool{}
	i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if _, ok := authplugins.VerifiedToken(r.Context(), metrics.Caller(r.Context())); ok {
			t.Error("inbound credential retained at handoff")
		}
		who := metrics.Caller(r.Context())
		if r.Host != "orders.example.com" || r.Header.Get("Authorization") != "Bearer exchanged-"+who || len(r.Header.Values("Authorization")) != 1 {
			t.Error("upstream did not receive only the delegated credential")
		}
		parsed, err := jose.Parse(r.Header.Get("X-Caller-Assertion"), func(*jose.Token) (any, error) { return []byte(key), nil }, jose.WithValidMethods([]string{"HS256"}), jose.WithIssuer("orders-proxy"), jose.WithAudience("orders-api"), jose.WithSubject(who), jose.WithExpirationRequired())
		if err != nil {
			t.Fatal(err)
		}
		claims := parsed.Claims.(jose.MapClaims)
		if claims["role"] != "reader" || claims["jti"] == nil || seen[claims["jti"]] {
			t.Error("invalid or repeated assertion")
		}
		seen[claims["jti"]] = true
		return &http.Response{Request: r, StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(who))}, nil
	})
	for _, tc := range []struct {
		who  string
		code int
	}{{"revoked", 401}, {"eve", 403}, {"alice", 200}, {"bob", 200}, {"alice", 200}} {
		r := httptest.NewRequest("GET", "http://orders/list", nil)
		r.Header.Set("Authorization", "Bearer "+tc.who)
		r.Header.Set("X-Caller-Assertion", "untrusted")
		rr := httptest.NewRecorder()
		proxyHandler(rr, r)
		if _, ok := authplugins.VerifiedToken(r.Context(), tc.who); ok {
			t.Fatal("retained caller token after response")
		}
		if rr.Code != tc.code || (tc.code == 200 && rr.Body.String() != tc.who) {
			t.Fatalf("caller %s: code %d, body %s", tc.who, rr.Code, rr.Body.String())
		}
	}
	if introspections.Load() != 5 || exchanges.Load() != 3 || len(seen) != 3 {
		t.Fatalf("got %d introspections, %d exchanges and %d unique assertions", introspections.Load(), exchanges.Load(), len(seen))
	}
}

func TestOAuthUnauthorizedRefreshesOnNextRequestWithoutReplay(t *testing.T) {
	t.Setenv("OAUTH_APP_PRIVATE", "oauth-secret")
	var exchanges atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"access_token":"service-%d","expires_in":3600}`, exchanges.Add(1))
	}))
	defer provider.Close()
	i := &Integration{Name: "oauth-service", Destination: "https://api.example", OutgoingAuth: []AuthPluginConfig{
		{Type: "oauth2", Params: map[string]any{"token_url": provider.URL, "client_id": "service", "client_secret": "env:OAUTH_APP_PRIVATE", "header": "X-Api-Key", "prefix": ""}},
	}}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	calls := 0
	i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		status, want := http.StatusOK, "service-2"
		if calls == 1 {
			status, want = http.StatusUnauthorized, "service-1"
		}
		if r.Header.Get("X-Api-Key") != want {
			t.Error("unexpected OAuth token at upstream")
		}
		return &http.Response{Request: r, StatusCode: status, Header: http.Header{}, Body: http.NoBody}, nil
	})
	for n, want := range []int{401, 200, 200} {
		r := httptest.NewRequest("POST", "https://oauth-service/create", strings.NewReader("order"))
		w := httptest.NewRecorder()
		proxyHandler(w, r)
		if w.Code != want || calls != n+1 {
			t.Fatalf("status %d after %d requests", w.Code, calls)
		}
	}
	if exchanges.Load() != 2 {
		t.Fatalf("provider calls %d", exchanges.Load())
	}
}

func TestProxyRoutingBoundaries(t *testing.T) {
	var calls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.RequestURI() != "/base/a%2Fb?fixed=one&tag=2&tag=1" {
			t.Errorf("unexpected request target %s", r.URL.RequestURI())
		}
		if r.Header.Get("X-Forwarded-For") != "192.0.2.7" || len(r.Header.Values("X-Forwarded-For")) != 1 {
			t.Error("wrong forwarded peer")
		}
		for _, key := range []string{"Forwarded", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Client-Cert", "X-Real-IP", "X-Forwarded-Port", "X-AT-Int", "X-AT-Destination"} {
			if r.Header.Get(key) != "" {
				t.Errorf("forwarded %s", key)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	i := &Integration{Name: "route-boundary", Destination: backend.URL + "/base?fixed=one", InRateLimit: 100, OutRateLimit: 100}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	for _, tc := range []struct {
		name string
		edit func(*http.Request)
	}{
		{"two routes", func(r *http.Request) { r.Header.Add("X-AT-Int", i.Name) }},
		{"comma routes", func(r *http.Request) { r.Header.Set("X-AT-Int", "a,b") }},
		{"empty route", func(r *http.Request) { r.Header.Set("X-AT-Int", "") }},
		{"CONNECT", func(r *http.Request) { r.Method = "CONNECT" }},
		{"userinfo", func(r *http.Request) { r.URL.User = url.UserPassword("sample", "sensitive") }},
		{"opaque", func(r *http.Request) { r.URL.Opaque = "//other.example" }},
		{"dot", func(r *http.Request) { r.URL.Path = "/x/../y" }},
		{"encoded dot", func(r *http.Request) { r.URL, _ = url.Parse("/%2E%2e/y") }},
		{"backslash", func(r *http.Request) { r.URL.Path = "/x\\y" }},
		{"control", func(r *http.Request) { r.URL.Path = "/x\x00y" }},
		{"origin nomination", func(r *http.Request) { r.Header.Set("Connection", "keep-alive, ORIGIN") }},
		{"content nomination", func(r *http.Request) { r.Header.Set("Connection", "Content-Encoding") }},
		{"protocol nomination", func(r *http.Request) { r.Header.Set("Connection", "Upgrade, sec-websocket-protocol") }},
		{"query collision", func(r *http.Request) { r.URL.RawQuery = "fix%65d=sensitive" }},
		{"invalid encoding", func(r *http.Request) { r.URL.RawQuery = "x=%zz" }},
		{"valid", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://gateway/a%2Fb?tag=2&tag=1", nil)
			r.RemoteAddr = "192.0.2.7:1423"
			r.Header.Set("X-AT-Int", i.Name)
			for _, key := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Client-Cert", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-Port", "X-Real-IP", "X-AT-Destination"} {
				r.Header.Set(key, "caller")
			}
			want := http.StatusNoContent
			if tc.edit != nil {
				tc.edit(r)
				want = http.StatusBadRequest
			}
			rec := httptest.NewRecorder()
			proxyHandler(rec, r)
			if rec.Code != want || strings.Contains(rec.Body.String(), "sensitive") {
				t.Errorf("got status %d %s", rec.Code, rec.Body.String())
			}
		})
	}
	if calls.Load() != 1 {
		t.Errorf("unexpected upstream calls %d", calls.Load())
	}
}

func TestUpstreamErrorsStayPrivate(t *testing.T) {
	name := "upstream-errors"
	i := &Integration{Name: name, Destination: "https://example.org"}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(name) })
	var output strings.Builder
	old := logger
	logger = slog.New(slog.NewTextHandler(&output, nil))
	t.Cleanup(func() { logger = old })
	for _, code := range []int{200, 401, 502} {
		i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if code == 502 {
				return nil, fmt.Errorf("failed signed URL /sensitive-path?token=sensitive-value")
			}
			header := make(http.Header)
			header.Set("X-AT-Error-Reason", "sensitive-value")
			header.Set("X-AT-Upstream-Error", "false")
			return &http.Response{StatusCode: code, Header: header, Body: http.NoBody, Request: r}, nil
		})
		w := httptest.NewRecorder()
		proxyHandler(w, httptest.NewRequest("GET", "http://"+name+"/", nil))
		if w.Code != code || strings.Contains(w.Body.String()+fmt.Sprint(w.Header())+output.String(), "sensitive-") {
			t.Fatalf("leaked details or got unexpected status %d", w.Code)
		}
		expected := map[int]string{200: "", 401: "true", 502: "false"}
		if w.Header().Get("X-AT-Upstream-Error") != expected[code] {
			t.Error("wrong error origin")
		}
	}
}

func TestCredentialPathAndSelectedReplacement(t *testing.T) {
	var calls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.RequestURI != "/base/a%2Fb/FILL/out%3Fbound?fixed=FILL&other=FILL&key=a%26b" {
			t.Errorf("unexpected request target %s", r.RequestURI)
		}
		if r.Header.Get("X-Api-Key") != "a&b" || r.Header.Get("X-Other") != "FILL" {
			t.Error("incorrect header substitution")
		}
		if body, err := io.ReadAll(r.Body); err != nil || string(body) != "FILL" {
			t.Error("unexpected body substitution")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	pathAuth := func(s string) AuthPluginConfig {
		return AuthPluginConfig{Type: "url_path", Params: map[string]any{"secrets": []string{"dangerousLiteral:" + s}}}
	}
	i := &Integration{
		Name: "selected-replacement", Destination: backend.URL + "/base?fixed=FILL",
		InRateLimit: 100, OutRateLimit: 100,
		IncomingAuth: []AuthPluginConfig{pathAuth("inbound")},
		OutgoingAuth: []AuthPluginConfig{
			{Type: "find_replace", Params: map[string]any{
				"find_secret": "dangerousLiteral:FILL", "replace_secret": "dangerousLiteral:a&b",
				"headers": []string{"X-Api-Key"}, "query": []string{"key"},
			}},
			pathAuth("out?bound"),
		},
	}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	for _, tc := range []struct {
		end  string
		want int
	}{
		{"%2Finbound", http.StatusUnauthorized},
		{"/in%62ound", http.StatusNoContent},
	} {
		r := httptest.NewRequest(http.MethodPost, "http://gateway/a%2Fb/FILL"+tc.end+"?other=FILL&key=FILL", strings.NewReader("FILL"))
		r.Header.Set("X-AT-Int", i.Name)
		r.Header.Set("X-Api-Key", "FILL")
		r.Header.Set("X-Other", "FILL")
		rec := httptest.NewRecorder()
		proxyHandler(rec, r)
		if rec.Code != tc.want {
			t.Fatalf("path %s returned status %d, want %d", tc.end, rec.Code, tc.want)
		}
	}
	if calls.Load() != 1 {
		t.Errorf("unexpected upstream calls %d", calls.Load())
	}
}

func TestSignFinalBodyAndDropUntrustedMetadata(t *testing.T) {
	var calls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "final value" {
			t.Errorf("unexpected forwarded body %q, %v", body, err)
		}
		mac := hmac.New(sha256.New, []byte("body-key"))
		mac.Write(body)
		if r.Header.Get("X-Signature") != hex.EncodeToString(mac.Sum(nil)) || len(r.Header.Values("X-Signature")) != 1 {
			t.Error("signature did not cover final body")
		}
		if r.Header.Get("X-TLS-Client-CN") != "" || len(r.Trailer) != 0 {
			t.Error("forwarded client certificate assertion or request trailers")
		}
		w.Header().Add("Trailer", "X-Response-Result")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "ok")
		w.Header().Set("X-Response-Result", "complete")
	}))
	defer backend.Close()
	i := &Integration{Name: "body-order", Destination: backend.URL, InRateLimit: 20, OutRateLimit: 20, OutgoingAuth: []AuthPluginConfig{
		{Type: "find_replace", Params: map[string]any{"find_secret": "dangerousLiteral:old", "replace_secret": "dangerousLiteral:final", "body": true}},
		{Type: "hmac_signature", Params: map[string]any{"secrets": []string{"dangerousLiteral:body-key"}}},
	}}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	front := httptest.NewServer(http.HandlerFunc(serveRequest))
	defer front.Close()
	r, err := http.NewRequest(http.MethodPost, front.URL, strings.NewReader("old value"))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("X-AT-Int", i.Name)
	r.Header.Set("X-TLS-Client-CN", "untrusted")
	r.Header.Set("X-Signature", "incoming")
	r.ContentLength = -1
	r.Trailer = http.Header{"X-Signature": {"late-value"}, "X-AT-Destination": {"untrusted"}}
	res, err := front.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK || string(data) != "ok" || res.Trailer.Get("X-Response-Result") != "complete" || calls.Load() != 1 {
		t.Errorf("unexpected response: %d, %q, trailers %v, calls %d, err %v", res.StatusCode, data, res.Trailer, calls.Load(), err)
	}
}

func TestProxyRejectsMissingAuthPlugins(t *testing.T) {
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	for _, side := range []string{"incoming", "outgoing"} {
		t.Run(side, func(t *testing.T) {
			integ := &Integration{Name: "missing-" + side, Destination: backend.URL}
			if err := AddIntegration(integ); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { DeleteIntegration(integ.Name) })
			// Simulate a registry mismatch after configuration was validated.
			missing := []AuthPluginConfig{{Type: "unregistered"}}
			if side == "incoming" {
				integ.IncomingAuth = missing
			} else {
				integ.OutgoingAuth = missing
			}
			req := httptest.NewRequest(http.MethodGet, "http://"+integ.Name+"/", nil)
			rr := httptest.NewRecorder()
			proxyHandler(rr, req)
			want := http.StatusUnauthorized
			if side == "outgoing" {
				want = http.StatusBadGateway
			}
			if rr.Code != want || hits.Load() != 0 {
				t.Errorf("status=%d upstream calls=%d", rr.Code, hits.Load())
			}
		})
	}
}

func TestJWTConfiguredIntegerClaims(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"
	t.Setenv("JWT_ACCOUNT_KEY", key)
	file := writeTempFile(t, `integrations:
  - name: accounting
    destination: https://accounts.example
    outgoing_auth:
      - type: jwt
        params:
          secrets: [env:JWT_ACCOUNT_KEY]
          claims:
            account: 9007199254740993
            grants: [{org: 18446744073709551615}]
`)
	defer os.Remove(file)
	cfg, err := loadConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	i := &cfg.Integrations[0]
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		token, err := jose.Parse(raw, func(*jose.Token) (any, error) { return []byte(key), nil }, jose.WithValidMethods([]string{"HS256"}), jose.WithJSONNumber(), jose.WithExpirationRequired())
		if err != nil {
			t.Fatal(err)
		}
		claims := token.Claims.(jose.MapClaims)
		org := claims["grants"].([]any)[0].(map[string]any)["org"]
		if claims["account"] != json.Number("9007199254740993") || org != json.Number("18446744073709551615") {
			t.Errorf("incorrect signed identifiers, account=%v org=%v", claims["account"], org)
		}
		return &http.Response{Request: r, StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
	})
	rr := httptest.NewRecorder()
	proxyHandler(rr, httptest.NewRequest("GET", "http://accounting/", nil))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("unexpected status %d", rr.Code)
	}
}

func TestErrorMarkersOnInterimResponsesAndTrailers(t *testing.T) {
	const origin = "X-AT-Upstream-Error"
	const reason = "X-AT-Error-Reason"
	for _, proto := range []int{1, 2} {
		t.Run(fmt.Sprintf("HTTP%d", proto), func(t *testing.T) {
			start := func(handler http.HandlerFunc) *httptest.Server {
				srv := httptest.NewUnstartedServer(handler)
				srv.EnableHTTP2 = proto == 2
				srv.StartTLS()
				t.Cleanup(srv.Close)
				return srv
			}
			backend := start(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != proto {
					t.Errorf("unexpected upstream version %s", r.Proto)
				}
				h := w.Header()
				h.Set(origin, "false")
				h.Set(reason, "untrusted-hint")
				h.Set("Link", "</style.css>; rel=preload")
				h.Set("Proxy-Authenticate", "private")
				if proto == 1 {
					h.Set("Connection", "keep-alive, X-Private-Hint")
					h.Set("X-Private-Hint", "internal")
					h.Set("Keep-Alive", "timeout=15")
				}
				w.WriteHeader(http.StatusEarlyHints)
				clear(h)
				if proto == 1 {
					h.Set("Connection", "X-Hop-Trailer")
					if r.URL.Path != "/late" {
						h.Add("Trailer", "X-Hop-Trailer")
					}
				}
				if r.URL.Path != "/late" {
					h.Add("Trailer", "Grpc-Status, X-AT-Upstream-Error")
				}
				if r.URL.Path == "/error" {
					w.WriteHeader(http.StatusForbidden)
				} else {
					w.WriteHeader(http.StatusOK)
				}
				io.WriteString(w, "data")
				if r.URL.Path == "/late" {
					w.(http.Flusher).Flush()
					h.Set(http.TrailerPrefix+"Grpc-Status", "0")
					h.Set(http.TrailerPrefix+origin, "false")
				} else {
					h.Set("Grpc-Status", "0")
					h.Set(origin, "false")
				}
				if proto == 1 {
					if r.URL.Path == "/late" {
						h.Set(http.TrailerPrefix+"X-Hop-Trailer", "private")
					} else {
						h.Set("X-Hop-Trailer", "private")
					}
				}
				h.Set(http.TrailerPrefix+reason, "untrusted-trailer")
				h.Set(http.TrailerPrefix+"X-Late", "end")
			})
			i := &Integration{Name: "error-markers", Destination: backend.URL}
			if err := AddIntegration(i); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { DeleteIntegration(i.Name) })
			i.proxy.Transport = upstreamTransport{tlsconfig.ForOrigin(backend.Client().Transport.(*http.Transport))}
			front := start(serveRequest)
			for _, tc := range []struct {
				path   string
				status int
				marker string
			}{{"/ok", 200, ""}, {"/error", 403, "true"}, {"/late", 200, ""}} {
				hints := make(chan http.Header, 1)
				trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
					if code == http.StatusEarlyHints {
						hints <- http.Header(h).Clone()
					}
					return nil
				}}
				r, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), "GET", front.URL+tc.path, nil)
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("X-AT-Int", i.Name)
				resp, err := front.Client().Do(r)
				if err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || string(data) != "data" || resp.StatusCode != tc.status || resp.ProtoMajor != proto {
					t.Fatalf("unexpected response: %s %d %q %v", resp.Proto, resp.StatusCode, data, err)
				}
				select {
				case early := <-hints:
					for _, name := range []string{"Connection", "X-Private-Hint", "Keep-Alive", "Proxy-Authenticate"} {
						if early.Get(name) != "" {
							t.Errorf("forwarded private early hint field %s", name)
						}
					}
					if early.Get("Link") == "" || early.Get(origin) != "" || early.Get(reason) != "" {
						t.Errorf("wrong early hints %v", early)
					}
				default:
					t.Error("missing early hints")
				}
				if resp.Header.Get(origin) != tc.marker || resp.Header.Get(reason) != "" {
					t.Errorf("wrong response metadata %v", resp.Header)
				}
				if len(resp.Trailer) != 2 || resp.Trailer.Get("Grpc-Status") != "0" || resp.Trailer.Get("X-Late") != "end" {
					t.Errorf("wrong trailer metadata %v", resp.Trailer)
				}
			}
		})
	}
}

func TestTokenExchangeMatchesPolicyCaller(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"
	t.Setenv("EXCHANGE_CALLER_KEY", key)
	t.Setenv("EXCHANGE_BASIC", "alice:credential")
	var exchanges, hits atomic.Int32
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		if r.PostFormValue("subject_token") == "" {
			t.Error("missing verified token")
		}
		io.WriteString(w, `{"access_token":"exchanged","token_type":"Bearer","issued_token_type":"urn:ietf:params:oauth:token-type:access_token"}`)
	}))
	defer issuer.Close()
	i := &Integration{
		Name: "mixed-delegation", Destination: "https://api.example",
		IncomingAuth: []AuthPluginConfig{
			{Type: "jwt", Params: map[string]any{"header": "X-Caller", "algorithm": "HS256", "secrets": []string{"env:EXCHANGE_CALLER_KEY"}}},
			{Type: "basic", Params: map[string]any{"secrets": []string{"env:EXCHANGE_BASIC"}}},
		},
		OutgoingAuth: []AuthPluginConfig{
			{Type: "oauth2", Params: map[string]any{"token_url": issuer.URL, "grant_type": "token_exchange", "subject_token_from_caller": true}},
		},
	}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	if err := SetAllowlist(i.Name, []CallerConfig{{ID: "alice", Rules: []CallRule{{Path: "/data", Methods: map[string]RequestConstraint{"GET": {}}}}}}); err != nil {
		t.Fatal(err)
	}
	i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hits.Add(1)
		if metrics.Caller(r.Context()) != "alice" || r.Header.Get("Authorization") != "Bearer exchanged" || r.Header.Get("X-Caller") != "" {
			t.Error("unexpected upstream caller or credentials")
		}
		return &http.Response{Request: r, StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
	})
	for _, tc := range []struct {
		sub    string
		status int
	}{{"bob", 403}, {"", 403}, {"Alice", 403}, {"alice", 204}} {
		claims := jose.MapClaims{"exp": time.Now().Add(time.Minute).Unix()}
		if tc.sub != "" {
			claims["sub"] = tc.sub
		}
		raw, err := jose.NewWithClaims(jose.SigningMethodHS256, claims).SignedString([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "http://mixed-delegation/data", nil)
		r.Header.Set("X-Caller", "Bearer "+raw)
		r.SetBasicAuth("alice", "credential")
		rec := httptest.NewRecorder()
		proxyHandler(rec, r)
		if _, ok := authplugins.VerifiedToken(r.Context(), tc.sub); ok {
			t.Fatal("retained credential after exchange")
		}
		if rec.Code != tc.status {
			t.Errorf("token subject %q, policy caller alice: got %d, want %d", tc.sub, rec.Code, tc.status)
		}
	}
	if exchanges.Load() != 1 || hits.Load() != 1 {
		t.Errorf("got %d exchanges and %d upstream requests, want one each", exchanges.Load(), hits.Load())
	}
}

func TestPackagedPolicy(t *testing.T) {
	preserveReloadPaths(t)
	*configFile = "../conf/config.yaml"
	*allowlistFile = "../conf/allowlist.yaml"
	*denylistFile = "../conf/denylist.yaml"
	t.Setenv("IN_CREDENTIALS", "sample:caller-password")
	t.Setenv("OUT_TOKEN", "upstream-token")
	t.Cleanup(secrets.ClearCache)
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	defer DeleteIntegration("example")
	i, ok := GetIntegration("example")
	if !ok {
		t.Fatal("missing packaged integration")
	}
	sent := 0
	i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent++
		if r.URL.String() != "https://backend.example.com/search?q=example" ||
			metrics.Caller(r.Context()) != "sample" || len(r.Header.Values("Authorization")) != 0 ||
			r.Header.Get("X-Auth") != "upstream-token" || len(r.Header.Values("X-Auth")) != 1 {
			t.Error("unexpected upstream route, caller or credential")
		}
		return &http.Response{Request: r, StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
	})
	for _, tc := range []struct {
		user, query string
		want        int
	}{
		{"wrong", "example", 401},
		{"sample", "blocked", 403},
		{"sample", "other", 403},
		{"sample", "example", 204},
	} {
		r := httptest.NewRequest("GET", "http://example/search?q="+tc.query, nil)
		r.SetBasicAuth(tc.user, "caller-password")
		r.Header.Set("X-Auth", "untrusted")
		w := httptest.NewRecorder()
		serveRequest(w, r)
		if w.Code != tc.want {
			t.Errorf("GET as %s q=%s got %d, want %d", tc.user, tc.query, w.Code, tc.want)
		}
	}
	if sent != 1 {
		t.Fatalf("sent %d requests upstream, want one", sent)
	}
}

func TestRequestLogPrivacy(t *testing.T) {
	i := &Integration{
		Name: "private-paths", Destination: "https://example.org",
		OutgoingAuth: []AuthPluginConfig{{Type: "find_replace", Params: map[string]any{
			"path": true, "find_secret": "dangerousLiteral:private-in", "replace_secret": "dangerousLiteral:private-out",
		}}},
	}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	blocked := CallRule{Path: "/private-blocked", Methods: map[string]RequestConstraint{"GET": {}}}
	if err := SetDenylist(i.Name, []DenylistCaller{{ID: "*", Rules: []CallRule{blocked}}}); err != nil {
		t.Fatal(err)
	}
	i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body io.ReadCloser = http.NoBody
		switch r.URL.Path {
		case "/private-out":
		case "/stream":
			body = io.NopCloser(iotest.ErrReader(fmt.Errorf("upstream private-error")))
		default:
			t.Fatal("unexpected upstream path")
		}
		return &http.Response{Request: r, StatusCode: 200, Body: body, Header: make(http.Header)}, nil
	})
	for _, format := range []string{"text", "json"} {
		t.Run(format, func(t *testing.T) {
			var output, standard strings.Builder
			old, oldWriter := logger, log.Writer()
			t.Cleanup(func() {
				logger = old
				log.SetOutput(oldWriter)
			})
			log.SetOutput(&standard)
			opts := &slog.HandlerOptions{Level: slog.LevelDebug}
			logger = slog.New(slog.NewTextHandler(&output, opts))
			if format == "json" {
				logger = slog.New(slog.NewJSONHandler(&output, opts))
			}
			for _, tc := range []struct {
				path string
				want int
			}{
				{"/private-in?token=private-query", 200},
				{"/private-blocked", 403},
				{"/stream", 200},
			} {
				req := httptest.NewRequest("GET", "http://"+i.Name+tc.path, nil)
				req.Header.Set("Authorization", "Bearer private-header")
				w := httptest.NewRecorder()
				proxyHandler(w, req)
				if w.Code != tc.want {
					t.Errorf("got %d, want %d", w.Code, tc.want)
				}
			}
			unknown := httptest.NewRecorder()
			proxyHandler(unknown, httptest.NewRequest("GET", "http://private-host/", nil))
			if unknown.Code != http.StatusNotFound {
				t.Fatal("unexpected unknown route status")
			}
			log.SetOutput(oldWriter)
			logs := output.String() + standard.String()
			for _, marker := range []string{"private-in", "private-out", "private-query", "private-header", "private-blocked", "private-error", "private-host"} {
				if strings.Contains(logs, marker) {
					t.Errorf("recorded %s in %s log", marker, format)
				}
			}
			for _, event := range []string{i.Name, "incoming request", "caller_id", "method", "upstream response", "status", "request denied by denylist", "upstream proxy error"} {
				if !strings.Contains(output.String(), event) {
					t.Errorf("missing event %q", event)
				}
			}
		})
	}
}

// Exercise the CLI preset, policy generator and actual proxy rewrite together.
func TestPresetCapabilityRoutes(t *testing.T) {
	for _, tc := range []struct {
		name, capability, method, path string
		target, header, credential     string
		args                           []string
		params                         map[string]any
		body                           string
	}{
		{
			name: "jira", capability: "update_status", method: "POST", path: "/rest/api/3/issue/KEY-1/transitions",
			target: "https://api.atlassian.com/ex/jira/tenant-123/rest/api/3/issue/KEY-1/transitions", header: "Authorization", credential: "Bearer fixture",
			args: []string{"-cloud-id", "tenant-123"},
		},
		{
			name: "confluence", capability: "add_comment", method: "POST", path: "/wiki/api/v2/footer-comments",
			target: "https://api.atlassian.com/ex/confluence/tenant-123/wiki/api/v2/footer-comments", header: "Authorization", credential: "Bearer fixture",
			args: []string{"-cloud-id", "tenant-123"},
		},
		{
			name: "gitlab", capability: "create_issue", method: "POST", path: "/api/v4/projects/32/issues",
			target: "https://gitlab.com/api/v4/projects/32/issues", header: "Private-Token", credential: "fixture",
			params: map[string]any{"project": "32"},
		},
		{
			name: "trufflehog", capability: "list_scans", method: "GET", path: "/api/v1/scans",
			target: "https://trufflehog.cloud/api/v1/scans", header: "Authorization", credential: "Bearer fixture",
		},
		{
			name: "okta", capability: "create_user", method: "POST", path: "/api/v1/users",
			target: "https://tenant.example.org/api/v1/users", header: "Authorization", credential: "SSWS fixture",
			args: []string{"-domain", "tenant.example.org"},
		},
		{
			name: "monday", capability: "create_item", method: "POST", path: "/v2",
			target: "https://api.monday.com/v2", header: "Authorization", credential: "fixture",
			params: map[string]any{"query": "mutation create_item { approved }"},
			body:   `{"operationName":"create_item","query":"mutation create_item { approved }","variables":{"id":5}}`,
		},
		{
			name: "linear", capability: "create_task", method: "POST", path: "/graphql",
			target: "https://api.linear.app/graphql", header: "Authorization", credential: "Bearer fixture",
			params: map[string]any{"query": "mutation CreateTask { approved }", "operationName": "CreateTask"},
			body:   `{"operationName":"CreateTask","query":"mutation CreateTask { approved }"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			preset, err := builders.Get(tc.name)(append([]string{"-token", "dangerousLiteral:fixture"}, tc.args...))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(preset)
			if err != nil {
				t.Fatal(err)
			}
			var i Integration
			if err := json.Unmarshal(raw, &i); err != nil {
				t.Fatal(err)
			}
			if err := AddIntegration(&i); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { DeleteIntegration(i.Name) })
			callers := []CallerConfig{{ID: "*", Capabilities: []integrationplugins.CapabilityConfig{{Name: tc.capability, Params: tc.params}}}}
			if err := SetAllowlist(i.Name, callers); err != nil {
				t.Fatal(err)
			}
			var calls int
			i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.String() != tc.target || r.Method != tc.method || r.Header.Get(tc.header) != tc.credential {
					t.Errorf("unexpected upstream request for %s: %s %s", tc.name, r.Method, r.URL)
				}
				return &http.Response{Request: r, StatusCode: 200, Body: http.NoBody, Header: make(http.Header)}, nil
			})
			send := func(path, contentType, body string, want int) {
				t.Helper()
				req := httptest.NewRequest(tc.method, "http://"+i.Name+path, strings.NewReader(body))
				req.Header.Set("Content-Type", contentType)
				w := httptest.NewRecorder()
				proxyHandler(w, req)
				if w.Code != want {
					t.Errorf("got %d for %s %s, want %d", w.Code, path, body, want)
				}
			}
			send(tc.path, "application/json; charset=utf-8", tc.body, 200)
			if tc.name == "jira" {
				r := httptest.NewRequest(http.MethodPut, "http://jira/rest/api/3/issue/KEY-1", nil)
				w := httptest.NewRecorder()
				proxyHandler(w, r)
				if w.Code != http.StatusForbidden {
					t.Errorf("general issue edit returned %d", w.Code)
				}
				send("/rest/api/nested/3/issue/KEY-1/transitions", "application/json", "", 403)
			}
			if tc.body != "" {
				send(tc.path, "application/json", strings.Replace(tc.body, "approved", "different", 1), 403)
				send(tc.path+"?q=extra", "application/json", tc.body, 403)
				send(tc.path, "application/json", `{"extensions":{},`+tc.body[1:], 403)
				send(tc.path, "application/json", `{"OperationName":"other",`+tc.body[1:], 403)
				send(tc.path, "application/graphql+json", tc.body, 403)
				send(tc.path, "application/json", strings.Replace(tc.body, `"operationName":"`, `"operationName":"other_`, 1), 403)
				send(tc.path, "application/json", `{"operationName":"`+tc.capability+`"}`, 403)
				send(tc.path, "application/json", `{"variables":[],`+tc.body[1:], 403)
				var doc map[string]any
				if err := json.Unmarshal([]byte(tc.body), &doc); err != nil {
					t.Fatal(err)
				}
				params := url.Values{"query": {doc["query"].(string)}, "operationName": {doc["operationName"].(string)}}
				send(tc.path, "application/x-www-form-urlencoded", params.Encode(), 403)
			}
			if calls != 1 {
				t.Errorf("upstream got %d requests, want one", calls)
			}
			if _, err := buildAllowlist(i.Name, callers); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestProxyRedisRetrySingleRoundTrip(t *testing.T) {
	for _, strategy := range []string{"fixed_window", "token_bucket", "leaky_bucket"} {
		for _, side := range []string{"in", "out"} {
			t.Run(strategy+"/"+side, func(t *testing.T) {
				i := &Integration{Name: "redis-retry", Destination: "https://example.org"}
				if err := AddIntegration(i); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { DeleteIntegration(i.Name) })
				limiter := testRedisLimiter(t, 1, 5*time.Second, strategy, "127.0.0.1:1", "", time.Second)
				wire := &decisionWire{reply: ":-1501\r\n"}
				limiter.conns <- wire
				if side == "in" {
					i.inLimiter.Stop()
					i.inLimiter = limiter
				} else {
					i.outLimiter.Stop()
					i.outLimiter = limiter
				}
				i.proxy.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
					t.Fatal("request escaped limiter")
					return nil, nil
				})
				w := httptest.NewRecorder()
				proxyHandler(w, httptest.NewRequest("GET", "http://"+i.Name+"/", nil))
				if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "2" || wire.commands != 1 {
					t.Fatalf("status=%d, retry=%q, redis commands=%d", w.Code, w.Header().Get("Retry-After"), wire.commands)
				}
			})
		}
	}
}

func TestCustomQueryLimitsPreserveValidatedBytes(t *testing.T) {
	// With a custom urlmaxqueryparams net/http always re-encodes the
	// reverse proxy query, including valid, order-sensitive inputs.
	t.Setenv("GODEBUG", "urlmaxqueryparams=6")
	const raw = "tag=%2f&q=a%20b&tag=b&bare"
	const prefix = "tenant=one&"
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.RawQuery != prefix+raw {
			t.Errorf("query changed before forwarding: %q", r.URL.RawQuery)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	i := &Integration{Name: "query-limit", Destination: upstream.URL + "?tenant=one"}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	for _, tc := range []struct {
		query string
		want  int
	}{
		{raw, http.StatusNoContent},
		{"a&b&c&d&e&f&g&h", http.StatusBadRequest},
		{"tenant=two", http.StatusBadRequest},
	} {
		r := httptest.NewRequest(http.MethodGet, "http://query-limit/?"+tc.query, nil)
		rec := httptest.NewRecorder()
		proxyHandler(rec, r)
		if rec.Code != tc.want {
			t.Errorf("result %d, want %d for %q", rec.Code, tc.want, tc.query)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("got %d upstream requests", hits.Load())
	}
}

func TestSignedGzipBodyProxy(t *testing.T) {
	good := gzipFixture(t, `{"scope":"read","tenant":"team"}`)
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		raw, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(raw, good) || r.Header.Get("Content-Encoding") != "gzip" {
			t.Errorf("upstream received a modified request: %v", err)
		}
		mac := hmac.New(sha256.New, []byte("fixture-signing-key"))
		mac.Write(good)
		if r.Header.Get("X-Signature") != hex.EncodeToString(mac.Sum(nil)) {
			t.Error("wrong wire signature")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	i := &Integration{Name: "gzip-body", Destination: upstream.URL, OutgoingAuth: []AuthPluginConfig{
		{Type: "hmac_signature", Params: map[string]any{"secrets": []string{"dangerousLiteral:fixture-signing-key"}}},
	}}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	rules := func(k, v string) []CallRule {
		return []CallRule{{Path: "/", Methods: map[string]RequestConstraint{"POST": {Body: map[string]any{k: v}}}}}
	}
	if err := SetAllowlist(i.Name, []CallerConfig{{ID: "*", Rules: rules("scope", "read")}}); err != nil {
		t.Fatal(err)
	}
	if err := SetDenylist(i.Name, []DenylistCaller{{ID: "*", Rules: rules("tenant", "blocked")}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		wire []byte
		want int
	}{
		{good, http.StatusNoContent},
		{gzipFixture(t, `{"scope":"read","tenant":"blocked"}`), http.StatusForbidden},
		{gzipFixture(t, `{"scope":"write","tenant":"team"}`), http.StatusForbidden},
		{good[:len(good)-1], http.StatusForbidden},
	} {
		r := newRequest("POST", "http://gzip-body/", "application/json", tc.wire)
		r.Header.Set("Content-Encoding", "gzip")
		rec := httptest.NewRecorder()
		proxyHandler(rec, r)
		if rec.Code != tc.want {
			t.Errorf("got %d want %d", rec.Code, tc.want)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("got %d upstream requests", hits.Load())
	}
}

func TestNamedServiceTokenToSignedJWT(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	const key = "0123456789abcdef0123456789abcdef"
	t.Setenv("NAMED_SIGNING_KEY", key)
	t.Setenv("NAMED_OLD", "previous")
	t.Setenv("NAMED_CURRENT", "active")
	i := &Integration{
		Name: "service-account", Destination: "https://api.example",
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{
			"secrets": []string{"env:NAMED_OLD", "env:NAMED_CURRENT"}, "caller_id": "report-worker",
		}}},
		OutgoingAuth: []AuthPluginConfig{{Type: "jwt", Params: map[string]any{
			"secrets": []string{"env:NAMED_SIGNING_KEY"}, "algorithm": "HS256", "subject_from_caller": true, "audience": "reports",
		}}},
	}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	if err := SetAllowlist(i.Name, []CallerConfig{{ID: "report-worker", Rules: []CallRule{
		{Path: "/reports", Methods: map[string]RequestConstraint{"GET": {}}},
	}}}); err != nil {
		t.Fatal(err)
	}
	var hits int
	i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hits++
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || len(r.Header.Values("Authorization")) != 1 || metrics.Caller(r.Context()) != "report-worker" {
			t.Fatal("invalid translated request")
		}
		claims := jose.MapClaims{}
		if _, err := jose.ParseWithClaims(raw, claims, func(*jose.Token) (any, error) { return []byte(key), nil }, jose.WithValidMethods([]string{"HS256"}), jose.WithAudience("reports"), jose.WithSubject("report-worker"), jose.WithExpirationRequired()); err != nil {
			t.Fatal(err)
		}
		return &http.Response{Request: r, StatusCode: 204, Header: http.Header{}, Body: http.NoBody}, nil
	})
	for _, tc := range []struct {
		token, path string
		want        int
	}{
		{"previous", "/reports", 204},
		{"active", "/reports", 204},
		{"wrong", "/reports", 401},
		{"active", "/other", 403},
	} {
		r := httptest.NewRequest("GET", "http://service-account"+tc.path, nil)
		r.Header.Set("Authorization", "bEARER   "+tc.token)
		r.Header.Set("X-Caller-ID", "user-input")
		w := httptest.NewRecorder()
		proxyHandler(w, r)
		if w.Code != tc.want {
			t.Errorf("got status %d, want %d", w.Code, tc.want)
		}
	}
	if hits != 2 {
		t.Errorf("sent %d requests to the upstream", hits)
	}
}

func TestOutboundSecretRotationBeforeSending(t *testing.T) {
	t.Setenv("OUTBOUND_PRIMARY", "")
	t.Setenv("OUTBOUND_REPLACEMENT", "replacement")
	t.Setenv("OUTBOUND_INVALID", "private\ninvalid")
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	i := &Integration{
		Name: "rotating-service", Destination: "https://example.test",
		OutgoingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{
			"secrets": []string{"env:OUTBOUND_PRIMARY", "env:OUTBOUND_INVALID", "env:OUTBOUND_REPLACEMENT"},
		}}},
	}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	want := "replacement"
	hits := 0
	i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hits++
		if got := r.Header.Values("Authorization"); len(got) != 1 || got[0] != "Bearer "+want {
			t.Fatal("wrong outgoing credential")
		}
		return &http.Response{Request: r, StatusCode: 401, Header: http.Header{}, Body: http.NoBody}, nil
	})
	post := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://rotating-service/create", strings.NewReader("once"))
		w := httptest.NewRecorder()
		proxyHandler(w, r)
		return w
	}
	for _, active := range []string{"replacement", "primary"} {
		want = active
		if active == "primary" {
			t.Setenv("OUTBOUND_PRIMARY", "primary")
			t.Setenv("OUTBOUND_REPLACEMENT", "")
			secrets.ClearCache()
		}
		for range 16 {
			before := hits
			if w := post(); w.Code != 401 || w.Header().Get(upstreamErrorHeader) != "true" || hits != before+1 {
				t.Fatalf("expected a single upstream rejection, status %d, sent %d", w.Code, hits-before)
			}
		}
	}
	t.Setenv("OUTBOUND_PRIMARY", "")
	secrets.ClearCache()
	if w := post(); w.Code != 502 || w.Header().Get(upstreamErrorHeader) != "false" || hits != 32 || strings.Contains(w.Body.String(), "private") {
		t.Fatal("forwarded with no available credential")
	}
}

func TestOutgoingFailureResponses(t *testing.T) {
	t.Setenv("STATUS_KEY", "")
	t.Setenv("STATUS_CALLER", "valid")
	t.Setenv("STATUS_CLIENT", "private-client")
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	var grants atomic.Int32
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		grants.Add(1)
		http.Error(w, "private-provider-message", http.StatusUnauthorized)
	}))
	defer issuer.Close()
	old := authplugins.MaxBodySize
	authplugins.MaxBodySize = 16
	t.Cleanup(func() { authplugins.MaxBodySize = old })
	hmacStep := AuthPluginConfig{Type: "hmac_signature", Params: map[string]any{"secrets": []string{"env:STATUS_KEY"}}}
	for _, tc := range []struct {
		desc           string
		step           AuthPluginConfig
		body, encoding string
		status         int
		reason         string
	}{
		{"missing key", AuthPluginConfig{Type: "jwt", Params: map[string]any{"secrets": []string{"env:STATUS_KEY"}}}, "", "", 502, "outgoing authentication failed"},
		{"missing subject", AuthPluginConfig{Type: "jwt", Params: map[string]any{"secrets": []string{"env:STATUS_KEY"}, "subject_from_caller": true}}, "", "", 403, "caller cannot be delegated"},
		{"provider refused service client", AuthPluginConfig{Type: "oauth2", Params: map[string]any{"token_url": issuer.URL, "client_id": "test", "client_secret": "env:STATUS_CLIENT"}}, "", "", 502, "outgoing authentication failed"},
		{"oversized body", hmacStep, strings.Repeat("x", 17), "", 413, "request body too large"},
		{"short body", hmacStep, "short", "", 400, "invalid request for outgoing authentication"},
		{"unsupported replacement", AuthPluginConfig{Type: "find_replace", Params: map[string]any{"find_secret": "env:STATUS_CLIENT", "replace_secret": "env:STATUS_CALLER", "body": true}}, "encoded", "br", 415, "unsupported request encoding"},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			i := &Integration{Name: "status", Destination: "https://api.example",
				IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{"secrets": []string{"env:STATUS_CALLER"}}}},
				OutgoingAuth: []AuthPluginConfig{tc.step},
			}
			if err := AddIntegration(i); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { DeleteIntegration(i.Name) })
			i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) { t.Fatal("sent request to destination"); return nil, nil })
			req := httptest.NewRequest(http.MethodPost, "http://status/", strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer valid")
			if tc.body == "short" {
				req.ContentLength++
			}
			if tc.encoding != "" {
				req.Header.Set("Content-Encoding", tc.encoding)
			}
			rec := httptest.NewRecorder()
			proxyHandler(rec, req)
			if rec.Code != tc.status || rec.Header().Get(errorReasonHeader) != tc.reason || rec.Header().Get(upstreamErrorHeader) != "false" {
				t.Fatalf("status %d reason %q", rec.Code, rec.Header().Get(errorReasonHeader))
			}
			if strings.Contains(rec.Body.String(), "private") || strings.Contains(rec.Body.String(), "env:") || rec.Header().Get("WWW-Authenticate") != "" {
				t.Fatal("exposed credentials or challenged the caller")
			}
		})
	}
	if grants.Load() != 1 {
		t.Fatalf("got %d token requests", grants.Load())
	}
}

func BenchmarkWildcardOrigin(b *testing.B) {
	for _, pattern := range []string{"*.example.org", "tenant-*.api.*.example.org"} {
		b.Run(pattern, func(b *testing.B) {
			i := &Integration{Name: "tenant", Destination: "https://" + pattern + "/v1"}
			if err := prepareIntegration(i); err != nil {
				b.Fatal(err)
			}
			b.Cleanup(i.stop)
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set(destinationHeader, "https://tenant-west.api.us.example.org")
			b.ReportAllocs()
			for b.Loop() {
				if _, err := i.resolveRequestDestination(r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestProxyAuthenticationChallenge(t *testing.T) {
	basic := []string{`Basic realm="reports"`}
	bearer := []string{`Bearer realm="reports"`}
	upstream := []string{`Bearer realm="upstream", error="invalid_token"`, `Basic realm="other"`}
	key := []string{"env:CHALLENGE_KEY"}
	t.Setenv("CHALLENGE_KEY", "worker:read")
	step := func(name string, params map[string]any) AuthPluginConfig {
		return AuthPluginConfig{Type: name, Params: params}
	}
	password := step("basic", map[string]any{"secrets": key})
	apiKey := step("token", map[string]any{"header": "X-Client", "secrets": key})
	token := step("token", map[string]any{"secrets": key})
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Client") != "" {
			t.Error("caller credential reached the upstream")
		}
		for _, challenge := range upstream {
			w.Header().Add("WWW-Authenticate", challenge)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer up.Close()
	for _, tc := range []struct {
		name                string
		want                []string
		steps               []AuthPluginConfig
		clientKey, password string
	}{
		{"basic", basic, []AuthPluginConfig{password}, "", ""},
		{"bearer", bearer, []AuthPluginConfig{token}, "", ""},
		{"raw", nil, []AuthPluginConfig{step("token", map[string]any{"secrets": key, "header": "Authorization"})}, "", ""},
		{"custom", nil, []AuthPluginConfig{step("basic", map[string]any{"secrets": key, "header": "X-Auth"})}, "", ""},
		{"custom-scheme", nil, []AuthPluginConfig{step("basic", map[string]any{"secrets": key, "prefix": "Partner "})}, "", ""},
		{"custom-token", nil, []AuthPluginConfig{step("token", map[string]any{"secrets": key, "prefix": "Basic "})}, "", ""},
		{"webhook", nil, []AuthPluginConfig{step("github_signature", map[string]any{"secrets": key})}, "", ""},
		{"jwt", bearer, []AuthPluginConfig{step("jwt", map[string]any{"secrets": key, "algorithm": "RS256", "prefix": "bEaReR ", "header": "authorization"})}, "", ""},
		{"google", bearer, []AuthPluginConfig{step("google_oidc", map[string]any{"audience": "reports"})}, "", ""},
		{"introspection", bearer, []AuthPluginConfig{step("oauth2", map[string]any{"introspection_url": up.URL, "client_id": "reports", "client_secret": "env:CHALLENGE_KEY"})}, "", ""},
		{"first failure", nil, []AuthPluginConfig{apiKey, password}, "", ""},
		{"second failure", basic, []AuthPluginConfig{apiKey, password}, "worker:read", ""},
		{"rejected password", basic, []AuthPluginConfig{password}, "", "wrong"},
		{"upstream", upstream, []AuthPluginConfig{apiKey, password}, "worker:read", "read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			route := &Integration{Name: "Reports", Destination: up.URL, IncomingAuth: tc.steps}
			if err := AddIntegration(route); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { DeleteIntegration(route.Name) })
			req := httptest.NewRequest("GET", "http://reports/", nil)
			if tc.clientKey != "" {
				req.Header.Set("X-Client", tc.clientKey)
			}
			if tc.password != "" {
				req.SetBasicAuth("worker", tc.password)
			}
			rec := httptest.NewRecorder()
			proxyHandler(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("got %d", rec.Code)
			}
			fields := rec.Result().Header.Values("WWW-Authenticate")
			if !slices.Equal(fields, tc.want) {
				t.Errorf("challenges %q, want %q", fields, tc.want)
			}
		})
	}
	if calls.Load() != 1 {
		t.Fatalf("%d upstream calls", calls.Load())
	}
}

func TestProxyGzipReplacement(t *testing.T) {
	oldLimit := authplugins.MaxBodySize
	authplugins.MaxBodySize = 128
	t.Cleanup(func() { authplugins.MaxBodySize = oldLimit })
	sign := func(key string, wire []byte) string {
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write(wire)
		return hex.EncodeToString(mac.Sum(nil))
	}
	const body = `{"scope":"read","key":"KEY"}`
	original := gzipFixture(t, body)
	var forwarded atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		wire, err := io.ReadAll(r.Body)
		if err != nil || r.ContentLength != int64(len(wire)) || r.Header.Get("Content-Encoding") != "x-gzip" {
			t.Errorf("wrong wire length or format: %d %d %v", r.ContentLength, len(wire), err)
		}
		if r.Header.Get("X-Caller-Signature") != "" || r.Header.Get("Content-Digest") != "" || r.Header.Get("X-Signature") != sign("outgoing", wire) {
			t.Error("stale digest, caller signature or incorrect upstream signature")
		}
		z, err := gzip.NewReader(bytes.NewReader(wire))
		if err != nil {
			t.Error(err)
			return
		}
		defer z.Close()
		plain, err := io.ReadAll(z)
		if err != nil || string(plain) != `{"scope":"read","key":"resolved"}` {
			t.Error("wrong decoded body")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	i := &Integration{Name: "gzip-replace", Destination: upstream.URL,
		IncomingAuth: []AuthPluginConfig{
			{Type: "hmac_signature", Params: map[string]any{"secrets": []string{"dangerousLiteral:incoming"}, "header": "X-Caller-Signature"}},
		},
		OutgoingAuth: []AuthPluginConfig{
			{Type: "find_replace", Params: map[string]any{"find_secret": "dangerousLiteral:KEY", "replace_secret": "dangerousLiteral:resolved", "body": true}},
			{Type: "hmac_signature", Params: map[string]any{"secrets": []string{"dangerousLiteral:outgoing"}}},
		},
	}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	rules := []CallRule{
		{Path: "/checked", Methods: map[string]RequestConstraint{"POST": {Body: map[string]any{"scope": "read", "key": "KEY"}}}},
		{Path: "/raw", Methods: map[string]RequestConstraint{"POST": {}}},
	}
	if err := SetAllowlist(i.Name, []CallerConfig{{ID: "*", Rules: rules}}); err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(http.HandlerFunc(proxyHandler))
	defer proxy.Close()
	for _, tc := range []struct {
		path   string
		wire   []byte
		status int
	}{
		{"/checked", original, 204},
		{"/checked", gzipFixture(t, strings.ReplaceAll(body, "read", "write")), 403},
		{"/raw", original[:len(original)-1], 400},
		{"/raw", gzipFixture(t, strings.Repeat("x", 129)), 413},
		{"/raw", gzipFixture(t, strings.Repeat("KEY", 40)), 413},
	} {
		r, err := http.NewRequest("POST", proxy.URL+tc.path, bytes.NewReader(tc.wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = i.Name
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Content-Encoding", "x-gzip")
		r.Header.Set("Content-Digest", "before")
		r.Header.Set("X-Caller-Signature", sign("incoming", tc.wire))
		resp, err := proxy.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Errorf("%s got %d, want %d", tc.path, resp.StatusCode, tc.status)
		}
	}
	if forwarded.Load() != 1 {
		t.Fatalf("%d requests reached upstream", forwarded.Load())
	}
}

func checkLocalError(t *testing.T, rr *httptest.ResponseRecorder, reason string) {
	t.Helper()
	want := http.StatusText(rr.Code) + ": " + reason + "\n"
	if rr.Body.String() != want || rr.Header().Get(errorReasonHeader) != reason ||
		rr.Header().Get(upstreamErrorHeader) != "false" || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected local response %q with headers %v", rr.Body.String(), rr.Header())
	}
}

func TestProxyErrorBoundaries(t *testing.T) {
	t.Setenv("LOCAL_ERROR_CALLER", "credential")
	i := &Integration{
		Name: "private-route", Destination: "https://service.example", InRateLimit: 1, RateLimitWindow: "1h",
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{
			"secrets": []string{"env:LOCAL_ERROR_CALLER"}, "caller_id": "private-identity",
		}}},
	}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	var hits int
	i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hits++
		if _, ok := metrics.UpstreamRoundtripStart(r.Context()); !ok || metrics.Caller(r.Context()) != "private-identity" {
			t.Fatal("missing caller or timing at upstream handoff")
		}
		return &http.Response{
			Request: r, StatusCode: http.StatusNotFound, Header: http.Header{"Cache-Control": {"max-age=60"}},
			Body: io.NopCloser(strings.NewReader("upstream detail")),
		}, nil
	})
	send := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://private-route/", nil)
		req.Header.Set("Authorization", "Bearer credential")
		rr := httptest.NewRecorder()
		proxyHandler(rr, req)
		if _, ok := metrics.UpstreamRoundtripStart(req.Context()); ok || metrics.Caller(req.Context()) != "" {
			t.Fatal("proxy context leaked into server request")
		}
		return rr
	}
	if rr := send(); rr.Code != http.StatusNotFound || rr.Header().Get(upstreamErrorHeader) != "true" ||
		rr.Header().Get("Cache-Control") != "max-age=60" || rr.Body.String() != "upstream detail" {
		t.Fatal("rewrote upstream response", rr)
	}
	rr := send()
	if hits != 1 || rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatal("expected one upstream call and one local rejection", hits, rr)
	}
	checkLocalError(t, rr, "caller rate limited")
}

func BenchmarkProxyRejection(b *testing.B) {
	old := logger
	logger = slog.New(slog.DiscardHandler)
	b.Cleanup(func() { logger = old })
	for _, tc := range []struct {
		name   string
		limit  int
		status int
	}{
		{"policy", 0, http.StatusForbidden},
		{"rate", 1, http.StatusTooManyRequests},
	} {
		b.Run(tc.name, func(b *testing.B) {
			i := &Integration{Name: "rejection", Destination: "https://service.example", InRateLimit: tc.limit, RateLimitWindow: "1h"}
			if err := AddIntegration(i); err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { DeleteIntegration(i.Name) })
			if err := SetAllowlist(i.Name, nil); err != nil {
				b.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "http://rejection/items", nil)
			proxyHandler(httptest.NewRecorder(), req.Clone(req.Context()))
			b.ReportAllocs()
			for b.Loop() {
				w := httptest.NewRecorder()
				proxyHandler(w, req.Clone(req.Context()))
				if w.Code != tc.status {
					b.Fatal(w.Code)
				}
			}
		})
	}
}

// Exercise a named caller and a separate upstream credential. Include
// production log formatting, keeping both disk and network out of the run.
func BenchmarkProxyWithCredentials(b *testing.B) {
	b.Setenv("BENCH_CALLER", "client")
	b.Setenv("BENCH_UPSTREAM", "upstream")
	i := &Integration{Name: "bench-credentials", Destination: "https://service.example",
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{
			"secrets": []string{"env:BENCH_CALLER"}, "caller_id": "worker",
		}}},
		OutgoingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{
			"secrets": []string{"env:BENCH_UPSTREAM"},
		}}},
	}
	if err := AddIntegration(i); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { DeleteIntegration(i.Name) })
	i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if metrics.Caller(r.Context()) != "worker" || r.Header.Get("Authorization") != "Bearer upstream" {
			return nil, fmt.Errorf("unexpected identity")
		}
		return &http.Response{Request: r, Header: http.Header{}, Body: http.NoBody, StatusCode: http.StatusNoContent}, nil
	})
	req := httptest.NewRequest(http.MethodGet, "http://proxy/events", nil)
	req.Header.Set(integrationHeader, i.Name)
	req.Header.Set("Authorization", "Bearer client")
	req.Header.Set("User-Agent", "service-client")
	old := logger
	b.Cleanup(func() { logger = old })
	for _, tc := range []struct {
		name    string
		handler slog.Handler
	}{
		{"disabled", slog.DiscardHandler},
		{"text", slog.NewTextHandler(io.Discard, nil)},
		{"json", slog.NewJSONHandler(io.Discard, nil)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			logger = slog.New(tc.handler)
			b.ReportAllocs()
			for b.Loop() {
				w := httptest.NewRecorder()
				proxyHandler(w, req.Clone(req.Context()))
				if w.Code != http.StatusNoContent {
					b.Fatal(w.Code)
				}
			}
		})
	}
}

// All five consumers of outgoing secret lists must select the same row.
// JWT signing remains per request, even when the signing key is sticky.
func TestPairedCredentials(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	keys := []string{strings.Repeat("a", 32), strings.Repeat("b", 32)}
	t.Setenv("POOL_KEY_A", keys[0])
	t.Setenv("POOL_KEY_B", keys[1])
	refs := []string{"env:POOL_KEY_A", "env:POOL_KEY_B"}
	for _, mode := range []string{secrets.RoundRobin, secrets.Sticky} {
		i := &Integration{Name: "paired", Destination: "https://example.org", CredentialSelection: mode,
			OutgoingAuth: []AuthPluginConfig{
				{Type: "token", Params: map[string]any{"header": "X-Key", "secrets": []string{"dangerousLiteral:a", "dangerousLiteral:b"}}},
				{Type: "basic", Params: map[string]any{"secrets": []string{"dangerousLiteral:a:password", "dangerousLiteral:b:password"}}},
				{Type: "jwt", Params: map[string]any{"header": "X-JWT", "secrets": refs, "subject_from_caller": true}},
				{Type: "url_path", Params: map[string]any{"secrets": []string{"dangerousLiteral:a", "dangerousLiteral:b"}}},
				{Type: "hmac_signature", Params: map[string]any{"secrets": refs}},
				{Type: "token", Params: map[string]any{"header": "X-Shared", "secrets": []string{"dangerousLiteral:one"}}},
			}}
		if err := prepareIntegration(i); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(i.stop)
		var first string
		ids := map[string]bool{}
		for n := range 6 {
			r := httptest.NewRequestWithContext(metrics.WithCaller(t.Context(), "worker"), "POST", "https://example.org/run", strings.NewReader("signed"))
			if step, err := i.addCredentials(r); err != nil {
				t.Fatal(step, err)
			}
			key := r.Header.Get("X-Key")
			if n == 0 {
				first = key
			}
			if (mode == secrets.RoundRobin && key != []string{"a", "b"}[n%2]) || (mode == secrets.Sticky && key != first) {
				t.Fatal("wrong row", n, mode, key)
			}
			user, pass, ok := r.BasicAuth()
			if !ok || user != key || pass != "password" || r.URL.Path != "/run/"+key || r.Header.Get("X-Shared") != "one" {
				t.Fatal("mixed credentials")
			}
			signingKey := []byte(strings.Repeat(key, 32))
			mac := hmac.New(sha256.New, signingKey)
			mac.Write([]byte("signed"))
			if r.Header.Get("X-Signature") != hex.EncodeToString(mac.Sum(nil)) {
				t.Fatal("HMAC row mismatch")
			}
			raw := strings.TrimPrefix(r.Header.Get("X-JWT"), "Bearer ")
			claims := jose.RegisteredClaims{}
			_, err := jose.ParseWithClaims(raw, &claims, func(*jose.Token) (any, error) { return signingKey, nil }, jose.WithValidMethods([]string{"HS256"}), jose.WithSubject("worker"))
			if err != nil || claims.ID == "" || ids[claims.ID] {
				t.Fatal("invalid or reused JWT", err)
			}
			ids[claims.ID] = true
		}
	}
}

func TestProxyCredentialAffinity(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	name := "affinity-service"
	for _, key := range []string{"a", "b", "c"} {
		t.Setenv("STATEFUL_"+key, key)
	}
	refs := []string{"env:STATEFUL_a", "env:STATEFUL_b", "env:STATEFUL_c"}
	basic := AuthPluginConfig{Type: "basic", Params: map[string]any{"secrets": []string{"dangerousLiteral:alice:pass", "dangerousLiteral:bob:pass"}}}
	token := AuthPluginConfig{Type: "token", Params: map[string]any{"secrets": []string{"dangerousLiteral:shared"}}}
	var hits int
	var received string
	install := func(mode string, in AuthPluginConfig) {
		t.Helper()
		i := &Integration{Name: name, Destination: "https://api.example.org", CredentialSelection: mode,
			IncomingAuth: []AuthPluginConfig{in},
			OutgoingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{"secrets": slices.Clone(refs)}}}}
		if err := UpdateIntegration(i); err != nil {
			t.Fatal(err)
		}
		i.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hits++
			received = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if len(r.Header.Values(affinityHeader)) != 0 || !slices.Contains([]string{"a", "b", "c"}, received) {
				t.Fatal("leaked control field or wrong upstream credential")
			}
			status := 204
			if r.URL.Path == "/reject" {
				status = 401
			}
			return &http.Response{Request: r, StatusCode: status, Header: http.Header{}, Body: http.NoBody}, nil
		})
	}
	t.Cleanup(func() { DeleteIntegration(name) })
	call := func(user, path string, status int, affinity ...string) string {
		t.Helper()
		r := httptest.NewRequest("GET", "http://"+name+path, nil)
		if user != "" {
			r.SetBasicAuth(user, "pass")
		} else {
			r.Header.Set("Authorization", "Bearer shared")
		}
		for _, v := range affinity {
			r.Header.Add(affinityHeader, v)
		}
		w := httptest.NewRecorder()
		before := hits
		proxyHandler(w, r)
		if w.Code != status {
			t.Fatalf("want %d got %d %s", status, w.Code, w.Body.String())
		}
		if status == 204 || path == "/reject" {
			if hits != before+1 {
				t.Fatal("wrong upstream request count")
			}
			return received
		}
		if hits != before {
			t.Fatal("invalid request reached upstream")
		}
		if status == 400 {
			checkLocalError(t, w, errAffinityHeader.Error())
		}
		if status == 403 {
			checkLocalError(t, w, errAffinityCaller.Error())
		}
		if status == 502 {
			checkLocalError(t, w, "outgoing authentication failed")
		}
		return ""
	}
	install(secrets.Sticky, basic)
	call("unknown", "/", 401)
	first := call("alice", "/start", 204)
	call("bob", "/start", 204)
	slices.Reverse(refs)
	install(secrets.Sticky, basic)
	if call("alice", "/resume", 204, "ignored") != first || call("alice", "/reject", 401) != first {
		t.Fatal("caller changed credential")
	}
	for _, bad := range []string{"", "invalid\nheader"} {
		t.Setenv("STATEFUL_"+first, bad)
		secrets.ClearCache()
		call("alice", "/resume", 502)
	}
	t.Setenv("STATEFUL_"+first, first)
	secrets.ClearCache()
	if call("alice", "/resume", 204) != first {
		t.Fatal("credential changed after recovery")
	}

	install(secrets.Sticky, token)
	call("", "/", 403, "not-an-identity")
	install(secrets.StickyHeader, token)
	for _, values := range [][]string{nil, {""}, {"   "}, {"a", "a"}, {"a, b"}} {
		call("", "/", 400, values...)
	}
	seen := map[string]bool{}
	for n := range 24 {
		id := strconv.Itoa(n)
		start := call("", "/start", 204, id)
		seen[start] = true
		if call("", "/resume", 204, id) != start {
			t.Fatal("session changed credential")
		}
	}
	if len(seen) != len(refs) {
		t.Fatal("unbalanced sessions", seen)
	}
	install(secrets.RoundRobin, token)
	if call("", "/", 204, "ignored") != "c" || call("", "/", 204) != "b" {
		t.Fatal("round robin skipped a slot")
	}
}

// Include request cloning, policy selection, a synthetic upstream and
// response copying. Vary route count independently of caller count.
func BenchmarkProxyPolicyPaths(b *testing.B) {
	old := logger
	logger = slog.New(slog.DiscardHandler)
	b.Cleanup(func() { logger = old })
	for _, size := range []int{1, 512, 4096} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			integ := &Integration{Name: "jobsbench", Destination: "https://example.com"}
			if err := AddIntegration(integ); err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { DeleteIntegration(integ.Name) })
			integ.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusNoContent, Request: r, Header: http.Header{}, Body: http.NoBody}, nil
			})
			allow, deny := make([]CallRule, size), make([]CallRule, size)
			for i := range size {
				methods := map[string]RequestConstraint{"GET": {}}
				allow[i] = CallRule{Path: "/jobs/" + strconv.Itoa(i), Methods: methods}
				deny[i] = CallRule{Path: "/private/" + strconv.Itoa(i), Methods: methods}
			}
			if err := SetAllowlist(integ.Name, []CallerConfig{{Rules: allow}}); err != nil {
				b.Fatal(err)
			}
			if err := SetDenylist(integ.Name, []DenylistCaller{{Rules: deny}}); err != nil {
				b.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodGet, "http://jobsbench"+allow[size-1].Path, nil)
			b.ReportAllocs()
			for b.Loop() {
				rec := httptest.NewRecorder()
				proxyHandler(rec, request.Clone(request.Context()))
				if rec.Code != http.StatusNoContent {
					b.Fatal(rec.Code)
				}
			}
		})
	}
}
