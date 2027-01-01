package metrics

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type promPlugin struct{}

func (*promPlugin) WriteProm(w http.ResponseWriter) { fmt.Fprintln(w, "custom_metric 1") }

type blockingResponseWriter struct {
	header  http.Header
	blockCh <-chan struct{}
	started chan<- struct{}
	once    sync.Once
}

func (w *blockingResponseWriter) Header() http.Header { return w.header }

func (w *blockingResponseWriter) Write(b []byte) (int, error) {
	w.once.Do(func() {
		close(w.started)
	})
	<-w.blockCh
	return len(b), nil
}

func (w *blockingResponseWriter) WriteHeader(_ int) {}

func TestMetricsHandlerEmpty(t *testing.T) {
	Reset()
	req := httptest.NewRequest(http.MethodGet, "/_at_internal/metrics", nil)
	rr := httptest.NewRecorder()
	Handler(rr, req, "", "")

	if ct := rr.Header().Get("Content-Type"); ct != "text/plain; version=0.0.4" {
		t.Fatalf("expected content type text/plain; version=0.0.4, got %s", ct)
	}

	body := rr.Body.String()
	for _, line := range []string{
		"# TYPE authtranslator_requests_total counter",
		"# TYPE authtranslator_upstream_roundtrip_duration_seconds histogram",
		"# TYPE authtranslator_end_to_end_duration_seconds histogram",
		"# TYPE authtranslator_pre_proxy_duration_seconds histogram",
		"# TYPE authtranslator_response_processing_duration_seconds histogram",
		"# TYPE authtranslator_rate_limit_events_total counter",
		"# TYPE authtranslator_auth_failures_total counter",
		"# TYPE authtranslator_internal_responses_total counter",
		"# TYPE authtranslator_upstream_responses_total counter",
	} {
		if !strings.Contains(body, line) {
			t.Fatalf("missing metric type line %q in %q", line, body)
		}
	}
	if count := strings.Count(body, "# HELP "); count != 9 {
		t.Errorf("expected help for all nine built-in families, got %d", count)
	}
	if strings.Contains(body, `{integration="`) {
		t.Fatalf("expected no metric samples, got %q", body)
	}
}

func TestMetricsHandlerOutput(t *testing.T) {
	Reset()
	IncRequest("foo")
	IncRequest("foo")
	IncRateLimit("foo")
	IncAuthFailure("foo")
	IncInternalResponse("foo", http.StatusUnauthorized, "incoming_auth_failure")
	RecordStatus("foo", http.StatusOK)
	RecordStatus("bar", http.StatusTeapot)
	IncRequest("bar")
	RecordUpstreamRoundtripDuration("foo", 100*time.Millisecond)
	RecordUpstreamRoundtripDuration("foo", 200*time.Millisecond)
	RecordUpstreamRoundtripDuration("bar", 50*time.Millisecond)
	RecordEndToEndDuration("foo", 250*time.Millisecond)
	RecordEndToEndDuration("bar", 75*time.Millisecond)
	RecordPreProxyDuration("foo", 20*time.Millisecond)
	RecordPreProxyDuration("bar", 10*time.Millisecond)
	RecordResponseProcessingDuration("foo", 15*time.Millisecond)
	RecordResponseProcessingDuration("bar", 5*time.Millisecond)

	req := httptest.NewRequest(http.MethodGet, "/_at_internal/metrics", nil)
	rr := httptest.NewRecorder()
	Handler(rr, req, "", "")

	if ct := rr.Header().Get("Content-Type"); ct != "text/plain; version=0.0.4" {
		t.Fatalf("expected content type text/plain; version=0.0.4, got %s", ct)
	}

	body := rr.Body.String()
	for _, line := range []string{
		"# TYPE authtranslator_requests_total counter",
		"# TYPE authtranslator_upstream_roundtrip_duration_seconds histogram",
		"# TYPE authtranslator_end_to_end_duration_seconds histogram",
		"# TYPE authtranslator_pre_proxy_duration_seconds histogram",
		"# TYPE authtranslator_response_processing_duration_seconds histogram",
		"# TYPE authtranslator_rate_limit_events_total counter",
		"# TYPE authtranslator_auth_failures_total counter",
		"# TYPE authtranslator_internal_responses_total counter",
		"# TYPE authtranslator_upstream_responses_total counter",
	} {
		if !strings.Contains(body, line) {
			t.Fatalf("missing metric type line %q in %q", line, body)
		}
	}
	if !strings.Contains(body, `authtranslator_requests_total{integration="foo"} 2`) {
		t.Fatal("missing foo request metric")
	}
	if !strings.Contains(body, `authtranslator_rate_limit_events_total{integration="foo"} 1`) {
		t.Fatal("missing foo rate limit metric")
	}
	if !strings.Contains(body, `authtranslator_requests_total{integration="bar"} 1`) {
		t.Fatal("missing bar request metric")
	}
	if !strings.Contains(body, `authtranslator_auth_failures_total{integration="foo"} 1`) {
		t.Fatal("missing foo auth failure metric")
	}
	if !strings.Contains(body, `authtranslator_internal_responses_total{integration="foo",code="401",reason="incoming_auth_failure"} 1`) {
		t.Fatal("missing foo internal response metric")
	}
	if !strings.Contains(body, `authtranslator_upstream_responses_total{integration="foo",code="200"} 1`) {
		t.Fatal("missing foo status metric")
	}
	if !strings.Contains(body, `authtranslator_upstream_responses_total{integration="bar",code="418"} 1`) {
		t.Fatal("missing bar status metric")
	}
	if !strings.Contains(body, `authtranslator_upstream_roundtrip_duration_seconds_sum{integration="foo"}`) {
		t.Fatal("missing foo upstream duration histogram")
	}
	if !strings.Contains(body, `authtranslator_upstream_roundtrip_duration_seconds_sum{integration="bar"}`) {
		t.Fatal("missing bar upstream duration histogram")
	}
	if !strings.Contains(body, `authtranslator_end_to_end_duration_seconds_sum{integration="foo"}`) {
		t.Fatal("missing foo end-to-end duration histogram")
	}
	if !strings.Contains(body, `authtranslator_pre_proxy_duration_seconds_sum{integration="foo"}`) {
		t.Fatal("missing foo pre-proxy duration histogram")
	}
	if !strings.Contains(body, `authtranslator_response_processing_duration_seconds_sum{integration="foo"}`) {
		t.Fatal("missing foo response processing duration histogram")
	}
}

func TestMetricsHandlerOutputWithPunctuation(t *testing.T) {
	Reset()

	dotName := "with.dot"
	underscoreName := "with_underscore"

	IncRequest(dotName)
	RecordUpstreamRoundtripDuration(dotName, 150*time.Millisecond)
	RecordStatus(dotName, http.StatusAccepted)
	IncInternalResponse(dotName, http.StatusBadRequest, "invalid_destination")

	RecordStatus(underscoreName, http.StatusBadGateway)

	req := httptest.NewRequest(http.MethodGet, "/_at_internal/metrics", nil)
	rr := httptest.NewRecorder()
	Handler(rr, req, "", "")

	body := rr.Body.String()
	if !strings.Contains(body, fmt.Sprintf(`authtranslator_requests_total{integration=%q} 1`, dotName)) {
		t.Fatalf("missing request counter for %s: %s", dotName, body)
	}
	if !strings.Contains(body, fmt.Sprintf(`authtranslator_upstream_roundtrip_duration_seconds_sum{integration=%q}`, dotName)) {
		t.Fatalf("missing duration histogram for %s: %s", dotName, body)
	}
	if !strings.Contains(body, fmt.Sprintf(`authtranslator_upstream_responses_total{integration=%q,code=%q} 1`, dotName, "202")) {
		t.Fatalf("missing status metric for %s: %s", dotName, body)
	}
	if !strings.Contains(body, fmt.Sprintf(`authtranslator_internal_responses_total{integration=%q,code=%q,reason=%q} 1`, dotName, "400", "invalid_destination")) {
		t.Fatalf("missing internal response metric for %s: %s", dotName, body)
	}
	if !strings.Contains(body, fmt.Sprintf(`authtranslator_upstream_responses_total{integration=%q,code=%q} 1`, underscoreName, "502")) {
		t.Fatalf("missing status metric for %s: %s", underscoreName, body)
	}
}

func TestMetricsHandlerAuth(t *testing.T) {
	Reset()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rr := httptest.NewRecorder()
	Handler(rr, req, "admin", "secret")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing creds, got %d", rr.Code)
	}
	if rr.Header().Get("X-AT-Upstream-Error") != "false" {
		t.Fatal("missing auth error header")
	}
	if ct := rr.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("unexpected content type %s", ct)
	}

	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.SetBasicAuth("admin", "wrong")
	rr = httptest.NewRecorder()
	Handler(rr, req, "admin", "secret")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad creds, got %d", rr.Code)
	}
	if rr.Header().Get("X-AT-Upstream-Error") != "false" {
		t.Fatal("missing auth error header")
	}
	if ct := rr.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("unexpected content type %s", ct)
	}

	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.SetBasicAuth("admin", "secret")
	rr = httptest.NewRecorder()
	Handler(rr, req, "admin", "secret")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid creds, got %d", rr.Code)
	}
}

func TestCallerContext(t *testing.T) {
	ctx := WithCaller(context.Background(), "user1")
	if got := Caller(ctx); got != "user1" {
		t.Fatalf("expected caller user1, got %q", got)
	}
	if Caller(context.Background()) != "" {
		t.Fatal("expected empty caller for background context")
	}
}

func TestUpstreamRoundtripStartContext(t *testing.T) {
	start := time.Now()
	ctx := WithUpstreamRoundtripStart(context.Background(), start)
	if got, ok := UpstreamRoundtripStart(ctx); !ok || !got.Equal(start) {
		t.Fatalf("expected upstream roundtrip start %v, got %v ok=%v", start, got, ok)
	}
	if _, ok := UpstreamRoundtripStart(context.Background()); ok {
		t.Fatal("expected missing upstream roundtrip start on background context")
	}
}

func TestWritePromPlugins(t *testing.T) {
	Reset()
	t.Cleanup(Reset)

	Register(&promPlugin{})

	rr := httptest.NewRecorder()
	WriteProm(rr)
	if !strings.Contains(rr.Body.String(), "custom_metric 1") {
		t.Fatalf("custom metric missing: %s", rr.Body.String())
	}
}

func TestWritePromSkipsMalformedUpstreamKeys(t *testing.T) {
	Reset()

	upstreamStatusCounts.Add("badkey", 3)
	internalResponseCounts.Add("stillbad", 2)
	RecordStatus("foo", http.StatusOK)
	IncInternalResponse("foo", http.StatusBadRequest, "invalid_destination")

	rr := httptest.NewRecorder()
	WriteProm(rr)

	body := rr.Body.String()
	if strings.Contains(body, "badkey") {
		t.Fatalf("expected malformed upstream key to be ignored, got %q", body)
	}
	if strings.Contains(body, "stillbad") {
		t.Fatalf("expected malformed internal response key to be ignored, got %q", body)
	}
	if !strings.Contains(body, `authtranslator_upstream_responses_total{integration="foo",code="200"} 1`) {
		t.Fatalf("missing valid upstream status metric: %s", body)
	}
	if !strings.Contains(body, `authtranslator_internal_responses_total{integration="foo",code="400",reason="invalid_destination"} 1`) {
		t.Fatalf("missing valid internal response metric: %s", body)
	}
}

func TestSlowScrapeDoesNotBlockDurationRecording(t *testing.T) {
	Reset()
	RecordUpstreamRoundtripDuration("one", 100*time.Millisecond)

	blockCh := make(chan struct{})
	started := make(chan struct{})
	bw := &blockingResponseWriter{
		header:  make(http.Header),
		blockCh: blockCh,
		started: started,
	}

	done := make(chan struct{})
	go func() {
		WriteProm(slowSampleWriter{bw, "authtranslator_upstream_roundtrip_duration_seconds_bucket{"})
		close(done)
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("WriteProm did not start writing")
	}

	recordDone := make(chan struct{})
	go func() {
		RecordUpstreamRoundtripDuration("one", 25*time.Millisecond)
		RecordUpstreamRoundtripDuration("two", 50*time.Millisecond)
		close(recordDone)
	}()

	select {
	case <-recordDone:
	case <-time.After(2 * time.Second):
		t.Fatal("RecordUpstreamRoundtripDuration blocked while metrics response writer was blocked")
	}

	close(blockCh)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("WriteProm did not finish after unblocking writer")
	}
}

func TestMetricsCredentialsMustBeUnambiguous(t *testing.T) {
	for _, tc := range []struct {
		user, password string
		duplicate      bool
	}{
		{"admin", "", false}, {"", "pass", false},
		{"admin", "pass", true},
	} {
		r := httptest.NewRequest(http.MethodGet, "/_at_internal/metrics", nil)
		r.SetBasicAuth(tc.user, tc.password)
		if tc.duplicate {
			r.Header.Add("Authorization", r.Header.Get("Authorization"))
		}
		rec := httptest.NewRecorder()
		Handler(rec, r, tc.user, tc.password)
		if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "# TYPE") {
			t.Errorf("accepted partial or duplicate credentials: %d", rec.Code)
		}
	}
}

type slowSampleWriter struct {
	*blockingResponseWriter
	prefix string
}

func (w slowSampleWriter) Write(p []byte) (int, error) {
	if strings.HasPrefix(string(p), w.prefix) {
		return w.blockingResponseWriter.Write(p)
	}
	return len(p), nil
}

func TestNewCountersDuringSlowScrape(t *testing.T) {
	for _, tc := range []struct {
		name   string
		record func(string)
	}{
		{"requests", IncRequest},
		{"rate_limit_events", IncRateLimit},
		{"auth_failures", IncAuthFailure},
		{"internal_responses", func(s string) { IncInternalResponse(s, http.StatusForbidden, "policy") }},
		{"upstream_responses", func(s string) { RecordStatus(s, http.StatusOK) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			Reset()
			tc.record("one")
			release, started, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			w := slowSampleWriter{&blockingResponseWriter{header: make(http.Header), blockCh: release, started: started}, "authtranslator_" + tc.name + "_total{"}
			go func() { WriteProm(w); close(done) }()
			defer func() {
				close(release)
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Error("scrape did not finish")
				}
			}()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("sample not written")
			}
			recorded := make(chan struct{})
			go func() { tc.record("two"); close(recorded) }()
			select {
			case <-recorded:
			case <-time.After(2 * time.Second):
				t.Error("blocked while adding a new integration")
			}
		})
	}
}

func BenchmarkResponseCounters(b *testing.B) {
	Reset()
	for b.Loop() {
		IncInternalResponse("example", http.StatusForbidden, "policy")
		RecordStatus("example", http.StatusNoContent)
	}
}

func BenchmarkMetricsExport(b *testing.B) {
	for _, n := range []int{1, 128} {
		b.Run(fmt.Sprintf("routes=%d", n), func(b *testing.B) {
			Reset()
			b.Cleanup(Reset)
			for i := range n {
				integration := fmt.Sprintf("service-%03d", i)
				IncRequest(integration)
				RecordStatus(integration, 200)
				RecordStatus(integration, 204)
				IncInternalResponse(integration, 403, "denylist_match")
				IncAuthFailure(integration)
				IncRateLimit(integration)
				RecordEndToEndDuration(integration, 8*time.Millisecond)
				RecordPreProxyDuration(integration, time.Millisecond)
				RecordUpstreamRoundtripDuration(integration, 6*time.Millisecond)
				RecordResponseProcessingDuration(integration, 50*time.Microsecond)
			}
			rec := httptest.NewRecorder()
			WriteProm(rec)
			b.ReportAllocs()
			for b.Loop() {
				rec.Body.Reset()
				WriteProm(rec)
			}
		})
	}
}

func TestConcurrentResponseCounters(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	long := strings.Repeat("tenant-", 40)
	const workers = 16
	const repeats = 80
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range repeats {
				RecordStatus("api", 200)
				RecordStatus(long, 204)
				IncInternalResponse("api", 403, "denied")
				IncInternalResponse("api", 403, "")
				IncInternalResponse(long, 503, "unavailable")
			}
		})
	}
	wg.Wait()
	check := func(m *metricFamily, key string, want int) {
		t.Helper()
		if value := m.Get(key); value == nil || value.String() != fmt.Sprint(want) {
			t.Fatalf("%q = %v, want %d", key, value, want)
		}
	}
	check(&upstreamStatusCounts, "api|200", workers*repeats)
	check(&upstreamStatusCounts, long+"|204", workers*repeats)
	check(&internalResponseCounts, "api|403|denied", workers*repeats)
	check(&internalResponseCounts, "api|403|", workers*repeats)
	check(&internalResponseCounts, long+"|503|unavailable", workers*repeats)
	Reset()
	RecordStatus("api", 200)
	check(&upstreamStatusCounts, "api|200", 1)
}

func BenchmarkResponseLabels(b *testing.B) {
	for _, route := range []string{"reports", strings.Repeat("tenant", 10), strings.Repeat("tenant", 50)} {
		b.Run(fmt.Sprintf("length=%d", len(route)), func(b *testing.B) {
			b.Run("success", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					RecordStatus(route, 200)
				}
			})
			b.Run("rejected", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					IncInternalResponse(route, 401, "incoming_auth_failure")
				}
			})
		})
	}
}
