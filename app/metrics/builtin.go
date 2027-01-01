package metrics

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"expvar"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// metricKeySeparator joins expvar map key parts for metrics that need to
// serialize multiple labels into a single string key. We intentionally pick a
// character that integrations and the fixed internal reason labels cannot
// contain so parsing during Prometheus export stays unambiguous.
const metricKeySeparator = "|"

var (
	requestCounts               = expvar.NewMap("authtranslator_requests_total")
	rateLimitCounts             = expvar.NewMap("authtranslator_rate_limit_events_total")
	authFailureCounts           = expvar.NewMap("authtranslator_auth_failures_total")
	internalResponseCounts      = expvar.NewMap("authtranslator_internal_responses_total")
	upstreamStatusCounts        = expvar.NewMap("authtranslator_upstream_responses_total")
	upstreamRoundtripDurations  = newDurationMetric("authtranslator_upstream_roundtrip_duration_seconds")
	endToEndDurations           = newDurationMetric("authtranslator_end_to_end_duration_seconds")
	preProxyDurations           = newDurationMetric("authtranslator_pre_proxy_duration_seconds")
	responseProcessingDurations = newDurationMetric("authtranslator_response_processing_duration_seconds")
	LastReloadTime              = expvar.NewString("authtranslator_last_reload")
	durationBuckets             = []float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10}
)

type histogram struct {
	mu      sync.Mutex
	buckets []float64
	counts  []uint64
	sum     float64
}

type durationMetric struct {
	name string
	exp  *expvar.Map

	mu    sync.Mutex
	hists map[string]*histogram
}

func newHistogram() *histogram {
	return &histogram{
		buckets: durationBuckets,
		counts:  make([]uint64, len(durationBuckets)+1),
	}
}

func newDurationMetric(name string) *durationMetric {
	return &durationMetric{
		name:  name,
		exp:   expvar.NewMap(name),
		hists: make(map[string]*histogram),
	}
}

func init() {
	LastReloadTime.Set(time.Now().Format(time.RFC3339))
}

func (h *histogram) Observe(v float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	idx := sort.SearchFloat64s(h.buckets, v)
	h.counts[idx]++
	h.sum += v
}

func (h *histogram) totalCount() uint64 {
	var c uint64
	for _, n := range h.counts {
		c += n
	}
	return c
}

func (h *histogram) String() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	data := struct {
		Buckets map[string]uint64 `json:"buckets"`
		Sum     float64           `json:"sum"`
		Count   uint64            `json:"count"`
	}{
		Buckets: make(map[string]uint64),
		Sum:     h.sum,
		Count:   h.totalCount(),
	}
	var cum uint64
	for i, b := range h.buckets {
		cum += h.counts[i]
		data.Buckets[strconv.FormatFloat(b, 'f', -1, 64)] = cum
	}
	cum += h.counts[len(h.buckets)]
	data.Buckets["+Inf"] = cum
	buf, _ := json.Marshal(data)
	return string(buf)
}

func (h *histogram) writeProm(w http.ResponseWriter, name, integ string) {
	h.mu.Lock()
	buckets := append([]float64(nil), h.buckets...)
	counts := append([]uint64(nil), h.counts...)
	sum := h.sum
	h.mu.Unlock()
	var cum uint64
	for i, b := range buckets {
		cum += counts[i]
		fmt.Fprintf(w, "%s_bucket{integration=%q,le=%q} %d\n", name, integ, strconv.FormatFloat(b, 'f', -1, 64), cum)
	}
	cum += counts[len(buckets)]
	fmt.Fprintf(w, "%s_bucket{integration=%q,le=\"+Inf\"} %d\n", name, integ, cum)
	fmt.Fprintf(w, "%s_sum{integration=%q} %f\n", name, integ, sum)
	fmt.Fprintf(w, "%s_count{integration=%q} %d\n", name, integ, cum)
}

func (m *durationMetric) Record(integration string, d time.Duration) {
	m.mu.Lock()
	h, ok := m.hists[integration]
	if !ok {
		h = newHistogram()
		m.hists[integration] = h
		m.exp.Set(integration, h)
	}
	m.mu.Unlock()
	h.Observe(d.Seconds())
}

func (m *durationMetric) Reset() {
	m.mu.Lock()
	m.exp.Init()
	m.hists = make(map[string]*histogram)
	m.mu.Unlock()
}

func (m *durationMetric) WriteProm(w http.ResponseWriter) {
	writePromType(w, m.name, "histogram")

	type histSnapshot struct {
		name string
		h    *histogram
	}

	m.mu.Lock()
	hists := make([]histSnapshot, 0, len(m.hists))
	for name, h := range m.hists {
		hists = append(hists, histSnapshot{name: name, h: h})
	}
	m.mu.Unlock()

	for _, hs := range hists {
		hs.h.writeProm(w, m.name, hs.name)
	}
}

// IncRequest increments the request counter for the integration.
func IncRequest(integration string) { requestCounts.Add(integration, 1) }

// IncRateLimit increments the rate limit counter for the integration.
func IncRateLimit(integration string) { rateLimitCounts.Add(integration, 1) }

// IncAuthFailure increments the auth failure counter for the integration.
func IncAuthFailure(integration string) { authFailureCounts.Add(integration, 1) }

// IncInternalResponse increments the counter for proxy-generated responses with
// a coarse reason label to keep cardinality bounded.
func IncInternalResponse(integration string, status int, reason string) {
	key := integration + metricKeySeparator + strconv.Itoa(status) + metricKeySeparator + reason
	internalResponseCounts.Add(key, 1)
}

// RecordStatus records the upstream status code for the integration.
func RecordStatus(integration string, status int) {
	key := integration + metricKeySeparator + strconv.Itoa(status)
	upstreamStatusCounts.Add(key, 1)
}

// RecordUpstreamRoundtripDuration records the duration from proxy handoff until
// AuthTranslator receives the upstream response.
func RecordUpstreamRoundtripDuration(integration string, d time.Duration) {
	upstreamRoundtripDurations.Record(integration, d)
}

// RecordEndToEndDuration records full request latency as observed by the
// AuthTranslator handler.
func RecordEndToEndDuration(integration string, d time.Duration) {
	endToEndDurations.Record(integration, d)
}

// RecordPreProxyDuration records request-side processing time before
// AuthTranslator proxies upstream or returns a local response.
func RecordPreProxyDuration(integration string, d time.Duration) {
	preProxyDurations.Record(integration, d)
}

// RecordResponseProcessingDuration records response-side processing time inside
// AuthTranslator after an upstream response is received and before streaming the
// body to the client begins.
func RecordResponseProcessingDuration(integration string, d time.Duration) {
	responseProcessingDurations.Record(integration, d)
}

func writePromType(w http.ResponseWriter, name, metricType string) {
	fmt.Fprintf(w, "# TYPE %s %s\n", name, metricType)
}

// expvar.Map.Do holds a read lock that blocks new keys. Release it before
// writing any samples to a potentially slow client.
func samples(m *expvar.Map) []expvar.KeyValue {
	var snapshot []expvar.KeyValue
	m.Do(func(kv expvar.KeyValue) { snapshot = append(snapshot, kv) })
	return snapshot
}

// WriteProm emits all Prometheus metrics to w in text format.
func WriteProm(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	writePromType(w, "authtranslator_requests_total", "counter")
	for _, kv := range samples(requestCounts) {
		fmt.Fprintf(w, "authtranslator_requests_total{integration=%q} %s\n", kv.Key, kv.Value.String())
	}
	upstreamRoundtripDurations.WriteProm(w)
	endToEndDurations.WriteProm(w)
	preProxyDurations.WriteProm(w)
	responseProcessingDurations.WriteProm(w)
	writePromType(w, "authtranslator_rate_limit_events_total", "counter")
	for _, kv := range samples(rateLimitCounts) {
		fmt.Fprintf(w, "authtranslator_rate_limit_events_total{integration=%q} %s\n", kv.Key, kv.Value.String())
	}
	writePromType(w, "authtranslator_auth_failures_total", "counter")
	for _, kv := range samples(authFailureCounts) {
		fmt.Fprintf(w, "authtranslator_auth_failures_total{integration=%q} %s\n", kv.Key, kv.Value.String())
	}
	writePromType(w, "authtranslator_internal_responses_total", "counter")
	for _, kv := range samples(internalResponseCounts) {
		parts := strings.SplitN(kv.Key, metricKeySeparator, 3)
		if len(parts) != 3 {
			continue
		}
		integ, code, reason := parts[0], parts[1], parts[2]
		fmt.Fprintf(w, "authtranslator_internal_responses_total{integration=%q,code=%q,reason=%q} %s\n", integ, code, reason, kv.Value.String())
	}
	writePromType(w, "authtranslator_upstream_responses_total", "counter")
	for _, kv := range samples(upstreamStatusCounts) {
		parts := strings.SplitN(kv.Key, metricKeySeparator, 2)
		if len(parts) != 2 {
			continue
		}
		integ, code := parts[0], parts[1]
		fmt.Fprintf(w, "authtranslator_upstream_responses_total{integration=%q,code=%q} %s\n", integ, code, kv.Value.String())
	}

	mu.RLock()
	ps := plugins
	mu.RUnlock()
	for _, p := range ps {
		p.WriteProm(w)
	}
}

// Handler writes Prometheus metrics to w enforcing optional basic auth.
func Handler(w http.ResponseWriter, r *http.Request, user, pass string) {
	if user != "" || pass != "" {
		u, p, ok := r.BasicAuth()
		matched := credentialMatch(user, u) & credentialMatch(pass, p)
		if user == "" || pass == "" || !ok || len(r.Header.Values("Authorization")) != 1 || matched != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="metrics"`)
			w.Header().Set("X-AT-Upstream-Error", "false")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.Error(w, "Unauthorized: invalid metrics credentials", http.StatusUnauthorized)
			return
		}
	}
	WriteProm(w)
}

func credentialMatch(expected, received string) int {
	a, b := sha256.Sum256([]byte(expected)), sha256.Sum256([]byte(received))
	return subtle.ConstantTimeCompare(a[:], b[:])
}
