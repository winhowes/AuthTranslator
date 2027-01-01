package metrics

import (
	"crypto/sha256"
	"crypto/subtle"
	"expvar"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// metricKeySeparator joins expvar map key parts for metrics that need to
// serialize multiple labels into a single string key. We intentionally pick a
// character that integrations and the fixed internal reason labels cannot
// contain so parsing during Prometheus export stays unambiguous.
const metricKeySeparator = "|"

var (
	requestCounts               = newMetricFamily("authtranslator_requests_total", "counter", "Requests handled, including local rejections.")
	rateLimitCounts             = newMetricFamily("authtranslator_rate_limit_events_total", "counter", "Requests rejected by a caller or integration rate limit.")
	authFailureCounts           = newMetricFamily("authtranslator_auth_failures_total", "counter", "Incoming and outgoing authentication failures.")
	internalResponseCounts      = newMetricFamily("authtranslator_internal_responses_total", "counter", "Local proxy responses by status and reason.")
	upstreamStatusCounts        = newMetricFamily("authtranslator_upstream_responses_total", "counter", "Responses received from upstream by status.")
	upstreamRoundtripDurations  = newDurationMetric("authtranslator_upstream_roundtrip_duration_seconds", "Time from proxy handoff to upstream response headers.")
	endToEndDurations           = newDurationMetric("authtranslator_end_to_end_duration_seconds", "Time from request entry until the handler returns.")
	preProxyDurations           = newDurationMetric("authtranslator_pre_proxy_duration_seconds", "Time before upstream handoff or a local response.")
	responseProcessingDurations = newDurationMetric("authtranslator_response_processing_duration_seconds", "Time processing upstream headers and response hooks.")
	LastReloadTime              = expvar.NewString("authtranslator_last_reload")
)

func init() {
	LastReloadTime.Set(time.Now().Format(time.RFC3339))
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
	internalResponseCounts.addResponse(integration, status, reason)
}

// RecordStatus records the upstream status code for the integration.
func RecordStatus(integration string, status int) {
	upstreamStatusCounts.addResponse(integration, status)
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

// Keep names, metadata and the published expvar values together. The
// metadata lines are identical for every scrape.
type metricFamily struct {
	*expvar.Map
	name     string
	metadata []byte
}

func newMetricFamily(name, kind, help string) metricFamily {
	return metricFamily{
		Map:      expvar.NewMap(name),
		name:     name,
		metadata: fmt.Appendf(nil, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind),
	}
}

// Format only the numeric status and optional reason in scratch space.
// On hits, Get can use a temporary string. Map.Add owns the first key
// and handles concurrent misses without a separate counter index.
func (m *metricFamily) addResponse(integration string, status int, reasons ...string) {
	var buf [64]byte
	suffix := append(buf[:0], metricKeySeparator...)
	suffix = strconv.AppendInt(suffix, int64(status), 10)
	for _, reason := range reasons {
		suffix = append(suffix, metricKeySeparator...)
		suffix = append(suffix, reason...)
	}
	if count, ok := m.Get(integration + string(suffix)).(*expvar.Int); ok {
		count.Add(1)
		return
	}
	m.Add(integration+string(suffix), 1)
}

// expvar.Map.Do holds a read lock that blocks new keys. Release it before
// writing any samples to a potentially slow client.
func (m *metricFamily) samples() []expvar.KeyValue {
	var snapshot []expvar.KeyValue
	m.Do(func(kv expvar.KeyValue) { snapshot = append(snapshot, kv) })
	return snapshot
}

func (m *metricFamily) writeCounter(w http.ResponseWriter, labels ...string) {
	_, _ = w.Write(m.metadata)
	var buf []byte
samples:
	for _, kv := range m.samples() {
		rest := kv.Key
		buf = append(buf[:0], m.name...)
		buf = append(buf, '{')
		for i, key := range labels {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = append(buf, key...)
			buf = append(buf, '=')
			value := rest
			if i < len(labels)-1 {
				var ok bool
				value, rest, ok = strings.Cut(rest, metricKeySeparator)
				if !ok {
					continue samples
				}
			}
			buf = strconv.AppendQuote(buf, value)
		}
		buf = append(buf, "} "...)
		buf = append(buf, kv.Value.String()...)
		buf = append(buf, '\n')
		_, _ = w.Write(buf)
	}
}

// WriteProm emits all Prometheus metrics to w in text format.
func WriteProm(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	requestCounts.writeCounter(w, "integration")
	upstreamRoundtripDurations.WriteProm(w)
	endToEndDurations.WriteProm(w)
	preProxyDurations.WriteProm(w)
	responseProcessingDurations.WriteProm(w)
	rateLimitCounts.writeCounter(w, "integration")
	authFailureCounts.writeCounter(w, "integration")
	internalResponseCounts.writeCounter(w, "integration", "code", "reason")
	upstreamStatusCounts.writeCounter(w, "integration", "code")

	for _, p := range active.Load().all {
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
