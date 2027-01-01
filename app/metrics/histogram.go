package metrics

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"
)

var durationBuckets = [...]float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type histogram struct {
	mu     sync.Mutex
	counts [len(durationBuckets) + 1]uint64 // Last slot is the overflow bucket.
	sum    float64
}

func (h *histogram) Observe(seconds float64) {
	index := sort.SearchFloat64s(durationBuckets[:], seconds)
	h.mu.Lock()
	h.counts[index]++
	h.sum += seconds
	h.mu.Unlock()
}

// Both exports use inclusive, cumulative counts from the same instant as
// the sum. Keep all formatting, allocation and I/O outside the lock.
func (h *histogram) snapshot() (counts [len(durationBuckets) + 1]uint64, sum float64) {
	h.mu.Lock()
	counts, sum = h.counts, h.sum
	h.mu.Unlock()
	for i := 1; i < len(counts); i++ {
		counts[i] += counts[i-1]
	}
	return counts, sum
}

func (h *histogram) String() string {
	counts, sum := h.snapshot()
	data := struct {
		Buckets map[string]uint64 `json:"buckets"`
		Sum     float64           `json:"sum"`
		Count   uint64            `json:"count"`
	}{
		Buckets: make(map[string]uint64, len(counts)),
		Sum:     sum,
		Count:   counts[len(durationBuckets)],
	}
	for i, b := range durationBuckets {
		data.Buckets[strconv.FormatFloat(b, 'f', -1, 64)] = counts[i]
	}
	data.Buckets["+Inf"] = data.Count
	buf, _ := json.Marshal(data)
	return string(buf)
}

func (h *histogram) appendProm(dst []byte, name, integration string) []byte {
	counts, sum := h.snapshot()
	labels := `{integration=` + strconv.Quote(integration)
	startSample := func(suffix string) {
		dst = append(dst, name...)
		dst = append(dst, suffix...)
		dst = append(dst, labels...)
	}
	for i, count := range counts {
		startSample("_bucket")
		dst = append(dst, `,le="`...)
		if i == len(durationBuckets) {
			dst = append(dst, "+Inf"...)
		} else {
			dst = strconv.AppendFloat(dst, durationBuckets[i], 'f', -1, 64)
		}
		dst = append(dst, `"} `...)
		dst = strconv.AppendUint(dst, count, 10)
		dst = append(dst, '\n')
	}
	startSample("_sum")
	dst = append(dst, "} "...)
	dst = strconv.AppendFloat(dst, sum, 'f', -1, 64)
	dst = append(dst, '\n')
	startSample("_count")
	dst = append(dst, "} "...)
	dst = strconv.AppendUint(dst, counts[len(durationBuckets)], 10)
	return append(dst, '\n')
}

type durationMetric struct {
	metricFamily
	mu sync.Mutex // Only creation and reset change the set of histograms.
}

func newDurationMetric(name, help string) *durationMetric {
	return &durationMetric{metricFamily: newMetricFamily(name, "histogram", help)}
}

func (m *durationMetric) Record(integration string, d time.Duration) {
	h, _ := m.Get(integration).(*histogram)
	if h == nil {
		h = m.loadOrCreate(integration)
	}
	h.Observe(d.Seconds())
}

func (m *durationMetric) loadOrCreate(integration string) *histogram {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Another request may have published this integration while we waited.
	h, _ := m.Get(integration).(*histogram)
	if h == nil {
		h = new(histogram)
		m.Set(integration, h)
	}
	return h
}

func (m *durationMetric) Reset() {
	m.mu.Lock()
	m.Init()
	m.mu.Unlock()
}

// Reuse space for one typical histogram. A longer label can grow the
// scratch slice for this scrape without retaining that allocation in the pool.
type histogramBuffer [2048]byte

var histogramBuffers = sync.Pool{New: func() any { return new(histogramBuffer) }}

func (m *durationMetric) WriteProm(w http.ResponseWriter) {
	_, _ = w.Write(m.metadata)
	entries := m.samples()
	if len(entries) == 0 {
		return
	}
	scratch := histogramBuffers.Get().(*histogramBuffer)
	defer histogramBuffers.Put(scratch)
	buf := scratch[:0]
	for _, kv := range entries {
		if h, ok := kv.Value.(*histogram); ok {
			buf = h.appendProm(buf[:0], m.name, kv.Key)
			_, _ = w.Write(buf)
		}
	}
}
