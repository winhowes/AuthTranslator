package metrics

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHistogramString(t *testing.T) {
	h := new(histogram)
	h.Observe(0.2)
	h.Observe(1)

	var data struct {
		Buckets map[string]uint64 `json:"buckets"`
		Sum     float64           `json:"sum"`
		Count   uint64            `json:"count"`
	}
	if err := json.Unmarshal([]byte(h.String()), &data); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if math.Abs(data.Sum-1.2) > 1e-9 {
		t.Fatalf("expected sum 1.2, got %v", data.Sum)
	}
	if data.Count != 2 {
		t.Fatalf("expected count 2, got %d", data.Count)
	}

	want := map[string]uint64{
		"0.1":  0,
		"0.25": 1,
		"0.5":  1,
		"1":    2,
		"2.5":  2,
		"5":    2,
		"10":   2,
		"+Inf": 2,
	}
	if !reflect.DeepEqual(data.Buckets, want) {
		t.Fatalf("buckets mismatch: %#v", data.Buckets)
	}
}

func TestHistogramWriteProm(t *testing.T) {
	h := new(histogram)
	h.Observe(0.2)
	h.Observe(1)

	body := h.appendProm(nil, "authtranslator_upstream_roundtrip_duration_seconds", "foo")
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) != 10 {
		t.Fatalf("expected 10 lines, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "le=\"0.1\"") || !strings.HasSuffix(lines[0], " 0") {
		t.Fatalf("unexpected first line: %s", lines[0])
	}
	if !strings.HasPrefix(lines[8], "authtranslator_upstream_roundtrip_duration_seconds_sum{integration=\"foo\"}") {
		t.Fatalf("missing sum line")
	}
	if !strings.HasSuffix(lines[9], " 2") {
		t.Fatalf("missing count line")
	}
}

func TestConcurrentDurationRecording(t *testing.T) {
	m := endToEndDurations
	m.Reset()
	t.Cleanup(m.Reset)
	const workers = 24
	const rounds = 200
	start := make(chan struct{})
	var group sync.WaitGroup
	for range workers {
		group.Go(func() {
			<-start
			for range rounds {
				m.Record("tenant", time.Second)
			}
		})
	}
	close(start)
	for range 12 {
		m.WriteProm(httptest.NewRecorder())
	}
	group.Wait()
	var snapshot struct {
		Count   uint64
		Buckets map[string]uint64
		Sum     float64
	}
	if err := json.Unmarshal([]byte(m.Get("tenant").String()), &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.Count != workers*rounds || snapshot.Buckets["1"] != snapshot.Count || snapshot.Buckets["+Inf"] != snapshot.Count || snapshot.Sum != float64(snapshot.Count) {
		t.Fatalf("inconsistent duration snapshot: %+v", snapshot)
	}
	rec := httptest.NewRecorder()
	m.WriteProm(rec)
	if !strings.Contains(rec.Body.String(), fmt.Sprintf("%s_count{integration=\"tenant\"} %d\n", m.name, snapshot.Count)) {
		t.Errorf("metrics disagree: %s", rec.Body.String())
	}
	m.Reset()
	if m.Get("tenant") != nil {
		t.Fatal("reset retained a previous histogram")
	}
}

func BenchmarkDurationRecord(b *testing.B) {
	for _, n := range []int{1, 64} {
		b.Run(fmt.Sprintf("routes=%d", n), func(b *testing.B) {
			m := endToEndDurations
			m.Reset()
			b.Cleanup(m.Reset)
			names := make([]string, n)
			for i := range names {
				names[i] = fmt.Sprintf("tenant-%03d", i)
				m.Record(names[i], time.Millisecond)
			}
			var next atomic.Uint64
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				i := int(next.Add(1))
				for pb.Next() {
					m.Record(names[i%n], time.Millisecond)
					i++
				}
			})
		})
	}
}

func BenchmarkDurationScrape(b *testing.B) {
	for _, n := range []int{1, 512} {
		b.Run(fmt.Sprintf("routes=%d", n), func(b *testing.B) {
			m := endToEndDurations
			m.Reset()
			b.Cleanup(m.Reset)
			for i := range n {
				m.Record(fmt.Sprintf("tenant-%03d", i), time.Millisecond)
			}
			rec := httptest.NewRecorder()
			m.WriteProm(rec)
			b.SetBytes(int64(rec.Body.Len()))
			b.ReportAllocs()
			for b.Loop() {
				rec.Body.Reset()
				m.WriteProm(rec)
			}
		})
	}
}

func TestDurationResolution(t *testing.T) {
	m := preProxyDurations
	m.Reset()
	t.Cleanup(m.Reset)
	m.Record("api", 123*time.Nanosecond)
	w := httptest.NewRecorder()
	m.WriteProm(w)
	want := m.name + `_sum{integration="api"} 0.000000123`
	if !strings.Contains(w.Body.String(), want+"\n") {
		t.Errorf("lost sub-microsecond observation: %s", w.Body.String())
	}
}

func TestDurationExportBoundaries(t *testing.T) {
	m := upstreamRoundtripDurations
	m.Reset()
	t.Cleanup(m.Reset)
	name := strings.Repeat("large-", 90)
	m.Record(name, 100*time.Millisecond)
	m.Record(name, 100*time.Millisecond+1)
	m.Record(name, 11*time.Second)
	m.Record("small", time.Millisecond)
	w := httptest.NewRecorder()
	m.WriteProm(w)
	lines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
	if len(lines) != 22 {
		t.Fatalf("expected help, type and two histograms, got %d lines", len(lines))
	}
	for _, want := range []string{
		`_bucket{integration="` + name + `",le="0.1"} 1`,
		`_bucket{integration="` + name + `",le="0.25"} 2`,
		`_bucket{integration="` + name + `",le="10"} 2`,
		`_bucket{integration="` + name + `",le="+Inf"} 3`,
		`_count{integration="` + name + `"} 3`,
		`_count{integration="small"} 1`,
	} {
		if !strings.Contains(w.Body.String(), m.name+want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
}
