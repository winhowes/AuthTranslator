//go:build example

package example

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/winhowes/AuthTranslator/app/metrics"
)

func TestTokenCounter(t *testing.T) {
	metrics.Reset()
	tc := &tokenCounter{}
	metrics.Register(tc)

	body := `{"usage":{"total_tokens":42}}`
	resp := &http.Response{Body: io.NopCloser(strings.NewReader(body))}
	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	tc.OnResponse("openai", "caller", req, resp)

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}
	if string(b) != body {
		t.Fatalf("expected body %q, got %q", body, string(b))
	}

	rr := httptest.NewRecorder()
	metrics.Handler(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil), "", "")
	if !strings.Contains(rr.Body.String(), "# TYPE authtranslator_tokens_total counter") {
		t.Fatalf("token metric type missing: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `authtranslator_tokens_total{caller="caller"} 42`) {
		t.Fatalf("token metric missing: %s", rr.Body.String())
	}
}

func exampleResponse(data string) *http.Response {
	return &http.Response{ContentLength: int64(len(data)), Body: io.NopCloser(strings.NewReader(data))}
}

func TestTokenCounterInvalidAndSkippedResponses(t *testing.T) {
	tc := &tokenCounter{}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	tc.OnRequest("other", req)
	tc.OnResponse("other", "caller", req, exampleResponse(`{"usage":{"total_tokens":42}}`))
	huge := exampleResponse("")
	huge.ContentLength = metrics.MaxResponseBodySize + 1
	tc.OnResponse("openai", "caller", req, huge)
	for _, body := range []string{"", `{}`, `{"usage":{"total_tokens":-1}}`, `{"usage":{"total_tokens":0}}`} {
		tc.OnResponse("openai", "caller", req, exampleResponse(body))
	}
	rr := httptest.NewRecorder()
	tc.WriteProm(rr)
	if rr.Body.Len() != 0 {
		t.Errorf("unexpected counters: %q", rr.Body.String())
	}
}

func TestTokenCounterBoundedAndReset(t *testing.T) {
	tc := &tokenCounter{}
	add := func(caller string, tokens uint64) {
		tc.OnResponse("openai", caller, nil, exampleResponse(fmt.Sprintf(`{"usage":{"total_tokens":%d}}`, tokens)))
	}
	for i := range maxCallers {
		add(fmt.Sprintf("caller%d", i), 1)
	}
	add("new", 5)
	add(strings.Repeat("a", 257), 2)
	add("caller0", 4)
	add("caller0", math.MaxUint64)
	if len(tc.totals) != maxCallers+1 || tc.totals[""] != 7 || tc.totals["caller0"] != 5 {
		t.Fatalf("unexpected counter state: %d labels, overflow %d, first %d", len(tc.totals), tc.totals[""], tc.totals["caller0"])
	}
	tc.ResetMetrics()
	if len(tc.totals) != 0 {
		t.Error("counters not reset")
	}
}
