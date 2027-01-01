//go:build example

package example

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"sync"

	"github.com/winhowes/AuthTranslator/app/metrics"
)

// Keep a bounded number of caller labels. A blank label aggregates
// unusually long identities and new callers above the limit.
const maxCallers = 256

type tokenCounter struct {
	mu     sync.Mutex
	totals map[string]uint64
}

func (t *tokenCounter) OnRequest(string, *http.Request) {}

func (t *tokenCounter) OnResponse(integ, caller string, r *http.Request, resp *http.Response) {
	if integ != "openai" {
		return
	}
	data, err := metrics.GetResponseBody(resp)
	if err != nil {
		return
	}
	var body struct {
		Usage struct {
			TotalTokens uint64 `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(data, &body); err != nil || body.Usage.TotalTokens == 0 {
		return
	}
	t.mu.Lock()
	if t.totals == nil {
		t.totals = make(map[string]uint64)
	}
	if _, known := t.totals[caller]; !known && (len(t.totals) >= maxCallers || len(caller) > 256) {
		caller = ""
	}
	if value := body.Usage.TotalTokens; value <= math.MaxUint64-t.totals[caller] {
		t.totals[caller] += value
	}
	t.mu.Unlock()
}

func (t *tokenCounter) WriteProm(w http.ResponseWriter) {
	t.mu.Lock()
	totals := maps.Clone(t.totals)
	t.mu.Unlock()
	if len(totals) == 0 {
		return
	}
	fmt.Fprintln(w, "# HELP authtranslator_tokens_total Tokens reported by completed OpenAI responses.")
	fmt.Fprintln(w, "# TYPE authtranslator_tokens_total counter")
	for caller, total := range totals {
		fmt.Fprintf(w, "authtranslator_tokens_total{caller=%q} %d\n", caller, total)
	}
}

// ResetMetrics clears the in-memory counters. Mainly used in tests.
func (t *tokenCounter) ResetMetrics() {
	t.mu.Lock()
	t.totals = nil
	t.mu.Unlock()
}

func init() { metrics.Register(&tokenCounter{}) }
