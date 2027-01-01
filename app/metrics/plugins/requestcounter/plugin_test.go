package requestcounter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/winhowes/AuthTranslator/app/metrics"
)

func TestRequestCounter(t *testing.T) {
	metrics.Reset()
	rc := &requestCounter{}
	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	rc.OnRequest("foo", req)

	rr := httptest.NewRecorder()
	metrics.Handler(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil), "", "")
	if !strings.Contains(rr.Body.String(), `authtranslator_requests_total{integration="foo"} 1`) {
		t.Fatalf("request metric missing: %s", rr.Body.String())
	}
}
