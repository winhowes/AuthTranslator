package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/winhowes/AuthTranslator/app/metrics"
)

type hookPlugin struct {
	req  int
	resp int
}

func (h *hookPlugin) OnRequest(integ string, r *http.Request) {
	h.req++
}

func (h *hookPlugin) OnResponse(integ, caller string, r *http.Request, resp *http.Response) {
	h.resp++
}

func (*hookPlugin) WriteProm(http.ResponseWriter) {}

func TestMetricsHooks(t *testing.T) {
	metrics.Reset()
	t.Cleanup(metrics.Reset)
	hp := &hookPlugin{}
	metrics.Register(hp)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srv.Close()

	integ := Integration{Name: "metric", Destination: srv.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	req := httptest.NewRequest(http.MethodGet, "http://metric/foo", nil)
	req.Host = "metric"
	rr := httptest.NewRecorder()
	proxyHandler(rr, req)

	if rr.Header().Get("X-AT-Upstream-Error") != "true" {
		t.Fatal("missing upstream error header")
	}

	if hp.req != 1 {
		t.Fatalf("expected request hook 1, got %d", hp.req)
	}
	if hp.resp != 1 {
		t.Fatalf("expected response hook 1, got %d", hp.resp)
	}
}

type streamingHook struct {
	hookPlugin
	inspected chan bool
}

func (h *streamingHook) OnResponse(_ string, _ string, _ *http.Request, resp *http.Response) {
	snapshot, err := metrics.GetResponseBody(resp)
	h.inspected <- snapshot != nil || err != nil
}

func TestMetricsHookPreservesStreaming(t *testing.T) {
	metrics.Reset()
	t.Cleanup(metrics.Reset)
	h := &streamingHook{inspected: make(chan bool, 1)}
	metrics.Register(h)

	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		select {
		case <-release:
			io.WriteString(w, "last")
		case <-r.Context().Done():
		}
	}))
	defer backend.Close()
	i := &Integration{Name: "metric-stream", Destination: backend.URL, InRateLimit: 10, OutRateLimit: 10}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	frontend := httptest.NewServer(http.HandlerFunc(serveRequest))
	defer frontend.Close()
	defer resume()
	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequest(http.MethodGet, frontend.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-AT-Int", i.Name)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != "first" {
		t.Fatalf("missing first chunk: %q %v", buf, err)
	}
	select {
	case inspected := <-h.inspected:
		if inspected {
			t.Error("inspected a streaming response")
		}
	default:
		t.Error("metrics hook did not run before proxying")
	}
	resume()
	if rest, err := io.ReadAll(resp.Body); err != nil || string(rest) != "last" {
		t.Fatalf("lost remainder of stream: %q %v", rest, err)
	}
}
