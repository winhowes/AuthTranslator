package metrics

import (
	"net/http"
	"sync"
)

// Plugin can record custom metrics for each request and response.
type Plugin interface {
	OnRequest(integration string, r *http.Request)
	OnResponse(integration, caller string, r *http.Request, resp *http.Response)
	WriteProm(w http.ResponseWriter)
}

// resetter optionally clears a plugin's internal metrics state.
type resetter interface{ ResetMetrics() }

var (
	mu      sync.RWMutex
	plugins []Plugin
)

// Reset removes all registered plugins. Primarily used in tests.
func Reset() {
	mu.Lock()
	ps := plugins
	plugins = nil
	mu.Unlock()

	// Allow plugins to clear their own state if they implement ResetMetrics.
	for _, p := range ps {
		if r, ok := p.(resetter); ok {
			r.ResetMetrics()
		}
	}

	// Clear built-in metrics so tests start with a clean slate.
	requestCounts.Init()
	rateLimitCounts.Init()
	authFailureCounts.Init()
	internalResponseCounts.Init()
	upstreamStatusCounts.Init()
	upstreamRoundtripDurations.Reset()
	endToEndDurations.Reset()
	preProxyDurations.Reset()
	responseProcessingDurations.Reset()
}

// Register adds a metrics plugin.
func Register(p Plugin) {
	mu.Lock()
	// Publish a new slice so hot-path readers can take a snapshot without
	// allocating or holding the lock while invoking third-party plugins.
	plugins = append(plugins[:len(plugins):len(plugins)], p)
	mu.Unlock()
}

// OnRequest triggers all registered plugins for a new request.
func OnRequest(integration string, r *http.Request) {
	mu.RLock()
	ps := plugins
	mu.RUnlock()
	for _, p := range ps {
		p.OnRequest(integration, r)
	}
}

// OnResponse triggers all registered plugins for a completed response.
func OnResponse(integration, caller string, r *http.Request, resp *http.Response) {
	mu.RLock()
	ps := plugins
	mu.RUnlock()
	for _, p := range ps {
		p.OnResponse(integration, caller, r, resp)
	}
}
