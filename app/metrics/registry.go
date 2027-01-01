package metrics

import (
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
)

// Plugin publishes metrics. Implement RequestObserver, ResponseObserver
// or both to receive events from the proxy.
type Plugin interface {
	WriteProm(w http.ResponseWriter)
}

type RequestObserver interface {
	OnRequest(integration string, r *http.Request)
}

type ResponseObserver interface {
	OnResponse(integration, caller string, r *http.Request, resp *http.Response)
}

// resetter optionally clears a plugin's internal metrics state.
type resetter interface{ ResetMetrics() }

type registration struct{ Plugin }

// Registration changes are rare. Build immutable callback lists once,
// then let readers and callbacks run without holding the writer lock.
type pluginSet struct {
	all       []*registration
	requests  []RequestObserver
	responses []ResponseObserver
}

var (
	mu     sync.Mutex
	active atomic.Pointer[pluginSet]
)

func init() {
	active.Store(&pluginSet{})
}

func publish(all []*registration) {
	next := &pluginSet{all: all}
	for _, p := range all {
		if observer, ok := p.Plugin.(RequestObserver); ok {
			next.requests = append(next.requests, observer)
		}
		if observer, ok := p.Plugin.(ResponseObserver); ok {
			next.responses = append(next.responses, observer)
		}
	}
	active.Store(next)
}

// Reset removes all registered plugins. Primarily used in tests.
func Reset() {
	mu.Lock()
	ps := active.Swap(&pluginSet{}).all
	mu.Unlock()

	// Allow plugins to clear their own state if they implement ResetMetrics.
	for _, p := range ps {
		if r, ok := p.Plugin.(resetter); ok {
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

// Register adds a plugin and returns an idempotent function that removes
// just this registration. In-flight callbacks retain their original snapshot.
func Register(p Plugin) func() {
	entry := &registration{p}
	mu.Lock()
	publish(append(slices.Clip(active.Load().all), entry))
	mu.Unlock()
	return func() {
		mu.Lock()
		defer mu.Unlock()
		plugins := active.Load().all
		if i := slices.Index(plugins, entry); i >= 0 {
			publish(slices.Delete(slices.Clone(plugins), i, i+1))
		}
	}
}

// HasRequestObservers lets the proxy skip preparing a request for
// instrumentation when plugins only observe responses or scrapes.
func HasRequestObservers() bool { return len(active.Load().requests) != 0 }

// OnRequest triggers the current request observers.
func OnRequest(integration string, r *http.Request) {
	for _, p := range active.Load().requests {
		p.OnRequest(integration, r)
	}
}

// OnResponse triggers the current response observers.
func OnResponse(integration, caller string, r *http.Request, resp *http.Response) {
	for _, p := range active.Load().responses {
		p.OnResponse(integration, caller, r, resp)
	}
}
