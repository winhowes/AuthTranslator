package metrics

import (
	"net/http"
	"sync"
	"testing"
)

// simple plugin that counts calls
type testPlugin struct {
	reqs  int
	resps int
}

func (p *testPlugin) OnRequest(integration string, r *http.Request) {
	p.reqs++
}

func (p *testPlugin) OnResponse(integration, caller string, r *http.Request, resp *http.Response) {
	p.resps++
}

func (*testPlugin) WriteProm(http.ResponseWriter) {}

type resetPlugin struct{ cleared bool }

func (*resetPlugin) OnRequest(string, *http.Request)                          {}
func (*resetPlugin) OnResponse(string, string, *http.Request, *http.Response) {}
func (*resetPlugin) WriteProm(http.ResponseWriter)                            {}
func (r *resetPlugin) ResetMetrics()                                          { r.cleared = true }

func TestRegistry(t *testing.T) {
	Reset()
	t.Cleanup(Reset)

	tp := &testPlugin{}
	Register(tp)

	req, _ := http.NewRequest(http.MethodGet, "http://example", nil)
	OnRequest("foo", req)
	OnResponse("foo", "caller", req, &http.Response{})

	if tp.reqs != 1 {
		t.Fatalf("expected 1 request call, got %d", tp.reqs)
	}
	if tp.resps != 1 {
		t.Fatalf("expected 1 response call, got %d", tp.resps)
	}
}

func TestResetClearsPlugins(t *testing.T) {
	Reset()
	t.Cleanup(Reset)

	rp := &resetPlugin{}
	Register(rp)
	Reset()
	if !rp.cleared {
		t.Fatal("reset did not call plugin ResetMetrics")
	}
}

func TestRemoveOnlyOneRegistration(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	p, other := &testPlugin{}, &testPlugin{}
	first := Register(p)
	Register(other)
	second := Register(p)
	first()
	first()
	OnRequest("one", nil)
	if p.reqs != 1 || other.reqs != 1 {
		t.Fatal("removed the wrong registration")
	}
	second()
	OnRequest("two", nil)
	if p.reqs != 1 || other.reqs != 2 {
		t.Fatal("unrelated registration did not survive")
	}
	Reset()
	Register(p)
	second()
	OnRequest("three", nil)
	if p.reqs != 2 {
		t.Fatal("stale cleanup removed a newer registration")
	}
}

type removingPlugin struct {
	testPlugin
	remove func()
}

func (p *removingPlugin) OnRequest(string, *http.Request) { p.remove() }

func TestRemoveDuringDispatch(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	p := &removingPlugin{}
	Register(p)
	peer := &testPlugin{}
	p.remove = Register(peer)
	Register(&testPlugin{})
	OnRequest("one", nil)
	OnRequest("two", nil)
	if peer.reqs != 1 {
		t.Errorf("in-flight snapshot changed, got %d calls", peer.reqs)
	}
}

func BenchmarkMetricCallbacks(b *testing.B) {
	for _, registered := range []bool{false, true} {
		name := "empty"
		if registered {
			name = "both"
		}
		b.Run(name, func(b *testing.B) {
			Reset()
			b.Cleanup(Reset)
			if registered {
				Register(&resetPlugin{})
			}
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					OnRequest("service", nil)
					OnResponse("service", "caller", nil, nil)
				}
			})
		})
	}
}

type responseObserver struct{ codes []int }

func (*responseObserver) WriteProm(http.ResponseWriter) {}
func (p *responseObserver) OnResponse(_, _ string, _ *http.Request, r *http.Response) {
	p.codes = append(p.codes, r.StatusCode)
}

func TestOptionalMetricHooks(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Register(&promPlugin{})
	responses := &responseObserver{}
	removeResponse := Register(responses)
	if HasRequestObservers() {
		t.Fatal("scrape and response plugins do not need the request target")
	}
	both := &testPlugin{}
	removeBoth := Register(both)
	if !HasRequestObservers() {
		t.Fatal("request observer was not registered")
	}
	OnRequest("demo", nil)
	OnResponse("demo", "", nil, &http.Response{StatusCode: 101})
	removeBoth()
	if HasRequestObservers() {
		t.Fatal("request observer was not removed")
	}
	OnResponse("demo", "", nil, &http.Response{StatusCode: 204})
	removeResponse()
	OnResponse("demo", "", nil, &http.Response{StatusCode: 400})
	if len(responses.codes) != 2 || responses.codes[0] != 101 || responses.codes[1] != 204 || both.reqs != 1 || both.resps != 1 {
		t.Fatalf("unexpected callbacks: %v, %+v", responses.codes, both)
	}
}

func TestConcurrentMetricHookChanges(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				remove := Register(&resetPlugin{})
				OnRequest("events", nil)
				OnResponse("events", "", nil, nil)
				remove()
				remove()
			}
		})
	}
	wg.Wait()
	if HasRequestObservers() || len(active.Load().all) != 0 {
		t.Fatal("unexpected remaining observers")
	}
}
