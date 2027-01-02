package credentials

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/winhowes/AuthTranslator/app/internal/tokenbox"
)

// One shared entry with an expiring, compare-and-swap backend. Use a
// virtual clock so expiry and owner loss require no wall-clock sleeps.
type testAccessStore struct {
	mu            sync.Mutex
	raw, id       string
	until         time.Time
	reads, writes int
	readErr       error
	readOnly      bool
	failWrite     int
	loseReply     int
	afterWrite    func()
}

func (s *testAccessStore) open() AccessSession { return s }
func (*testAccessStore) Close()                {}

func (s *testAccessStore) Lookup(_ context.Context, id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	s.id = id
	if !s.until.IsZero() && !time.Now().Before(s.until) {
		s.raw = ""
	}
	return s.raw, s.readErr
}

func (s *testAccessStore) Replace(_ context.Context, id, version, value string, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	if s.readOnly || s.writes == s.failWrite {
		return false, errors.New("cannot write")
	}
	if s.id != id || s.raw[:min(AccessVersionSize, len(s.raw))] != version {
		s.writes--
		return false, nil
	}
	s.raw = value
	s.until = time.Now().Add(ttl)
	if s.afterWrite != nil {
		s.afterWrite()
	}
	if s.writes == s.loseReply {
		return false, errors.New("reply lost")
	}
	return true, nil
}

func testAccessKey() []byte {
	return tokenbox.Digest("synthetic client secret", "read")
}

func (s *testAccessStore) get(ctx context.Context, cache *Cache, fetch FetchToken) (string, error) {
	return cache.GetShared(ctx, s.open, func() (AccessGrant, error) {
		return AccessGrant{Key: testAccessKey(), Fetch: fetch}, nil
	})
}

func TestSharedTokenSingleFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const n = 32
		var backend testAccessStore
		var peers [n]Cache
		var issued atomic.Int32
		started, release := make(chan struct{}), make(chan struct{})
		get := func(cache *Cache) (string, error) {
			return backend.get(t.Context(), cache, func() (string, time.Time, error) {
				if issued.Add(1) == 1 {
					close(started)
				}
				<-release
				return "confidential-access", time.Now().Add(time.Minute), nil
			})
		}
		var wg sync.WaitGroup
		for i := range peers {
			wg.Go(func() {
				if token, err := get(&peers[i]); err != nil || token != "confidential-access" {
					t.Errorf("replica %d did not use the shared grant: %v", i, err)
				}
			})
		}
		<-started
		synctest.Wait()
		if issued.Load() != 1 || backend.reads < n || backend.writes != 1 {
			t.Fatal("replicas did not wait on a single claim")
		}
		close(release)
		wg.Wait()
		if issued.Load() != 1 || backend.writes != 2 || len(backend.id) != 64 ||
			strings.Contains(backend.raw, "confidential-access") || strings.Contains(backend.raw, "synthetic client secret") {
			t.Fatal("wrong number of issuer calls, writes or exposed secret")
		}
		for i := range peers {
			if !peers[i].token.Load().refreshAt.Equal(backend.until) ||
				!peers[i].token.Load().exp.Equal(backend.until.Add(6*time.Second)) {
				t.Errorf("peer %d extended the original lifetime", i)
			}
		}
		reads := backend.reads
		for i := range peers {
			token, err := peers[i].GetShared(t.Context(), nil, nil)
			if err != nil || token != "confidential-access" {
				t.Error("local hit failed", err)
			}
		}
		if reads != backend.reads {
			t.Fatal("contacted Redis for a local hit")
		}
	})
}

func TestSharedTokenLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s testAccessStore
		var a, b Cache
		var calls int
		fetch := func() (string, time.Time, error) {
			calls++
			return fmt.Sprintf("token-%d", calls), time.Now().Add(time.Minute), nil
		}
		want := func(cache *Cache, expected string) {
			t.Helper()
			if got, err := s.get(t.Context(), cache, fetch); err != nil || got != expected {
				t.Fatalf("expected %s, got %s (%v)", expected, got, err)
			}
		}
		want(&a, "token-1")
		time.Sleep(53 * time.Second)
		want(&b, "token-1")
		time.Sleep(time.Second)
		want(&b, "token-2")
		want(&a, "token-2")
		if calls != 2 {
			t.Fatal("shared early refresh was not reused")
		}
		// A temporary provider failure may use the old local token only
		// until its actual expiry. It must not publish the old token again.
		unavailable := errors.New("unavailable")
		fail := func() (string, time.Time, error) { return "", time.Time{}, unavailable }
		time.Sleep(54 * time.Second)
		if got, err := s.get(t.Context(), &a, fail); got != "token-2" || err != nil || s.raw != "" {
			t.Fatal("lost local fallback or shared stale result", err)
		}
		time.Sleep(6 * time.Second)
		if got, err := s.get(t.Context(), &a, fail); got != "" || err != unavailable {
			t.Fatal("used expired fallback", err)
		}
	})
}

func TestSharedTokenInvalidation(t *testing.T) {
	var a, b, c Cache
	var s testAccessStore
	count := 0
	get := func(cache *Cache, want string) {
		t.Helper()
		got, err := s.get(t.Context(), cache, func() (string, time.Time, error) {
			count++
			return fmt.Sprintf("token-%d", count), time.Now().Add(time.Hour), nil
		})
		if err != nil || got != want {
			t.Fatal("unexpected token after 401", got, err)
		}
	}
	get(&a, "token-1")
	get(&b, "token-1")
	a.Invalidate("Bearer another", "Bearer ")
	get(&c, "token-1")
	a.Invalidate("Bearer token-1", "Bearer ")
	if s.raw != "" {
		t.Fatal("did not remove rejected record")
	}
	get(&a, "token-2")
	b.Invalidate("Bearer token-1", "Bearer ")
	get(&b, "token-2")
	c.Invalidate("Bearer token-1", "Bearer ")
	get(&Cache{}, "token-2")
	// Simulate a missed deletion. The next local request still refuses
	// that exact generation and replaces it conditionally.
	s.failWrite = s.writes + 1
	b.Invalidate("Bearer token-2", "Bearer ")
	if s.raw == "" {
		t.Fatal("expected a missed deletion")
	}
	get(&b, "token-3")
	a.Invalidate("Bearer token-2", "Bearer ")
	get(&a, "token-3")
}

func TestSharedTokenFailures(t *testing.T) {
	failure := errors.New("credentials unavailable")
	var cache Cache
	for _, tc := range []struct {
		grant AccessGrant
		err   error
	}{
		{AccessGrant{}, failure},
		{AccessGrant{Key: []byte("bad")}, nil},
	} {
		if got, err := cache.GetShared(t.Context(), nil, func() (AccessGrant, error) { return tc.grant, tc.err }); got != "" || err == nil {
			t.Fatal("used invalid credentials")
		}
	}
	for name, b := range map[string]*testAccessStore{
		"lookup":  {readErr: failure},
		"acquire": {failWrite: 1},
		"publish": {failWrite: 2},
	} {
		t.Run(name, func(t *testing.T) {
			var c Cache
			calls := 0
			for range 2 {
				got, err := b.get(t.Context(), &c, func() (string, time.Time, error) {
					calls++
					return "local", time.Now().Add(time.Minute), nil
				})
				if err != nil || got != "local" || calls != 1 || b.raw != "" {
					t.Fatal("cache outage blocked, stranded or replayed the grant", err)
				}
			}
		})
	}
	for _, value := range []string{"bad\ntoken", "expired"} {
		var b testAccessStore
		got, err := b.get(t.Context(), &cache, func() (string, time.Time, error) {
			exp := time.Now().Add(time.Minute)
			if value == "expired" {
				exp = time.Now()
			}
			return value, exp, nil
		})
		if got != "" || err == nil || b.raw != "" {
			t.Fatal("published invalid provider response")
		}
	}
}

func TestSharedTokenWaitAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		box, err := tokenbox.New(testAccessKey())
		if err != nil {
			t.Fatal(err)
		}
		s := testAccessStore{raw: box.Seal(nil)}
		var c Cache
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if got, err := s.get(ctx, &c, nil); got != "" || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("did not cancel waiting for another replica", err)
		}
		s.until = time.Now().Add(fillLease)
		if got, err := s.get(t.Context(), &c, func() (string, time.Time, error) {
			return "recovered", time.Now().Add(time.Minute), nil
		}); err != nil || got != "recovered" {
			t.Fatal("did not take over an abandoned fill", err)
		}
		if s.reads > 230 {
			t.Fatal("polled too aggressively")
		}
		canceled, stop := context.WithCancel(t.Context())
		defer stop()
		s = testAccessStore{afterWrite: stop, loseReply: 1}
		if got, err := s.get(canceled, &Cache{}, nil); got != "" || !errors.Is(err, context.Canceled) || s.raw != "" {
			t.Fatal("canceled owner did not release its fill", err)
		}
	})
}

func TestSharedTokenInvalidRecords(t *testing.T) {
	box, err := tokenbox.New(testAccessKey())
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Minute)
	record := func(refresh time.Time, token string) string {
		raw := binary.BigEndian.AppendUint64(nil, uint64(exp.UnixMilli()))
		raw = binary.BigEndian.AppendUint64(raw, uint64(refresh.UnixMilli()))
		return box.Seal(append(raw, token...))
	}
	for name, raw := range map[string]string{
		"truncated":         "torn",
		"empty":             box.Seal([]byte("short")),
		"stale":             record(time.Now(), "stale"),
		"invalid deadlines": record(exp.Add(time.Second), "invalid"),
		"unsafe header":     record(exp, "bad\nvalue"),
	} {
		t.Run(name, func(t *testing.T) {
			s := testAccessStore{raw: raw}
			got, err := s.get(t.Context(), &Cache{}, func() (string, time.Time, error) {
				return "replaced", exp, nil
			})
			if got != "replaced" || err != nil || s.raw == raw {
				t.Fatal("accepted or retained unusable record", err)
			}
		})
	}
}

func TestSharedTokenLostReplies(t *testing.T) {
	for _, write := range []int{1, 2} {
		s := testAccessStore{loseReply: write}
		calls := 0
		for range 2 {
			got, err := s.get(t.Context(), &Cache{}, func() (string, time.Time, error) {
				calls++
				return "shared", time.Now().Add(time.Minute), nil
			})
			if err != nil || got != "shared" || calls != 1 || s.raw == "" {
				t.Fatalf("lost reply to write %d stranded or repeated a grant: %v", write, err)
			}
		}
	}
}

func TestLateSharedTokenPublisher(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var stale Cache
		s := testAccessStore{}
		first, err := s.get(t.Context(), &stale, func() (string, time.Time, error) {
			time.Sleep(fillLease + time.Second)
			second, err := s.get(t.Context(), &Cache{}, func() (string, time.Time, error) {
				return "new", time.Now().Add(time.Minute), nil
			})
			if second != "new" || err != nil {
				t.Fatal("new owner could not publish", err)
			}
			return "old", time.Now().Add(time.Minute), nil
		})
		if first != "old" || err != nil || stale.token.Load().shared != nil {
			t.Fatal("late publisher claimed another record", err)
		}
		stale.Invalidate("Bearer old", "Bearer ")
		if got, err := s.get(t.Context(), &Cache{}, nil); err != nil || got != "new" {
			t.Fatal("late publisher clobbered the new record", err)
		}
	})
}

func BenchmarkSharedTokenLocalHit(b *testing.B) {
	var c Cache
	var s testAccessStore
	if _, err := s.get(b.Context(), &c, func() (string, time.Time, error) {
		return "cached", time.Now().Add(time.Hour), nil
	}); err != nil {
		b.Fatal(err)
	}
	ctx, open := b.Context(), s.open
	b.ReportAllocs()
	for b.Loop() {
		if token, err := c.GetShared(ctx, open, nil); err != nil || token != "cached" {
			b.Fatal("missed hot cache", err)
		}
	}
}

func TestSharedTokenObservation(t *testing.T) {
	var s testAccessStore
	var hits, calls int
	get := func(c *Cache) {
		t.Helper()
		_, err := c.GetShared(t.Context(), s.open, func() (AccessGrant, error) {
			return AccessGrant{
				Key:     testAccessKey(),
				Observe: func() { hits++ },
				Fetch: func() (string, time.Time, error) {
					calls++
					return "access", time.Now().Add(time.Hour), nil
				},
			}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	s.raw = "unauthenticated"
	get(&Cache{})
	peer := &Cache{}
	get(peer)
	get(peer)
	if hits != 1 || calls != 1 {
		t.Fatal("invalid data or a local hit counted as an authenticated shared hit")
	}
}

func TestReadOnlyCacheDoesNotRestoreRejectedToken(t *testing.T) {
	var c Cache
	var s testAccessStore
	calls := 0
	get := func(want string) {
		t.Helper()
		got, err := s.get(t.Context(), &c, func() (string, time.Time, error) {
			calls++
			return fmt.Sprintf("token-%d", calls), time.Now().Add(time.Hour), nil
		})
		if err != nil || got != want {
			t.Fatalf("got %q, want %q (%v)", got, want, err)
		}
	}
	get("token-1")
	s.readOnly = true
	c.Invalidate("Bearer token-1", "Bearer ")
	get("token-2")
	c.Invalidate("Bearer token-2", "Bearer ")
	s.readOnly = false
	get("token-3")
	if got, err := s.get(t.Context(), &Cache{}, nil); err != nil || got != "token-3" {
		t.Fatal("failed to share a fresh credential after recovery", err)
	}
}

func TestAmbiguousClaimDuringOutage(t *testing.T) {
	s := testAccessStore{loseReply: 1}
	s.afterWrite = func() { s.readErr = errors.New("offline") }
	var local Cache
	got, err := s.get(t.Context(), &local, func() (string, time.Time, error) {
		return "local", time.Now().Add(time.Minute), nil
	})
	if err != nil || got != "local" || local.token.Load().shared != nil || s.raw != "" {
		t.Fatal("uncertain ownership stranded the claim or published a local token", err)
	}
}
