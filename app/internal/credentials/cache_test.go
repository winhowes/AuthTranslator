package credentials

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestTokenRefreshTime(t *testing.T) {
	now := time.Unix(1000, 0)

	if got := tokenRefreshTime(now, now.Add(-time.Second)); !got.Equal(now) {
		t.Fatalf("expired token should refresh now, got %s", got)
	}
	if got := tokenRefreshTime(now, now.Add(time.Nanosecond)); !got.Equal(now.Add(time.Nanosecond)) {
		t.Fatalf("sub-nanosecond skew should refresh at expiry, got %s", got)
	}
	if got := tokenRefreshTime(now, now.Add(30*time.Second)); !got.Equal(now.Add(27 * time.Second)) {
		t.Fatalf("short-lived token refreshAt should use proportional skew, got %s", got)
	}
	if got := tokenRefreshTime(now, now.Add(time.Hour)); !got.Equal(now.Add(59 * time.Minute)) {
		t.Fatalf("long-lived token refreshAt should cap skew, got %s", got)
	}
}

func TestTokenUsable(t *testing.T) {
	now := time.Now()
	if newTokenSnapshot(cachedToken{}, "").usable(now) {
		t.Fatal("empty token should not be usable")
	}
	if newTokenSnapshot(cachedToken{accessToken: "tok", exp: now}, "").usable(now) {
		t.Fatal("token at expiry should not be usable")
	}
	if !newTokenSnapshot(cachedToken{accessToken: "tok", exp: now.Add(time.Second)}, "").usable(now) {
		t.Fatal("unexpired token should be usable")
	}
}

func TestCacheWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache Cache
		started, release := make(chan struct{}), make(chan struct{})
		failure := errors.New("unavailable")
		fetch := func() (string, time.Time, error) {
			close(started)
			<-release
			return "", time.Time{}, failure
		}
		get := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() { _, err := cache.Get(ctx, fetch); done <- err }()
			return done
		}
		first := get(t.Context())
		<-started
		other := get(t.Context())
		ctx, cancel := context.WithCancel(t.Context())
		waiter := get(ctx)
		synctest.Wait()
		cancel()
		if err := <-waiter; err != context.Canceled {
			t.Fatal("waiter remained blocked", err)
		}
		if err := <-get(ctx); err != context.Canceled {
			t.Fatal("canceled context initiated a fetch", err)
		}
		close(release)
		if <-first != failure || <-other != failure {
			t.Fatal("concurrent callers did not share the refresh error")
		}
	})
}

func TestInvalidationDuringRefresh(t *testing.T) {
	var cache Cache
	cache.token.Store(newTokenSnapshot(cachedToken{accessToken: "new", exp: time.Now().Add(time.Minute)}, "Bearer "))
	cache.Invalidate("Bearer old", "Bearer ")
	if cache.token.Load().accessToken != "new" {
		t.Fatal("delayed response removed newer credential")
	}
	ready, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	failure := errors.New("provider unavailable")
	go func() {
		_, err := cache.Get(t.Context(), func() (string, time.Time, error) {
			close(ready)
			<-release
			return "", time.Time{}, failure
		})
		done <- err
	}()
	<-ready
	cache.Invalidate("Bearer new", "Bearer ")
	close(release)
	if err := <-done; err != failure || cache.token.Load() != nil {
		t.Fatal("fallback resurrected a rejected credential", err)
	}
}

func TestRefreshLeaderCancellationIsLocal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache Cache
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started := make(chan struct{})
		first := make(chan error, 1)
		go func() {
			_, err := cache.Get(ctx, func() (string, time.Time, error) {
				close(started)
				<-ctx.Done()
				return "", time.Time{}, errors.New("unable to resolve credential")
			})
			first <- err
		}()
		<-started
		waiting := make(chan string, 1)
		go func() {
			got, err := cache.Get(t.Context(), func() (string, time.Time, error) {
				return "fresh", time.Now().Add(time.Hour), nil
			})
			if err != nil {
				t.Error(err)
			}
			waiting <- got
		}()
		synctest.Wait()
		cancel()
		if <-first != context.Canceled || <-waiting != "fresh" {
			t.Fatal("canceled request disrupted a live caller")
		}
	})
}

func TestRejectInvalidTokens(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		token string
		ttl   time.Duration
	}{
		{"", time.Hour}, {"token", -time.Second}, {"line\r\nbreak", time.Hour}, {"a b", time.Hour},
	} {
		var c Cache
		if got, err := c.GetHeader(t.Context(), "Bearer ", func() (string, time.Time, error) { return tc.token, now.Add(tc.ttl), nil }); err == nil || got != "" || c.token.Load() != nil {
			t.Fatal("invalid token was sent or cached")
		}
	}
}

func TestRefreshFallbackStopsAtExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache Cache
		hits := 0
		failure := errors.New("provider down")
		fetch := func() (string, time.Time, error) {
			hits++
			if hits == 1 {
				return "current", time.Now().Add(30 * time.Second), nil
			}
			return "", time.Time{}, failure
		}
		var first *tokenSnapshot
		var initialRefresh time.Time
		for i, delay := range []time.Duration{0, time.Second, 26 * time.Second, 500 * time.Millisecond} {
			time.Sleep(delay)
			if got, err := cache.Get(t.Context(), fetch); err != nil || got != "current" {
				t.Fatalf("failed at step %d", i)
			}
			if i == 0 {
				first = cache.token.Load()
				initialRefresh = first.refreshAt
			}
		}
		if first.refreshAt != initialRefresh || !cache.token.Load().refreshAt.After(initialRefresh) {
			t.Fatal("retry must publish a new deadline without modifying existing readers' snapshot")
		}
		if hits != 2 {
			t.Fatalf("got %d provider calls", hits)
		}
		time.Sleep(2500 * time.Millisecond)
		if got, err := cache.Get(t.Context(), fetch); got != "" || err != failure {
			t.Fatal("expired fallback used", err)
		}
	})
}

func TestDetachedRefreshFailure(t *testing.T) {
	var cache Cache
	// A caller with an active request still sees the redacted provider
	// failure and can distinguish a timeout from other failures.
	_, err := cache.Get(t.Context(), func() (string, time.Time, error) {
		return "", time.Time{}, DetachedError{Err: context.DeadlineExceeded}
	})
	if !errors.Is(err, context.DeadlineExceeded) || err.Error() != context.DeadlineExceeded.Error() {
		t.Fatal("lost the provider timeout", err)
	}
}

func TestProviderTimeoutIsShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Cache
		const n = 32
		results := make(chan error, n)
		calls := 0
		for range n {
			go func() {
				_, err := c.Get(t.Context(), func() (string, time.Time, error) {
					calls++
					time.Sleep(time.Second)
					return "", time.Time{}, context.DeadlineExceeded
				})
				results <- err
			}()
		}
		start := time.Now()
		for range n {
			if err := <-results; err != context.DeadlineExceeded {
				t.Fatal(err)
			}
		}
		if calls != 1 || time.Since(start) != time.Second {
			t.Fatalf("%d concurrent requests made %d calls over %s", n, calls, time.Since(start))
		}
		got, err := c.Get(t.Context(), func() (string, time.Time, error) { return "recovered", time.Now().Add(time.Hour), nil })
		if err != nil || got != "recovered" {
			t.Fatal("subsequent request could not retry", err)
		}
	})
}

func TestCanceledLeaderPublishesOnlyToLiveWaiters(t *testing.T) {
	var c Cache
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	token, err := c.Get(ctx, func() (string, time.Time, error) { cancel(); return "new", time.Now().Add(time.Hour), nil })
	if err != context.Canceled || token != "" {
		t.Fatal("canceled leader received credentials")
	}
	token, err = c.Get(t.Context(), func() (string, time.Time, error) { t.Fatal("refetched a usable token"); return "", time.Time{}, nil })
	if err != nil || token != "new" {
		t.Fatal("fresh token unavailable to live callers", err)
	}
}

func TestOptionalExpiryAppliesOnlyToOneRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Cache
		calls := 0
		fetch := func() (string, time.Time, error) {
			calls++
			time.Sleep(time.Second)
			return "opaque", time.Time{}, nil
		}
		if token, err := c.Get(t.Context(), fetch); err == nil || token != "" {
			t.Fatal("ordinary refresh accepted a missing expiry")
		}
		temporary := Cache{allowMissingExpiry: true}
		get := func() {
			if token, err := temporary.Get(t.Context(), fetch); err != nil || token != "opaque" {
				t.Errorf("missing temporary token: %v", err)
			}
		}
		for range 16 {
			go get()
		}
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if calls != 2 || temporary.token.Load() != nil {
			t.Fatal("did not share a single temporary token")
		}
		get()
		if calls != 3 {
			t.Fatal("retained a temporary token after its refresh")
		}
	})
}

func TestCacheConcurrentRetirement(t *testing.T) {
	var cache Cache
	var calls atomic.Int32
	fetch := func() (string, time.Time, error) {
		return fmt.Sprintf("access-%d", calls.Add(1)), time.Now().Add(time.Hour), nil
	}
	ctx := t.Context()
	for round := 1; round <= 8; round++ {
		expected := fmt.Sprintf("access-%d", round)
		stale := fmt.Sprintf("access-%d", round-1)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() {
				<-start
				// A late rejection must not invalidate the new snapshot.
				cache.Invalidate("Bearer "+stale, "Bearer ")
				if value, err := cache.Get(ctx, fetch); err != nil || value != expected {
					t.Errorf("round %d fresh read %q, %v", round, value, err)
				}
				cache.Invalidate("Basic "+expected, "Bearer ")
				cache.Invalidate("Bearer ", "Bearer ")
				if value, err := cache.GetShared(ctx, nil, nil); err != nil || value != expected {
					t.Errorf("round %d shared hit %q, %v", round, value, err)
				}
			})
		}
		close(start)
		wg.Wait()
		if int(calls.Load()) != round {
			t.Fatalf("expected one fetch per invalidation, got %d at round %d", calls.Load(), round)
		}
		cache.Invalidate("Bearer "+expected, "Bearer ")
		if cache.token.Load() != nil {
			t.Fatal("rejected snapshot remains usable")
		}
	}
}

func BenchmarkTokenCacheParallel(b *testing.B) {
	for _, kind := range []string{"local", "shared"} {
		b.Run(kind, func(b *testing.B) {
			var c Cache
			ctx := b.Context()
			fetch := func() (string, time.Time, error) {
				return "cached", time.Now().Add(time.Hour), nil
			}
			if _, err := c.Get(ctx, fetch); err != nil {
				b.Fatal(err)
			}
			get := func(ctx context.Context) (string, error) {
				return c.Get(ctx, nil)
			}
			if kind == "shared" {
				get = func(ctx context.Context) (string, error) {
					return c.GetShared(ctx, nil, nil)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if value, err := get(ctx); err != nil || value != "cached" {
						b.Error("unexpected cache miss", err)
						return
					}
				}
			})
		})
	}
}

func TestHeaderValuesAndRefreshFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache Cache
		ctx := t.Context()
		calls := 0
		fetch := func() (string, time.Time, error) {
			calls++
			if calls == 2 {
				return "", time.Time{}, errors.New("temporary failure")
			}
			return fmt.Sprintf("token-%d", calls), time.Now().Add(30 * time.Second), nil
		}
		check := func(prefix, token string) {
			t.Helper()
			got, err := cache.GetHeader(ctx, prefix, fetch)
			if err != nil || got != prefix+token {
				t.Fatalf("prefix %q, got %q, %v", prefix, got, err)
			}
		}
		check("Bearer ", "token-1")
		check("", "token-1")
		check("Token ", "token-1")
		if token, err := cache.GetSharedHeader(ctx, "Other ", nil, nil); err != nil || token != "Other token-1" {
			t.Fatal("shared hit reused the wrong header", token, err)
		}
		if calls != 1 {
			t.Fatal("header formatting caused another grant")
		}
		time.Sleep(27 * time.Second)
		check("Token ", "token-1")
		check("Bearer ", "token-1")
		cache.Invalidate("Token token-1", "Token ")
		check("", "token-3")
		check("Bearer ", "token-3")
		if calls != 3 {
			t.Fatal("wrong refresh count", calls)
		}
	})
}
