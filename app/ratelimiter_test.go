package main

import (
	"bufio"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alicebob/miniredis/v2"
)

func TestRateLimiterExceedLimit(t *testing.T) {
	rl := NewRateLimiter(2, time.Hour, "")
	t.Cleanup(rl.Stop)
	key := "caller"

	if !rl.Allow(key) {
		t.Fatal("first call should be allowed")
	}
	if !rl.Allow(key) {
		t.Fatal("second call should be allowed")
	}
	if rl.Allow(key) {
		t.Fatal("third call should be rejected")
	}
}

func TestRateLimiterReset(t *testing.T) {
	rl := NewRateLimiter(1, 20*time.Millisecond, "")
	t.Cleanup(rl.Stop)
	key := "caller"

	if !rl.Allow(key) {
		t.Fatal("initial call should be allowed")
	}
	if rl.Allow(key) {
		t.Fatal("limit should be reached")
	}

	// wait for reset
	time.Sleep(25 * time.Millisecond)

	if !rl.Allow(key) {
		t.Fatal("rate limiter should reset after duration")
	}
}

func TestRateLimiterFixedWindowRefreshesOnAllow(t *testing.T) {
	rl := NewRateLimiter(1, time.Hour, "")
	t.Cleanup(rl.Stop)
	key := "caller"

	if !rl.Allow(key) {
		t.Fatal("initial call should be allowed")
	}
	if rl.Allow(key) {
		t.Fatal("second call should be rejected before refresh")
	}

	rl.mu.Lock()
	rl.resetTime = time.Now().Add(-2 * rl.window)
	rl.mu.Unlock()

	if !rl.Allow(key) {
		t.Fatal("call should be allowed once window has elapsed")
	}
}

func TestRateLimiterUnlimited(t *testing.T) {
	rl := NewRateLimiter(0, time.Hour, "")
	t.Cleanup(rl.Stop)
	key := "caller"

	for i := 0; i < 100; i++ {
		if !rl.Allow(key) {
			t.Fatalf("call %d should be allowed", i)
		}
	}
}

func TestRateLimiterUnlimitedNegative(t *testing.T) {
	rl := NewRateLimiter(-1, time.Hour, "")
	t.Cleanup(rl.Stop)
	key := "caller"

	for i := 0; i < 100; i++ {
		if !rl.Allow(key) {
			t.Fatalf("call %d should be allowed", i)
		}
	}
}

func TestRateLimiterRedisFallback(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Minute, "", "127.0.0.1:1", "", time.Millisecond)
	t.Cleanup(rl.Stop)

	if !rl.Allow("k") {
		t.Fatal("first call should be allowed")
	}
	if rl.Allow("k") {
		t.Fatal("second call should be rate limited using fallback")
	}
}

func TestRedisWindowMillis(t *testing.T) {
	for _, tc := range []struct {
		window time.Duration
		want   string
	}{
		{-500 * time.Millisecond, "0"}, {0, "0"}, {500 * time.Microsecond, "1"}, {time.Millisecond + 1, "2"},
		{500 * time.Millisecond, "500"}, {1500 * time.Millisecond, "1500"}, {2 * time.Second, "2000"},
		{time.Duration(1<<63 - 1), "9223372036855"},
	} {
		if got := redisWindowMillis(tc.window); got != tc.want {
			t.Errorf("window %s got %s ms, want %s", tc.window, got, tc.want)
		}
	}
}

func TestTokenBucketRefill(t *testing.T) {
	rl := NewRateLimiter(1, 100*time.Millisecond, "token_bucket")
	t.Cleanup(rl.Stop)
	key := "caller"
	if !rl.Allow(key) {
		t.Fatal("first call should be allowed")
	}
	if rl.Allow(key) {
		t.Fatal("second immediate call should be rate limited")
	}
	time.Sleep(120 * time.Millisecond)
	if !rl.Allow(key) {
		t.Fatal("token should refill after window")
	}
}

func TestTokenBucketSwitchCase(t *testing.T) {
	rl := NewRateLimiter(2, 100*time.Millisecond, "token_bucket")
	t.Cleanup(rl.Stop)
	key := "caller"

	if !rl.Allow(key) {
		t.Fatal("first call should be allowed")
	}
	if !rl.Allow(key) {
		t.Fatal("token bucket should allow second call with remaining tokens")
	}
	if rl.Allow(key) {
		t.Fatal("third call should be rate limited")
	}
}

func TestLeakyBucketSmoothing(t *testing.T) {
	rl := NewRateLimiter(1, 100*time.Millisecond, "leaky_bucket")
	t.Cleanup(rl.Stop)
	key := "caller"
	if !rl.Allow(key) {
		t.Fatal("first call should be allowed")
	}
	if rl.Allow(key) {
		t.Fatal("second immediate call should be rate limited")
	}
	time.Sleep(120 * time.Millisecond)
	if !rl.Allow(key) {
		t.Fatal("call should be allowed after leak")
	}
}

func TestLeakyBucketSwitchCase(t *testing.T) {
	rl := NewRateLimiter(1, 50*time.Millisecond, "leaky_bucket")
	t.Cleanup(rl.Stop)
	key := "caller"

	if !rl.Allow(key) {
		t.Fatal("initial call should be allowed")
	}
	if rl.Allow(key) {
		t.Fatal("immediate second call should be limited by leaky bucket")
	}
}

func TestTokenBucketMaxTokens(t *testing.T) {
	rl := NewRateLimiter(2, 50*time.Millisecond, "token_bucket")
	t.Cleanup(rl.Stop)
	key := "caller"

	if !rl.Allow(key) {
		t.Fatal("initial call should be allowed")
	}

	time.Sleep(200 * time.Millisecond)

	if !rl.Allow(key) {
		t.Fatal("first call after refill should be allowed")
	}
	if !rl.Allow(key) {
		t.Fatal("second call after refill should be allowed")
	}
	if rl.Allow(key) {
		t.Fatal("third call should exceed the limit")
	}
}

func TestTokenBucketRefillClampsToLimit(t *testing.T) {
	rl := NewRateLimiter(2, time.Second, "token_bucket")
	t.Cleanup(rl.Stop)
	key := "caller"

	rl.mu.Lock()
	rl.buckets[key] = &tokenBucket{tokens: 5, last: time.Now().Add(-time.Second)}
	rl.mu.Unlock()

	if !rl.Allow(key) {
		t.Fatal("call should be allowed after refill")
	}

	rl.mu.Lock()
	tokens := rl.buckets[key].tokens
	rl.mu.Unlock()
	if tokens != 1 {
		t.Fatalf("expected refill to clamp to limit before consuming one token, got %v", tokens)
	}
}

func TestTokenBucketEvictsIdleBuckets(t *testing.T) {
	rl := NewRateLimiter(1, 30*time.Millisecond, "token_bucket")
	t.Cleanup(rl.Stop)

	if !rl.Allow("idle-caller") {
		t.Fatal("initial call should be allowed")
	}

	time.Sleep(80 * time.Millisecond)

	rl.mu.Lock()
	_, ok := rl.buckets["idle-caller"]
	rl.mu.Unlock()
	if ok {
		t.Fatal("idle token bucket entry should be evicted")
	}
}

func TestLeakyBucketPartialLeak(t *testing.T) {
	rl := NewRateLimiter(2, 100*time.Millisecond, "leaky_bucket")
	t.Cleanup(rl.Stop)
	key := "caller"

	if !rl.Allow(key) {
		t.Fatal("first call should be allowed")
	}
	if !rl.Allow(key) {
		t.Fatal("second call should be allowed")
	}

	time.Sleep(25 * time.Millisecond)
	if rl.Allow(key) {
		t.Fatal("call before sufficient leak should be rate limited")
	}

	time.Sleep(50 * time.Millisecond)
	if !rl.Allow(key) {
		t.Fatal("call should succeed after enough leak")
	}
	if rl.Allow(key) {
		t.Fatal("next immediate call should be rate limited")
	}
}

func TestRetrySeconds(t *testing.T) {
	for delay, want := range map[time.Duration]string{
		1:                       "1",
		time.Second:             "1",
		time.Second + 1:         "2",
		(1<<32)*time.Second + 1: "4294967297",
		math.MaxInt64:           "9223372037",
	} {
		if got := retrySeconds(delay); got != want {
			t.Fatalf("retry after %v = %s, want %s", delay, got, want)
		}
	}
}

func TestRetryAfterMaximumWindow(t *testing.T) {
	for _, strategy := range []string{"fixed_window", "token_bucket", "leaky_bucket"} {
		t.Run(strategy, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const window = time.Duration(math.MaxInt64)
				rl := NewRateLimiter(1, window, strategy)
				t.Cleanup(rl.Stop)
				if !rl.Allow("k") {
					t.Fatal("initial request denied")
				}
				if ok, wait := rl.allowWithRetry("k"); ok || wait != window {
					t.Fatalf("allowed=%v wait=%s, want a full window", ok, wait)
				}
				time.Sleep(time.Second)
				if wait := rl.RetryAfter("k"); wait != window-time.Second {
					t.Fatalf("remaining wait %s", wait)
				}
			})
		})
	}
}

func TestRetryAfterFixedWindow(t *testing.T) {
	rl := NewRateLimiter(1, 50*time.Millisecond, "")
	t.Cleanup(rl.Stop)
	key := "caller"

	if !rl.Allow(key) {
		t.Fatal("initial call should be allowed")
	}
	if rl.Allow(key) {
		t.Fatal("second call should be rate limited")
	}
	if d := rl.RetryAfter(key); d <= 0 || d > 50*time.Millisecond {
		t.Fatalf("unexpected retry after %v", d)
	}
	time.Sleep(60 * time.Millisecond)
	if d := rl.RetryAfter(key); d == 0 {
		// we waited long enough for the window to reset; skip further check if ticker timing reached the next cycle
	} else if d > 50*time.Millisecond {
		t.Fatalf("retry after too large: %v", d)
	}
}

func TestRetryAfterTokenBucket(t *testing.T) {
	rl := NewRateLimiter(1, 100*time.Millisecond, "token_bucket")
	t.Cleanup(rl.Stop)
	key := "caller"
	if !rl.Allow(key) {
		t.Fatal("initial call should be allowed")
	}
	if rl.Allow(key) {
		t.Fatal("second call should be rate limited")
	}
	if d := rl.RetryAfter("other"); d != 0 {
		t.Fatalf("expected 0 for unused key, got %v", d)
	}
	if d := rl.RetryAfter(key); d <= 0 || d > 100*time.Millisecond {
		t.Fatalf("unexpected retry after %v", d)
	}
}

func TestRetryAfterLeakyBucket(t *testing.T) {
	rl := NewRateLimiter(1, 100*time.Millisecond, "leaky_bucket")
	t.Cleanup(rl.Stop)
	key := "caller"
	if !rl.Allow(key) {
		t.Fatal("initial call should be allowed")
	}
	if rl.Allow(key) {
		t.Fatal("second call should be rate limited")
	}
	if d := rl.RetryAfter("other"); d != 0 {
		t.Fatalf("expected 0 for unused key, got %v", d)
	}
	if d := rl.RetryAfter(key); d <= 0 || d > 100*time.Millisecond {
		t.Fatalf("unexpected retry after %v", d)
	}
}

func TestRetryAfterLeakyBucketAfterLeak(t *testing.T) {
	rl := NewRateLimiter(1, 50*time.Millisecond, "leaky_bucket")
	t.Cleanup(rl.Stop)
	key := "caller"
	if !rl.Allow(key) {
		t.Fatal("first call should be allowed")
	}
	time.Sleep(60 * time.Millisecond)
	if d := rl.RetryAfter(key); d != 0 {
		t.Fatalf("expected 0 after leak, got %v", d)
	}
}

func TestRetryAfterFixedWindowNegativeDuration(t *testing.T) {
	rl := NewRateLimiter(1, 10*time.Millisecond, "")
	rl.mu.Lock()
	rl.resetTime = time.Now().Add(-20 * time.Millisecond)
	rl.mu.Unlock()

	if d := rl.RetryAfter("k"); d != 0 {
		t.Fatalf("expected 0 due to negative duration, got %v", d)
	}

	rl.Stop()
}

func TestRetryAfterTokenBucketNeedNonPositive(t *testing.T) {
	rl := NewRateLimiter(1, 100*time.Millisecond, "token_bucket")
	rl.mu.Lock()
	rl.buckets["k"] = &tokenBucket{tokens: 2, last: time.Now()}
	rl.mu.Unlock()

	if d := rl.RetryAfter("k"); d != 0 {
		t.Fatalf("expected 0 when need <= 0, got %v", d)
	}

	rl.Stop()
}

func TestRetryAfterNegativeRateSeconds(t *testing.T) {
	rl := NewRateLimiter(1, -time.Second, "token_bucket")
	rl.mu.Lock()
	rl.buckets["k"] = &tokenBucket{tokens: 0, last: time.Now()}
	rl.mu.Unlock()

	if d := rl.RetryAfter("k"); d != 0 {
		t.Fatalf("expected 0 for negative rate seconds, got %v", d)
	}

	rl.Stop()
}

func TestRetryAfterNegativeRateSecondsLeakyBucket(t *testing.T) {
	rl := NewRateLimiter(1, -time.Second, "leaky_bucket")
	rl.mu.Lock()
	rl.leaky["k"] = &leakyBucket{level: 5, last: time.Now()}
	rl.mu.Unlock()

	if d := rl.RetryAfter("k"); d != 0 {
		t.Fatalf("expected 0 for negative rate in leaky bucket, got %v", d)
	}

	rl.Stop()
}

func TestRetryAfterNoLimit(t *testing.T) {
	rl := NewRateLimiter(0, time.Hour, "")
	t.Cleanup(rl.Stop)
	if d := rl.RetryAfter("k"); d != 0 {
		t.Fatalf("expected 0 for unlimited limiter, got %v", d)
	}
}

func TestRetryAfterUnknownStrategy(t *testing.T) {
	rl := NewRateLimiter(1, 42*time.Millisecond, "bogus")
	t.Cleanup(rl.Stop)
	if d := rl.RetryAfter("k"); d != 42*time.Millisecond {
		t.Fatalf("expected %v got %v", 42*time.Millisecond, d)
	}
}

func TestAllowUnknownStrategy(t *testing.T) {
	rl := NewRateLimiter(1, time.Hour, "bogus")
	t.Cleanup(rl.Stop)
	key := "caller"
	if !rl.Allow(key) {
		t.Fatal("first call should be allowed")
	}
	if !rl.Allow(key) {
		t.Fatal("second call should still be allowed for unknown strategy")
	}
}

func TestRetryAfterRedisPath(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Second, "", "127.0.0.1:1", "", time.Second)
	t.Cleanup(rl.Stop)

	srv, cli := net.Pipe()
	rl.conns <- cli
	done := make(chan struct{})
	go func() {
		defer func() { srv.Close(); close(done) }()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || len(args) != 5 || args[0] != redisFixedWait || args[2] != rl.redisKey("k") {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		srv.Write([]byte(":1000\r\n"))
	}()

	d := rl.RetryAfter("k")
	if d != time.Second {
		t.Fatalf("expected 1s, got %v", d)
	}
	<-done
}

func TestRateLimiterIdleExpiryAndWait(t *testing.T) {
	for _, strategy := range []string{"token_bucket", "leaky_bucket"} {
		t.Run(strategy, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rl := NewRateLimiter(2, 10*time.Second, strategy)
				t.Cleanup(rl.Stop)
				if !rl.Allow("a") || !rl.Allow("a") || rl.Allow("a") {
					t.Fatal("bad initial burst")
				}
				time.Sleep(2 * time.Second)
				if got := rl.RetryAfter("a"); got != 3*time.Second {
					t.Fatalf("wait = %v", got)
				}
				time.Sleep(4 * time.Second)
				if got := rl.RetryAfter("a"); got != 0 {
					t.Fatal("wait after refill", got)
				}
				rl.Allow("active")
				time.Sleep(5 * time.Second)
				synctest.Wait()
				rl.mu.Lock()
				defer rl.mu.Unlock()
				if rl.leaky["a"] != nil || rl.buckets["a"] != nil || (rl.leaky["active"] == nil && rl.buckets["active"] == nil) {
					t.Fatal("idle eviction did not preserve exactly the active bucket")
				}
			})
		})
	}
}

func TestRateLimiterDelayedTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rl := NewRateLimiter(1, time.Minute, "fixed_window")
		t.Cleanup(rl.Stop)
		boundary := time.Now().Add(time.Minute)
		if !rl.Allow("k") {
			t.Fatal("missing initial capacity")
		}
		limiterTimer(rl).Stop() // manually deliver the delayed callback below
		time.Sleep(time.Minute + time.Second)
		if !rl.Allow("k") {
			t.Fatal("no capacity in new window")
		}
		rl.expire(boundary)
		if rl.Allow("k") || rl.RetryAfter("k") != 59*time.Second || rl.RetryAfter("unused") != 0 {
			t.Fatal("delayed cleanup counted twice or moved the boundary")
		}
		time.Sleep(time.Minute)
		if rl.RetryAfter("k") != 0 {
			t.Fatal("expired window still throttles")
		}
	})
}

func TestRedisBucketWait(t *testing.T) {
	for _, tc := range []struct {
		strategy, value string
		bad             bool
		wait            bool
	}{
		{"token_bucket", "0", false, true},
		{"leaky_bucket", "4", false, true},
		{"leaky_bucket", "", false, false},
		{"token_bucket", "bad", true, false},
		{"token_bucket", "NaN", true, false},
		{"token_bucket", "0.8", false, false},
	} {
		s := miniredis.RunT(t)
		now := time.Unix(1700000000, 0)
		s.SetTime(now)
		rl := testRedisLimiter(t, 4, 40*time.Second, tc.strategy, s.Addr(), "", time.Second)
		if tc.value != "" {
			// Read existing v1 data, including scientific notation timestamps.
			state := fmt.Sprintf("%s %.14g", tc.value, float64(now.Add(-3*time.Second).UnixNano()))
			if err := s.Set("key", state); err != nil {
				t.Fatal(err)
			}
		}
		wait, err := rl.retryAfterRedis("key")
		rl.Stop()
		if (err != nil) != tc.bad || (tc.wait && (wait < 6*time.Second || wait > 8*time.Second)) || (!tc.wait && wait != 0) {
			t.Fatalf("%+v: wait %v, err %v", tc, wait, err)
		}
	}
}

func TestRedisDeadlinesAndConcurrentStop(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Minute, "fixed_window", "127.0.0.1:1", "", 50*time.Millisecond)
	t.Cleanup(rl.Stop)
	srv, cli := net.Pipe()
	defer srv.Close()
	rl.conns <- cli
	if _, _, err := rl.allowRedis("key"); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("blocked write did not time out: %v", err)
	}
	rl.conns <- cli
	if _, err := rl.redisConn(); err == nil {
		t.Fatal("expected SetDeadline to fail for closed connection")
	}
	srv2, cli2 := net.Pipe()
	defer srv2.Close()
	rl.conns <- cli2
	go func() { _ = readRedisRequest(bufio.NewReader(srv2)) }()
	if _, err := rl.retryAfterRedis("key"); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("blocked read did not time out: %v", err)
	}
	srv3, cli3 := net.Pipe()
	defer srv3.Close()
	conn := &recordingConn{Conn: cli3}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(rl.Stop)
	}
	wg.Wait()
	rl.releaseRedis(conn, nil)
	if !conn.closed.Load() || len(rl.conns) != 0 {
		t.Fatal("in-flight connection leaked after stop")
	}
}

func TestLeakyBucketDoesNotAccumulateNegativeDebt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rl := NewRateLimiter(2, 10*time.Second, "leaky_bucket")
		t.Cleanup(rl.Stop)
		if !rl.Allow("key") {
			t.Fatal("first request denied")
		}
		time.Sleep(9 * time.Second)
		if !rl.Allow("key") || !rl.Allow("key") || rl.Allow("key") {
			t.Fatal("a drained bucket should allow exactly one full burst")
		}
		rl.mu.Lock()
		defer rl.mu.Unlock()
		if got := rl.leaky["key"].level; got != 2 {
			t.Fatalf("unexpected level %v", got)
		}
	})
}

// Run the actual Redis Lua scripts against a shared in-process server.
func TestRedisSharedWindows(t *testing.T) {
	s := miniredis.RunT(t)
	s.RequireAuth("test-secret")
	db := s.DB(3)
	const window = 10 * time.Second
	for _, strategy := range []string{"fixed_window", "token_bucket", "leaky_bucket"} {
		t.Run(strategy, func(t *testing.T) {
			first := testRedisLimiter(t, 2, window, strategy, "redis://:test-secret@"+s.Addr()+"/3", "", time.Second)
			second := testRedisLimiter(t, 2, window, strategy, "redis://:test-secret@"+s.Addr()+"/3", "", time.Second)
			t.Cleanup(first.Stop)
			t.Cleanup(second.Stop)
			key := strategy + ":caller"
			if wait, err := first.retryAfterRedis(first.redisKey(key)); err != nil || wait != 0 || db.Exists(first.redisKey(key)) {
				t.Fatalf("wait for unused key = %v, err = %v, keys = %v", wait, err, db.Keys())
			}
			if !first.Allow(key) {
				t.Fatal("first request denied")
			}
			if wait := second.RetryAfter(key); wait != 0 {
				t.Fatalf("reported %v wait with one of two requests left", wait)
			}
			if !second.Allow(key) || first.Allow(key) {
				t.Fatal("two instances did not share one limit")
			}
			if len(s.DB(0).Keys()) != 0 || db.TTL(first.redisKey(key)) != window {
				t.Fatal("wrong logical database or key lifetime")
			}
			wait := second.RetryAfter(key)
			if strategy == "fixed_window" {
				if wait != window {
					t.Fatalf("unexpected window wait %v", wait)
				}
				s.FastForward(3 * time.Second)
				if second.Allow(key) || db.TTL(first.redisKey(key)) != 7*time.Second {
					t.Fatal("a rejection extended the active window")
				}
			} else if wait <= 4*time.Second || wait > 5*time.Second {
				t.Fatalf("unexpected bucket wait %v", wait)
			}
			s.FastForward(window)
			if !second.Allow(key) {
				t.Fatal("window did not reset")
			}
		})
	}

	// A previous two-command client can leave a counter without an expiry
	// after a disconnect. Never extend that state indefinitely.
	const key = "orphan"
	rl := testRedisLimiter(t, 2, window, "fixed_window", "redis://:test-secret@"+s.Addr()+"/3", "", time.Second)
	t.Cleanup(rl.Stop)
	if err := db.Set(rl.redisKey(key), "2"); err != nil {
		t.Fatal(err)
	}
	if rl.RetryAfter(key) != window || db.TTL(rl.redisKey(key)) != 0 {
		t.Fatal("read-only wait did not predict the repaired window")
	}
	if rl.Allow(key) || rl.RetryAfter(key) != window {
		t.Fatal("failed to restore missing expiration")
	}
	s.FastForward(window)
	if !rl.Allow(key) {
		t.Fatal("counter remained stuck past repaired expiration")
	}
}

func TestRedisConcurrentFixedWindow(t *testing.T) {
	s := miniredis.RunT(t)
	const limit = 7
	rl := testRedisLimiter(t, limit, time.Second, "fixed_window", "redis://"+s.Addr()+"/0", "", time.Second)
	t.Cleanup(rl.Stop)
	results := make(chan bool, 32)
	for range cap(results) {
		go func() {
			allowed, _, err := rl.allowRedis("burst")
			if err != nil {
				t.Error(err)
			}
			results <- allowed
		}()
	}
	var accepted int
	for range cap(results) {
		if <-results {
			accepted++
		}
	}
	if accepted != limit || s.TTL("burst") != time.Second {
		t.Fatalf("accepted %d requests, TTL %s", accepted, s.TTL("burst"))
	}
}

func TestRedisCountersIsolatedByConfiguration(t *testing.T) {
	s := miniredis.RunT(t)
	const key = "team:service@example.org"
	if err := s.Set(key, "unrelated value"); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []struct {
		strategy string
		limit    int
		window   time.Duration
	}{
		{"fixed_window", 1, time.Hour}, {"token_bucket", 1, time.Hour}, {"leaky_bucket", 1, time.Hour},
		{"fixed_window", 2, time.Hour}, {"fixed_window", 1, 2 * time.Hour},
	} {
		first := testRedisLimiter(t, cfg.limit, cfg.window, cfg.strategy, s.Addr(), "", time.Second)
		second := testRedisLimiter(t, cfg.limit, cfg.window, cfg.strategy, s.Addr(), "", time.Second)
		t.Cleanup(first.Stop)
		t.Cleanup(second.Stop)
		for range cfg.limit {
			if !first.Allow(key) {
				t.Fatalf("new %v window denied", cfg)
			}
		}
		if second.Allow(key) || second.RetryAfter(key) <= 0 {
			t.Errorf("lost shared %v limit", cfg)
		}
	}
	if value, err := s.Get(key); err != nil || value != "unrelated value" {
		t.Fatal("unrelated data overwritten")
	}
	for _, k := range s.Keys() {
		if k != key && (!strings.HasPrefix(k, "authtranslator:v1:") || strings.Contains(k, "team") || strings.Contains(k, "example.org")) {
			t.Errorf("unexpected key %q", k)
		}
	}
	if len(s.Keys()) != 6 {
		t.Fatalf("got %d keys for five configurations plus unrelated data", len(s.Keys()))
	}
}

func TestVeryShortRateWindows(t *testing.T) {
	for _, strategy := range []string{"fixed_window", "token_bucket", "leaky_bucket"} {
		t.Run(strategy, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rl := NewRateLimiter(1, time.Microsecond, strategy)
				t.Cleanup(rl.Stop)
				if !rl.Allow("client") || rl.Allow("client") {
					t.Fatal("wrong initial allowance")
				}
				time.Sleep(time.Microsecond)
				if rl.RetryAfter("client") != 0 || !rl.Allow("client") || rl.Allow("client") {
					t.Fatal("cleanup frequency limited request resolution")
				}
				time.Sleep(20 * time.Millisecond)
				synctest.Wait()
				rl.mu.Lock()
				defer rl.mu.Unlock()
				if len(rl.requests)+len(rl.buckets)+len(rl.leaky) != 0 {
					t.Fatal("short-window state retained")
				}
			})
		})
	}
}

func TestRedisBucketUsesServerClock(t *testing.T) {
	for _, strategy := range []string{"token_bucket", "leaky_bucket"} {
		t.Run(strategy, func(t *testing.T) {
			s := miniredis.RunT(t)
			now := time.Unix(1700000000, 123456000)
			s.SetTime(now)
			first := testRedisLimiter(t, 2, time.Minute, strategy, s.Addr(), "", time.Second)
			second := testRedisLimiter(t, 2, time.Minute, strategy, s.Addr(), "", time.Second)
			t.Cleanup(first.Stop)
			t.Cleanup(second.Stop)
			key := "shared"
			if !first.Allow(key) || !second.Allow(key) || first.Allow(key) {
				t.Fatal("wrong initial burst")
			}
			state, err := s.Get(first.redisKey(key))
			if err != nil {
				t.Fatal(err)
			}
			s.SetTime(now.Add(29 * time.Second))
			s.FastForward(29 * time.Second)
			if second.Allow(key) {
				t.Error("refilled too early")
			}
			if wait := first.RetryAfter(key); wait != time.Second {
				t.Errorf("one second before refill, got %v", wait)
			}
			if got, err := s.Get(first.redisKey(key)); err != nil || got != state || s.TTL(first.redisKey(key)) != 31*time.Second {
				t.Fatal("rejection or read-only check rewrote the bucket")
			}
			s.SetTime(now.Add(30 * time.Second))
			s.FastForward(time.Second)
			if !first.Allow(key) || second.Allow(key) {
				t.Error("expected exactly one new grant on the server clock")
			}
		})
	}
}

func limiterTimer(rl *RateLimiter) *time.Timer {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return rl.cleanup
}

func TestLimiterCleanupLifecycle(t *testing.T) {
	for _, strategy := range []string{"fixed_window", "token_bucket", "leaky_bucket"} {
		t.Run(strategy, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rl := newRateLimiter(2, time.Minute, strategy, nil)
				t.Cleanup(rl.Stop)
				if limiterTimer(rl) != nil {
					t.Fatal("started a timer on creation")
				}
				if rl.RetryAfter("unused") != 0 || limiterTimer(rl) != nil {
					t.Fatal("idle limiter scheduled cleanup")
				}
				time.Sleep(5 * time.Minute)
				if !rl.Allow("client") || limiterTimer(rl) == nil {
					t.Fatal("no timer after first local decision")
				}
				first := limiterTimer(rl)
				if !rl.Allow("client") || rl.Allow("client") || limiterTimer(rl) != first {
					t.Fatal("expected a single timer during the burst")
				}
				time.Sleep(time.Minute)
				synctest.Wait()
				if limiterTimer(rl) != nil || len(rl.requests)+len(rl.buckets)+len(rl.leaky) != 0 {
					t.Fatal("cleanup retained idle state")
				}
				if !rl.Allow("client") || limiterTimer(rl) == nil || limiterTimer(rl) == first {
					t.Fatal("new burst did not restart cleanup")
				}
				rl.Stop()
				rl.expire(time.Now()) // simulate a callback already waiting on Stop
				if !rl.Allow("client") || rl.Allow("client") || limiterTimer(rl) != nil {
					t.Fatal("in-flight request reset state or restarted cleanup after Stop")
				}
				next := rl.reuseOrNew(2, time.Minute, strategy)
				t.Cleanup(next.Stop)
				if next == rl {
					t.Fatal("reused a stopped limiter")
				}
			})
		})
	}
}

func TestRedisLimiterOnlySchedulesLocalCleanupOnFallback(t *testing.T) {
	s := miniredis.RunT(t)
	rl := testRedisLimiter(t, 2, time.Hour, "fixed_window", s.Addr(), "", time.Second)
	t.Cleanup(rl.Stop)
	if !rl.Allow("remote") || limiterTimer(rl) != nil {
		t.Fatal("remote decision started a local timer")
	}
	s.SetError("ERR synthetic Redis outage")
	if !rl.Allow("local") || limiterTimer(rl) == nil {
		t.Fatal("local fallback did not schedule cleanup")
	}
	disabled := newRateLimiter(0, time.Minute, "fixed_window", rl.redis)
	t.Cleanup(disabled.Stop)
	if !disabled.Allow("disabled") || disabled.conns != nil || disabled.requests != nil || limiterTimer(disabled) != nil {
		t.Fatal("disabled limiter allocated backend state")
	}
}

func BenchmarkRateLimiterLifecycle(b *testing.B) {
	for _, tc := range []struct {
		name    string
		limit   int
		backend *redisSettings
	}{
		{"disabled", 0, nil},
		{"idle", 100, nil},
		{"redis_idle", 100, &redisSettings{}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				rl := newRateLimiter(tc.limit, time.Minute, "fixed_window", tc.backend)
				rl.Stop()
			}
		})
	}
	b.Run("active", func(b *testing.B) {
		rl := newRateLimiter(math.MaxInt, time.Hour, "fixed_window", nil)
		defer rl.Stop()
		b.ReportAllocs()
		for b.Loop() {
			if !rl.Allow("client") {
				b.Fatal("unexpected throttle")
			}
		}
	})
}
