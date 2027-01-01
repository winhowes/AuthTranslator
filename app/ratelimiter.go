package main

import (
	"math"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type RateLimiter struct {
	mu          sync.Mutex
	limit       int
	window      time.Duration
	strategy    string
	requests    map[string]int
	buckets     map[string]*tokenBucket
	leaky       map[string]*leakyBucket
	cleanup     *time.Timer
	stopped     atomic.Bool
	resetTime   time.Time
	redis       *redisSettings
	redisPrefix string
	conns       chan net.Conn
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

type leakyBucket struct {
	level float64
	last  time.Time
}

// A policy or credential change must not grant another burst. Reuse the
// running limiter only for the same backend, algorithm, capacity and window.
func (rl *RateLimiter) reuseOrNew(limit int, window time.Duration, strategy string) *RateLimiter {
	if rl != nil && rl.limit == limit && rl.window == window && rl.strategy == strategy && rl.redis == redisServer && !rl.stopped.Load() {
		return rl
	}
	return NewRateLimiter(limit, window, strategy)
}

// NewRateLimiter creates a RateLimiter that limits how many
// requests a caller may make in a given window. The limit parameter
// sets the maximum number of allowed requests; a limit of zero or less
// disables rate limiting. Duration specifies the length of the window
// and how often counters reset. If a redis address is configured,
// counts are stored in Redis so limits are shared across instances.
func NewRateLimiter(limit int, duration time.Duration, strategy string) *RateLimiter {
	return newRateLimiter(limit, duration, strategy, redisServer)
}

func newRateLimiter(limit int, duration time.Duration, strategy string, backend *redisSettings) *RateLimiter {
	if strategy == "" {
		strategy = "fixed_window"
	}
	rl := &RateLimiter{
		limit:     limit,
		window:    duration,
		strategy:  strategy,
		resetTime: time.Now(),
		redis:     backend,
	}
	if limit <= 0 {
		return rl
	}
	if strategy == "fixed_window" {
		rl.requests = make(map[string]int)
	} else if strategy == "token_bucket" {
		rl.buckets = make(map[string]*tokenBucket)
	} else if strategy == "leaky_bucket" {
		rl.leaky = make(map[string]*leakyBucket)
	}

	if rl.redis != nil {
		rl.conns = make(chan net.Conn, 4)
		rl.redisPrefix = "authtranslator:v1:" + strategy + ":" + strconv.Itoa(limit) + ":" + strconv.FormatInt(int64(duration), 10) + ":"
	}

	return rl
}

// Only the local backend (including Redis fallback) needs to evict idle
// keys. Use one timer while there are entries. Window boundaries and
// refill rates are always computed on access, independently of this timer.
func (rl *RateLimiter) scheduleCleanup() {
	if rl.window <= 0 || rl.stopped.Load() {
		return
	}
	rl.cleanup = time.AfterFunc(max(rl.window, 10*time.Millisecond), func() {
		rl.expire(time.Now())
	})
}

// Advance by whole windows from the original boundary. Delayed cleanup
// must not erase requests already counted by Allow in the new window.
func (rl *RateLimiter) advanceWindow(now time.Time) {
	if elapsed := now.Sub(rl.resetTime); rl.window > 0 && elapsed >= rl.window {
		if len(rl.requests) != 0 {
			rl.requests = make(map[string]int)
		}
		rl.resetTime = rl.resetTime.Add(elapsed.Truncate(rl.window))
	}
}

func (rl *RateLimiter) expire(now time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.cleanup == nil {
		return // Stop won the race with the callback.
	}
	if rl.requests != nil {
		rl.advanceWindow(now)
	}
	// After one idle window a bucket is fully refilled or drained.
	cutoff := now.Add(-rl.window)
	for key, b := range rl.buckets {
		if !b.last.After(cutoff) {
			delete(rl.buckets, key)
		}
	}
	for key, b := range rl.leaky {
		if !b.last.After(cutoff) {
			delete(rl.leaky, key)
		}
	}
	if len(rl.requests)+len(rl.buckets)+len(rl.leaky) != 0 {
		rl.cleanup.Reset(max(rl.window, 10*time.Millisecond))
		return
	}
	rl.cleanup = nil
	// Release bucket backing storage after a burst of distinct callers.
	if rl.buckets != nil {
		rl.buckets = make(map[string]*tokenBucket)
	}
	if rl.leaky != nil {
		rl.leaky = make(map[string]*leakyBucket)
	}
}

// Stop retires a limiter. Requests already using it can finish, but may
// no longer schedule cleanup or return connections to its pool.
func (rl *RateLimiter) Stop() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.stopped.Store(true)
	if rl.cleanup != nil {
		rl.cleanup.Stop()
		rl.cleanup = nil
	}

	if rl.conns != nil {
		for {
			select {
			case c := <-rl.conns:
				c.Close()
			default:
				return
			}
		}
	}
}

func (rl *RateLimiter) Allow(key string) bool {
	allowed, _ := rl.allowWithRetry(key)
	return allowed
}

// Return the delay from the same backend and decision that consumed the
// request. A denied request must not issue a second Redis command.
func (rl *RateLimiter) allowWithRetry(key string) (bool, time.Duration) {
	if rl.limit <= 0 {
		return true, 0
	}
	if rl.redis != nil {
		ok, wait, err := rl.allowRedis(rl.redisKey(key))
		if err == nil {
			return ok, wait
		}
		logger.Error("redis limiter failed, falling back to memory")
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.cleanup == nil && (rl.requests != nil || rl.buckets != nil || rl.leaky != nil) {
		rl.scheduleCleanup()
	}

	switch rl.strategy {
	case "fixed_window":
		now := time.Now()
		rl.advanceWindow(now)
		if rl.requests[key] >= rl.limit {
			return false, max(0, rl.window-now.Sub(rl.resetTime))
		}
		rl.requests[key]++
		return true, 0
	case "token_bucket":
		b := rl.buckets[key]
		now := time.Now()
		if b == nil {
			rl.buckets[key] = &tokenBucket{tokens: float64(rl.limit - 1), last: now}
			return true, 0
		}
		refill := now.Sub(b.last).Seconds() * float64(rl.limit) / rl.window.Seconds()
		if refill > 0 {
			b.tokens += refill
			if b.tokens > float64(rl.limit) {
				b.tokens = float64(rl.limit)
			}
			b.last = now
		}
		if b.tokens < 1 {
			return false, rl.bucketWait(1-b.tokens, 0)
		}
		b.tokens--
		return true, 0
	case "leaky_bucket":
		l := rl.leaky[key]
		now := time.Now()
		if l == nil {
			rl.leaky[key] = &leakyBucket{level: 1, last: now}
			return true, 0
		}
		leaked := now.Sub(l.last).Seconds() * float64(rl.limit) / rl.window.Seconds()
		level := l.level - leaked
		if level < 0 {
			level = 0
		}
		if level+1 > float64(rl.limit) {
			l.level = level
			l.last = now
			return false, rl.bucketWait(level+1-float64(rl.limit), 0)
		}
		l.level = level + 1
		l.last = now
		return true, 0
	default:
		return true, 0
	}
}

func (rl *RateLimiter) RetryAfter(key string) time.Duration {
	if rl.limit <= 0 {
		return 0
	}
	if rl.redis != nil {
		if d, err := rl.retryAfterRedis(rl.redisKey(key)); err == nil {
			return d
		}
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	switch rl.strategy {
	case "fixed_window":
		if rl.requests[key] < rl.limit {
			return 0
		}
		return max(0, rl.window-now.Sub(rl.resetTime))
	case "token_bucket":
		b := rl.buckets[key]
		if b == nil {
			return 0
		}
		return rl.bucketWait(1-b.tokens, now.Sub(b.last))
	case "leaky_bucket":
		b := rl.leaky[key]
		if b == nil {
			return 0
		}
		return rl.bucketWait(b.level+1-float64(rl.limit), now.Sub(b.last))
	default:
		return rl.window
	}
}

func (rl *RateLimiter) bucketWait(needed float64, elapsed time.Duration) time.Duration {
	if needed <= 0 || rl.window <= 0 {
		return 0
	}
	refill := math.Ceil(needed * float64(rl.window) / float64(rl.limit))
	// One full window always suffices. The largest valid duration rounds
	// to 1<<63 in float64, outside the range of a time.Duration.
	if refill >= float64(rl.window) {
		return max(0, rl.window-elapsed)
	}
	return max(0, time.Duration(refill)-elapsed)
}
