package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"math"
	"net"
	"strconv"
	"time"

	"github.com/winhowes/AuthTranslator/app/internal/credentials"
)

// Limit and window are immutable for the lifetime of a limiter. Format
// them once, including the separate precision required for expiration.
type redisLimitArgs struct {
	prefix, limit, windowNS, ttlMS string
}

func newRedisLimitArgs(strategy string, limit int, window time.Duration) *redisLimitArgs {
	n, ns := strconv.Itoa(limit), strconv.FormatInt(int64(window), 10)
	return &redisLimitArgs{
		prefix:   "authtranslator:v1:" + strategy + ":" + n + ":" + ns + ":",
		limit:    n,
		windowNS: ns,
		ttlMS:    redisWindowMillis(window),
	}
}

// Redis stores expiration in whole milliseconds. Round positive windows up
// so a fractional window cannot expire early, even at the duration limit.
func redisWindowMillis(d time.Duration) string {
	if d <= 0 {
		return "0"
	}
	return strconv.FormatInt((d-1).Milliseconds()+1, 10)
}

// Separate incompatible Redis state formats and keep raw caller IDs and
// Redis Cluster hash tags out of keys. The digest is a stable identifier.
func (rl *RateLimiter) redisKey(key string) string {
	digest := sha256.Sum256([]byte(key))
	var encoded [2 * sha256.Size]byte
	hex.Encode(encoded[:], digest[:])
	return rl.redisArgs.prefix + string(encoded[:])
}

// Apply a fresh deadline on every checkout, including pooled connections.
// The same deadline bounds AUTH and all commands in this operation.
func (rl *RateLimiter) redisConn() (net.Conn, error) {
	cfg := rl.redis
	deadline := time.Now().Add(cfg.timeout)
	var conn net.Conn
	if rl.conns != nil {
		select {
		case conn = <-rl.conns:
		default:
		}
	}
	fresh := conn == nil
	if fresh {
		d := net.Dialer{Deadline: deadline}
		var err error
		if cfg.tls != nil {
			conn, err = tls.DialWithDialer(&d, "tcp", cfg.addr, cfg.tls)
		} else {
			if cfg.password != "" {
				d.Control = credentials.LoopbackOnly
			}
			conn, err = d.Dial("tcp", cfg.addr)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	if !fresh {
		return conn, nil
	}
	if cfg.password != "" {
		args := []string{"AUTH"}
		if cfg.username != "" {
			args = append(args, cfg.username)
		}
		if err := redisCmd(conn, append(args, cfg.password)...); err != nil {
			conn.Close()
			return nil, err
		}
	}
	// SELECT is connection state. Only initialize it on a new connection,
	// after AUTH and before the connection can enter the pool.
	if cfg.database != "" {
		if err := redisCmd(conn, "SELECT", cfg.database); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

// Serialize the check and return with Stop so requests in progress during
// reload cannot leave a live connection in an abandoned pool.
func (rl *RateLimiter) releaseRedis(conn net.Conn, err error) {
	if err == nil && rl.conns != nil {
		rl.mu.Lock()
		defer rl.mu.Unlock()
		if !rl.stopped.Load() {
			select {
			case rl.conns <- conn:
				return
			default:
			}
		}
	}
	conn.Close()
}

// Redis scripts return 1 for an accepted request or the negative wait in
// milliseconds for a rejection. Reuse the same snapshot for Retry-After.
const redisFixedWindow = `local n = redis.call("INCR", KEYS[1])
if n == 1 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
  return 1
end
local ttl = redis.call("PTTL", KEYS[1])
if ttl == -1 then
  ttl = tonumber(ARGV[1])
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
if n <= tonumber(ARGV[2]) then return 1 end
return -math.max(1, ttl)`

// A separate read-only RetryAfter query must check capacity as well as
// expiration. For an orphaned counter the next decision restores a full TTL.
const redisFixedWait = `local count = redis.call("GET", KEYS[1])
if not count or tonumber(count) < tonumber(ARGV[1]) then return 0 end
local ttl = redis.call("PTTL", KEYS[1])
if ttl == -1 then return tonumber(ARGV[2]) end
return math.max(1, ttl)`

// Use Redis time for both kinds of bucket. The stored amount is available
// tokens or the current leaky-bucket level. Keep the v1 timestamp in Unix
// nanoseconds but do the arithmetic in exact whole microseconds. Denied
// requests and read-only checks leave the state and expiry untouched.
const redisBucket = `local limit = tonumber(ARGV[1])
local window = tonumber(ARGV[2]) / 1000
local leaky = ARGV[3] == "leaky_bucket"
local ttl = tonumber(ARGV[4])
local take = ARGV[5] == "take"
if window <= 0 then return 1 end
local clock = redis.call("TIME")
local now = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
local tokens = limit
local elapsed = 0
local state = redis.call("GET", KEYS[1])
if state then
  local amount, stamp = string.match(state, "^([^ ]+) ([^ ]+)$")
  amount, stamp = tonumber(amount), tonumber(stamp)
  if not (amount and amount >= 0 and amount <= limit and stamp and stamp > 0 and stamp < 9223372036854775807) then
    return redis.error_reply("invalid Redis bucket")
  end
  tokens = leaky and (limit - amount) or amount
  elapsed = math.max(0, now - math.floor(stamp / 1000 + 0.5))
end
local wait = (1 - tokens) * window / limit - elapsed
if wait > 0 then return -math.ceil(wait / 1000) end
if take then
  tokens = math.max(0, math.min(limit, tokens + elapsed * limit / window) - 1)
  local amount = leaky and (limit - tokens) or tokens
  local nextState = string.format("%.17g %.0f000", amount, now)
  redis.call("SET", KEYS[1], nextState, "PX", ttl)
end
return 1`

func redisDecision(code int64, err error) (bool, time.Duration, error) {
	if err != nil {
		return false, 0, err
	}
	if code == 0 || code > 1 || code < -(math.MaxInt64/int64(time.Millisecond)+1) {
		return false, 0, errors.New("invalid Redis rate decision")
	}
	if code == 1 {
		return true, 0, nil
	}
	return false, redisDelay(-code), nil
}

func redisDelay(ms int64) time.Duration {
	if ms > math.MaxInt64/int64(time.Millisecond) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(max(0, ms)) * time.Millisecond
}

func (rl *RateLimiter) allowRedis(key string) (bool, time.Duration, error) {
	conn, err := rl.redisConn()
	if err != nil {
		return false, 0, err
	}
	var allowed bool
	var wait time.Duration
	if rl.strategy == "token_bucket" || rl.strategy == "leaky_bucket" {
		allowed, wait, err = rl.checkRedisBucket(conn, key, "take")
	} else {
		allowed, wait, err = redisDecision(rl.redis.fixedWindow.run(conn, key, rl.redisArgs.ttlMS, rl.redisArgs.limit))
	}
	rl.releaseRedis(conn, err)
	return allowed, wait, err
}

func (rl *RateLimiter) checkRedisBucket(conn net.Conn, key, action string) (bool, time.Duration, error) {
	a := rl.redisArgs
	return redisDecision(rl.redis.bucket.run(conn, key, a.limit, a.windowNS, rl.strategy, a.ttlMS, action))
}

func (rl *RateLimiter) retryAfterRedis(key string) (time.Duration, error) {
	conn, err := rl.redisConn()
	if err != nil {
		return 0, err
	}
	if rl.strategy == "token_bucket" || rl.strategy == "leaky_bucket" {
		_, wait, err := rl.checkRedisBucket(conn, key, "peek")
		rl.releaseRedis(conn, err)
		return wait, err
	}
	ttlMS, err := rl.redis.fixedWait.run(conn, key, rl.redisArgs.limit, rl.redisArgs.ttlMS)
	rl.releaseRedis(conn, err)
	return redisDelay(ttlMS), err
}
