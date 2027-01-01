package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/quic-go/quic-go"
	http3 "github.com/quic-go/quic-go/http3"
	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	_ "github.com/winhowes/AuthTranslator/app/auth/plugins"
	_ "github.com/winhowes/AuthTranslator/app/integrations/plugins"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/metrics"
	_ "github.com/winhowes/AuthTranslator/app/metrics/plugins"
	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
	"github.com/winhowes/AuthTranslator/internal/configfile"
)

// version is the application version. It can be overridden at build time using
// the -ldflags "-X main.version=<version>" option.
var version = "dev"

type AllowlistEntry struct {
	Integration string         `json:"integration" yaml:"integration"`
	Callers     []CallerConfig `json:"callers" yaml:"callers"`
}

type DenylistEntry struct {
	Integration string           `json:"integration" yaml:"integration"`
	Callers     []DenylistCaller `json:"callers" yaml:"callers"`
}

type DenylistCaller struct {
	ID    string     `json:"id" yaml:"id"`
	Rules []CallRule `json:"rules" yaml:"rules,omitempty"`
}

type Config struct {
	Integrations []Integration `json:"integrations" yaml:"integrations"`
}

func decodeDocument(filename string, dest any) error {
	f, err := openSource(filename)
	if err != nil {
		return err
	}
	defer f.Close()

	return configfile.Decode(f, dest)
}

func loadEntries[T any](filename string) ([]T, error) {
	var entries []T
	if err := decodeDocument(filename, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func loadAllowlists(filename string) ([]AllowlistEntry, error) {
	return loadEntries[AllowlistEntry](filename)
}

func loadDenylists(filename string) ([]DenylistEntry, error) {
	return loadEntries[DenylistEntry](filename)
}

var disableXATInt = flag.Bool("disable_x_at_int", false, "ignore X-AT-Int header for routing")
var xAtIntHost = flag.String("x_at_int_host", "", "only respect X-AT-Int header when request Host matches this value")
var addr = flag.String("addr", ":8080", "listen address")
var allowlistFile = flag.String("allowlist", "allowlist.yaml", "path to allowlist configuration")
var configFile = flag.String("config", "config.yaml", "path to configuration file")
var allowlistURL = flag.String("allowlist-url", "", "URL to remote allowlist file")
var denylistFile = flag.String("denylist", "denylist.yaml", "path to denylist configuration")
var denylistURL = flag.String("denylist-url", "", "URL to remote denylist file")
var configURL = flag.String("config-url", "", "URL to remote configuration file")
var tlsCert = flag.String("tls-cert", "", "path to TLS certificate")
var clientCA = flag.String("client-ca", "", "PEM client CA bundle for incoming mtls authentication")
var tlsKey = flag.String("tls-key", "", "path to TLS key")
var logLevel = flag.String("log-level", "INFO", "log level: DEBUG, INFO, WARN, ERROR")
var logFormat = flag.String("log-format", "text", "log output format: text or json")
var redisAddr = flag.String("redis-addr", "", "Redis address for rate limits (host:port, redis:// or rediss:// URL)")
var redisAddrRef = flag.String("redis-addr-ref", "", "secret reference for the Redis address, including any credentials")
var redisTimeout = flag.Duration("redis-timeout", 5*time.Second, "timeout for Redis connection setup and commands")
var redisCA = flag.String("redis-ca", "", "path to CA certificate for Redis TLS")
var maxBodySizeFlag = flag.Int64("max_body_size", authplugins.MaxBodySize, "maximum bytes buffered from request bodies (0 to disable)")
var secretRefresh = flag.Duration("secret-refresh", 0, "refresh interval for cached secrets (0 disables)")
var readHeaderTimeout = flag.Duration("read-header-timeout", 10*time.Second, "time to receive HTTP request headers")
var idleTimeout = flag.Duration("idle-timeout", 90*time.Second, "idle keep-alive timeout")
var readTimeout = flag.Duration("read-timeout", 0, "HTTP server read timeout")
var writeTimeout = flag.Duration("write-timeout", 0, "HTTP server write timeout")
var showVersion = flag.Bool("version", false, "print version and exit")
var watch = flag.Bool("watch", false, "watch config, allowlist, and denylist files for changes")
var metricsUser = flag.String("metrics-user", "", "username for metrics endpoint")
var metricsPass = flag.String("metrics-pass", "", "password for metrics endpoint")
var metricsPassRef = flag.String("metrics-pass-ref", "", "secret reference for the metrics password")
var enableMetrics = flag.Bool("enable-metrics", true, "expose /metrics endpoint")
var enableHTTP3 = flag.Bool("enable-http3", false, "serve HTTP/3 in addition to HTTP/1 and HTTP/2")
var logger = slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

// httpClient is used for fetching remote configuration and allowlist files.
// It defaults to a 10 second timeout that can be overridden with -remote-fetch-timeout.
var remoteFetchTimeout = flag.Duration("remote-fetch-timeout", 10*time.Second, "timeout for fetching remote configuration, allowlist, and denylist files")

var httpClient = &http.Client{Timeout: 10 * time.Second}

// buildAllowlistForReload is used by reload to prepare caller allowlists. It is
// declared as a variable so tests can override it.
var buildAllowlistForReload = buildAllowlist

// buildDenylistForReload is used by reload to prepare integration denylists. It
// is declared as a variable so tests can override it.
var buildDenylistForReload = buildDenylist

func usage() {
	fmt.Fprintf(flag.CommandLine.Output(), "Usage: authtranslator [options]\n\n")
	fmt.Fprintf(flag.CommandLine.Output(), "Options:\n")
	flag.PrintDefaults()
}

func isRemote(path string) bool {
	return strings.Contains(path, "://")
}

func openSource(path string) (io.ReadCloser, error) {
	if !isRemote(path) {
		return os.Open(path)
	}
	if strings.HasPrefix(path, "file://") {
		u, err := url.Parse(path)
		if err != nil || u.Host != "" || !filepath.IsAbs(u.Path) || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("expected an absolute file URL without credentials, query or fragment")
		}
		return os.Open(u.Path)
	}
	src := redactConfigSource(path)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
	if err != nil {
		return nil, &sourceError{"invalid configuration URL", err}
	}
	if !credentials.ValidEndpoint(req.URL) {
		return nil, errors.New("configuration URLs require HTTPS outside loopback and cannot include userinfo or fragments")
	}
	resp, err := credentials.Do(httpClient, req)
	if err != nil {
		return nil, &sourceError{fmt.Sprintf("fetch %s: request failed", src), err}
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("remote fetch %s failed: HTTP %d", src, resp.StatusCode)
	}
	return resp.Body, nil
}

func applyRemoteFetchTimeout() {
	httpClient.Timeout = *remoteFetchTimeout
}

func configSource() string {
	if *configURL != "" {
		return *configURL
	}
	return *configFile
}

// URL paths and query parameters may both contain access tokens. Report
// only the origin and keep the error chain available to errors.Is/As.
func redactConfigSource(source string) string {
	if !isRemote(source) {
		return source
	}
	u, err := url.Parse(source)
	if err != nil || u.Hostname() == "" {
		return "[redacted source]"
	}
	return u.Scheme + "://" + u.Host
}

type sourceError struct {
	msg   string
	cause error
}

func (e *sourceError) Error() string { return e.msg }
func (e *sourceError) Unwrap() error { return e.cause }

func loadConfig(filename string) (*Config, error) {
	var config Config
	if err := decodeDocument(filename, &config); err != nil {
		return nil, err
	}
	if config.Integrations == nil {
		return nil, errors.New("missing integrations, use integrations: [] to clear routes")
	}
	if err := validateConfig(&config); err != nil {
		return nil, err
	}

	return &config, nil
}

func parseLevel(s string) slog.Level {
	switch strings.ToUpper(s) {
	case "DEBUG":
		return slog.LevelDebug
	case "INFO":
		return slog.LevelInfo
	case "WARN", "WARNING":
		return slog.LevelWarn
	case "ERROR":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// Serialize reloads independently of requests using the active configuration.
var reloadState struct {
	sync.Mutex
	allowLoaded, denyLoaded bool
}

// Only an implicit default file that has never been loaded is optional.
// Once observed, its disappearance (including during a rename) aborts reload.
func loadPolicy[T any](name, file, remote string, loaded bool, load func(string) ([]T, error)) ([]T, error) {
	if remote != "" {
		return load(remote)
	}
	if file == "" {
		return nil, nil
	}
	entries, err := load(file)
	if !loaded && os.IsNotExist(err) && file == flag.Lookup(name).DefValue {
		explicit := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name == name {
				explicit = true
			}
		})
		// A dangling symlink is configured but unreadable.
		if _, statErr := os.Lstat(file); !explicit && os.IsNotExist(statErr) {
			return nil, nil
		}
	}
	return entries, err
}

// reload stages the full configuration and publishes it as one snapshot.
func reload() error {
	reloadState.Lock()
	defer reloadState.Unlock()

	logger.Info("reloading configuration")

	for name, value := range map[string]string{"config": *configURL, "allowlist": *allowlistURL, "denylist": *denylistURL} {
		if value != "" && !isRemote(value) {
			return fmt.Errorf("-%s-url requires a URL", name)
		}
	}
	src := configSource()
	cfg, err := loadConfig(src)
	if err != nil {
		return fmt.Errorf("reload failed for %s: %w", redactConfigSource(src), err)
	}

	names := make(map[string]bool, len(cfg.Integrations))
	for _, integration := range cfg.Integrations {
		for _, incoming := range integration.IncomingAuth {
			if incoming.Type == "mtls" && *clientCA == "" {
				return fmt.Errorf("integration %s requires -client-ca for incoming mtls", integration.Name)
			}
		}
		names[strings.ToLower(integration.Name)] = true
	}

	entries, err := loadPolicy("allowlist", *allowlistFile, *allowlistURL, reloadState.allowLoaded, loadAllowlists)
	if err != nil {
		return fmt.Errorf("failed to load allowlist: %w", err)
	}
	if err := validateAllowlistEntries(entries); err != nil {
		return fmt.Errorf("invalid allowlist: %w", err)
	}
	newAllowlists := make(map[string]map[string]CallerConfig, len(entries))
	for _, al := range entries {
		if !names[strings.ToLower(al.Integration)] {
			return fmt.Errorf("allowlist refers to unknown integration %q", al.Integration)
		}
		callers, err := buildAllowlistForReload(al.Integration, al.Callers)
		if err != nil {
			return fmt.Errorf("failed to load allowlist for %s: %w", al.Integration, err)
		}
		newAllowlists[strings.ToLower(al.Integration)] = callers
	}

	drules, err := loadPolicy("denylist", *denylistFile, *denylistURL, reloadState.denyLoaded, loadDenylists)
	if err != nil {
		return fmt.Errorf("failed to load denylist: %w", err)
	}
	if err := validateDenylistEntries(drules); err != nil {
		return fmt.Errorf("invalid denylist: %w", err)
	}
	newDenylists := make(map[string]map[string][]CallRule, len(drules))
	for _, dl := range drules {
		if !names[strings.ToLower(dl.Integration)] {
			return fmt.Errorf("denylist refers to unknown integration %q", dl.Integration)
		}
		callers, err := buildDenylistForReload(dl.Integration, dl.Callers)
		if err != nil {
			return fmt.Errorf("failed to load denylist for %s: %w", dl.Integration, err)
		}
		newDenylists[strings.ToLower(dl.Integration)] = callers
	}

	// Build new integration set without mutating the existing one so we can
	// roll back on failure.
	newMap := make(map[string]*Integration)
	stopNewIntegrations := func() {
		for _, ni := range newMap {
			ni.stop()
		}
	}
	for i := range cfg.Integrations {
		integ := &cfg.Integrations[i]
		if err := prepareIntegration(integ); err != nil {
			stopNewIntegrations()
			return fmt.Errorf("failed to load integration %s: %w", integ.Name, err)
		}
		newMap[integ.Name] = integ
	}

	integrations.Lock()
	oldIntegrations := integrations.m
	for name, integ := range newMap {
		integ.setLimiters(oldIntegrations[name])
	}
	// Save pairs while holding the registry lock. Additional updates can
	// mutate the published map while old connections are being closed.
	type replacement struct{ previous, next *Integration }
	retired := make([]replacement, 0, len(oldIntegrations))
	for name, old := range oldIntegrations {
		retired = append(retired, replacement{old, newMap[name]})
	}
	integrations.m = newMap

	allowlists.Lock()
	allowlists.m = newAllowlists
	allowlists.Unlock()
	denylists.Lock()
	denylists.m = newDenylists
	denylists.Unlock()
	reloadState.allowLoaded = entries != nil
	reloadState.denyLoaded = drules != nil

	// Publish new routing and policy maps together to configForRequest.
	secrets.ClearCache()
	integrations.Unlock()

	for _, pair := range retired {
		pair.previous.stopReplaced(pair.next)
	}

	metrics.LastReloadTime.Set(time.Now().Format(time.RFC3339))

	return nil
}

type RateLimiter struct {
	mu          sync.Mutex
	limit       int
	window      time.Duration
	strategy    string
	requests    map[string]int
	buckets     map[string]*tokenBucket
	leaky       map[string]*leakyBucket
	resetTicker *time.Ticker
	done        chan struct{}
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
	if rl != nil && rl.limit == limit && rl.window == window && rl.strategy == strategy && rl.redis == redisServer {
		select {
		case <-rl.done:
		default:
			return rl
		}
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
		done:      make(chan struct{}),
		resetTime: time.Now(),
		redis:     backend,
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

	if limit > 0 && duration > 0 && (rl.requests != nil || rl.buckets != nil || rl.leaky != nil) {
		// Allow and RetryAfter use elapsed time. Only idle cleanup needs a
		// ticker, so very short windows need not spin a timer per request.
		rl.resetTicker = time.NewTicker(max(duration, 10*time.Millisecond))
		go func() {
			for {
				select {
				case now := <-rl.resetTicker.C:
					rl.expire(now)
				case <-rl.done:
					return
				}
			}
		}()
	}
	return rl
}

// Advance by whole windows from the original boundary. A delayed ticker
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
	if rl.requests != nil {
		rl.advanceWindow(now)
		return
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
}

// Redis stores expiration in whole milliseconds. Round positive windows up
// so a fractional window cannot expire early, even at the duration limit.
func redisWindowMillis(d time.Duration) string {
	if d <= 0 {
		return "0"
	}
	return strconv.FormatInt((d-1).Milliseconds()+1, 10)
}

// Stop stops the rate limiter's reset goroutine and ticker.
func (rl *RateLimiter) Stop() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.resetTicker != nil {
		rl.resetTicker.Stop()
	}
	select {
	case <-rl.done:
	default:
		close(rl.done)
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

// Separate incompatible Redis state formats and keep raw caller IDs and
// Redis Cluster hash tags out of keys. The digest is a stable identifier.
func (rl *RateLimiter) redisKey(key string) string {
	digest := sha256.Sum256([]byte(key))
	var encoded [2 * sha256.Size]byte
	hex.Encode(encoded[:], digest[:])
	return rl.redisPrefix + string(encoded[:])
}

func (rl *RateLimiter) Allow(key string) bool {
	if rl.limit <= 0 {
		return true
	}
	if rl.redis != nil {
		ok, err := rl.allowRedis(rl.redisKey(key))
		if err == nil {
			return ok
		}
		logger.Error("redis limiter failed, falling back to memory")
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	switch rl.strategy {
	case "fixed_window":
		rl.advanceWindow(time.Now())
		if rl.requests[key] >= rl.limit {
			return false
		}
		rl.requests[key]++
		return true
	case "token_bucket":
		b := rl.buckets[key]
		now := time.Now()
		if b == nil {
			rl.buckets[key] = &tokenBucket{tokens: float64(rl.limit - 1), last: now}
			return true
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
			return false
		}
		b.tokens--
		return true
	case "leaky_bucket":
		l := rl.leaky[key]
		now := time.Now()
		if l == nil {
			rl.leaky[key] = &leakyBucket{level: 1, last: now}
			return true
		}
		leaked := now.Sub(l.last).Seconds() * float64(rl.limit) / rl.window.Seconds()
		level := l.level - leaked
		if level < 0 {
			level = 0
		}
		if level+1 > float64(rl.limit) {
			l.level = level
			l.last = now
			return false
		}
		l.level = level + 1
		l.last = now
		return true
	default:
		return true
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
	refill := time.Duration(math.Ceil(needed * float64(rl.window) / float64(rl.limit)))
	return max(0, refill-elapsed)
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
		select {
		case <-rl.done:
		default:
			select {
			case rl.conns <- conn:
				return
			default:
			}
		}
	}
	conn.Close()
}

// A disconnect between INCR and PEXPIRE used to leave a permanent
// counter. Expire a new or orphaned key without sliding an active window.
const redisFixedWindow = `local n = redis.call("INCR", KEYS[1])
if n == 1 or redis.call("PTTL", KEYS[1]) == -1 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
return n`

func (rl *RateLimiter) allowRedis(key string) (bool, error) {
	conn, err := rl.redisConn()
	if err != nil {
		return false, err
	}
	var allowed bool
	switch rl.strategy {
	case "token_bucket":
		allowed, err = rl.allowRedisTokenBucket(conn, key)
	case "leaky_bucket":
		allowed, err = rl.allowRedisLeakyBucket(conn, key)
	default:
		var n int
		n, err = redisCmdInt(conn, "EVAL", redisFixedWindow, "1", key, redisWindowMillis(rl.window))
		allowed = n <= rl.limit
	}
	rl.releaseRedis(conn, err)
	return err == nil && allowed, err
}

func (rl *RateLimiter) allowRedisTokenBucket(conn net.Conn, key string) (bool, error) {
	const script = `local key = KEYS[1]
local limit = tonumber(ARGV[1])
local windowSeconds = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local val = redis.call("GET", key)
local tokens = limit
local last = now
local updatedLast = now
if val then
  local currentTokens, currentLast = string.match(val, "([^ ]+) ([^ ]+)")
  if currentTokens and currentLast then
    tokens = tonumber(currentTokens) or limit
    last = tonumber(currentLast) or now
    updatedLast = last
  end
end
if windowSeconds > 0 then
  local refill = ((now - last) / 1000000000.0) * limit / windowSeconds
  if refill > 0 then
    tokens = tokens + refill
    if tokens > limit then
      tokens = limit
    end
    last = now
    updatedLast = now
  end
end
local allowed = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
  updatedLast = now
end
redis.call("SET", key, tostring(tokens) .. " " .. tostring(updatedLast))
if ttl <= 0 then
  redis.call("EXPIRE", key, 0)
else
  redis.call("PEXPIRE", key, ttl)
end
return allowed`
	n, err := redisCmdInt(
		conn,
		"EVAL",
		script,
		"1",
		key,
		strconv.Itoa(rl.limit),
		strconv.FormatFloat(rl.window.Seconds(), 'f', -1, 64),
		strconv.FormatInt(time.Now().UnixNano(), 10),
		redisWindowMillis(rl.window),
	)
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (rl *RateLimiter) allowRedisLeakyBucket(conn net.Conn, key string) (bool, error) {
	const script = `local key = KEYS[1]
local limit = tonumber(ARGV[1])
local windowSeconds = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local val = redis.call("GET", key)
local level = 0
local last = now
if val then
  local currentLevel, currentLast = string.match(val, "([^ ]+) ([^ ]+)")
  if currentLevel and currentLast then
    level = tonumber(currentLevel) or 0
    last = tonumber(currentLast) or now
  end
end
if windowSeconds > 0 then
  local leaked = ((now - last) / 1000000000.0) * limit / windowSeconds
  level = level - leaked
  if level < 0 then
    level = 0
  end
end
local allowed = 0
if level + 1 <= limit then
  level = level + 1
  allowed = 1
end
redis.call("SET", key, tostring(level) .. " " .. tostring(now))
if ttl <= 0 then
  redis.call("EXPIRE", key, 0)
else
  redis.call("PEXPIRE", key, ttl)
end
return allowed`
	n, err := redisCmdInt(
		conn,
		"EVAL",
		script,
		"1",
		key,
		strconv.Itoa(rl.limit),
		strconv.FormatFloat(rl.window.Seconds(), 'f', -1, 64),
		strconv.FormatInt(time.Now().UnixNano(), 10),
		redisWindowMillis(rl.window),
	)
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (rl *RateLimiter) retryAfterRedis(key string) (time.Duration, error) {
	conn, err := rl.redisConn()
	if err != nil {
		return 0, err
	}
	if rl.strategy == "token_bucket" || rl.strategy == "leaky_bucket" {
		// PTTL is time to eviction, not time to the next available request.
		state, err := redisCmdString(conn, "GET", key)
		rl.releaseRedis(conn, err)
		if err != nil || state == "" {
			return 0, err
		}
		amount, stamp, _ := strings.Cut(state, " ")
		n, err := strconv.ParseFloat(amount, 64)
		last, stampErr := strconv.ParseFloat(stamp, 64)
		if err != nil || stampErr != nil || math.IsNaN(n) || math.IsNaN(last) || n < 0 || n > float64(rl.limit) || last <= 0 || last >= math.MaxInt64 {
			return 0, errors.New("invalid Redis bucket")
		}
		needed := 1 - n
		if rl.strategy == "leaky_bucket" {
			needed = n + 1 - float64(rl.limit)
		}
		elapsed := max(0, time.Since(time.Unix(0, int64(last))))
		return rl.bucketWait(needed, elapsed), nil
	}
	ttlMS, err := redisCmdInt(conn, "PTTL", key)
	rl.releaseRedis(conn, err)
	return time.Duration(max(0, ttlMS)) * time.Millisecond, err
}

// Rate-limit replies are small integers, simple strings or a pair of bucket
// numbers. Bound both the reply line and bulk payload before allocation.
func redisReply(conn net.Conn, bulk bool, args ...string) (string, error) {
	// Encode one RESP frame without formatting each argument through an
	// interface. Allocate per request so AUTH values never enter a buffer pool.
	size := 8 + len(args)*10
	for _, a := range args {
		size += len(a)
	}
	buf := make([]byte, 0, size)
	buf = append(buf, '*')
	buf = strconv.AppendInt(buf, int64(len(args)), 10)
	buf = append(buf, '\r', '\n')
	for _, a := range args {
		buf = append(buf, '$')
		buf = strconv.AppendInt(buf, int64(len(a)), 10)
		buf = append(buf, '\r', '\n')
		buf = append(buf, a...)
		buf = append(buf, '\r', '\n')
	}
	if n, err := conn.Write(buf); err != nil {
		return "", err
	} else if n != len(buf) {
		return "", io.ErrShortWrite
	}
	br := bufio.NewReaderSize(conn, 512)
	line, err := br.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	if len(line) < 3 || line[len(line)-2] != '\r' {
		return "", errors.New("malformed Redis reply")
	}
	value := string(line[1 : len(line)-2])
	switch line[0] {
	case '+', ':':
		return value, nil
	case '$':
		n, err := strconv.Atoi(value)
		if !bulk || err != nil || n < -1 || n > 512 {
			return "", errors.New("invalid Redis bulk length")
		}
		if n == -1 {
			return "", nil
		}
		payload := make([]byte, n+2)
		if _, err := io.ReadFull(br, payload); err != nil {
			return "", err
		}
		if payload[n] != '\r' || payload[n+1] != '\n' {
			return "", errors.New("malformed Redis bulk reply")
		}
		return string(payload[:n]), nil
	case '-':
		return "", errors.New("Redis command failed")
	default:
		return "", fmt.Errorf("unexpected reply: %q", line[0])
	}
}

func redisCmdInt(conn net.Conn, args ...string) (int, error) {
	value, err := redisReply(conn, false, args...)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(value)
}

func redisCmdString(conn net.Conn, args ...string) (string, error) {
	return redisReply(conn, true, args...)
}

func redisCmd(conn net.Conn, args ...string) error {
	value, err := redisReply(conn, false, args...)
	if err == nil && value != "OK" {
		return errors.New("unexpected Redis acknowledgement")
	}
	return err
}

type fileWatcher interface {
	Add(string) error
	Close() error
	Events() <-chan fsnotify.Event
	Errors() <-chan error
}

type fswatcher struct{ *fsnotify.Watcher }

func (f fswatcher) Events() <-chan fsnotify.Event { return f.Watcher.Events }
func (f fswatcher) Errors() <-chan error          { return f.Watcher.Errors }

var newFSNotifyWatcher = fsnotify.NewWatcher

var newWatcher = func() (fileWatcher, error) {
	w, err := newFSNotifyWatcher()
	if err != nil {
		return nil, err
	}
	return fswatcher{w}, nil
}

var watchAbsPath = filepath.Abs

const watchDebounceDelay = 100 * time.Millisecond

type watchDebouncer struct {
	delay  time.Duration
	timer  *time.Timer
	timerC <-chan time.Time
}

func newWatchDebouncer(delay time.Duration) *watchDebouncer {
	return &watchDebouncer{delay: delay}
}

func (d *watchDebouncer) trigger() <-chan time.Time {
	if d.timer == nil {
		d.timer = time.NewTimer(d.delay)
		d.timerC = d.timer.C
		return d.timerC
	}
	d.timer.Stop()
	d.timer.Reset(d.delay)
	d.timerC = d.timer.C
	return d.timerC
}

func (d *watchDebouncer) fired() {
	d.timerC = nil
}

func (d *watchDebouncer) stop() {
	if d.timer == nil {
		return
	}
	d.timer.Stop()
}

// Register every directory synchronously, before reading the initial policy
// or publishing readiness. Changes during the first load queue a second load.
func watchFiles(ctx context.Context, files []string, out chan<- struct{}) (<-chan struct{}, error) {
	w, err := newWatcher()
	if err != nil {
		return nil, fmt.Errorf("create file watcher: %w", err)
	}

	watchedDirs := make(map[string]struct{})
	watchedFiles := make(map[string]struct{})
	for _, f := range files {
		abs, err := watchAbsPath(f)
		if err != nil {
			w.Close()
			return nil, fmt.Errorf("resolve watch path: %w", err)
		}
		abs = filepath.Clean(abs)
		dir := filepath.Dir(abs)
		watchedDirs[dir] = struct{}{}
		watchedFiles[abs] = struct{}{}
		// Kubernetes swaps this symlink when projecting a new ConfigMap or Secret.
		watchedFiles[filepath.Join(dir, "..data")] = struct{}{}
		if target, err := filepath.EvalSymlinks(abs); err == nil && target != abs {
			watchedFiles[target] = struct{}{}
			watchedDirs[filepath.Dir(target)] = struct{}{}
		}
	}

	for dir := range watchedDirs {
		if err := w.Add(dir); err != nil {
			w.Close()
			return nil, fmt.Errorf("watch configuration directory %q: %w", dir, err)
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer w.Close()
		watchEvents(ctx, w, watchedFiles, out)
	}()
	return done, nil
}

func watchEvents(ctx context.Context, w fileWatcher, watchedFiles map[string]struct{}, out chan<- struct{}) {
	debouncer := newWatchDebouncer(watchDebounceDelay)
	defer debouncer.stop()
	notify := func() {
		select {
		case out <- struct{}{}:
		default:
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-debouncer.timerC:
			debouncer.fired()
			notify()
		case ev, ok := <-w.Events():
			if !ok {
				return
			}
			if watchEventMatches(ev, watchedFiles) && ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename|fsnotify.Remove|fsnotify.Chmod) != 0 {
				debouncer.trigger()
			}
		case err, ok := <-w.Errors():
			if !ok {
				return
			}
			logger.Error("watch error", "error", err)
			// An overflow can hide a policy or configuration change.
			if errors.Is(err, fsnotify.ErrEventOverflow) {
				debouncer.trigger()
			}
		}
	}
}

func watchEventMatches(ev fsnotify.Event, watchedFiles map[string]struct{}) bool {
	if ev.Name == "" {
		return false
	}
	name := filepath.Clean(ev.Name)
	if !filepath.IsAbs(name) {
		abs, err := filepath.Abs(name)
		if err == nil {
			name = abs
		}
	}
	if _, ok := watchedFiles[name]; ok {
		return true
	}
	// Some backends report only the new timestamped directory or ..data_tmp.
	if strings.HasPrefix(filepath.Base(name), "..") {
		_, projected := watchedFiles[filepath.Join(filepath.Dir(name), "..data")]
		return projected
	}
	return false
}

// healthzHandler reports server readiness.
func healthzHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Last-Reload", metrics.LastReloadTime.Value())
	w.WriteHeader(http.StatusOK)
}

// metricsHandler exposes Prometheus metrics with optional basic auth.
func metricsHandler(w http.ResponseWriter, r *http.Request) {
	metrics.Handler(w, r, *metricsUser, *metricsPass)
}

const (
	internalReasonIntegrationNotFound    = "integration_not_found"
	internalReasonIncomingAuthFailure    = "incoming_auth_failure"
	internalReasonCallerRateLimited      = "caller_rate_limited"
	internalReasonIntegrationRateLimited = "integration_rate_limited"
	internalReasonDenylistMatch          = "denylist_match"
	internalReasonNoAllowlistMatch       = "no_allowlist_match"
	internalReasonConstraintFailure      = "constraint_failure"
	internalReasonInvalidDestination     = "invalid_destination"
	internalReasonInvalidRoute           = "invalid_request_target"
	internalReasonInvalidUpgrade         = "invalid_websocket_upgrade"
	internalReasonOutgoingAuthFailure    = "outgoing_auth_failure"
	internalReasonNoProxyConfigured      = "no_proxy_configured"
)

func rejectTarget(w http.ResponseWriter, integration string) {
	metrics.IncInternalResponse(integration, http.StatusBadRequest, internalReasonInvalidRoute)
	w.Header().Set(upstreamErrorHeader, "false")
	w.Header().Set(errorReasonHeader, "invalid request target")
	http.Error(w, "Bad Request: invalid request target", http.StatusBadRequest)
}

// proxyHandler handles incoming requests and proxies them according to the integration.
func proxyHandler(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	integrationName := "unknown"
	preProxyRecorded := false
	defer func() {
		if !preProxyRecorded {
			metrics.RecordPreProxyDuration(integrationName, time.Since(start))
		}
		metrics.RecordEndToEndDuration(integrationName, time.Since(start))
	}()

	host := r.Host
	if strings.Contains(host, ":") {
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
	}
	route := r.Header.Values(integrationHeader)
	useRoute := !*disableXATInt && (*xAtIntHost == "" || strings.EqualFold(r.Host, *xAtIntHost)) && len(route) > 0
	if useRoute && (len(route) != 1 || !nameRegexp.MatchString(route[0])) ||
		r.Method == http.MethodConnect || r.URL.User != nil || r.URL.Opaque != "" || !validProxyPath(r.URL.Path) {
		metrics.IncRequest("unknown")
		rejectTarget(w, "unknown")
		return
	}
	if useRoute {
		host = route[0]
	}
	cfg := configForRequest(host)
	integ := cfg.integration
	if integ == nil {
		logger.Warn("no integration configured")
		metrics.IncRequest("unknown")
		metrics.IncInternalResponse("unknown", http.StatusNotFound, internalReasonIntegrationNotFound)
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set(errorReasonHeader, "integration not found")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, fmt.Sprintf("integration for host %s not found", host), http.StatusNotFound)
		return
	}
	integrationName = integ.Name
	metrics.IncRequest(integ.Name)

	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		clientIP = r.RemoteAddr
	}
	rateKey := clientIP
	callerID := "*"
	for _, cfg := range integ.IncomingAuth {
		p := authplugins.GetIncoming(cfg.Type)
		id, ok := authplugins.AuthenticateRequest(p, r, cfg.parsed)
		if !ok {
			logger.Warn("authentication failed", "integration", integ.Name, "remote", r.RemoteAddr)
			metrics.IncAuthFailure(integ.Name)
			metrics.IncInternalResponse(integ.Name, http.StatusUnauthorized, internalReasonIncomingAuthFailure)
			w.Header().Set(upstreamErrorHeader, "false")
			w.Header().Set(errorReasonHeader, "authentication failed")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.Error(w, fmt.Sprintf("Unauthorized: authentication failed for integration %s", integ.Name), http.StatusUnauthorized)
			return
		}
		if id != "" {
			callerID, rateKey = id, id
		}
		if stripper, ok := p.(authplugins.AuthStripper); ok {
			stripper.StripAuth(r, cfg.parsed)
		}
	}

	// URLs can contain credentials, including before a path replacement.
	logger.Info("incoming request", "method", r.Method, "integration", integ.Name, "caller_id", callerID)

	r = r.WithContext(metrics.WithCaller(r.Context(), callerID))
	var limiterKey string
	if integ.inLimiter.limit > 0 {
		limiterKey = integrationRateLimitKey(integ.Name, rateKey)
	}

	if !integ.inLimiter.Allow(limiterKey) {
		logger.Warn("caller exceeded rate limit", "caller", rateKey, "integration", integ.Name)
		metrics.IncRateLimit(integ.Name)
		metrics.IncInternalResponse(integ.Name, http.StatusTooManyRequests, internalReasonCallerRateLimited)
		if d := integ.inLimiter.RetryAfter(limiterKey); d > 0 {
			secs := int(math.Ceil(d.Seconds()))
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set(errorReasonHeader, "caller rate limited")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, fmt.Sprintf("Too Many Requests: caller %s exceeded rate limit", rateKey), http.StatusTooManyRequests)
		return
	}
	if !integ.outLimiter.Allow(integ.Name) {
		logger.Warn("integration exceeded rate limit", "integration", integ.Name)
		metrics.IncRateLimit(integ.Name)
		metrics.IncInternalResponse(integ.Name, http.StatusTooManyRequests, internalReasonIntegrationRateLimited)
		if d := integ.outLimiter.RetryAfter(integ.Name); d > 0 {
			secs := int(math.Ceil(d.Seconds()))
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set(errorReasonHeader, "integration rate limited")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, fmt.Sprintf("Too Many Requests: host %s exceeded rate limit", host), http.StatusTooManyRequests)
		return
	}

	if !stripConnectionHeaders(r.Header) {
		rejectTarget(w, integ.Name)
		return
	}
	r.Header.Del("X-Tls-Client-Cn")
	// Inbound authentication may explicitly consume a trusted gateway header.
	// Policies must not treat arbitrary client forwarding claims as verified.
	stripForwardingHeaders(r.Header)
	check := requestCheck{r: r}
	if blocked, _ := check.denied(cfg.deny, callerID); blocked {
		logger.Warn("request denied by denylist", "integration", integ.Name, "caller_id", callerID)
		metrics.IncInternalResponse(integ.Name, http.StatusForbidden, internalReasonDenylistMatch)
		w.Header().Set(errorReasonHeader, "denylist matched")
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, "Forbidden: denylist matched", http.StatusForbidden)
		return
	}

	// A present, empty caller map grants no access. Only absence disables the check.
	if cfg.allow != nil {
		_, ok, reason := check.allowed(integ.Name, cfg.allow, callerID, r.URL.Path, r.Method)
		if !ok {
			if reason == "" {
				reason = "no allowlist match"
				logger.Warn("request blocked", "integration", integ.Name, "caller_id", callerID, "reason", reason)
				metrics.IncInternalResponse(integ.Name, http.StatusForbidden, internalReasonNoAllowlistMatch)
			} else {
				logger.Warn("request failed constraints", "integration", integ.Name, "caller_id", callerID, "reason", reason)
				metrics.IncInternalResponse(integ.Name, http.StatusForbidden, internalReasonConstraintFailure)
				reason = "request constraints not met"
			}
			w.Header().Set(errorReasonHeader, reason)
			w.Header().Set(upstreamErrorHeader, "false")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.Error(w, fmt.Sprintf("Forbidden: %s", reason), http.StatusForbidden)
			return
		}
	}

	metricsHost := r.Host
	metricsRequestURI := r.RequestURI
	var metricsURL *url.URL
	if r.URL != nil {
		u := *r.URL
		metricsURL = &u
	}

	if !integ.acceptsQuery(&check) {
		rejectTarget(w, integ.Name)
		return
	}
	resolvedDest, err := integ.resolveRequestDestination(r)
	if err != nil {
		logger.Warn("invalid destination header", "integration", integ.Name, "error", err)
		metrics.IncInternalResponse(integ.Name, http.StatusBadRequest, internalReasonInvalidDestination)
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set(errorReasonHeader, "invalid destination")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, "Bad Request: invalid destination", http.StatusBadRequest)
		return
	}
	isWebSocket, status := webSocketHandshake(r, resolvedDest.Scheme)
	if status != 0 {
		metrics.IncInternalResponse(integ.Name, status, internalReasonInvalidUpgrade)
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set(errorReasonHeader, "invalid websocket upgrade")
		if status == http.StatusUpgradeRequired {
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", "websocket")
			w.Header().Set("Sec-Websocket-Version", "13")
		}
		http.Error(w, "WebSocket upgrade required", status)
		return
	}
	applyResolvedDestination(r, resolvedDest)
	r.Header.Del(destinationHeader)
	r.Header.Del(integrationHeader)

	for _, cfg := range integ.OutgoingAuth {
		p := authplugins.GetOutgoing(cfg.Type)
		if p == nil || p.AddAuth(r.Context(), r, cfg.parsed) != nil {
			// Provider and plugin errors can contain private reference data.
			logger.Warn("outgoing auth failed", "integration", integ.Name, "plugin", cfg.Type)
			metrics.IncAuthFailure(integ.Name)
			metrics.IncInternalResponse(integ.Name, http.StatusUnauthorized, internalReasonOutgoingAuthFailure)
			w.Header().Set(upstreamErrorHeader, "false")
			w.Header().Set(errorReasonHeader, "authentication failed")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.Error(w, fmt.Sprintf("Unauthorized: authentication failed for integration %s", integ.Name), http.StatusUnauthorized)
			return
		}
	}

	if len(integ.IncomingAuth) != 0 {
		authplugins.ClearVerifiedToken(r)
	}
	if integ.proxy == nil {
		metrics.IncInternalResponse(integ.Name, http.StatusBadGateway, internalReasonNoProxyConfigured)
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set(errorReasonHeader, "no proxy configured")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, fmt.Sprintf("Bad Gateway: no proxy configured for integration %s", integ.Name), http.StatusBadGateway)
		return
	}

	proxyHost := r.Host
	proxyRequestURI := r.RequestURI
	proxyURL := r.URL
	// Metrics hooks observe the proxy-facing route, but must use the live
	// request so body reads are restored for the upstream proxy.
	r.Host = metricsHost
	r.RequestURI = metricsRequestURI
	r.URL = metricsURL
	metrics.OnRequest(integ.Name, r)
	r.Host = proxyHost
	r.RequestURI = proxyRequestURI
	r.URL = proxyURL
	handoffStart := time.Now()
	r = r.WithContext(metrics.WithUpstreamRoundtripStart(r.Context(), handoffStart))
	metrics.RecordPreProxyDuration(integ.Name, handoffStart.Sub(start))
	preProxyRecorded = true
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	proxy := integ.proxy
	if isWebSocket && integ.webSocketProxy != nil {
		proxy = integ.webSocketProxy
	}
	proxy.ServeHTTP(rec, r)
	logger.Info("upstream response", "integration", integ.Name, "status", rec.status)
}

func integrationRateLimitKey(integrationName, callerKey string) string {
	return integrationName + ":" + callerKey
}

type server interface {
	ListenAndServe() error
	ListenAndServeTLS(certFile, keyFile string) error
}

type shutdowner interface {
	Shutdown(context.Context) error
}

type closer interface {
	Close() error
}

// Load the key pair once. Both listeners use this same set of trust roots.
func listenerTLS(cert, key, ca string) (*tls.Config, error) {
	if cert == "" && key == "" && ca == "" {
		return nil, nil
	}
	if cert == "" || key == "" {
		return nil, errors.New("both -tls-cert and -tls-key must be provided to enable TLS")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, fmt.Errorf("load server TLS key pair: %w", err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}}
	if ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("load client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("no certificates in client CA bundle")
		}
		// Integrations can share a listener. The mtls plugin requires a
		// verified certificate on protected routes, including upgrades.
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return cfg, nil
}

func serve(s server, withTLS bool) error {
	if withTLS {
		return s.ListenAndServeTLS("", "")
	}
	return s.ListenAndServe()
}

func shutdownHTTPServer(ctx context.Context, srv shutdowner) {
	if err := srv.Shutdown(ctx); err != nil {
		logger.Error("server shutdown", "error", err)
	}
}

func closeHTTP3Server(s closer) {
	if err := s.Close(); err != nil {
		logger.Error("http3 shutdown", "error", err)
	}
}

// Both transports serve only this application's routes. Package-level
// registrations on http.DefaultServeMux must have no effect on the listener.
func serveRequest(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path != "/_at_internal" && !strings.HasPrefix(path, "/_at_internal/") {
		proxyHandler(w, r)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	var handler http.HandlerFunc
	switch {
	case path == "/_at_internal/healthz":
		handler = healthzHandler
	case path == "/_at_internal/metrics" && *enableMetrics:
		handler = metricsHandler
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	handler(w, r)
}

func metricsPassword(user, password, ref string) (string, error) {
	hasPassword := password != "" || ref != ""
	if (user != "") != hasPassword || (password != "" && ref != "") || strings.ContainsRune(user, ':') {
		return "", errors.New("use -metrics-user without a colon and exactly one of -metrics-pass or -metrics-pass-ref")
	}
	if ref == "" {
		return password, nil
	}
	value, err := secrets.LoadFresh(context.Background(), ref)
	if err != nil || value == "" {
		return "", errors.New("cannot load metrics password")
	}
	return value, nil
}

func newHTTPServer(addr string) *http.Server {
	header, idle := *readHeaderTimeout, *idleTimeout
	if *readTimeout > 0 {
		header = min(header, *readTimeout)
		idle = min(idle, *readTimeout)
	}
	return &http.Server{
		Handler:           http.HandlerFunc(serveRequest),
		ReadHeaderTimeout: header, IdleTimeout: idle,
		Addr:         addr,
		ReadTimeout:  *readTimeout,
		WriteTimeout: *writeTimeout,
	}
}

func main() {
	flag.Usage = usage
	flag.Parse()

	if *readHeaderTimeout <= 0 || *idleTimeout <= 0 {
		log.Fatal("-read-header-timeout and -idle-timeout must be positive")
	}
	if *remoteFetchTimeout <= 0 {
		log.Fatal("-remote-fetch-timeout must be positive")
	}
	if *maxBodySizeFlag < 0 || *secretRefresh < 0 || *readTimeout < 0 || *writeTimeout < 0 {
		log.Fatal("-max_body_size, -secret-refresh, -read-timeout and -write-timeout must be nonnegative")
	}
	applyRemoteFetchTimeout()

	authplugins.MaxBodySize = *maxBodySizeFlag
	secrets.CacheTTL = *secretRefresh

	if *showVersion {
		fmt.Println(version)
		return
	}

	var handler slog.Handler
	if strings.ToLower(*logFormat) == "json" {
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: parseLevel(*logLevel)})
	} else {
		handler = slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: parseLevel(*logLevel)})
	}
	logger = slog.New(handler)
	authplugins.SetLogger(logger)

	password, err := metricsPassword(*metricsUser, *metricsPass, *metricsPassRef)
	if err != nil {
		log.Fatal(err)
	}
	*metricsPass = password

	redisServer, err = configureRedis(*redisAddr, *redisAddrRef, *redisCA, *redisTimeout)
	if err != nil {
		log.Fatal(err)
	}

	tlsConfig, err := listenerTLS(*tlsCert, *tlsKey, *clientCA)
	if err != nil {
		log.Fatal(err)
	}

	// Be ready to handle a reload as soon as the listener becomes healthy.
	stop := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	signal.Notify(reloadSig, syscall.SIGHUP)

	watchSig := make(chan struct{}, 1)
	var cancelWatch context.CancelFunc
	var watchDone <-chan struct{}
	if *watch {
		files := make([]string, 0, 3)
		if *configURL == "" && !isRemote(*configFile) {
			files = append(files, *configFile)
		}
		if *allowlistURL == "" && *allowlistFile != "" && !isRemote(*allowlistFile) {
			files = append(files, *allowlistFile)
		}
		if *denylistURL == "" && *denylistFile != "" && !isRemote(*denylistFile) {
			files = append(files, *denylistFile)
		}
		if len(files) > 0 {
			var watchCtx context.Context
			watchCtx, cancelWatch = context.WithCancel(context.Background())
			watchDone, err = watchFiles(watchCtx, files, watchSig)
			if err != nil {
				cancelWatch()
				log.Fatalf("configuration watch setup failed: %v", err)
			}
		}
	}

	if err := reload(); err != nil {
		log.Fatal(err)
	}

	srv := newHTTPServer(*addr)
	srv.TLSConfig = tlsConfig.Clone()
	var h3srv *http3.Server

	go func() {
		if err := serve(srv, tlsConfig != nil); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	if *enableHTTP3 && tlsConfig != nil {
		// ListenAndServeTLS constructs its own configuration, discarding
		// client verification. Serve the preloaded config and reject early data.
		h3srv = &http3.Server{Addr: *addr, Handler: srv.Handler, TLSConfig: tlsConfig,
			ReadHeaderTimeout: srv.ReadHeaderTimeout, IdleTimeout: srv.IdleTimeout, QUICConfig: &quic.Config{Allow0RTT: false}}
		go func() {
			if err := h3srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("listen http3: %v", err)
			}
		}()
	}

	for {
		select {
		case <-reloadSig:
		case <-watchSig:
		case <-watchDone:
			log.Fatal("configuration watcher stopped unexpectedly")
		case <-stop:
			goto shutdown
		}
		if err := reload(); err != nil {
			logger.Error("reload failed; keeping existing configuration", "error", err)
		} else {
			logger.Info("reloaded configuration")
		}
	}

shutdown:

	if cancelWatch != nil {
		cancelWatch()
		<-watchDone
	}

	logger.Info("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdownHTTPServer(ctx, srv)
	if h3srv != nil {
		closeHTTP3Server(h3srv)
	}

	for _, i := range ListIntegrations() {
		i.stop()
	}
}
