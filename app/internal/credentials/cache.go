// Package credentials coordinates access to external credential providers.
package credentials

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const refreshSkew = time.Minute

type cachedToken struct {
	accessToken string
	exp         time.Time
	refreshAt   time.Time
	shared      *receipt
}

// A snapshot pairs a validated credential with its local header. Shared
// records and grant identity are independent of the chosen prefix.
type tokenSnapshot struct {
	cachedToken
	prefix, header string
}

func newTokenSnapshot(token cachedToken, prefix string) *tokenSnapshot {
	// Both views share one backing string for the snapshot's lifetime.
	header := prefix + token.accessToken
	token.accessToken = header[len(prefix):]
	return &tokenSnapshot{cachedToken: token, prefix: prefix, header: header}
}

func (s *tokenSnapshot) value(prefix string) string {
	if prefix == s.prefix {
		return s.header
	}
	return prefix + s.accessToken
}

func (s *tokenSnapshot) usable(now time.Time) bool {
	return s != nil && s.accessToken != "" && now.Before(s.exp)
}

func tokenRefreshTime(now, exp time.Time) time.Time {
	ttl := exp.Sub(now)
	if ttl <= 0 {
		return now
	}
	return exp.Add(-min(ttl/10, refreshSkew))
}

// Cache holds an access token for one parsed plugin. Its zero value is ready
// to use. Replacing a configuration releases its cache and any credentials.
type Cache struct {
	// Fresh hits only read an immutable snapshot. Serialize all publications,
	// refresh ownership and rejection tracking under mu.
	token   atomic.Pointer[tokenSnapshot]
	mu      sync.Mutex
	refresh *refreshCall
	// An unavailable cache must not resurrect a locally rejected record.
	rejected string
	// Only secret providers may share an expiry-less result with concurrent
	// waiters. Authentication plugins always require a usable lifetime.
	allowMissingExpiry bool
}

type refreshCall struct {
	done     chan struct{}
	err      error
	canceled bool
	uncached string
}

// DetachedError marks a refresh that continued independently of its
// original caller. Its failure applies to all waiters even if the caller
// disconnected in the meantime. A single-use grant may have been consumed.
type DetachedError struct{ Err error }

func (e DetachedError) Error() string { return e.Err.Error() }
func (e DetachedError) Unwrap() error { return e.Err }

// FetchToken obtains a token and its absolute expiration from a provider.
type FetchToken func() (string, time.Time, error)

// Get shares one refresh among concurrent requests. Only the initiating
// request owns the provider call. No lock is held during I/O.
func (c *Cache) Get(ctx context.Context, fetch FetchToken) (string, error) {
	return c.GetHeader(ctx, "", fetch)
}

// GetHeader returns a ready-to-send value. A cache belongs to one plugin,
// so a token normally needs formatting only once, at publication.
func (c *Cache) GetHeader(ctx context.Context, prefix string, fetch FetchToken) (string, error) {
	return c.get(ctx, prefix, func(string) (cachedToken, error) { return fetchLocal(fetch) })
}

func fetchLocal(fetch FetchToken) (cachedToken, error) {
	value, expiry, err := fetch()
	return cachedToken{accessToken: value, exp: expiry}, err
}

func (c *Cache) get(ctx context.Context, prefix string, fetch func(string) (cachedToken, error)) (string, error) {
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		observed := c.token.Load()
		now := time.Now()
		if observed.usable(now) && now.Before(observed.refreshAt) {
			return observed.value(prefix), nil
		}

		// Another caller may finish a refresh or retire a token while we
		// acquire the lock. Only refresh the snapshot we actually checked.
		c.mu.Lock()
		pending := c.refresh
		if pending == nil && c.token.Load() == observed {
			c.refresh = &refreshCall{done: make(chan struct{})}
			rejected := c.rejected
			c.mu.Unlock()

			token, err := fetch(rejected)
			return c.complete(ctx, prefix, token, err)
		}
		c.mu.Unlock()
		if pending != nil {
			token, err := pending.wait(ctx)
			if err != nil {
				return "", err
			}
			if token != "" {
				return prefix + token, nil
			}
		}
	}
}

// An empty successful result means recheck the cache. The owner may have
// canceled, or a concurrent rejection may already have retired its token.
func (call *refreshCall) wait(ctx context.Context) (string, error) {
	select {
	case <-ctx.Done():
	case <-call.done:
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if call.canceled {
		return "", nil
	}
	return call.uncached, call.err
}

func (c *Cache) complete(ctx context.Context, prefix string, token cachedToken, err error) (string, error) {
	value, expiry := token.accessToken, token.exp
	c.mu.Lock()
	defer c.mu.Unlock()
	call := c.refresh
	c.refresh = nil
	defer close(call.done)

	now := time.Now()
	uncached := c.allowMissingExpiry && expiry.IsZero()
	if err == nil && (!ValidToken(value) || !uncached && !now.Before(expiry) ||
		token.shared != nil && token.shared.version == c.rejected) {
		err = errors.New("invalid or expired provider token")
	}
	current := c.token.Load()
	_, detached := err.(DetachedError)
	switch {
	case err == nil && uncached:
		// Never invent an expiry when the provider supplied none.
		c.token.Store(nil)
		call.uncached = value
		value = prefix + value
	case err == nil:
		if token.refreshAt.IsZero() {
			token.refreshAt = tokenRefreshTime(now, expiry)
		}
		if token.shared != nil {
			c.rejected = ""
		}
		next := newTokenSnapshot(token, prefix)
		c.token.Store(next)
		value = next.header
	case !detached && ctx.Err() != nil:
		// A provider may have wrapped or redacted a cancellation. Retry
		// for live waiters unless a detached grant already ran.
		call.canceled = true
	case current.usable(now):
		// A 401 may have retired the old credential during I/O. Publish a
		// new retry time without mutating the snapshot held by readers.
		retry := *current
		retry.refreshAt = now.Add(time.Second)
		c.token.Store(&retry)
		value, err = retry.value(prefix), nil
	}
	call.err = err
	// Publish successful results to live waiters even if the owner left.
	if canceled := ctx.Err(); canceled != nil {
		return "", canceled
	}
	if err != nil {
		return "", err
	}
	return value, nil
}

// Invalidate retires the exact credential rejected by an upstream. A late
// response for an earlier token cannot discard its replacement.
func (c *Cache) Invalidate(header, prefix string) {
	value, ok := strings.CutPrefix(header, prefix)
	if !ok || value == "" {
		return
	}
	c.mu.Lock()
	current := c.token.Load()
	if current == nil || current.accessToken != value {
		c.mu.Unlock()
		return
	}
	record := current.shared
	c.token.Store(nil)
	if record != nil {
		c.rejected = record.version
	}
	c.mu.Unlock()

	if record != nil {
		record.drop()
	}
}
