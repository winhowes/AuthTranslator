// Package credentials coordinates access to external credential providers.
package credentials

import (
	"context"
	"errors"
	"sync"
	"time"
)

const refreshSkew = time.Minute

type cachedToken struct {
	accessToken string
	exp         time.Time
	refreshAt   time.Time
	shared      *receipt
}

func tokenUsable(ct cachedToken, now time.Time) bool {
	return ct.accessToken != "" && now.Before(ct.exp)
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
	mu      sync.Mutex
	token   cachedToken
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
	return c.get(ctx, func(string) (cachedToken, error) { return fetchLocal(fetch) })
}

func fetchLocal(fetch FetchToken) (cachedToken, error) {
	value, expiry, err := fetch()
	return cachedToken{accessToken: value, exp: expiry}, err
}

func (c *Cache) get(ctx context.Context, fetch func(string) (cachedToken, error)) (string, error) {
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		c.mu.Lock()
		now := time.Now()
		if token := c.token; tokenUsable(token, now) && now.Before(token.refreshAt) {
			c.mu.Unlock()
			return token.accessToken, nil
		}
		if pending := c.refresh; pending != nil {
			c.mu.Unlock()
			if token, err := pending.wait(ctx); err != nil || token != "" {
				return token, err
			}
			continue
		}
		c.refresh = &refreshCall{done: make(chan struct{})}
		rejected := c.rejected
		c.mu.Unlock()

		token, err := fetch(rejected)
		return c.complete(ctx, token, err)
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

func (c *Cache) complete(ctx context.Context, token cachedToken, err error) (string, error) {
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
	_, detached := err.(DetachedError)
	switch {
	case err == nil && uncached:
		// Never invent an expiry when the provider supplied none.
		c.token = cachedToken{}
		call.uncached = value
	case err == nil:
		if token.refreshAt.IsZero() {
			token.refreshAt = tokenRefreshTime(now, expiry)
		}
		if token.shared != nil {
			c.rejected = ""
		}
		c.token = token
	case !detached && ctx.Err() != nil:
		// A provider may have wrapped or redacted a cancellation. Retry
		// for live waiters unless a detached grant already ran.
		call.canceled = true
	case tokenUsable(c.token, now):
		// Recheck the current token after I/O. A 401 may have retired it.
		c.token.refreshAt = now.Add(time.Second)
		value, err = c.token.accessToken, nil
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
	c.mu.Lock()
	if c.token.accessToken == "" || header != prefix+c.token.accessToken {
		c.mu.Unlock()
		return
	}
	record := c.token.shared
	c.token = cachedToken{}
	if record != nil {
		c.rejected = record.version
	}
	c.mu.Unlock()

	if record != nil {
		record.drop()
	}
}
