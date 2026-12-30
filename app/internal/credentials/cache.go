// Package credentials coordinates access to external credential providers.
package credentials

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"
)

const refreshSkew = time.Minute

type cachedToken struct {
	accessToken string
	exp         time.Time
	refreshAt   time.Time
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
}

type refreshCall struct {
	done chan struct{}
	err  error
}

// Get shares one refresh among concurrent requests. A canceled waiter can
// leave immediately. Only the initiating request owns the provider call.
func (c *Cache) Get(ctx context.Context, fetch func() (string, time.Time, error)) (string, error) {
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		c.mu.Lock()
		now := time.Now()
		old := c.token
		if tokenUsable(old, now) && now.Before(old.refreshAt) {
			c.mu.Unlock()
			return old.accessToken, nil
		}
		if pending := c.refresh; pending != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-pending.done:
				if pending.err != nil && pending.err != context.Canceled && pending.err != context.DeadlineExceeded {
					return "", pending.err
				}
				continue
			}
		}
		call := &refreshCall{done: make(chan struct{})}
		c.refresh = call
		c.mu.Unlock()

		value, expiry, err := fetch()
		c.mu.Lock()
		received := time.Now()
		if err == nil && (value == "" || !received.Before(expiry) || !httpguts.ValidHeaderFieldValue(value) || strings.ContainsAny(value, " \t")) {
			err = errors.New("invalid or expired provider token")
		}
		if err == nil {
			// Provider latency consumes part of the lifetime. Compute the
			// refresh margin only from what remains when the token arrives.
			c.token = cachedToken{accessToken: value, exp: expiry, refreshAt: tokenRefreshTime(received, expiry)}
		} else if ctx.Err() != nil {
			// A credential provider may wrap or redact a cancellation. Keep
			// it local to the initiating request so other callers can retry.
			err = ctx.Err()
		} else if tokenUsable(c.token, received) {
			// A 401 may have invalidated the token while fetch was running.
			// Only fall back to a still-current token. Never extend exp.
			old.refreshAt = received.Add(time.Second)
			c.token = old
			value, err = old.accessToken, nil
		}
		call.err = err
		c.refresh = nil
		close(call.done)
		c.mu.Unlock()
		if err != nil {
			return "", err
		}
		return value, nil
	}
}

// Invalidate retires the exact credential rejected by an upstream. A late
// response for an earlier token cannot discard its replacement.
func (c *Cache) Invalidate(header, prefix string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token.accessToken != "" && header == prefix+c.token.accessToken {
		c.token = cachedToken{}
	}
}
