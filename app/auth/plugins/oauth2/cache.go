package oauth2

import (
	"context"
	"runtime"
	"sync"
	"time"
	"weak"
)

const refreshSkew = time.Minute

type cachedToken struct {
	accessToken  string
	refreshToken string
	exp          time.Time
	refreshAt    time.Time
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

// Access tokens belong to the parsed plugin, never to a global credential
// map. A fresh configuration starts with no cached access token.
type accessCache struct {
	mu      sync.Mutex
	token   cachedToken
	refresh *refreshCall
}

type refreshCall struct {
	done chan struct{}
	err  error
}

func (c *accessCache) get(ctx context.Context, fetch func() (cachedToken, error)) (string, error) {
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

		next, err := fetch()
		c.mu.Lock()
		if err == nil {
			// Only the rotation state below needs the refresh token.
			next.refreshToken = ""
			c.token = next
		} else if ctx.Err() != nil {
			// A credential provider may wrap or redact a cancellation. Keep
			// it local to the initiating request so other callers can retry.
			err = ctx.Err()
		} else if tokenUsable(c.token, time.Now()) {
			// A 401 may have invalidated the token while fetch was running.
			// Only fall back to a still-current token. Never extend exp.
			old.refreshAt = time.Now().Add(time.Second)
			c.token = old
			next, err = old, nil
		}
		call.err = err
		c.refresh = nil
		close(call.done)
		c.mu.Unlock()
		if err != nil {
			return "", err
		}
		return next.accessToken, nil
	}
}

// A rotating refresh token is single-use. Integrations (and overlapping
// reloads) using the same grant must serialize its use even when requesting
// different scopes. Only the refresh credential is shared, never access tokens.
type rotationKey struct{ endpoint, clientID, ref string }
type rotation struct {
	gate          chan struct{}
	seed, current string
}

var rotations sync.Map // rotationKey -> weak.Pointer[rotation]

type rotationEntry struct {
	key rotationKey
	ptr weak.Pointer[rotation]
}

// A delayed cleanup must not remove a newer rotation for the same grant.
func removeRotation(entry rotationEntry) {
	rotations.CompareAndDelete(entry.key, entry.ptr)
}

func rotationFor(key rotationKey) *rotation {
	// Do not keep secrets or obsolete configurations alive after a reload.
	for {
		state := &rotation{gate: make(chan struct{}, 1)}
		ptr := weak.Make(state)
		existing, loaded := rotations.LoadOrStore(key, ptr)
		if !loaded {
			runtime.AddCleanup(state, removeRotation, rotationEntry{key, ptr})
			return state
		}
		if live := existing.(weak.Pointer[rotation]).Value(); live != nil {
			return live
		}
		removeRotation(rotationEntry{key, existing.(weak.Pointer[rotation])})
	}
}

func (p *oauth2Params) refreshToken(ctx context.Context) (cachedToken, error) {
	state := p.rotation
	select {
	case state.gate <- struct{}{}:
		defer func() { <-state.gate }()
	case <-ctx.Done():
		return cachedToken{}, ctx.Err()
	}
	seed, err := credential(ctx, p.RefreshToken, "refresh_token")
	if err != nil {
		return cachedToken{}, err
	}
	if seed != state.seed {
		state.seed, state.current = seed, seed
	}
	next, err := fetchToken(ctx, p, state.current)
	// The provider may already have retired the old refresh token even
	// when the access token expired in transit.
	if next.refreshToken != "" {
		state.current = next.refreshToken
	}
	return next, err
}
