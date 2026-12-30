package oauth2

import (
	"context"
	"runtime"
	"sync"
	"time"
	"weak"
)

// Only refresh grants need to keep a replacement refresh credential, even
// if the accompanying access token was unusable.
type issuedToken struct {
	accessToken  string
	refreshToken string
	exp          time.Time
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

func (p *oauth2Params) refreshToken(ctx context.Context) (issuedToken, error) {
	state := p.rotation
	select {
	case state.gate <- struct{}{}:
		defer func() { <-state.gate }()
	case <-ctx.Done():
		return issuedToken{}, ctx.Err()
	}
	seed, err := credential(ctx, p.RefreshToken, "refresh_token")
	if err != nil {
		return issuedToken{}, err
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
