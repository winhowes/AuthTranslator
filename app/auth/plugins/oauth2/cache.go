package oauth2

import (
	"context"
	"io"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	rotationstore "github.com/winhowes/AuthTranslator/app/internal/rotation"
)

// Only refresh grants need to keep a replacement refresh credential, even
// if the accompanying access token was unusable.
type issuedToken struct {
	accessToken  string
	refreshToken string
	exp          time.Time
	uncertain    bool
}

// A rotating refresh token is single-use. Integrations (and overlapping
// reloads) using the same grant must serialize its use even when requesting
// different scopes. Access tokens are specific to a complete grant request.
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
	if p.store != nil {
		grant, err := p.resolveGrant(ctx)
		if err != nil {
			return issuedToken{}, err
		}
		return grant.refreshStored(ctx, seed)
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

// Prepare credentials before reserving the token. A reservation is durable
// before the first byte goes to the issuer. Never publish a new access token
// before recording the replacement, including when the caller disconnects.
func (g *preparedGrant) refreshStored(ctx context.Context, seed string) (issuedToken, error) {
	p := g.cfg
	var req providerRequest
	grant, err := p.store.Reserve(ctx, p.TokenURL, p.ClientID, seed, func(current string) error {
		var err error
		req, err = g.request(ctx, current)
		return err
	})
	if err != nil {
		switch err {
		case rotationstore.ErrBusy, rotationstore.ErrInvalid, rotationstore.ErrStorage, rotationstore.ErrInterrupted, rotationstore.ErrConflict:
			authplugins.Logger().WarnContext(ctx, "cannot reserve OAuth refresh token", "store", p.store.Name(), "reason", err.Error())
		}
		return issuedToken{}, err
	}

	// DNS, connect and TLS failures before dispatch are safe to retry.
	// A lost response after submission could mean the token is already spent.
	submitted := trackSubmission(req.request)
	next, err := sendRefresh(ctx, req, p)
	var saveErr error
	if next.uncertain && submitted() {
		authplugins.Logger().ErrorContext(ctx, rotationstore.ErrInterrupted.Error(), "store", p.store.Name())
		saveErr = grant.Interrupt(ctx)
	} else {
		saveErr = grant.Finish(ctx, next.refreshToken)
	}
	if saveErr != nil {
		authplugins.Logger().ErrorContext(ctx, "cannot save OAuth refresh state", "store", p.store.Name(), "reason", saveErr.Error())
		return issuedToken{}, credentials.DetachedError{Err: saveErr}
	}
	return next, err
}

// A refresh credential only travels in the form body. Observe when the
// transport starts reading it, including when it retries a stale connection.
// This also works with transports that don't implement HTTP tracing.
type trackedBody struct {
	io.ReadCloser
	started *atomic.Bool
}

func (b trackedBody) Read(p []byte) (int, error) {
	b.started.Store(true)
	return b.ReadCloser.Read(p)
}

func trackSubmission(req *http.Request) func() bool {
	var started atomic.Bool
	req.Body = trackedBody{req.Body, &started}
	if clone := req.GetBody; clone != nil {
		req.GetBody = func() (io.ReadCloser, error) {
			body, err := clone()
			return trackedBody{body, &started}, err
		}
	}
	return started.Load
}
