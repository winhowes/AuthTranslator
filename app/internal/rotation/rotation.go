// Package rotation coordinates single-use OAuth refresh grants across processes.
package rotation

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/winhowes/AuthTranslator/app/internal/tokenbox"
)

const (
	waitLimit = 15 * time.Second
	saveLimit = 5 * time.Second
)

var (
	ErrStorage     = errors.New("OAuth refresh storage unavailable")
	ErrInvalid     = errors.New("invalid OAuth refresh state")
	ErrBusy        = errors.New("OAuth refresh already in progress or interrupted")
	ErrConflict    = errors.New("OAuth refresh reservation changed")
	ErrStopping    = errors.New("OAuth refresh storage shutting down")
	ErrInterrupted = errors.New("OAuth refresh outcome unknown; provide a new grant")
)

type update struct{ claim, ready string }

// A Reservation owns a single exchange. Always call Finish or Interrupt.
type Reservation struct {
	*recordKey
	store        *Store
	backend      Backend
	closeSession func()
	owner        *grant
	write        *update
	waitingOn    string
}

// Reserve waits for competing replicas. Prepare may be repeated on a race.
// It builds the request without sending it, so slow secret and certificate
// lookups don't leave a durable in-flight marker.
func (s *Store) Reserve(ctx context.Context, endpoint, clientID, seed string, prepare func(string) error) (*Reservation, error) {
	return s.reserve(ctx, grantKey(endpoint, clientID, seed), seed, prepare)
}

func (s *Store) reserve(ctx context.Context, key []byte, seed string, prepare func(string) error) (*Reservation, error) {
	box, err := tokenbox.New(key)
	if err != nil {
		return nil, err
	}
	backend, closeSession := s.open()
	r := &Reservation{recordKey: &recordKey{box}, store: s, backend: backend, closeSession: closeSession}
	if err := r.acquire(ctx, seed, prepare); err != nil {
		closeSession()
		return nil, err
	}
	return r, nil
}

func (r *Reservation) acquire(ctx context.Context, seed string, prepare func(string) error) error {
	ctx, cancel := context.WithTimeout(ctx, waitLimit)
	defer cancel()
	// Stagger waiters so a batch of cold replicas does not repeatedly
	// race for the same credential in lockstep.
	delay := 40 * time.Millisecond
	for {
		previous := r.waitingOn
		r.waitingOn = ""
		ok, err := r.try(ctx, seed, prepare)
		if err != nil || ok {
			return err
		}
		if previous != "" && previous == r.waitingOn {
			delay = min(2*delay, 500*time.Millisecond)
		} else {
			delay = 40 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return ErrBusy
		case <-time.After(delay/2 + rand.N(delay/2)):
		}
	}
}

func (r *Reservation) try(ctx context.Context, seed string, prepare func(string) error) (bool, error) {
	owner, err := r.store.enter(r.ID)
	if err != nil || owner == nil {
		return false, err
	}
	r.owner = owner
	ok, err := r.claim(ctx, seed, prepare)
	if !ok {
		r.release()
	}
	return ok, err
}

func (r *Reservation) release() {
	r.store.leave(r.ID, r.owner)
	r.owner = nil
}

func (r *Reservation) claim(ctx context.Context, seed string, prepare func(string) error) (bool, error) {
	raw, err := r.load(ctx)
	if err != nil {
		return false, err
	}
	replacement, err := r.open(raw)
	if err == ErrBusy {
		r.waitingOn = raw
		return false, r.owner.waiting(raw)
	}
	if err != nil {
		return false, err
	}
	r.owner.waitingOn = ""
	current := seed
	if replacement != "" {
		current = replacement
	}
	if err := prepare(current); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	// The proxy may have started draining during secret resolution.
	// Don't begin a new issuer exchange in the remaining grace period.
	if r.store.closing.Load() {
		return false, ErrStopping
	}
	r.write = &update{claim: r.Seal(nil), ready: r.ready(replacement)}
	// Once we send the claim, a disconnect must not obscure whether
	// it succeeded. Bound this part independently, like the POST and save.
	commit, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveLimit)
	defer cancel()
	swapped, err := swap(commit, r.backend, r.ID, raw, r.write.claim)
	if err != nil {
		// A lost reply may mean that the marker was installed. No provider
		// request was sent, so it is safe to restore only our own marker.
		r.owner.pending = r.write
		return false, ErrStorage
	}
	// A lost race also confirms this grant has been initialized.
	r.owner.seen.Store(true)
	return swapped, nil
}

// Repair only our own unacknowledged transition. A later state always
// wins, including an exchange that another replica has since claimed.
func (r *Reservation) load(ctx context.Context) (string, error) {
	raw, err := r.backend.Read(ctx, r.ID)
	if err != nil {
		return "", ErrStorage
	}
	g := r.owner
	if raw == "" && g.seen.Load() {
		return "", ErrInvalid
	}
	if raw != "" {
		g.seen.Store(true)
	}
	if write := g.pending; write != nil {
		if raw == write.claim {
			return write.ready, r.publish(ctx, write)
		}
		g.pending = nil
	}
	return raw, nil
}

// Finish must run even on a rejected or expired access token. A provider may
// already have rotated the refresh token. A missing replacement retains the
// previous credential. After submission, disconnects cannot cancel this save.
func (r *Reservation) Finish(ctx context.Context, replacement string) error {
	return r.finish(ctx, replacement, false)
}

// Interrupt records an indeterminate provider outcome. Without a confirmed
// successor, replicas must fail promptly instead of submitting the token again.
func (r *Reservation) Interrupt(ctx context.Context) error {
	return r.finish(ctx, "", true)
}

func (r *Reservation) finish(ctx context.Context, replacement string, unknown bool) error {
	if r.owner == nil {
		return ErrConflict
	}
	defer r.release()
	defer r.closeSession()
	if unknown {
		r.write.ready = r.Seal([]byte{interrupted})
	} else if replacement != "" {
		r.write.ready = r.ready(replacement)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveLimit)
	defer cancel()
	return r.publish(ctx, r.write)
}

func (r *Reservation) publish(ctx context.Context, write *update) error {
	ok, err := swap(ctx, r.backend, r.ID, write.claim, write.ready)
	if err != nil {
		r.owner.pending = write
		return err
	}
	r.owner.pending = nil
	if !ok {
		return ErrConflict
	}
	return nil
}
