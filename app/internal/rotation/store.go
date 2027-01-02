package rotation

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/winhowes/AuthTranslator/app/internal/tokenbox"
)

// Backend handles opaque identifiers and authenticated ciphertext only. An
// empty string denotes an absent record. Never expire or evict a live grant.
// CompareAndSwap must also acknowledge an exact retry of the same write.
// Each transition has fresh random ciphertext, even for identical tokens.
type Backend interface {
	Read(ctx context.Context, id string) (string, error)
	CompareAndSwap(ctx context.Context, id, before, after string) (bool, error)
}

// Store survives config reloads. Remembering observed grant IDs prevents
// a live replica replaying its seed on eviction. No plaintext credentials
// are retained here, even when a failed save needs to be retried.
type Store struct {
	name    string
	open    func() (Backend, func())
	mu      sync.Mutex
	grants  map[string]*grant
	closing atomic.Bool
}

type grant struct {
	// A shared access hit can establish prior use even during a
	// reservation. Only the current owner can modify pending.
	done      chan struct{}
	seen      atomic.Bool
	pending   *update
	waitingOn string
	started   time.Time
}

// A dead owner must never cause a replay. After observing the same claim
// for a full wait interval, fail subsequent reads promptly. The next read
// still checks storage, so a delayed completion can recover automatically.
// Local elapsed time is sufficient; replicas need no synchronized clocks.
func (g *grant) waiting(raw string) error {
	if g.waitingOn != raw {
		g.waitingOn, g.started = raw, time.Now()
	} else if time.Since(g.started) >= waitLimit {
		return ErrInterrupted
	}
	return nil
}

func New(name string, backend Backend) *Store {
	return NewWithSessions(name, func() (Backend, func()) { return backend, func() {} })
}

// NewWithSessions gives each reservation its own backend until the final
// save. A network backend can reuse the connection for polls and writes
// without holding idle sockets between exchanges.
func NewWithSessions(name string, open func() (Backend, func())) *Store {
	return &Store{name: name, open: open, grants: make(map[string]*grant)}
}

func (s *Store) Name() string {
	if s == nil {
		return "memory"
	}
	return s.name
}

// Observe records proof of a previous exchange on a shared access hit.
// A missing durable record can no longer mean this seed is unused.
func (s *Store) Observe(endpoint, clientID, seed string) {
	key := grantKey(endpoint, clientID, seed)
	id := tokenbox.ID(key)
	clear(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grant(id).seen.Store(true)
}

// Caller holds s.mu.
func (s *Store) grant(id string) *grant {
	g := s.grants[id]
	if g == nil {
		g = &grant{}
		s.grants[id] = g
	}
	return g
}

// Even different references may resolve to the same token. Keep repairs and
// new reservations for the same digest ordered, without locking over I/O.
func (s *Store) enter(id string) (*grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing.Load() {
		return nil, ErrStopping
	}
	g := s.grant(id)
	if g.done != nil {
		return nil, nil
	}
	g.done = make(chan struct{})
	return g, nil
}

func (s *Store) leave(id string, g *grant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(g.done)
	g.done = nil
	if !g.seen.Load() && g.pending == nil {
		delete(s.grants, id)
	}
}

// Shutdown stops new reservations, then drains exchanges even if the owning
// HTTP handler was disconnected or its normal shutdown grace period elapsed.
func (s *Store) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closing.Store(true)
	type outstanding struct {
		id   string
		g    *grant
		done <-chan struct{}
	}
	var active []outstanding
	for id, g := range s.grants {
		if g.done != nil || g.pending != nil {
			active = append(active, outstanding{id, g, g.done})
		}
	}
	s.mu.Unlock()
	if len(active) == 0 {
		return nil
	}
	backend, closeSession := s.open()
	defer closeSession()
	var result error
	for _, item := range active {
		if item.done != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-item.done:
			}
		}
		// An earlier save may have failed during a short outage. Restore
		// only this exact claim, before the last local copy disappears.
		if write := item.g.pending; write != nil {
			if ok, err := swap(ctx, backend, item.id, write.claim, write.ready); err != nil {
				result = err
			} else if !ok {
				result = ErrConflict
			}
		}
	}
	return result
}

// Retry only the identical conditional write, never the provider POST. If
// the reply was lost, the unique ciphertext proves this write took effect.
func swap(ctx context.Context, backend Backend, id, before, after string) (bool, error) {
	for _, delay := range [...]time.Duration{0, 25 * time.Millisecond, 125 * time.Millisecond, 500 * time.Millisecond} {
		if delay > 0 {
			select {
			case <-ctx.Done():
				return false, ErrStorage
			case <-time.After(delay):
			}
		}
		ok, err := backend.CompareAndSwap(ctx, id, before, after)
		if err == nil {
			return ok, nil
		}
	}
	return false, ErrStorage
}
