package rotation

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type memoryBackend struct {
	sync.Mutex
	values              map[string]string
	readErr, writeErr   error
	loseAck, unreadable bool
	transient           int
}

func (m *memoryBackend) Read(_ context.Context, id string) (string, error) {
	m.Lock()
	defer m.Unlock()
	return m.values[id], m.readErr
}

func (m *memoryBackend) CompareAndSwap(_ context.Context, id, before, after string) (bool, error) {
	m.Lock()
	defer m.Unlock()
	if m.values[id] == after {
		return true, m.readErr
	}
	if m.values[id] != before {
		return false, nil
	}
	if m.transient > 0 {
		m.transient--
		return false, errors.New("temporary")
	}
	if m.unreadable {
		m.readErr = errors.New("offline")
	}
	if m.writeErr != nil && !m.loseAck {
		return false, m.writeErr
	}
	if m.values == nil {
		m.values = make(map[string]string)
	}
	m.values[id] = after
	return true, m.writeErr
}

const issuer = "https://issuer.example/test?tenant=one"
const bootstrap = "initial-test-refresh-credential"

func reserve(t *testing.T, s *Store, want string) *Reservation {
	t.Helper()
	r, err := s.Reserve(t.Context(), issuer, "client", bootstrap, func(token string) error {
		if token != want {
			t.Fatal("wrong refresh credential")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDurableRotation(t *testing.T) {
	backend := new(memoryBackend)
	first := New("test", backend)
	var local *Store
	if local.Name() != "memory" || first.Name() != "test" {
		t.Fatal("incorrect storage description")
	}
	r := reserve(t, first, bootstrap)
	original := backend.values[r.ID]
	if len(original) == 0 {
		t.Fatal("no reservation before submission")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	second := strings.Repeat("rotated-secret-a", 510)
	if err := r.Finish(ctx, second); err != nil {
		t.Fatal(err)
	}
	value := backend.values[r.ID]
	if value == original || len(r.ID) != 64 {
		t.Fatal("reservation was not completed")
	}
	for _, secret := range []string{issuer, "client", bootstrap, second} {
		if strings.Contains(value+r.ID, secret) {
			t.Fatal("storage disclosed a secret or identifier")
		}
	}
	restored := reserve(t, New("other", backend), second)
	if err := restored.Finish(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	latest := reserve(t, first, second)
	if err := latest.Finish(t.Context(), "third"); err != nil {
		t.Fatal(err)
	}
	if err := r.Finish(t.Context(), "stale"); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted stale writer", err)
	}
	if err := reserve(t, first, "third").Finish(t.Context(), "fourth"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ endpoint, client, seed string }{
		{issuer + "/other", "client", bootstrap}, {issuer, "other", bootstrap}, {issuer, "client", "new-seed"},
	} {
		fresh, err := first.Reserve(t.Context(), tc.endpoint, tc.client, tc.seed, func(value string) error {
			if value != tc.seed {
				t.Fatal("shared refresh across grants")
			}
			return nil
		})
		if err != nil || fresh.ID == r.ID {
			t.Fatal("grants collided", err)
		}
		if err := fresh.Finish(t.Context(), "updated"); err != nil {
			t.Fatal(err)
		}
		backend.values[fresh.ID] = value
		if _, err = first.Reserve(t.Context(), tc.endpoint, tc.client, tc.seed, nil); err != ErrInvalid {
			t.Fatal("accepted state from another grant", err)
		}
	}
	for _, bad := range []string{"truncated", value[1:], r.Seal([]byte{99}), value[:len(value)-1] + string([]byte{value[len(value)-1] ^ 1})} {
		backend.values[r.ID] = bad
		if _, err := first.Reserve(t.Context(), issuer, "client", bootstrap, nil); err != ErrInvalid {
			t.Fatal("unsafe state accepted", err)
		}
	}
}

func TestCompetingRefreshers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := new(memoryBackend)
		first, second := New("one", b), New("two", b)
		var attempts []string
		var rival *Reservation
		// Another replica claims the current token during local preparation.
		local, err := first.Reserve(t.Context(), issuer, "client", bootstrap, func(current string) error {
			attempts = append(attempts, current)
			if len(attempts) == 1 {
				rival = reserve(t, second, bootstrap)
				if err := rival.Finish(t.Context(), "rotated"); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		})
		if err != nil || len(attempts) != 2 || attempts[1] != "rotated" {
			t.Fatal("did not re-read on conflict", err)
		}
		started := time.Now()
		if _, err := second.Reserve(t.Context(), issuer, "client", bootstrap, nil); !errors.Is(err, ErrBusy) || time.Since(started) > 16*time.Second {
			t.Fatal("expected bounded wait for a reserved token", err)
		}
		if _, err := second.Reserve(t.Context(), issuer, "client", bootstrap, nil); err != ErrInterrupted {
			t.Fatal("waited again on a stalled exchange", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if _, err := New("third", b).Reserve(ctx, issuer, "client", bootstrap, nil); err == nil {
			t.Fatal("canceled waiter acquired a grant")
		}
		if err := local.Finish(t.Context(), "last"); err != nil {
			t.Fatal(err)
		}
		reserve(t, second, "last")
	})
}

func TestRefreshReservationErrors(t *testing.T) {
	b := new(memoryBackend)
	s := New("test", b)
	if _, err := s.reserve(t.Context(), nil, bootstrap, nil); err == nil {
		t.Fatal("accepted invalid key")
	}
	private := errors.New("private error")
	b.readErr = private
	if _, err := s.Reserve(t.Context(), issuer, "client", bootstrap, nil); !errors.Is(err, ErrStorage) {
		t.Fatal("storage error leaked", err)
	}
	b.readErr = nil
	if _, err := s.Reserve(t.Context(), issuer, "client", bootstrap, func(string) error { return private }); err != private {
		t.Fatal("lost preparation error")
	}
	ctx, cancel := context.WithCancel(t.Context())
	if _, err := s.Reserve(ctx, issuer, "client", bootstrap, func(string) error { cancel(); return nil }); err != context.Canceled || len(b.values) > 0 {
		t.Fatal("reserved canceled exchange", err)
	}
	synctest.Test(t, func(t *testing.T) {
		b := new(memoryBackend)
		s := New("test", b)
		for _, lost := range []bool{true, false} {
			b.unreadable = true
			b.loseAck = lost
			b.writeErr = private
			if _, err := s.Reserve(t.Context(), issuer, "client", bootstrap, func(string) error { return nil }); err != ErrStorage {
				t.Fatal("entered exchange without a confirmed reservation", err)
			}
			b.writeErr, b.readErr, b.unreadable = nil, nil, false
			claimed := reserve(t, s, bootstrap)
			b.unreadable = true
			b.writeErr = private
			if err := claimed.Finish(t.Context(), "new"); err != ErrStorage {
				t.Fatal("ignored save failure", err)
			}
			b.writeErr, b.readErr, b.unreadable = nil, nil, false
			recovered := reserve(t, s, "new")
			if err := recovered.Finish(t.Context(), bootstrap); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestRefreshWriteRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &memoryBackend{transient: 2}
		s := New("test", b)
		first := reserve(t, s, bootstrap)
		b.loseAck, b.writeErr = true, errors.New("no acknowledgement")
		if err := first.Finish(t.Context(), "next"); err != nil {
			t.Fatal("committed save was not recognized", err)
		}
		second := reserve(t, s, "next")
		b.loseAck, b.writeErr = false, nil
		b.transient = 3
		if err := second.Finish(t.Context(), "last"); err != nil {
			t.Fatal("failed to retry temporary save errors", err)
		}
		// Simulate a displaced owner, lost record and canceled retry.
		stale := reserve(t, s, "last")
		b.values[stale.ID] = stale.Seal([]byte{1})
		if err := stale.Finish(t.Context(), "wrong"); err != ErrConflict {
			t.Fatal("overwrote a different owner", err)
		}
		delete(b.values, stale.ID)
		if _, err := s.Reserve(t.Context(), issuer, "client", bootstrap, nil); err != ErrInvalid {
			t.Fatal("replayed a spent seed", err)
		}
		b.transient = 3
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if _, err := swap(ctx, b, stale.ID, "", "new"); err != ErrStorage {
			t.Fatal("ignored retry deadline", err)
		}
	})
}

func TestRefreshShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := new(memoryBackend)
		s := New("one", b)
		r := reserve(t, s, bootstrap)
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if _, err := s.Reserve(ctx, issuer, "client", bootstrap, nil); err != ErrBusy {
			t.Fatal("unexpected local reservation", err)
		}
		if err := s.Shutdown(ctx); err != context.DeadlineExceeded {
			t.Fatal("ignored drain timeout", err)
		}
		done := make(chan error, 1)
		go func() { done <- s.Shutdown(t.Context()) }()
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("shutdown left the issuer exchange unfinished")
		}
		if _, err := s.Reserve(t.Context(), issuer, "client", bootstrap, nil); err != ErrStopping {
			t.Fatal("new reservation during shutdown", err)
		}
		if err := r.Interrupt(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if _, err := New("two", b).Reserve(t.Context(), issuer, "client", bootstrap, nil); err != ErrInterrupted {
			t.Fatal("replayed an interrupted exchange", err)
		}
		var local *Store
		if err := local.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRefreshShutdownSavesPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := new(memoryBackend)
		s := New("owner", b)
		r := reserve(t, s, bootstrap)
		b.writeErr = errors.New("offline")
		if err := r.Finish(t.Context(), "successor"); err != ErrStorage {
			t.Fatal(err)
		}
		if err := s.Shutdown(t.Context()); err != ErrStorage {
			t.Fatal("ignored continuing outage", err)
		}
		b.writeErr = nil
		if err := s.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		restarted := New("new", b)
		if err := reserve(t, restarted, "successor").Finish(t.Context(), "next"); err != nil {
			t.Fatal(err)
		}
		if err := restarted.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		// Even a late cleanup cannot overwrite a subsequent exchange.
		if err := s.Shutdown(t.Context()); err != ErrConflict {
			t.Fatal("stale shutdown writer", err)
		}
		reserve(t, New("observer", b), "next")
	})
}

func TestRefreshSessionLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := new(memoryBackend)
		var active atomic.Int32
		s := NewWithSessions("scoped", func() (Backend, func()) {
			active.Add(1)
			return b, func() { active.Add(-1) }
		})
		r := reserve(t, s, bootstrap)
		if active.Load() != 1 {
			t.Fatal("exchange did not keep its connection")
		}
		if err := r.Finish(t.Context(), "rotated"); err != nil || active.Load() != 0 {
			t.Fatal("save leaked a connection", err)
		}
		previous := b.values[r.ID]
		stopped := make(chan error, 1)
		_, err := s.Reserve(t.Context(), issuer, "client", bootstrap, func(string) error {
			go func() { stopped <- s.Shutdown(t.Context()) }()
			synctest.Wait()
			return nil
		})
		if err != ErrStopping || <-stopped != nil || active.Load() != 0 || b.values[r.ID] != previous {
			t.Fatal("started an exchange while draining or leaked its connection", err)
		}
	})
}

func TestObservedGrantRequiresStoredState(t *testing.T) {
	backend := &memoryBackend{}
	peer := New("test", backend)
	peer.Observe(issuer, "client", bootstrap)
	if _, err := peer.Reserve(t.Context(), issuer, "client", bootstrap, nil); err != ErrInvalid {
		t.Fatal("cached access hit did not rule out reusing a spent seed", err)
	}
	// A mismatched seed is independent. When the correct backend is back
	// the observer can continue the chain with its actual successor.
	if err := reserve(t, New("test", backend), bootstrap).Finish(t.Context(), "successor"); err != nil {
		t.Fatal(err)
	}
	r := reserve(t, peer, "successor")
	peer.Observe(issuer, "client", bootstrap)
	if err := r.Finish(t.Context(), "newer"); err != nil {
		t.Fatal(err)
	}
	fresh, err := peer.Reserve(t.Context(), issuer, "client", "new grant", func(credential string) error {
		if credential != "new grant" {
			t.Error("observation crossed grants")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh.Finish(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
}
