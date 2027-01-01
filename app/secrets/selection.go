package secrets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync/atomic"

	"github.com/cespare/xxhash/v2"
)

// Credential selection applies to outgoing secret lists, never to verification.
const (
	Random       = "random"
	RoundRobin   = "round_robin"
	Sticky       = "sticky"
	StickyHeader = "sticky_header"
)

func ValidSelection(mode string) bool {
	return mode == Random || mode == RoundRobin || mode == Sticky || mode == StickyHeader
}

// A Pool belongs to one integration. Parallel lists (e.g. API key and
// application key) form rows. Pick a row once for the entire request.
type Pool struct {
	slots      []slot
	next       atomic.Uint64
	roundRobin bool
}

type slot struct {
	id       [sha256.Size]byte
	index    int
	fallback bool
}

type slotKey struct{}

// NewPool compiles the row identities from references, without resolving
// any values. A single credential is common to every row. The default
// random mode continues to select independent, interchangeable secrets.
func NewPool(name, mode string, lists [][]string) (*Pool, error) {
	if mode == "" || mode == Random {
		return nil, nil
	}
	if !ValidSelection(mode) {
		return nil, errors.New("credential_selection must be random, round_robin, sticky or sticky_header")
	}
	if len(lists) == 0 {
		return nil, errors.New("credential_selection requires an outgoing plugin with secrets")
	}
	width, multiple := 1, 0
	for _, refs := range lists {
		if len(refs) <= 1 {
			continue
		}
		if width > 1 && width != len(refs) {
			return nil, errors.New("credential_selection requires equal lengths for paired outgoing secret lists")
		}
		width = len(refs)
		multiple++
	}
	p := &Pool{slots: make([]slot, width), roundRobin: mode == RoundRobin}
	for i := range p.slots {
		s := &p.slots[i]
		s.index = i
		// An independent pool may skip a broken entry. Never mix two
		// rows or silently change the account for a stateful client.
		s.fallback = p.roundRobin && multiple == 1
		if !p.roundRobin {
			s.id = rowID(name, lists, i)
		}
	}
	return p, nil
}

func rowID(name string, lists [][]string, index int) [sha256.Size]byte {
	id := sha256.Sum256([]byte(name))
	for _, refs := range lists {
		if len(refs) > 1 {
			id = combine(id, sha256.Sum256([]byte(refs[index])))
		}
	}
	return id
}

func combine(a, b [sha256.Size]byte) [sha256.Size]byte {
	var pair [2 * sha256.Size]byte
	copy(pair[:], a[:])
	copy(pair[sha256.Size:], b[:])
	return sha256.Sum256(pair[:])
}

// Select returns an outgoing-only context. Neither the caller nor the
// session is stored in the pool. A request needs no persistent assignment.
func (p *Pool) Select(ctx context.Context, caller, session string) context.Context {
	var index int
	if p.roundRobin {
		index = int((p.next.Add(1) - 1) % uint64(len(p.slots)))
	} else {
		// Rendezvous hashing gives every replica the same choice, regardless
		// of list order. Adding or removing a row moves only its clients.
		// Caller IDs cannot contain NUL, so the two inputs are unambiguous.
		client := sha256.Sum256([]byte(caller + "\x00" + session))
		// Rank fixed-size inputs with a portable load-balancing hash.
		// Ties use the row ID so replicas never depend on list order.
		var input [2 * sha256.Size]byte
		copy(input[:], client[:])
		var best uint64
		for i := range p.slots {
			copy(input[sha256.Size:], p.slots[i].id[:])
			score := xxhash.Sum64(input[:])
			if score > best || score == best && bytes.Compare(p.slots[i].id[:], p.slots[index].id[:]) > 0 {
				best, index = score, i
			}
		}
	}
	return context.WithValue(ctx, slotKey{}, &p.slots[index])
}
