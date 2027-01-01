// Package jwks resolves public signing keys from a configured JWK Set.
// Verification of the signature, issuer and claims stays with the JWT plugin.
package jwks

import (
	"context"
	"crypto"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/winhowes/AuthTranslator/app/internal/credentials"
)

// Set shares a refresh across requests for all key IDs at one trusted
// endpoint. Only a single algorithm is eligible for this verifier.
type Set struct {
	endpoint  string
	algorithm string
	client    func() (*http.Client, error)

	mu       sync.RWMutex
	keys     map[string]crypto.PublicKey
	expiry   time.Time
	nextMiss time.Time
	pending  *keyRefresh
}

// New does no I/O. The endpoint and algorithm come from trusted configuration,
// never an unverified token header or claim.
func New(endpoint, algorithm string) *Set {
	return NewWithClient(endpoint, algorithm, nil)
}

// NewWithClient prepares the provider client on refresh, never on a
// cached key lookup. A nil factory uses system trust.
func NewWithClient(endpoint, algorithm string, client func() (*http.Client, error)) *Set {
	if client == nil {
		standard := &http.Client{Timeout: credentials.ProviderTimeout}
		client = func() (*http.Client, error) { return standard, nil }
	}
	return &Set{endpoint: endpoint, algorithm: algorithm, client: client}
}

type keyRefresh struct {
	done     chan struct{}
	keys     map[string]crypto.PublicKey
	err      error
	canceled bool
}

const missCooldown = 30 * time.Second

var errUnknownKey = errors.New("unknown signing key")

func (s *Set) fetchKeys(ctx context.Context) (map[string]crypto.PublicKey, time.Time, error) {
	client, err := s.client()
	if err != nil {
		return nil, time.Time{}, err
	}
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.endpoint, nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	body, headers, err := credentials.Request(client, req)
	if err != nil {
		return nil, time.Time{}, err
	}
	keys, err := parseKeys(body, s.algorithm)
	if err != nil {
		return nil, time.Time{}, err
	}
	// A valid empty set retires all previously published keys, including
	// during an early refresh. A failed request leaves fresh entries intact.
	return keys, keyExpiry(headers, start, time.Now()), nil
}

// Honor the provider's freshness lifetime without reusing stale keys.
// Conflicting or malformed directives cause the next request to revalidate.
func keyExpiry(h http.Header, start, now time.Time) time.Time {
	ttl := time.Hour
	hasMaxAge := false
	for _, line := range h.Values("Cache-Control") {
		for item := range strings.SplitSeq(line, ",") {
			directive, value, _ := strings.Cut(item, "=")
			switch strings.ToLower(strings.TrimSpace(directive)) {
			case "no-cache", "no-store":
				return now
			case "max-age":
				value = strings.TrimSpace(value)
				if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
					value = value[1 : len(value)-1]
				}
				seconds, err := strconv.ParseUint(value, 10, 32)
				if err != nil || hasMaxAge {
					return now
				}
				hasMaxAge = true
				ttl = time.Duration(seconds) * time.Second
			}
		}
	}
	date, err := http.ParseTime(h.Get("Date"))
	if err != nil {
		date = now
	}
	if !hasMaxAge {
		if expires := h.Values("Expires"); len(expires) != 0 {
			exp, err := http.ParseTime(expires[0])
			if err != nil || len(expires) != 1 {
				return now
			}
			ttl = exp.Sub(date)
		}
	}
	age := now.Sub(start)
	if values := h.Values("Age"); len(values) != 0 {
		secs, err := strconv.ParseUint(values[0], 10, 32)
		if err != nil || len(values) != 1 {
			return now
		}
		age += time.Duration(secs) * time.Second
	}
	age = max(age, now.Sub(date))
	if age >= ttl {
		return now
	}
	return now.Add(min(ttl-age, 24*time.Hour))
}

// Lookup returns a key only from this issuer's configured endpoint. An
// empty ID requires a single suitable key in the entire set.
func (s *Set) Lookup(ctx context.Context, kid string) (crypto.PublicKey, error) {
	// A known key remains usable during an early refresh.
	s.mu.RLock()
	key := s.keys[kid]
	fresh := time.Now().Before(s.expiry)
	s.mu.RUnlock()
	if key != nil && fresh {
		return key, nil
	}
	return s.refreshKey(ctx, kid)
}

func (s *Set) refreshKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.mu.Lock()
		now := time.Now()
		fresh := s.keys != nil && now.Before(s.expiry)
		if key := s.keys[kid]; fresh && key != nil {
			s.mu.Unlock()
			return key, nil
		}
		call := s.pending
		if call != nil {
			s.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-call.done:
				if call.canceled {
					continue
				}
				return call.lookup(kid)
			}
		}
		if fresh && now.Before(s.nextMiss) {
			s.mu.Unlock()
			return nil, errUnknownKey
		}
		call = &keyRefresh{done: make(chan struct{})}
		s.pending = call
		s.mu.Unlock()

		var expiry time.Time
		call.keys, expiry, call.err = s.fetchKeys(ctx)
		call.canceled = call.err != nil && ctx.Err() != nil
		s.mu.Lock()
		now = time.Now()
		if call.err == nil {
			s.keys, s.expiry = nil, expiry
			if now.Before(expiry) {
				s.keys = call.keys
			}
			s.nextMiss = time.Time{}
		}
		// Limit unknown-ID refreshes across all callers, even when the
		// endpoint fails. Normal expiration always takes precedence.
		if !call.canceled && (fresh || call.keys[kid] == nil) {
			s.nextMiss = now.Add(missCooldown)
		}
		s.pending = nil
		close(call.done)
		s.mu.Unlock()
		return call.lookup(kid)
	}
}

func (r *keyRefresh) lookup(kid string) (crypto.PublicKey, error) {
	if r.err != nil {
		return nil, r.err
	}
	key := r.keys[kid]
	if key == nil {
		return nil, errUnknownKey
	}
	return key, nil
}
