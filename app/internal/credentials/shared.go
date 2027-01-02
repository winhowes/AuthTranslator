package credentials

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/winhowes/AuthTranslator/app/internal/tokenbox"
)

// AccessStore opens one session for a cache miss or invalidation. A session
// is private to one operation, including any waits for a concurrent replica.
type AccessStore func() AccessSession

type AccessSession interface {
	Lookup(ctx context.Context, id string) (string, error)
	// Replace compares the current ciphertext prefix with version. An empty
	// version requires an absent entry. An empty value removes the entry.
	Replace(ctx context.Context, id, version, value string, ttl time.Duration) (bool, error)
	Close()
}

// AccessGrant binds a fetch to the exact credentials resolved on this miss.
// Key is a fresh, domain-separated key buffer consumed by the cache.
type AccessGrant struct {
	Key   []byte
	Fetch FetchToken
	// Observe is called for an authenticated prior exchange, even when
	// the token has reached its early refresh threshold.
	Observe func()
}

const (
	// The random nonce and first four ciphertext bytes distinguish writes.
	AccessVersionSize = 16
	timeFields        = 16
	MaxAccessRecord   = (1 << 20) + timeFields + tokenbox.Overhead
	// Bound an abandoned fill without ever expiring a refresh reservation.
	fillLease         = 35 * time.Second
	cacheWriteTimeout = time.Second
)

// Keep no second copy of a bearer token or its encryption key on a local hit.
type receipt struct {
	open        AccessStore
	id, version string
}

// A slow 401 can only remove the specific record that supplied this request.
// If storage is unavailable, the local cache also remembers this rejection.
func (r *receipt) drop() {
	ctx, cancel := context.WithTimeout(context.Background(), cacheWriteTimeout)
	defer cancel()
	session := r.open()
	defer session.Close()
	_, _ = session.Replace(ctx, r.id, r.version, "", 0)
}

// GetShared checks the process cache first. Only a local miss resolves
// credentials, opens Redis or waits for the owner of another replica's fill.
func (c *Cache) GetShared(ctx context.Context, open AccessStore, prepare func() (AccessGrant, error)) (string, error) {
	return c.GetSharedHeader(ctx, "", open, prepare)
}

// GetSharedHeader uses the local prefix even when another replica filled
// the shared record with a different header configuration.
func (c *Cache) GetSharedHeader(ctx context.Context, prefix string, open AccessStore, prepare func() (AccessGrant, error)) (string, error) {
	return c.get(ctx, prefix, func(rejected string) (cachedToken, error) {
		grant, err := prepare()
		if err != nil {
			return cachedToken{}, err
		}
		box, err := tokenbox.New(grant.Key)
		if err != nil {
			return cachedToken{}, err
		}
		session := open()
		defer session.Close()
		fill := sharedFill{box: box, session: session, open: open, rejected: rejected, observe: grant.Observe}
		return fill.get(ctx, grant.Fetch)
	})
}

type sharedFill struct {
	box      *tokenbox.Box
	session  AccessSession
	open     AccessStore
	rejected string
	observe  func()
}

func (f *sharedFill) receipt(raw string) *receipt {
	return &receipt{open: f.open, id: f.box.ID, version: strings.Clone(raw[:AccessVersionSize])}
}

// Only the empty authenticated payload denotes an active fill. Corruption,
// clock drift, configuration changes and expired records all yield a miss.
func (f *sharedFill) read(raw string) (token cachedToken, busy bool) {
	plain, err := f.box.Open(raw)
	if err != nil {
		return cachedToken{}, false
	}
	defer clear(plain)
	if len(plain) == 0 {
		return cachedToken{}, true
	}
	if len(plain) <= timeFields {
		return cachedToken{}, false
	}
	if f.observe != nil {
		f.observe()
	}
	token.exp = time.UnixMilli(int64(binary.BigEndian.Uint64(plain)))
	token.refreshAt = time.UnixMilli(int64(binary.BigEndian.Uint64(plain[8:])))
	token.accessToken = string(plain[timeFields:])
	if !time.Now().Before(token.refreshAt) || token.refreshAt.After(token.exp) || !ValidToken(token.accessToken) {
		return cachedToken{}, false
	}
	token.shared = f.receipt(raw)
	return token, false
}

func (f *sharedFill) get(ctx context.Context, fetch FetchToken) (cachedToken, error) {
	wait, cancel := context.WithTimeout(ctx, fillLease+5*time.Second)
	defer cancel()
	for delay := 10 * time.Millisecond; ; delay = min(delay*2, 250*time.Millisecond) {
		raw, err := f.session.Lookup(wait, f.box.ID)
		if err != nil {
			// Sharing is optional. The underlying grant still enforces its
			// own durable reservation when required.
			return fetchLive(wait, fetch)
		}
		version := raw[:min(len(raw), AccessVersionSize)]
		var busy bool
		if raw != "" && version != f.rejected {
			var token cachedToken
			token, busy = f.read(raw)
			if token.accessToken != "" {
				return token, nil
			}
		}
		if !busy {
			claim := f.box.Seal(nil)
			won, err := f.claim(wait, raw, version, claim)
			if err != nil {
				return fetchLive(wait, fetch)
			}
			if won {
				return f.issue(wait, claim, fetch)
			}
		}
		select {
		case <-wait.Done():
			return cachedToken{}, wait.Err()
		case <-time.After(delay/2 + rand.N(delay/2)):
		}
	}
}

// A failed write could mean a lost reply or a read-only replica. Only
// publish when we own the marker. If the entry is unchanged, a local
// fallback must preserve any earlier rejection of that entry.
func (f *sharedFill) claim(ctx context.Context, prior, version, claim string) (bool, error) {
	won, err := f.session.Replace(ctx, f.box.ID, version, claim, fillLease)
	if err == nil {
		return won, nil
	}
	check, cancel := context.WithTimeout(context.WithoutCancel(ctx), cacheWriteTimeout)
	defer cancel()
	current, readErr := f.session.Lookup(check, f.box.ID)
	if readErr != nil {
		// A canceled request should not strand waiters behind our lease.
		_, _ = f.session.Replace(check, f.box.ID, claim[:AccessVersionSize], "", 0)
		return false, err
	}
	if current == prior {
		return false, err
	}
	return current == claim, nil
}

func fetchLive(ctx context.Context, fetch FetchToken) (cachedToken, error) {
	if err := ctx.Err(); err != nil {
		return cachedToken{}, err
	}
	return fetchLocal(fetch)
}

// The durable refresh transaction completes inside fetch. Cache writes
// never trigger a second provider call, even if their acknowledgement is lost.
func (f *sharedFill) issue(ctx context.Context, claim string, fetch FetchToken) (cachedToken, error) {
	token, err := fetchLive(ctx, fetch)
	now := time.Now()
	if err == nil && (!ValidToken(token.accessToken) || !now.Before(token.exp)) {
		err = errors.New("invalid or expired provider token")
	}
	var raw string
	var ttl time.Duration
	if err == nil {
		token.refreshAt = tokenRefreshTime(now, token.exp)
		plain := binary.BigEndian.AppendUint64(nil, uint64(token.exp.UnixMilli()))
		plain = binary.BigEndian.AppendUint64(plain, uint64(token.refreshAt.UnixMilli()))
		plain = append(plain, token.accessToken...)
		raw = f.box.Seal(plain)
		clear(plain)
		ttl = token.refreshAt.Sub(now)
		token.shared = f.receipt(raw)
	}
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), cacheWriteTimeout)
	defer cancel()
	version := claim[:AccessVersionSize]
	saved, saveErr := f.session.Replace(save, f.box.ID, version, raw, ttl)
	if !saved && saveErr == nil {
		token.shared = nil
	}
	if saveErr != nil && raw != "" {
		// Free waiters after a failed write. If the acknowledgement alone
		// was lost, the version check protects the published token.
		_, _ = f.session.Replace(save, f.box.ID, version, "", 0)
	}
	return token, err
}
