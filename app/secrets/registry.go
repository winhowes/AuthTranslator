package secrets

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

// Plugin fetches a secret value for a given identifier.
type Plugin interface {
	Prefix() string
	Load(ctx context.Context, id string) (string, error)
}

var registry = make(map[string]Plugin)

// CacheTTL controls how long resolved secrets remain valid. A zero duration
// disables expiry so values persist until ClearCache is called.
var CacheTTL time.Duration

type cachedSecret struct {
	val     string
	expiry  time.Time
	pending *secretLoad
}

// One load per secret per cache generation. Closing done publishes the result.
type secretLoad struct {
	done     chan struct{}
	value    string
	err      error
	canceled bool
}

// A provider can complete after its caller disconnects. Publish a valid
// value to the cache and live waiters, but not to the canceled caller.
func (call *secretLoad) result(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return call.value, call.err
}

var secretCache = struct {
	sync.RWMutex
	m map[string]cachedSecret
}{m: make(map[string]cachedSecret)}

// ClearCache retires provider tokens and cached secret values on reload.
// Do not hold the request cache lock while calling a backend.
func ClearCache() {
	for _, p := range registry {
		if c, ok := p.(interface{ ClearProviderTokens() }); ok {
			c.ClearProviderTokens()
		}
	}
	secretCache.Lock()
	secretCache.m = make(map[string]cachedSecret)
	secretCache.Unlock()
}

// Register adds a secret plugin for a prefix.
func Register(p Plugin) { registry[p.Prefix()] = p }

// ValidateSecret checks the reference without echoing credentials in errors.
func ValidateSecret(ref string) error {
	_, _, err := resolveReference(ref)
	return err
}

func resolveReference(ref string) (Plugin, string, error) {
	prefix, id, ok := strings.Cut(ref, ":")
	if !ok || (id == "" && prefix != "dangerousLiteral") {
		return nil, "", errors.New("invalid secret reference")
	}
	p, ok := registry[prefix]
	if !ok {
		return nil, "", errors.New("unknown secret source")
	}
	return p, id, nil
}

// lookup requires the cache lock. An in-flight load is never expired.
func lookup(ref string) (cachedSecret, bool) {
	entry, ok := secretCache.m[ref]
	return entry, ok && (entry.pending != nil || CacheTTL <= 0 || time.Now().Before(entry.expiry))
}

// startLoad checks again under the write lock in case another request won.
func startLoad(ref string) (cachedSecret, bool) {
	secretCache.Lock()
	defer secretCache.Unlock()
	entry, found := lookup(ref)
	if !found {
		entry = cachedSecret{pending: &secretLoad{done: make(chan struct{})}}
		secretCache.m[ref] = entry
	}
	return entry, !found
}

// LoadSecret returns a nonempty credential. Empty provider values must never
// authenticate a blank input or be used as signing keys.
func LoadSecret(ctx context.Context, ref string) (string, error) {
	value, err := LoadValue(ctx, ref)
	if err == nil && value == "" {
		return "", errors.New("empty secret")
	}
	return value, err
}

// LoadFresh bypasses the live request cache when building a replacement TLS
// transport. This keeps a failed reload from changing the running config.
func LoadFresh(ctx context.Context, ref string) (string, error) {
	p, id, err := resolveReference(ref)
	if err != nil {
		return "", err
	}
	return p.Load(ctx, id)
}

// LoadValue allows an intentionally empty string for non-credential uses,
// such as deleting a placeholder. It shares backend requests without holding
// the cache lock during I/O. Waiters can cancel independently.
func LoadValue(ctx context.Context, ref string) (string, error) {
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		secretCache.RLock()
		entry, ok := lookup(ref)
		secretCache.RUnlock()
		if !ok {
			p, id, err := resolveReference(ref)
			if err != nil {
				return "", err
			}
			var started bool
			entry, started = startLoad(ref)
			if started {
				call := entry.pending
				call.value, call.err = p.Load(ctx, id)
				if call.err != nil {
					call.value = ""
					// A provider timeout belongs to the whole group. Only
					// retry a failed load when its owning request went away,
					// even if the provider redacted the cancellation.
					call.canceled = ctx.Err() != nil
				}
				call.finish(ref)
				return call.result(ctx)
			}
		}
		call := entry.pending
		if call == nil {
			return entry.val, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-call.done:
			if !call.canceled {
				return call.result(ctx)
			}
		}
	}
}

func (call *secretLoad) finish(ref string) {
	secretCache.Lock()
	// A reload can replace the entire cache while the provider is busy.
	if secretCache.m[ref].pending == call {
		if call.err != nil || call.value == "" {
			delete(secretCache.m, ref)
		} else {
			entry := cachedSecret{val: call.value}
			if CacheTTL > 0 {
				entry.expiry = time.Now().Add(CacheTTL)
			}
			secretCache.m[ref] = entry
		}
	}
	secretCache.Unlock()
	close(call.done)
}

// LoadRandomSecret chooses a nonempty value from interchangeable sources.
func LoadRandomSecret(ctx context.Context, refs []string) (string, error) {
	return PrepareSecret(ctx, refs, func(value string) (string, error) { return value, nil })
}

// PrepareSecret follows the outgoing pool selection or starts at a random
// reference. Each candidate is tried at most once. The prepare function
// may parse keys and return a redacted error. Sign data, modify requests
// or contact upstream services only after selection.
func PrepareSecret[T any](ctx context.Context, refs []string, prepare func(string) (T, error)) (T, error) {
	var zero T
	if len(refs) == 0 {
		return zero, errors.New("no secrets provided")
	}
	index, attempts := 0, len(refs)
	if len(refs) > 1 {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		if pick, ok := ctx.Value(slotKey{}).(*slot); ok {
			if pick.index >= len(refs) {
				return zero, errors.New("credential pool does not match secret list")
			}
			index = pick.index
			if !pick.fallback {
				attempts = 1
			}
		} else {
			start, err := rand.Int(rand.Reader, big.NewInt(int64(len(refs))))
			if err != nil {
				return zero, fmt.Errorf("rand: %w", err)
			}
			index = int(start.Int64())
		}
	}
	var invalid error
	for range attempts {
		value, err := LoadSecret(ctx, refs[index])
		if err == nil {
			ready, err := prepare(value)
			if err == nil && ctx.Err() == nil {
				return ready, nil
			}
			invalid = err
		}
		if canceled := ctx.Err(); canceled != nil {
			return zero, canceled
		}
		index = (index + 1) % len(refs)
	}
	// A parse error is actionable. Provider errors can contain secrets.
	if invalid != nil {
		return zero, invalid
	}
	return zero, errors.New("could not load a usable credential")
}
