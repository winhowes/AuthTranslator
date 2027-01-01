package secrets_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func TestClearCache(t *testing.T) {
	t.Setenv("CACHE_SECRET", "first")
	val, err := secrets.LoadSecret(context.Background(), "env:CACHE_SECRET")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "first" {
		t.Fatalf("expected 'first', got %s", val)
	}

	// Change the underlying secret; cache should still return old value.
	t.Setenv("CACHE_SECRET", "second")
	if val, err := secrets.LoadSecret(context.Background(), "env:CACHE_SECRET"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	} else if val != "first" {
		t.Fatalf("expected cached 'first', got %s", val)
	}

	secrets.ClearCache()

	val, err = secrets.LoadSecret(context.Background(), "env:CACHE_SECRET")
	if err != nil {
		t.Fatalf("unexpected error after clear: %v", err)
	}
	if val != "second" {
		t.Fatalf("expected 'second' after clear, got %s", val)
	}
}

func TestCacheTTL(t *testing.T) {
	defer secrets.ClearCache()
	old := secrets.CacheTTL
	secrets.CacheTTL = 50 * time.Millisecond
	defer func() { secrets.CacheTTL = old }()

	ctx := context.Background()
	t.Setenv("TTL_SECRET", "first")

	val, err := secrets.LoadSecret(ctx, "env:TTL_SECRET")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "first" {
		t.Fatalf("expected 'first', got %s", val)
	}

	// Change underlying secret; cached value should persist until expiry.
	t.Setenv("TTL_SECRET", "second")
	if val, err := secrets.LoadSecret(ctx, "env:TTL_SECRET"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	} else if val != "first" {
		t.Fatalf("expected cached 'first', got %s", val)
	}

	time.Sleep(60 * time.Millisecond)

	val, err = secrets.LoadSecret(ctx, "env:TTL_SECRET")
	if err != nil {
		t.Fatalf("unexpected error after ttl: %v", err)
	}
	if val != "second" {
		t.Fatalf("expected 'second' after ttl, got %s", val)
	}
}

type slowProvider struct {
	calls   int
	release chan struct{}
}

func (*slowProvider) Prefix() string { return "slow-provider" }
func (s *slowProvider) Load(ctx context.Context, id string) (string, error) {
	s.calls++
	if s.calls == 1 {
		select {
		case <-ctx.Done():
			if id == "hidden-cancel" {
				return "", errors.New("provider returned a generic error")
			}
			if id == "late-success" {
				return "fresh", nil
			}
			return "", ctx.Err()
		case <-s.release:
			if id == "provider-timeout" {
				return "", context.DeadlineExceeded
			}
			if id == "failure" {
				return "", errors.New("provider failed")
			}
			return "first", nil
		}
	}
	return "second", nil
}

type loadResult struct {
	value string
	err   error
}

func loadAsync(ctx context.Context, ref string) <-chan loadResult {
	results := make(chan loadResult, 1)
	go func() { v, err := secrets.LoadSecret(ctx, ref); results <- loadResult{v, err} }()
	return results
}

func TestSecretSharedLoads(t *testing.T) {
	for _, scenario := range []string{"success", "failure", "cancel", "reload", "hidden-cancel", "provider-timeout", "late-success"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				secrets.ClearCache()
				t.Cleanup(secrets.ClearCache)
				p := &slowProvider{release: make(chan struct{})}
				secrets.Register(p)
				ref := p.Prefix() + ":" + scenario
				leaderCtx, cancel := context.WithCancel(t.Context())
				defer cancel()
				a := loadAsync(leaderCtx, ref)
				synctest.Wait()
				b := loadAsync(t.Context(), ref)
				waitCtx, stop := context.WithCancel(t.Context())
				c := loadAsync(waitCtx, ref)
				synctest.Wait()
				if p.calls != 1 {
					t.Fatalf("made %d loads while first pending", p.calls)
				}
				stop()
				if err := (<-c).err; err != context.Canceled {
					t.Fatal(err)
				}
				if _, err := secrets.LoadSecret(waitCtx, ref); err != context.Canceled {
					t.Fatal(err)
				}
				switch scenario {
				case "late-success":
					cancel()
					if r := <-a; r.err != context.Canceled || r.value != "" {
						t.Error("canceled request received the resolved credential")
					}
					if r := <-b; r.err != nil || r.value != "fresh" || p.calls != 1 {
						t.Error("live waiter lost a resolved credential")
					}
				case "cancel", "hidden-cancel":
					cancel()
					if (<-a).err != context.Canceled || (<-b).value != "second" {
						t.Fatal("leader cancellation poisoned another request")
					}
				case "reload":
					secrets.ClearCache()
					if value, err := secrets.LoadSecret(t.Context(), ref); err != nil || value != "second" {
						t.Fatal("new generation blocked by old generation", err)
					}
					close(p.release)
					if (<-a).value != "first" || (<-b).value != "first" {
						t.Fatal("lost in-flight values")
					}
					if value, err := secrets.LoadSecret(t.Context(), ref); err != nil || value != "second" || p.calls != 2 {
						t.Fatal("stale value published after clear", err)
					}
				case "failure", "provider-timeout":
					close(p.release)
					if (<-a).err == nil || (<-b).err == nil || p.calls != 1 {
						t.Fatal("error was not shared")
					}
					if value, err := secrets.LoadSecret(t.Context(), ref); err != nil || value != "second" {
						t.Fatal("failed load was cached", err)
					}
				case "success":
					close(p.release)
					if (<-a).value != "first" || (<-b).value != "first" || p.calls != 1 {
						t.Fatal("duplicate lookup")
					}
				}
			})
		})
	}
}

func TestReferenceErrorsDoNotContainCredentials(t *testing.T) {
	for _, ref := range []string{"credential", "credential:secret", "env:"} {
		_, loadErr := secrets.LoadSecret(t.Context(), ref)
		for _, err := range []error{secrets.ValidateSecret(ref), loadErr} {
			if err == nil || strings.Contains(err.Error(), "credential") {
				t.Fatalf("unsafe reference error %v", err)
			}
		}
	}
}

func TestEmptySecretsAreNotCredentials(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	t.Setenv("BLANK_CREDENTIAL", "")
	for _, ref := range []string{"env:BLANK_CREDENTIAL", "dangerousLiteral:"} {
		if _, err := secrets.LoadSecret(t.Context(), ref); err == nil {
			t.Fatal("empty credential accepted")
		}
		if value, err := secrets.LoadValue(t.Context(), ref); err != nil || value != "" {
			t.Fatal("empty replacement missing", err)
		}
	}
	t.Setenv("BLANK_CREDENTIAL", "now-valid")
	if got, err := secrets.LoadSecret(t.Context(), "env:BLANK_CREDENTIAL"); err != nil || got != "now-valid" {
		t.Fatal("empty credential cached", err)
	}
	t.Setenv("BLANK_CREDENTIAL", "rotated")
	if got, err := secrets.LoadFresh(t.Context(), "env:BLANK_CREDENTIAL"); err != nil || got != "rotated" {
		t.Fatal("fresh load returned cached value", err)
	}
	if got, err := secrets.LoadSecret(t.Context(), "env:BLANK_CREDENTIAL"); err != nil || got != "now-valid" {
		t.Fatal("fresh load changed active cache", err)
	}
	if _, err := secrets.LoadFresh(t.Context(), "unknown"); err == nil {
		t.Fatal("invalid reference accepted")
	}
}
