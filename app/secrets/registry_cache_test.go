package secrets_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
	azure "github.com/winhowes/AuthTranslator/app/secrets/plugins/azure"
	gcp "github.com/winhowes/AuthTranslator/app/secrets/plugins/gcp"
)

func expectCachedSecret(t *testing.T, ref, want string) {
	t.Helper()
	if got, err := secrets.LoadSecret(t.Context(), ref); err != nil || got != want {
		t.Errorf("expected %q, got %q, %v", want, got, err)
	}
}

func TestClearCache(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	const ref = "env:CACHE_SECRET"
	t.Setenv("CACHE_SECRET", "first")
	expectCachedSecret(t, ref, "first")
	t.Setenv("CACHE_SECRET", "second")
	expectCachedSecret(t, ref, "first")
	secrets.ClearCache()
	expectCachedSecret(t, ref, "second")
}

func TestCacheTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		secrets.ClearCache()
		defer secrets.ClearCache()
		old := secrets.CacheTTL
		secrets.CacheTTL = time.Minute
		defer func() { secrets.CacheTTL = old }()
		const ref = "env:TTL_SECRET"
		t.Setenv("TTL_SECRET", "first")
		expectCachedSecret(t, ref, "first")
		t.Setenv("TTL_SECRET", "second")
		time.Sleep(secrets.CacheTTL - time.Nanosecond)
		expectCachedSecret(t, ref, "first")
		time.Sleep(time.Nanosecond)
		expectCachedSecret(t, ref, "second")
	})
}

type providerTransport func(*http.Request) (*http.Response, error)

func (f providerTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type providerFixture struct {
	name                  string
	client                *http.Client
	tokenHost, ref, reply string
}

func TestSharedProviderTokens(t *testing.T) {
	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_CLIENT_SECRET", "secret")
	for _, tc := range []providerFixture{
		{"azure", azure.HTTPClient, "login.microsoftonline.com", "azure:https://sample.vault.azure.net/secrets/value-%d", `{"value":"secret"}`},
		{"gcp", gcp.HTTPClient, "metadata.google.internal", "gcp:projects/p/locations/l/keyRings/r/cryptoKeys/k%d:cipher", `{"plaintext":"c2VjcmV0"}`},
	} {
		t.Run(tc.name, func(t *testing.T) { synctest.Test(t, tc.checkRefresh) })
	}
}

func (tc providerFixture) checkRefresh(t *testing.T) {
	secrets.ClearCache()
	defer secrets.ClearCache()
	old := tc.client.Transport
	defer func() { tc.client.Transport = old }()
	var grants, reads atomic.Int32
	status := http.StatusOK
	tc.client.Transport = providerTransport(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		if req.URL.Host == tc.tokenHost {
			id := grants.Add(1)
			time.Sleep(10 * time.Millisecond)
			fmt.Fprintf(rec, `{"access_token":"test-%d","expires_in":30}`, id)
		} else {
			reads.Add(1)
			if got := req.Header.Get("Authorization"); got != fmt.Sprintf("Bearer test-%d", grants.Load()) {
				t.Errorf("wrong credential %q", got)
			}
			rec.WriteHeader(status)
			fmt.Fprint(rec, tc.reply)
		}
		return rec.Result(), nil
	})
	const count = 32
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() { expectCachedSecret(t, fmt.Sprintf(tc.ref, i), "secret") })
	}
	wg.Wait()
	if grants.Load() != 1 || reads.Load() != count {
		t.Fatalf("%d token requests, %d reads", grants.Load(), reads.Load())
	}
	// Bypass the resolved value cache on subsequent reads.
	fresh := func(code int, refresh bool) {
		t.Helper()
		status = code
		want := grants.Load()
		if refresh {
			want++
		}
		before := reads.Load()
		got, err := secrets.LoadFresh(t.Context(), fmt.Sprintf(tc.ref, 0))
		if code == http.StatusOK && (err != nil || got != "secret") || code != http.StatusOK && (err == nil || got != "") {
			t.Fatalf("unexpected result for status %d: %v", code, err)
		}
		if grants.Load() != want || reads.Load() != before+1 {
			t.Fatalf("expected %d grants and one read for HTTP %d, got %d grants and %d reads", want, code, grants.Load(), reads.Load()-before)
		}
	}
	fresh(http.StatusForbidden, false)
	fresh(http.StatusUnauthorized, false)
	fresh(http.StatusOK, true)
	time.Sleep(30 * time.Second)
	fresh(http.StatusOK, true)
	secrets.ClearCache()
	fresh(http.StatusOK, true)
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
