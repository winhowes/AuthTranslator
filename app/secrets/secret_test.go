package secrets_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func TestLoadSecretEnv(t *testing.T) {
	t.Setenv("MY_SECRET", "val")
	s, err := secrets.LoadSecret(context.Background(), "env:MY_SECRET")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s != "val" {
		t.Fatalf("expected 'val', got %s", s)
	}
}

func TestLoadSecretEnvMissing(t *testing.T) {
	if _, err := secrets.LoadSecret(context.Background(), "env:UNSET_VAR"); err == nil {
		t.Fatal("expected error when variable is missing")
	}
}

func TestLoadSecretDangerousLiteral(t *testing.T) {
	val, err := secrets.LoadSecret(context.Background(), "dangerousLiteral:__SECRET__")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "__SECRET__" {
		t.Fatalf("expected placeholder to be returned, got %q", val)
	}
}

func TestLoadSecretUnknown(t *testing.T) {
	if _, err := secrets.LoadSecret(context.Background(), "unknown:id"); err == nil {
		t.Fatal("expected error for unknown secret source")
	}
}

func TestLoadRandomSecret(t *testing.T) {
	t.Setenv("A", "first")
	t.Setenv("B", "second")

	// Single reference
	val, err := secrets.LoadRandomSecret(context.Background(), []string{"env:A"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "first" {
		t.Fatalf("expected 'first', got %s", val)
	}

	// Multiple references - result should be one of the provided values
	val, err = secrets.LoadRandomSecret(context.Background(), []string{"env:A", "env:B"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "first" && val != "second" {
		t.Fatalf("unexpected value: %s", val)
	}
}

func TestLoadRandomSecretConcurrent(t *testing.T) {
	t.Setenv("A", "first")
	t.Setenv("B", "second")

	refs := []string{"env:A", "env:B"}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			val, err := secrets.LoadRandomSecret(context.Background(), refs)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}
			if val != "first" && val != "second" {
				t.Errorf("unexpected value: %s", val)
			}
		}()
	}
	wg.Wait()
}

func TestLoadSecretAWSKMS(t *testing.T) {
	// Prepare key
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	t.Setenv("AWS_KMS_KEY", base64.StdEncoding.EncodeToString(key))

	// Encrypt a value using the same algorithm as the plugin
	nonce := make([]byte, 12)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	ct := gcm.Seal(nil, nonce, []byte("secret"), nil)
	ct = append(nonce, ct...)
	ref := "aws:" + base64.StdEncoding.EncodeToString(ct)

	val, err := secrets.LoadSecret(context.Background(), ref)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "secret" {
		t.Fatalf("expected 'secret', got %s", val)
	}
}

func TestLoadSecretFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(path, []byte("top-secret"), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	val, err := secrets.LoadSecret(context.Background(), "file:"+path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "top-secret" {
		t.Fatalf("expected 'top-secret', got %s", val)
	}
}

func TestLoadSecretFileKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.env")
	contents := "A=foo\nB = bar\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	val, err := secrets.LoadSecret(context.Background(), "file:"+path+":B")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "bar" {
		t.Fatalf("expected 'bar', got %s", val)
	}
}

func TestLoadSecretFileTrailingNewline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(path, []byte("top-secret\n"), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	val, err := secrets.LoadSecret(context.Background(), "file:"+path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "top-secret" {
		t.Fatalf("expected 'top-secret', got %s", val)
	}
}

func TestLoadSecretFileMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.txt")
	if _, err := secrets.LoadSecret(context.Background(), "file:"+path); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadSecretInvalidReference(t *testing.T) {
	if _, err := secrets.LoadSecret(context.Background(), "missingcolon"); err == nil {
		t.Fatal("expected error for invalid reference")
	}
}

func TestLoadRandomSecretEmpty(t *testing.T) {
	if _, err := secrets.LoadRandomSecret(context.Background(), nil); err == nil {
		t.Fatal("expected error for empty secret list")
	}
}

// errReader always returns an error from Read.
type errReader struct{}

func (errReader) Read(p []byte) (int, error) { return 0, errors.New("fail") }

func TestLoadRandomSecretRandError(t *testing.T) {
	t.Setenv("A", "first")
	t.Setenv("B", "second")

	original := rand.Reader
	rand.Reader = errReader{}
	defer func() { rand.Reader = original }()

	_, err := secrets.LoadRandomSecret(context.Background(), []string{"env:A", "env:B"})
	if err == nil {
		t.Fatal("expected error from rand failure")
	}
}

type rotationSource struct {
	seen      []string
	succeedAt int
	cancel    context.CancelFunc
}

func (*rotationSource) Prefix() string { return "test-rotation" }

func (p *rotationSource) Load(_ context.Context, id string) (string, error) {
	p.seen = append(p.seen, id)
	if p.cancel != nil {
		p.cancel()
	}
	if len(p.seen) == p.succeedAt {
		return "active", nil
	}
	if len(p.seen) == 1 {
		return "", nil
	}
	return "unusable", errors.New("unavailable")
}

func TestLoadRandomSecretRotation(t *testing.T) {
	refs := []string{"test-rotation:old", "test-rotation:next", "test-rotation:active"}
	for _, succeedAt := range []int{1, 2, 3, 0} {
		secrets.ClearCache()
		p := &rotationSource{succeedAt: succeedAt}
		secrets.Register(p)
		got, err := secrets.LoadRandomSecret(t.Context(), refs)
		if succeedAt > 0 {
			if err != nil || got != "active" || len(p.seen) != succeedAt {
				t.Fatalf("failed on attempt %d: %v %v", succeedAt, p.seen, err)
			}
		} else if err == nil || got != "" || len(p.seen) != len(refs) {
			t.Fatal("did not exhaust the alternatives safely")
		}
		seen := map[string]bool{}
		for _, id := range p.seen {
			if seen[id] {
				t.Fatalf("retried a failed reference %s", id)
			}
			seen[id] = true
		}
	}
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &rotationSource{cancel: cancel, succeedAt: 2}
	secrets.Register(p)
	for range 2 {
		if value, err := secrets.LoadRandomSecret(ctx, refs); !errors.Is(err, context.Canceled) || value != "" || len(p.seen) != 1 {
			t.Fatal("attempted another reference for a canceled caller", err)
		}
	}
}

func TestPrepareSecret(t *testing.T) {
	t.Setenv("PREPARE_FIRST", "first")
	t.Setenv("PREPARE_SECOND", "second")
	refs := []string{"env:PREPARE_FIRST", "env:PREPARE_SECOND"}
	invalid := errors.New("unsupported format")
	var first string
	calls := 0
	n, err := secrets.PrepareSecret(t.Context(), refs, func(raw string) (int, error) {
		calls++
		if calls == 1 {
			first = raw
			return 42, invalid
		}
		if raw == first {
			t.Fatal("retried the rejected value")
		}
		return 7, nil
	})
	if err != nil || calls != 2 || n != 7 {
		t.Fatalf("selection: result %d, error %v, %d attempts", n, err, calls)
	}
	n, err = secrets.PrepareSecret(t.Context(), append(refs, "missing-source:id"), func(string) (int, error) {
		return 42, invalid
	})
	if n != 0 || !errors.Is(err, invalid) {
		t.Fatal("returned a rejected result or lost the format error", n, err)
	}
	for _, result := range []error{nil, invalid} {
		ctx, cancel := context.WithCancel(t.Context())
		calls = 0
		n, err = secrets.PrepareSecret(ctx, refs, func(string) (int, error) {
			calls++
			cancel()
			return 42, result
		})
		cancel()
		if n != 0 || calls != 1 || !errors.Is(err, context.Canceled) {
			t.Fatal("continued after cancellation", n, err, calls)
		}
	}
	if v, err := secrets.LoadRandomSecret(t.Context(), []string{"file:" + filepath.Join(t.TempDir(), "private-key")}); v != "" || err == nil || strings.Contains(err.Error(), "private-key") {
		t.Fatal("returned provider error details")
	}
}
