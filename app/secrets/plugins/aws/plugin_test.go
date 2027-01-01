package plugins

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/winhowes/AuthTranslator/app/secrets"
)

func encryptAWS(t testing.TB, key []byte, plaintext string) string {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	ct := gcm.Seal(nil, nil, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ct)
}

func TestAWSKMSPluginLoad(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	t.Setenv("AWS_KMS_KEY", base64.StdEncoding.EncodeToString(key))

	id := encryptAWS(t, key, "secret")
	p := &awsKMSPlugin{}
	got, err := p.Load(context.Background(), id)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "secret" {
		t.Fatalf("expected 'secret', got %s", got)
	}
}

func TestAWSKMSPluginLoadMissingKey(t *testing.T) {
	t.Setenv("AWS_KMS_KEY", "")
	p := &awsKMSPlugin{}
	if _, err := p.Load(context.Background(), "deadbeef"); err == nil {
		t.Fatal("expected error when key missing")
	}
}

func TestAWSKMSPluginInvalidCiphertext(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	t.Setenv("AWS_KMS_KEY", base64.StdEncoding.EncodeToString(key))
	p := &awsKMSPlugin{}
	if _, err := p.Load(context.Background(), "!!notbase64!!"); err == nil {
		t.Fatal("expected error for invalid ciphertext")
	}
}

func TestAWSKMSPluginInvalidKey(t *testing.T) {
	t.Setenv("AWS_KMS_KEY", "!!badbase64!!")
	p := &awsKMSPlugin{}
	if _, err := p.Load(context.Background(), "cipher"); err == nil {
		t.Fatal("expected error for invalid key")
	}
}

func TestAWSKMSPluginBadKeyLength(t *testing.T) {
	key := make([]byte, 16)
	t.Setenv("AWS_KMS_KEY", base64.StdEncoding.EncodeToString(key))
	p := &awsKMSPlugin{}
	if _, err := p.Load(context.Background(), "cipher"); err == nil {
		t.Fatal("expected error for short key")
	}
}

func TestAWSKMSPluginShortCiphertext(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	t.Setenv("AWS_KMS_KEY", base64.StdEncoding.EncodeToString(key))
	ct := base64.StdEncoding.EncodeToString([]byte("short"))
	p := &awsKMSPlugin{}
	if _, err := p.Load(context.Background(), ct); err == nil {
		t.Fatal("expected error for short ciphertext")
	}
}

func TestAWSKMSPluginDecryptFailure(t *testing.T) {
	key1 := make([]byte, 32)
	for i := range key1 {
		key1[i] = byte(i)
	}
	key2 := make([]byte, 32)
	for i := range key2 {
		key2[i] = byte(i + 1)
	}
	t.Setenv("AWS_KMS_KEY", base64.StdEncoding.EncodeToString(key1))
	ct := encryptAWS(t, key2, "secret")
	p := &awsKMSPlugin{}
	if _, err := p.Load(context.Background(), ct); err == nil {
		t.Fatal("expected decrypt error")
	}
}

func TestAWSKMSPluginCipherError(t *testing.T) {
	key := make([]byte, 32)
	t.Setenv("AWS_KMS_KEY", base64.StdEncoding.EncodeToString(key))
	id := encryptAWS(t, key, "secret")
	p := &awsKMSPlugin{}
	if _, err := p.Load(context.Background(), id); err != nil {
		t.Fatalf("unexpected init error: %v", err)
	}
	old := newAESCipher
	newAESCipher = func([]byte) (cipher.Block, error) { return nil, fmt.Errorf("cipher err") }
	defer func() { newAESCipher = old }()
	if _, err := p.Load(context.Background(), id); err == nil {
		t.Fatal("expected cipher error")
	}
}

type badBlock struct{}

func (badBlock) BlockSize() int          { return 1 }
func (badBlock) Encrypt(dst, src []byte) {}
func (badBlock) Decrypt(dst, src []byte) {}

func TestAWSKMSPluginGCMError(t *testing.T) {
	key := make([]byte, 32)
	t.Setenv("AWS_KMS_KEY", base64.StdEncoding.EncodeToString(key))
	id := encryptAWS(t, key, "secret")
	p := &awsKMSPlugin{}
	if _, err := p.Load(context.Background(), id); err != nil {
		t.Fatalf("unexpected init error: %v", err)
	}
	old := newAESCipher
	newAESCipher = func([]byte) (cipher.Block, error) { return badBlock{}, nil }
	defer func() { newAESCipher = old }()
	if _, err := p.Load(context.Background(), id); err == nil {
		t.Fatal("expected gcm error")
	}
}

func TestLegacyKeyRotation(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	one, two := make([]byte, 32), make([]byte, 32)
	one[0], two[0] = 1, 2
	ref1 := "aws:" + encryptAWS(t, one, "first")
	ref2 := "aws:" + encryptAWS(t, two, "second")
	t.Setenv("AWS_KMS_KEY", "")
	if _, err := secrets.LoadSecret(t.Context(), ref1); err == nil {
		t.Fatal("expected a key error")
	}
	t.Setenv("AWS_KMS_KEY", base64.StdEncoding.EncodeToString(one))
	if got, err := secrets.LoadSecret(t.Context(), ref1); err != nil || got != "first" {
		t.Fatalf("failed to recover after a missing key: %v", err)
	}
	t.Setenv("AWS_KMS_KEY", base64.StdEncoding.EncodeToString(two))
	if got, err := secrets.LoadFresh(t.Context(), ref2); err != nil || got != "second" {
		t.Fatalf("fresh read ignored rotated key: %v", err)
	}
	if got, err := secrets.LoadSecret(t.Context(), ref1); err != nil || got != "first" {
		t.Fatal("changed active cache during fresh read")
	}
	secrets.ClearCache()
	if _, err := secrets.LoadSecret(t.Context(), ref1); err == nil {
		t.Fatal("used stale key after reload")
	}
	if got, err := secrets.LoadSecret(t.Context(), ref2); err != nil || got != "second" {
		t.Fatalf("rotated key unavailable: %v", err)
	}
}

func BenchmarkLocalEnvelope(b *testing.B) {
	key := make([]byte, 32)
	b.Setenv("AWS_KMS_KEY", base64.StdEncoding.EncodeToString(key))
	p := &awsKMSPlugin{}
	for _, size := range []int{48, 2048, 16384} {
		b.Run(fmt.Sprintf("%d", size), func(b *testing.B) {
			raw := strings.Repeat("v", size)
			id := encryptAWS(b, key, raw)
			ctx := b.Context()
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				if got, err := p.Load(ctx, id); err != nil || got != raw {
					b.Fatal("unexpected plaintext", err)
				}
			}
		})
	}
}
