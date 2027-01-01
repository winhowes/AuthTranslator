package cryptopolicy

import (
	"crypto/sha1"
	"crypto/sha256"
	"hash"
	"testing"
)

func TestRuntimeHashes(t *testing.T) {
	if _, err := sha1.New().Write([]byte("challenge")); SHA1Available() != (err == nil) {
		t.Fatal("availability disagrees with the runtime")
	}
	if mac, err := NewHMAC(sha256.New, "test shared secret"); err != nil || mac.Size() != sha256.Size {
		t.Fatalf("SHA-256 unavailable: %v", err)
	}
	// crypto/hmac also rejects a factory that reuses one hash instance.
	shared := sha256.New()
	if mac, err := NewHMAC(func() hash.Hash { return shared }, "test shared secret"); err == nil || mac != nil {
		t.Fatal("returned a MAC after the constructor failed")
	}
}
