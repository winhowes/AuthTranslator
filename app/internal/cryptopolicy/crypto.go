// Package cryptopolicy handles runtime restrictions on protocol algorithms.
package cryptopolicy

import (
	"crypto/hmac"
	"crypto/sha1"
	"errors"
	"hash"
)

// SHA1Available reports whether the runtime permits SHA-1. In Go's
// FIPS-only mode Write reports an error while Sum panics.
func SHA1Available() bool {
	_, err := sha1.New().Write(nil)
	return err == nil
}

// NewHMAC fails closed when the runtime refuses a hash or key. crypto/hmac
// exposes these errors only as panics. Limit recovery to construction,
// excluding secret lookup, message processing and signature comparison.
func NewHMAC(newHash func() hash.Hash, key string) (mac hash.Hash, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("HMAC unavailable for the configured hash or key")
		}
	}()
	return hmac.New(newHash, []byte(key)), nil
}
