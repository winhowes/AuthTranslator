// Package tokenbox authenticates encrypted OAuth records under an opaque ID.
package tokenbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

const Overhead = 12 + 16 // random GCM nonce and authentication tag

// A Box belongs to one grant or one access-token request. Only the ID and
// ciphertext can leave the proxy. New consumes the caller's key buffer.
type Box struct {
	ID   string
	aead cipher.AEAD
}

func New(key []byte) (*Box, error) {
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	return &Box{ID: ID(key), aead: aead}, err
}

// ID is safe to retain after the grant key is discarded.
func ID(key []byte) string {
	id := sha256.Sum256(key)
	return hex.EncodeToString(id[:])
}

func (b *Box) Seal(plain []byte) string {
	return string(b.aead.Seal(nil, nil, plain, []byte(b.ID)))
}

func (b *Box) Open(raw string) ([]byte, error) {
	return b.aead.Open(nil, nil, []byte(raw), []byte(b.ID))
}

// Digest binds exact byte strings to distinct positions. Length prefixes
// keep arbitrary credentials and provider parameters unambiguous.
func Digest(fields ...string) []byte {
	h := sha256.New()
	var size [8]byte
	for _, field := range fields {
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		h.Write(size[:])
		h.Write([]byte(field))
	}
	return h.Sum(nil)
}
