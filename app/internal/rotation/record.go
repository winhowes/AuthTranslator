package rotation

import (
	"crypto/hmac"
	"crypto/sha256"

	"github.com/winhowes/AuthTranslator/app/internal/tokenbox"
)

// MaxRecord allows a refresh token as large as the entire OAuth response,
// plus a state tag, nonce and authentication tag.
const MaxRecord = (1 << 20) + 1 + tokenbox.Overhead

// An encrypted empty payload is the unique claim for one POST. A ready
// record carries the replacement, or just the tag to reuse the original
// secret. An interrupted exchange has no safe credential to offer.
const (
	ready       byte = 1
	interrupted byte = 2
)

type recordKey struct{ *tokenbox.Box }

// Bind the key to the grant, independent of the secret reference, route,
// requested scopes or replica. Replacing the configured token starts a new
// grant. Hashing the key separately keeps the encryption key out of storage.
func grantKey(endpoint, clientID, seed string) []byte {
	secret := sha256.Sum256([]byte(seed))
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte("AuthTranslator OAuth refresh v1\x00" + endpoint + "\x00" + clientID))
	return mac.Sum(nil)
}

func (r *recordKey) ready(token string) string {
	plain := append([]byte{ready}, token...)
	defer clear(plain)
	return r.Seal(plain)
}

func (r *recordKey) open(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	plain, err := r.Open(raw)
	if err != nil {
		return "", ErrInvalid
	}
	defer clear(plain)
	switch {
	case len(plain) == 0:
		return "", ErrBusy
	case len(plain) == 1 && plain[0] == interrupted:
		return "", ErrInterrupted
	case plain[0] == ready:
		return string(plain[1:]), nil
	default:
		return "", ErrInvalid
	}
}
