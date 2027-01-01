package authplugins

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"hash"
	"net/http"
	"strings"

	"github.com/winhowes/AuthTranslator/app/internal/cryptopolicy"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// BodyHMAC verifies a single hexadecimal signature over a webhook body.
// The integration selects the hash function and the exact header prefix.
type BodyHMAC struct {
	Header, Prefix string
	Secrets        []string
	NewHash        func() hash.Hash
}

func (v BodyHMAC) Verify(ctx context.Context, r *http.Request, preamble string) bool {
	values := r.Header.Values(v.Header)
	if len(values) != 1 || v.NewHash == nil {
		return false
	}
	sig, ok := strings.CutPrefix(values[0], v.Prefix)
	if !ok || len(sig) != hex.EncodedLen(v.NewHash().Size()) {
		return false
	}
	got, err := hex.DecodeString(sig)
	if err != nil {
		return false
	}
	// Check the header before reading the body or contacting a secret provider.
	body, err := GetBody(r)
	if err != nil {
		return false
	}
	return VerifyHMAC(ctx, v.Secrets, v.NewHash, got, []byte(preamble), body)
}

// SignHMAC signs a webhook body using one available secret.
func SignHMAC(ctx context.Context, refs []string, newHash func() hash.Hash, body []byte) ([]byte, error) {
	key, err := secrets.LoadRandomSecret(ctx, refs)
	if err != nil {
		return nil, err
	}
	mac, err := cryptopolicy.NewHMAC(newHash, key)
	if err != nil {
		return nil, err
	}
	mac.Write(body)
	return mac.Sum(nil), nil
}

// VerifyHMAC checks the exact message parts, in order, against the active
// secrets. A rejected key must not mask a valid one during rotation.
func VerifyHMAC(ctx context.Context, refs []string, newHash func() hash.Hash, signature []byte, parts ...[]byte) bool {
	for _, ref := range refs {
		key, err := secrets.LoadSecret(ctx, ref)
		if err != nil {
			continue
		}
		mac, err := cryptopolicy.NewHMAC(newHash, key)
		if err != nil {
			continue
		}
		for _, part := range parts {
			mac.Write(part)
		}
		if hmac.Equal(mac.Sum(nil), signature) {
			return true
		}
	}
	return false
}
