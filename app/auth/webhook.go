package authplugins

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"hash"
	"net/http"
	"strings"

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
	for _, ref := range v.Secrets {
		key, err := secrets.LoadSecret(ctx, ref)
		if err != nil {
			continue
		}
		mac := hmac.New(v.NewHash, []byte(key))
		mac.Write([]byte(preamble))
		mac.Write(body)
		if hmac.Equal(mac.Sum(nil), got) {
			return true
		}
	}
	return false
}
