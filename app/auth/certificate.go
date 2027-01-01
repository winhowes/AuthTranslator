package authplugins

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"time"
)

// VerifiedClientCertificate returns the current leaf of a chain verified
// by the listener. Never derive proof of possession from a forwarded header.
func VerifiedClientCertificate(r *http.Request) *x509.Certificate {
	state := r.TLS
	if state == nil || len(state.PeerCertificates) == 0 {
		return nil
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || !hasCurrentChain(leaf, state.VerifiedChains, time.Now()) {
		return nil
	}
	return leaf
}

// HTTP/2 and HTTP/3 reuse connections beyond the initial handshake.
// Require at least one verified path to the peer that is still current,
// including its intermediates and trust anchor.
func hasCurrentChain(peer *x509.Certificate, chains [][]*x509.Certificate, now time.Time) bool {
chainsLoop:
	for _, chain := range chains {
		if len(chain) == 0 || chain[0] == nil || (chain[0] != peer && (len(peer.Raw) == 0 || !peer.Equal(chain[0]))) {
			continue
		}
		for _, cert := range chain {
			if cert == nil || now.Before(cert.NotBefore) || !cert.NotAfter.IsZero() && !now.Before(cert.NotAfter) {
				continue chainsLoop
			}
		}
		return true
	}
	return false
}

// ConfirmCertificate checks RFC 8705 section 3 after verifying a JWT or
// introspecting an access token. Only tokens without cnf may use ordinary
// bearer authentication. The certificate itself need not name the caller.
func ConfirmCertificate(r *http.Request, claims map[string]any, required bool) bool {
	raw, present := claims["cnf"]
	if !present {
		return !required
	}
	cnf, _ := raw.(map[string]any)
	want, _ := cnf["x5t#S256"].(string)
	const thumbprintLen = (sha256.Size*8 + 5) / 6 // unpadded base64url
	if len(want) != thumbprintLen {
		return false
	}
	// A cnf object describes one key (RFC 7800 section 3.1). Ignore
	// extension metadata, but never accept a second proof as a bearer token.
	for _, method := range []string{"jkt", "jwk", "jwe", "jku"} {
		if _, conflict := cnf[method]; conflict {
			return false
		}
	}
	leaf := VerifiedClientCertificate(r)
	if leaf == nil || len(leaf.Raw) == 0 {
		return false
	}
	sum := sha256.Sum256(leaf.Raw)
	var encoded [thumbprintLen]byte
	base64.RawURLEncoding.Encode(encoded[:], sum[:])
	return string(encoded[:]) == want
}
