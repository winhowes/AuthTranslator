package authplugins

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestConfirmCertificate(t *testing.T) {
	leaf := &x509.Certificate{Raw: []byte("client certificate")}
	root := &x509.Certificate{Raw: []byte("trust anchor")}
	state := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, root}}}
	r := &http.Request{TLS: state}
	sum := sha256.Sum256(leaf.Raw)
	hash := base64.RawURLEncoding.EncodeToString(sum[:])
	check := func(claims map[string]any, want bool) {
		t.Helper()
		for _, required := range []bool{false, true} {
			if ConfirmCertificate(r, claims, required) != want {
				t.Fatalf("unexpected confirmation result for %v required=%v", claims, required)
			}
		}
	}
	if !ConfirmCertificate(r, nil, false) || ConfirmCertificate(r, nil, true) {
		t.Fatal("incorrect handling of unbound tokens")
	}
	bound := map[string]any{"cnf": map[string]any{"x5t#S256": hash, "additional": true}}
	check(bound, true)
	for _, invalid := range []any{nil, 3, "", map[string]any{}, map[string]any{"jkt": hash}, map[string]any{"x5t#S256": true},
		map[string]any{"x5t#S256": hash + "="}, map[string]any{"x5t#S256": strings.Repeat("a", len(hash))}, map[string]any{"x5t#S256": hash, "jkt": hash}} {
		check(map[string]any{"cnf": invalid}, false)
	}

	expired := &x509.Certificate{NotAfter: time.Now().Add(-time.Minute)}
	future := &x509.Certificate{NotBefore: time.Now().Add(time.Hour)}
	state.VerifiedChains = [][]*x509.Certificate{nil, {nil}, {root, leaf}, {leaf, expired}, {leaf, future}, {leaf, nil}}
	check(bound, false)
	copyOfLeaf := *leaf
	state.VerifiedChains = append(state.VerifiedChains, []*x509.Certificate{&copyOfLeaf, root})
	check(bound, true)
	state.PeerCertificates = []*x509.Certificate{nil}
	check(bound, false)
	r.TLS = nil
	r.Header = http.Header{"X-Forwarded-Client-Cert": {hash}}
	check(bound, false)
}

func BenchmarkConfirmCertificate(b *testing.B) {
	leaf := &x509.Certificate{Raw: make([]byte, 1024)}
	sum := sha256.Sum256(leaf.Raw)
	r := &http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}}
	claims := map[string]any{"sub": "worker"}
	for _, name := range []string{"bearer", "bound"} {
		if name == "bound" {
			claims["cnf"] = map[string]any{"x5t#S256": base64.RawURLEncoding.EncodeToString(sum[:])}
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if !ConfirmCertificate(r, claims, false) {
					b.Fatal("unexpected failure")
				}
			}
		})
	}
}
