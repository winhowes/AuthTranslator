// Package tlsconfig loads TLS material for a single configuration snapshot.
package tlsconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"

	"github.com/winhowes/AuthTranslator/app/internal/tokenbox"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// Roots replaces the system roots for one destination. LoadFresh prevents
// a reload from observing a stale certificate in the request-time cache.
func Roots(ref string) (*x509.CertPool, error) {
	pool, _, err := loadRoots(ref)
	return pool, err
}

func loadRoots(ref string) (*x509.CertPool, string, error) {
	bundle, err := secrets.LoadFresh(context.Background(), ref)
	if err != nil {
		return nil, "", errors.New("cannot load tls_ca")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(bundle)) {
		return nil, "", errors.New("tls_ca requires a PEM certificate bundle")
	}
	return roots, string(tokenbox.Digest("OAuth roots", bundle)), nil
}

// ClientCertificate loads a fresh pair without exposing either reference.
func ClientCertificate(certRef, keyRef string) (tls.Certificate, error) {
	pair, _, err := loadClientCertificate(certRef, keyRef)
	return pair, err
}

func loadClientCertificate(certRef, keyRef string) (tls.Certificate, string, error) {
	certPEM, err := secrets.LoadFresh(context.Background(), certRef)
	if err != nil {
		return tls.Certificate{}, "", errors.New("cannot load client certificate")
	}
	keyPEM, err := secrets.LoadFresh(context.Background(), keyRef)
	if err != nil {
		return tls.Certificate{}, "", errors.New("cannot load client key")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return tls.Certificate{}, "", errors.New("invalid client certificate or key")
	}
	return pair, string(tokenbox.Digest("OAuth client TLS", certPEM, keyPEM)), nil
}
