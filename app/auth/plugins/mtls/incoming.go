package mtls

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/winhowes/AuthTranslator/app/auth"
)

// mtlsParams defines allowed subject names for client certificates.
type mtlsParams struct {
	Subjects []string `json:"subjects"`
	Identity string   `json:"identity"`
}

type MTLSAuth struct{}

func (m *MTLSAuth) Name() string             { return "mtls" }
func (m *MTLSAuth) RequiredParams() []string { return []string{} }
func (m *MTLSAuth) OptionalParams() []string { return []string{"subjects", "identity"} }

func (m *MTLSAuth) ParseParams(data map[string]interface{}) (interface{}, error) {
	cfg, err := authplugins.ParseParams[mtlsParams](data)
	if err != nil {
		return nil, err
	}
	if cfg.Identity != "" && cfg.Identity != "common_name" && cfg.Identity != "uri" {
		return nil, errors.New("mTLS identity must be common_name or uri")
	}
	for _, name := range cfg.Subjects {
		if !cfg.validSubject(name) {
			return nil, errors.New("invalid mTLS subject")
		}
	}
	return cfg, nil
}

func (cfg *mtlsParams) validSubject(name string) bool {
	if cfg.Identity == "uri" {
		return authplugins.ValidIdentityURI(name)
	}
	return authplugins.ValidCallerID(name)
}

func (m *MTLSAuth) Authenticate(ctx context.Context, r *http.Request, p interface{}) bool {
	_, ok := m.AuthenticateCaller(ctx, r, p)
	return ok
}

func (m *MTLSAuth) AuthenticateCaller(_ context.Context, r *http.Request, p any) (string, bool) {
	return m.Identify(r, p)
}

// Identify only trusts the verified leaf certificate. An arbitrary peer
// certificate or a certificate elsewhere in the chain is not an identity.
func (m *MTLSAuth) Identify(r *http.Request, p interface{}) (string, bool) {
	cfg, ok := p.(*mtlsParams)
	state := r.TLS
	if !ok || cfg == nil || state == nil || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return "", false
	}
	leaf := state.PeerCertificates[0]
	if !hasCurrentChain(leaf, state.VerifiedChains, time.Now()) {
		return "", false
	}
	name := leaf.Subject.CommonName
	if cfg.Identity == "uri" {
		// Do not select a principal based on the order of multiple SANs.
		if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
			return "", false
		}
		name = leaf.URIs[0].String()
	}
	if !cfg.validSubject(name) || len(cfg.Subjects) > 0 && !slices.Contains(cfg.Subjects, name) {
		return "", false
	}
	return name, true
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

func init() { authplugins.RegisterIncoming(&MTLSAuth{}) }
