package mtls

import (
	"context"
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
		if !authplugins.ValidCallerID(name) {
			return nil, errors.New("invalid mTLS subject")
		}
	}
	return cfg, nil
}

func (m *MTLSAuth) Authenticate(ctx context.Context, r *http.Request, p interface{}) bool {
	_, ok := m.Identify(r, p)
	return ok
}

// Identify only trusts the verified leaf certificate. An arbitrary peer
// certificate or a certificate elsewhere in the chain is not an identity.
func (m *MTLSAuth) Identify(r *http.Request, p interface{}) (string, bool) {
	cfg, ok := p.(*mtlsParams)
	state := r.TLS
	if !ok || cfg == nil || state == nil || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return "", false
	}
	peer, leaf := state.PeerCertificates[0], state.VerifiedChains[0][0]
	if peer == nil || leaf == nil || peer != leaf && (len(leaf.Raw) == 0 || !leaf.Equal(peer)) {
		return "", false
	}
	// HTTP/2 and HTTP/3 can reuse a connection beyond its handshake.
	now := time.Now()
	if now.Before(leaf.NotBefore) || !leaf.NotAfter.IsZero() && !now.Before(leaf.NotAfter) {
		return "", false
	}
	name := leaf.Subject.CommonName
	if cfg.Identity == "uri" {
		// Do not select a principal based on the order of multiple SANs.
		if len(leaf.URIs) != 1 || leaf.URIs[0] == nil || !leaf.URIs[0].IsAbs() || leaf.URIs[0].Host == "" || leaf.URIs[0].User != nil || leaf.URIs[0].RawQuery != "" || leaf.URIs[0].Fragment != "" {
			return "", false
		}
		name = leaf.URIs[0].String()
	}
	if !authplugins.ValidCallerID(name) || len(cfg.Subjects) > 0 && !slices.Contains(cfg.Subjects, name) {
		return "", false
	}
	return name, true
}

func init() { authplugins.RegisterIncoming(&MTLSAuth{}) }
