package mtls

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/winhowes/AuthTranslator/app/auth"
)

// mtlsParams defines allowed subject names for client certificates.
type mtlsParams struct {
	Subjects []string `json:"subjects"`
	Identity string   `json:"identity"`
}

func (*mtlsParams) IncomingFields() authplugins.IncomingFields {
	return authplugins.IncomingFields{RequiresClientCertificate: true}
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
	leaf := authplugins.VerifiedClientCertificate(r)
	if !ok || cfg == nil || leaf == nil {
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

func init() { authplugins.RegisterIncoming(&MTLSAuth{}) }
