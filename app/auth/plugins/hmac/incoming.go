package hmacsig

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"
	"net/http"

	"golang.org/x/net/http/httpguts"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/internal/cryptopolicy"
)

// signatureParams configures generic HMAC signing and verification.
// Algo may be one of sha1, sha256 or sha512.
type signatureParams struct {
	Secrets []string `json:"secrets"`
	Header  string   `json:"header"`
	Prefix  string   `json:"prefix"`
	Algo    string   `json:"algo"`
}

type HMACSignatureAuth struct{}

func (p *signatureParams) IncomingFields() authplugins.IncomingFields {
	return authplugins.IncomingFields{Headers: []string{p.Header}}
}

func (h *HMACSignatureAuth) Name() string             { return "hmac_signature" }
func (h *HMACSignatureAuth) RequiredParams() []string { return []string{"secrets"} }
func (h *HMACSignatureAuth) OptionalParams() []string { return []string{"header", "prefix", "algo"} }

func hashFunc(algo string) (func() hash.Hash, error) {
	switch algo {
	case "sha1":
		if cryptopolicy.SHA1Available() {
			return sha1.New, nil
		}
	case "sha256", "":
		return sha256.New, nil
	case "sha512":
		return sha512.New, nil
	}
	return nil, fmt.Errorf("unsupported or unavailable HMAC algorithm %q", algo)
}

func (h *HMACSignatureAuth) ParseParams(m map[string]interface{}) (interface{}, error) {
	return parseSignatureParams(m)
}

func parseSignatureParams(m map[string]interface{}) (*signatureParams, error) {
	p, err := authplugins.ParseParams[signatureParams](m)
	if err != nil {
		return nil, err
	}
	if len(p.Secrets) == 0 {
		return nil, fmt.Errorf("missing secrets")
	}
	if p.Header == "" {
		p.Header = "X-Signature"
	}
	if p.Algo == "" {
		p.Algo = "sha256"
	}
	if _, err := hashFunc(p.Algo); err != nil {
		return nil, err
	}
	if !httpguts.ValidHeaderFieldName(p.Header) || !httpguts.ValidHeaderFieldValue(p.Prefix) {
		return nil, fmt.Errorf("invalid signature header or prefix")
	}
	return p, nil
}

func (h *HMACSignatureAuth) Authenticate(ctx context.Context, r *http.Request, params interface{}) bool {
	cfg, ok := params.(*signatureParams)
	if !ok || cfg == nil {
		return false
	}
	newHash, err := hashFunc(cfg.Algo)
	if err != nil {
		return false
	}
	verifier := authplugins.BodyHMAC{Header: cfg.Header, Prefix: cfg.Prefix, Secrets: cfg.Secrets, NewHash: newHash}
	return verifier.Verify(ctx, r, "")
}

// StripAuth removes the signature header from the request.
func (h *HMACSignatureAuth) StripAuth(r *http.Request, params interface{}) {
	cfg, ok := params.(*signatureParams)
	if !ok || cfg == nil {
		return
	}
	cfg.IncomingFields().Strip(r)
}

func init() { authplugins.RegisterIncoming(&HMACSignatureAuth{}) }
