package hmacsig

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"

	"github.com/winhowes/AuthTranslator/app/auth"
)

type HMACSignature struct{}

func (p *signatureParams) OutgoingFields() authplugins.OutgoingFields {
	return authplugins.OutgoingFields{CredentialRefs: p.Secrets, Headers: []string{p.Header}, SignsBody: true}
}

func (h *HMACSignature) Name() string             { return "hmac_signature" }
func (h *HMACSignature) RequiredParams() []string { return []string{"secrets"} }
func (h *HMACSignature) OptionalParams() []string { return []string{"header", "prefix", "algo"} }

func (h *HMACSignature) ParseParams(m map[string]interface{}) (interface{}, error) {
	return parseSignatureParams(m)
}

func (h *HMACSignature) AddAuth(ctx context.Context, r *http.Request, params interface{}) error {
	cfg, ok := params.(*signatureParams)
	if !ok || cfg == nil || len(cfg.Secrets) == 0 {
		return fmt.Errorf("invalid config")
	}
	newHash, err := hashFunc(cfg.Algo)
	if err != nil {
		return err
	}
	body, err := authplugins.GetBody(r)
	if err != nil {
		return fmt.Errorf("%w: %w", authplugins.ErrInvalidRequest, err)
	}
	signature, err := authplugins.SignHMAC(ctx, cfg.Secrets, newHash, body)
	if err != nil {
		return err
	}
	sig := cfg.Prefix + hex.EncodeToString(signature)
	r.Header.Set(cfg.Header, sig)
	return nil
}

func init() { authplugins.RegisterOutgoing(&HMACSignature{}) }
