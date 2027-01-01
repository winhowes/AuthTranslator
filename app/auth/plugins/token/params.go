package token

import (
	"errors"
	"net/http"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"golang.org/x/net/http/httpguts"
)

type params struct {
	authplugins.WebSocketSource
	Secrets  []string `json:"secrets"`
	Header   string   `json:"header"`
	Prefix   string   `json:"prefix"`
	CallerID string   `json:"caller_id"`
}

func parseParams(m map[string]any) (*params, error) {
	p, err := authplugins.ParseParams[params](m)
	if err != nil {
		return nil, err
	}
	if len(p.Secrets) == 0 {
		return nil, errors.New("token requires at least one secret reference in secrets")
	}
	// Without an explicit header, use the standard bearer defaults. An
	// explicit header without a prefix carries the raw value, e.g. X-API-Key.
	if !authplugins.HasParam(m, "header") {
		if err := authplugins.BearerHeader(&p.Header, &p.Prefix, m); err != nil {
			return nil, err
		}
	} else if !httpguts.ValidHeaderFieldName(p.Header) || !httpguts.ValidHeaderFieldValue(p.Prefix) {
		return nil, errors.New("invalid token header or prefix")
	}
	// net/http canonicalizes every incoming field name. Do this once
	// for the configured name so the hot path needs only a map lookup.
	p.Header = http.CanonicalHeaderKey(p.Header)
	return p, nil
}
