package gcptoken

import (
	"context"
	"fmt"
	"net/http"
	"time"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
)

// gcpTokenParams configures the GCP token plugin.
type gcpTokenParams struct {
	Header string `json:"header"`
	Prefix string `json:"prefix"`
	cache  credentials.Cache
}

// GCPToken obtains an OAuth access token from the GCP metadata server
// and attaches it to outgoing requests.
type GCPToken struct{}

// MetadataHost is the base URL for metadata requests.
var MetadataHost = credentials.GoogleMetadataHost

// HTTPClient performs metadata HTTP requests. It can be swapped in tests.
var HTTPClient = &http.Client{Timeout: 5 * time.Second}

func (p *gcpTokenParams) OutgoingFields() authplugins.OutgoingFields {
	return authplugins.OutgoingFields{Headers: []string{p.Header}}
}

func (g *GCPToken) Name() string { return "gcp_token" }

func (g *GCPToken) RequiredParams() []string { return nil }

func (g *GCPToken) OptionalParams() []string { return []string{"header", "prefix"} }

func (g *GCPToken) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[gcpTokenParams](m)
	if err != nil {
		return nil, err
	}
	if err := authplugins.BearerHeader(&p.Header, &p.Prefix, m); err != nil {
		return nil, err
	}
	return p, nil
}

func (g *GCPToken) AddAuth(ctx context.Context, r *http.Request, params interface{}) error {
	cfg, ok := params.(*gcpTokenParams)
	if !ok || cfg == nil {
		return fmt.Errorf("invalid config")
	}
	header, err := cfg.cache.GetHeader(ctx, cfg.Prefix, func() (string, time.Time, error) {
		return credentials.GoogleAccessToken(ctx, HTTPClient, MetadataHost)
	})
	if err != nil {
		return err
	}
	r.Header.Set(cfg.Header, header)
	return nil
}

// Invalidate drops only the token used by the rejected request.
func (*GCPToken) Invalidate(r *http.Request, params any) {
	if cfg, ok := params.(*gcpTokenParams); ok && cfg != nil {
		cfg.cache.Invalidate(r.Header.Get(cfg.Header), cfg.Prefix)
	}
}

func init() { authplugins.RegisterOutgoing(&GCPToken{}) }
