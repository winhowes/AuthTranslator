package googleoidc

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-json-experiment/json"
	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
)

// googleOIDCParams holds configuration for the Google OIDC plugin.
type googleOIDCParams struct {
	Audience string `json:"audience"`
	Header   string `json:"header"`
	Prefix   string `json:"prefix"`
	cache    credentials.Cache
}

// GoogleOIDC obtains an identity token from the GCP metadata server and sets it
// on outgoing requests.
type GoogleOIDC struct{}

// MetadataHost is the base URL for the metadata server. It is overridden in tests.
var MetadataHost = "http://metadata.google.internal"

// HTTPClient is used for metadata requests and can be overridden in tests.
var HTTPClient = &http.Client{Timeout: 5 * time.Second}

func (p *googleOIDCParams) OutgoingFields() authplugins.OutgoingFields {
	return authplugins.OutgoingFields{Headers: []string{p.Header}}
}

func (g *GoogleOIDC) Name() string { return "google_oidc" }

func (g *GoogleOIDC) RequiredParams() []string {
	return []string{"audience"}
}

func (g *GoogleOIDC) OptionalParams() []string { return []string{"header", "prefix"} }

func (g *GoogleOIDC) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[googleOIDCParams](m)
	if err != nil {
		return nil, err
	}
	if p.Audience == "" {
		return nil, fmt.Errorf("missing audience")
	}
	if err := authplugins.BearerHeader(&p.Header, &p.Prefix, m); err != nil {
		return nil, err
	}
	return p, nil
}

func (g *GoogleOIDC) AddAuth(ctx context.Context, r *http.Request, params interface{}) error {
	cfg, ok := params.(*googleOIDCParams)
	if !ok || cfg == nil {
		return fmt.Errorf("invalid config")
	}
	tok, err := cfg.cache.Get(ctx, func() (string, time.Time, error) {
		return fetchToken(ctx, cfg.Audience)
	})
	if err != nil {
		return err
	}
	r.Header.Set(cfg.Header, cfg.Prefix+tok)
	return nil
}

// Invalidate drops only the identity token rejected by the upstream.
func (*GoogleOIDC) Invalidate(r *http.Request, params any) {
	if cfg, ok := params.(*googleOIDCParams); ok && cfg != nil {
		cfg.cache.Invalidate(r.Header.Get(cfg.Header), cfg.Prefix)
	}
}

func fetchToken(ctx context.Context, aud string) (string, time.Time, error) {
	metaURL := fmt.Sprintf("%s/computeMetadata/v1/instance/service-accounts/default/identity?audience=%s", MetadataHost, url.QueryEscape(aud))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("invalid metadata endpoint")
	}
	req.Header.Set("Metadata-Flavor", "Google")
	body, _, err := credentials.MetadataRequest(HTTPClient, req)
	if err != nil {
		return "", time.Time{}, err
	}
	tok := string(body)
	return tok, parseExpiry(tok), nil
}

// parseExpiry only schedules refresh of an outbound metadata token. No
// caller identity or authorization decision is derived from this payload.
func parseExpiry(tok string) time.Time {
	header, tail, ok := strings.Cut(tok, ".")
	if !ok || header == "" {
		return time.Time{}
	}
	payload, signature, ok := strings.Cut(tail, ".")
	if !ok || signature == "" || strings.Contains(signature, ".") {
		return time.Time{}
	}
	data, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(data, &claims) != nil || claims.Exp <= 0 {
		return time.Time{}
	}
	return time.Unix(claims.Exp, 0)
}

func init() { authplugins.RegisterOutgoing(&GoogleOIDC{}) }
