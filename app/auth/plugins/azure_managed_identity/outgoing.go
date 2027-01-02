package azuremanagedidentity

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
)

// azureManagedIdentityParams configures the Azure Managed Identity plugin.
type azureManagedIdentityParams struct {
	Resource string `json:"resource"`
	ClientID string `json:"client_id"`
	Header   string `json:"header"`
	Prefix   string `json:"prefix"`
	cache    credentials.Cache
}

// AzureManagedIdentity obtains an access token from the Azure Instance Metadata
// Service and attaches it to outgoing requests.
type AzureManagedIdentity struct{}

// MetadataHost is the base URL for the Azure metadata service. It can be
// overridden in tests.
var MetadataHost = "http://169.254.169.254"

// HTTPClient performs metadata HTTP requests. It can be swapped in tests.
var HTTPClient = &http.Client{Timeout: 5 * time.Second}

func (p *azureManagedIdentityParams) OutgoingFields() authplugins.OutgoingFields {
	return authplugins.OutgoingFields{Headers: []string{p.Header}}
}

func (a *AzureManagedIdentity) Name() string { return "azure_managed_identity" }

func (a *AzureManagedIdentity) RequiredParams() []string { return []string{"resource"} }

func (a *AzureManagedIdentity) OptionalParams() []string {
	return []string{"client_id", "header", "prefix"}
}

func (a *AzureManagedIdentity) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[azureManagedIdentityParams](m)
	if err != nil {
		return nil, err
	}
	if p.Resource == "" {
		return nil, fmt.Errorf("missing resource")
	}
	if err := authplugins.BearerHeader(&p.Header, &p.Prefix, m); err != nil {
		return nil, err
	}
	return p, nil
}

func (a *AzureManagedIdentity) AddAuth(ctx context.Context, r *http.Request, params interface{}) error {
	cfg, ok := params.(*azureManagedIdentityParams)
	if !ok || cfg == nil {
		return fmt.Errorf("invalid config")
	}
	header, err := cfg.cache.GetHeader(ctx, cfg.Prefix, func() (string, time.Time, error) {
		return fetchToken(ctx, cfg.Resource, cfg.ClientID)
	})
	if err != nil {
		return err
	}
	r.Header.Set(cfg.Header, header)
	return nil
}

// Invalidate drops only the identity token rejected by the upstream.
func (*AzureManagedIdentity) Invalidate(r *http.Request, params any) {
	if cfg, ok := params.(*azureManagedIdentityParams); ok && cfg != nil {
		cfg.cache.Invalidate(r.Header.Get(cfg.Header), cfg.Prefix)
	}
}

func fetchToken(ctx context.Context, resource, clientID string) (string, time.Time, error) {
	started := time.Now()
	req, err := metadataRequest(ctx, resource, clientID)
	if err != nil {
		return "", time.Time{}, err
	}
	body, _, err := credentials.MetadataRequest(HTTPClient, req)
	if err != nil {
		return "", time.Time{}, err
	}
	var tr struct {
		credentials.BearerResponse
		ExpiresIn jsontext.Value `json:"expires_in"`
		ExpiresOn jsontext.Value `json:"expires_on"`
	}
	if json.Unmarshal(body, &tr) != nil || !tr.Valid() {
		return "", time.Time{}, fmt.Errorf("invalid managed identity response")
	}
	exp := parseExpiry(started, expiryText(tr.ExpiresOn), expiryText(tr.ExpiresIn))
	return tr.AccessToken, exp, nil
}

func metadataRequest(ctx context.Context, resource, clientID string) (*http.Request, error) {
	endpoint := MetadataHost + "/metadata/identity/oauth2/token"
	version, clientParam := "2018-02-01", "client_id"
	header, value := "Metadata", "true"
	if modern := os.Getenv("IDENTITY_ENDPOINT"); modern != "" {
		endpoint, version = modern, "2019-08-01"
		header, value = "X-IDENTITY-HEADER", os.Getenv("IDENTITY_HEADER")
		if value == "" {
			return nil, fmt.Errorf("missing IDENTITY_HEADER for IDENTITY_ENDPOINT")
		}
	} else if legacy := os.Getenv("MSI_ENDPOINT"); legacy != "" {
		endpoint, version, clientParam = legacy, "2017-09-01", "clientid"
		header, value = "Secret", os.Getenv("MSI_SECRET")
		if value == "" {
			return nil, fmt.Errorf("missing MSI_SECRET for MSI_ENDPOINT")
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid metadata endpoint")
	}
	u := req.URL
	linkLocal := u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLinkLocalUnicast()
	if u.User != nil || u.Fragment != "" || (!linkLocal && !credentials.ValidEndpoint(u)) {
		return nil, fmt.Errorf("untrusted metadata endpoint")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("invalid metadata endpoint query")
	}
	// Preserve endpoint routing parameters. A configured identity overrides
	// the endpoint's mutually exclusive identity selectors.
	for k := range q {
		switch strings.ToLower(k) {
		case "api-version", "resource":
			delete(q, k)
		case "client_id", "clientid", "object_id", "principal_id", "mi_res_id", "msi_res_id":
			if clientID != "" {
				delete(q, k)
			}
		}
	}
	q.Set("api-version", version)
	q.Set("resource", resource)
	if clientID != "" {
		q.Set(clientParam, clientID)
	}
	u.RawQuery = q.Encode()
	req.Header.Set(header, value)
	return req, nil
}

// Managed identity endpoints return both quoted and numeric lifetimes,
// as well as formatted App Service dates. Preserve exact integer seconds.
func expiryText(raw jsontext.Value) string {
	if raw.Kind() == '0' {
		return string(raw)
	}
	var value string
	if len(raw) > 0 && json.Unmarshal(raw, &value) != nil {
		return string(raw)
	}
	return value
}

// Use the earlier bound when the service returns both absolute and
// relative expiry. Network time already counts against the lifetime.
func parseExpiry(started time.Time, expiresOn, expiresIn string) time.Time {
	var expiry time.Time
	if expiresOn != "" {
		if ts, err := strconv.ParseInt(expiresOn, 10, 64); err == nil && ts > 0 {
			expiry = time.Unix(ts, 0)
		} else {
			date, err := time.Parse("01/02/2006 15:04:05 -07:00", expiresOn)
			if err != nil {
				return time.Time{}
			}
			expiry = date
		}
	}
	if expiresIn != "" {
		secs, err := strconv.ParseInt(expiresIn, 10, 64)
		if err != nil || secs <= 0 || secs > math.MaxInt64/int64(time.Second) {
			return time.Time{}
		}
		relative := started.Add(time.Duration(secs) * time.Second)
		if expiry.IsZero() || relative.Before(expiry) {
			return relative
		}
	}
	return expiry
}

func init() { authplugins.RegisterOutgoing(&AzureManagedIdentity{}) }
