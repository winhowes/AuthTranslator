package azuremanagedidentity

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/auth/internal/credentials"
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
	tok, err := cfg.cache.Get(ctx, func() (string, time.Time, error) {
		return fetchToken(ctx, cfg.Resource, cfg.ClientID)
	})
	if err != nil {
		return err
	}
	r.Header.Set(cfg.Header, cfg.Prefix+tok)
	return nil
}

// Invalidate drops only the identity token rejected by the upstream.
func (*AzureManagedIdentity) Invalidate(r *http.Request, params any) {
	if cfg, ok := params.(*azureManagedIdentityParams); ok && cfg != nil {
		cfg.cache.Invalidate(r.Header.Get(cfg.Header), cfg.Prefix)
	}
}

func fetchToken(ctx context.Context, resource, clientID string) (string, time.Time, error) {
	metaURL, headers, err := metadataRequest(resource, clientID)
	if err != nil {
		return "", time.Time{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("invalid metadata endpoint")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	body, _, err := credentials.Request(HTTPClient, req)
	if err != nil {
		return "", time.Time{}, err
	}
	var tr struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.Number     `json:"expires_in"`
		ExpiresOn   json.RawMessage `json:"expires_on"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", time.Time{}, fmt.Errorf("invalid managed identity response")
	}
	if tr.AccessToken == "" {
		return "", time.Time{}, fmt.Errorf("empty access token")
	}

	// Managed identity endpoints use either a JSON number, a quoted
	// timestamp or a formatted date for expires_on.
	var expiresOn string
	if len(tr.ExpiresOn) > 0 && json.Unmarshal(tr.ExpiresOn, &expiresOn) != nil {
		expiresOn = string(tr.ExpiresOn)
	}
	exp := parseExpiry(expiresOn, tr.ExpiresIn)
	return tr.AccessToken, exp, nil
}

func metadataRequest(resource, clientID string) (string, map[string]string, error) {
	q := url.Values{}
	q.Set("resource", resource)
	if clientID != "" {
		q.Set("client_id", clientID)
	}

	if endpoint := os.Getenv("IDENTITY_ENDPOINT"); endpoint != "" {
		header := os.Getenv("IDENTITY_HEADER")
		if header == "" {
			return "", nil, fmt.Errorf("missing IDENTITY_HEADER for IDENTITY_ENDPOINT")
		}
		q.Set("api-version", "2019-08-01")
		return fmt.Sprintf("%s?%s", endpoint, q.Encode()), map[string]string{"X-IDENTITY-HEADER": header}, nil
	}

	if endpoint := os.Getenv("MSI_ENDPOINT"); endpoint != "" {
		secret := os.Getenv("MSI_SECRET")
		if secret == "" {
			return "", nil, fmt.Errorf("missing MSI_SECRET for MSI_ENDPOINT")
		}
		q.Set("api-version", "2017-09-01")
		return fmt.Sprintf("%s?%s", endpoint, q.Encode()), map[string]string{"Secret": secret}, nil
	}

	q.Set("api-version", "2018-02-01")
	return fmt.Sprintf("%s/metadata/identity/oauth2/token?%s", MetadataHost, q.Encode()), map[string]string{"Metadata": "true"}, nil
}

func parseExpiry(expiresOn string, expiresIn json.Number) time.Time {
	if expiresOn != "" {
		if ts, err := strconv.ParseInt(expiresOn, 10, 64); err == nil && ts > 0 {
			return time.Unix(ts, 0)
		}
		if ts, err := time.Parse("01/02/2006 15:04:05 -07:00", expiresOn); err == nil {
			return ts
		}
		return time.Time{}
	}
	if expiresIn != "" {
		if secs, err := expiresIn.Int64(); err == nil && secs > 0 && secs <= math.MaxInt64/int64(time.Second) {
			return time.Now().Add(time.Duration(secs) * time.Second)
		}
		return time.Time{}
	}
	return time.Now().Add(time.Minute)
}

func init() { authplugins.RegisterOutgoing(&AzureManagedIdentity{}) }
