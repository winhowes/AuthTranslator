package plugins

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"time"

	"github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// azureKMSPlugin retrieves secrets from Azure Key Vault. It uses the
// client credentials flow to obtain an access token from Azure AD and
// then fetches the secret via the Key Vault REST API. The secret
// identifier should be the full URL of the secret without any
// query parameters (e.g. "https://myvault.vault.azure.net/secrets/foo").
type azureKMSPlugin struct {
	credentials.ProviderTokens[principal]
}

type principal struct {
	tenant, client string
	secretDigest   [sha256.Size]byte
}

var HTTPClient = &http.Client{Timeout: 5 * time.Second}

// This client uses the public Azure authority and Key Vault audience. Never
// attach that token to a URL outside the corresponding Key Vault service.
var vaultSecret = regexp.MustCompile(`(?i)^https://[a-z][a-z0-9-]{1,22}[a-z0-9]\.vault\.azure\.net(:443)?/secrets/[a-z0-9-]{1,127}(/[a-z0-9-]+)?/?$`)
var tenantName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)

// helper to allow request stubbing in tests
var newRequest = http.NewRequest

// Prefix returns the identifier prefix used in configuration strings.
func (*azureKMSPlugin) Prefix() string { return "azure" }

// Load resolves the secret identified by id using Azure Key Vault. The
// plugin expects a service principal to be configured via the environment
// variables AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET.
func (p *azureKMSPlugin) Load(ctx context.Context, id string) (string, error) {
	tenantID := os.Getenv("AZURE_TENANT_ID")
	clientID := os.Getenv("AZURE_CLIENT_ID")
	clientSecret := os.Getenv("AZURE_CLIENT_SECRET")
	if tenantID == "" || clientID == "" || clientSecret == "" {
		return "", errors.New("missing azure credentials")
	}

	if !vaultSecret.MatchString(id) || !tenantName.MatchString(tenantID) {
		return "", errors.New("invalid Azure vault URL or tenant")
	}

	req, err := newRequest(http.MethodGet, id+"?api-version=2026-04-01", nil)
	if err != nil {
		return "", errors.New("invalid Key Vault request")
	}
	// Key the cache on all three environment values without retaining
	// another copy of the service principal secret.
	who := principal{tenantID, clientID, sha256.Sum256([]byte(clientSecret))}
	data, err := p.ReadSecret(HTTPClient, req.WithContext(ctx), who, func() (string, time.Time, error) {
		return getAzureToken(ctx, tenantID, clientID, clientSecret)
	})
	if err != nil {
		return "", err
	}
	var out struct {
		Value *string `json:"value"`
	}
	if json.Unmarshal(data, &out) != nil || out.Value == nil {
		return "", errors.New("invalid Key Vault response")
	}
	return *out.Value, nil
}

func getAzureToken(ctx context.Context, tenant, client, secret string) (string, time.Time, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", client)
	form.Set("client_secret", secret)
	form.Set("scope", "https://vault.azure.net/.default")

	u := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", tenant)
	req, err := newRequest("POST", u, bytes.NewBufferString(form.Encode()))
	if err != nil {
		return "", time.Time{}, errors.New("invalid Azure token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	start := time.Now()
	data, _, err := credentials.Request(HTTPClient, req.WithContext(ctx))
	if err != nil {
		return "", time.Time{}, err
	}
	var out struct {
		credentials.BearerResponse
		ExpiresIn jsontext.Value `json:"expires_in"`
	}
	if json.Unmarshal(data, &out) != nil || !out.Valid() {
		return "", time.Time{}, errors.New("invalid Azure token response")
	}
	var expiry time.Time
	if raw := out.ExpiresIn; len(raw) > 0 {
		var seconds int64
		if json.Unmarshal(raw, &seconds, json.StringifyNumbers(raw.Kind() == '"')) != nil || seconds <= 0 || seconds > math.MaxInt64/int64(time.Second) {
			return "", time.Time{}, errors.New("invalid Azure token lifetime")
		}
		expiry = start.Add(time.Duration(seconds) * time.Second)
	}
	return out.AccessToken, expiry, nil
}

func init() { secrets.Register(&azureKMSPlugin{}) }
