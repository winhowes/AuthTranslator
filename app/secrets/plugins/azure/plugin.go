package plugins

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"time"

	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// azureKMSPlugin retrieves secrets from Azure Key Vault. It uses the
// client credentials flow to obtain an access token from Azure AD and
// then fetches the secret via the Key Vault REST API. The secret
// identifier should be the full URL of the secret without any
// query parameters (e.g. "https://myvault.vault.azure.net/secrets/foo").
type azureKMSPlugin struct{}

var HTTPClient = &http.Client{Timeout: 5 * time.Second}

// This client uses the public Azure authority and Key Vault audience. Never
// attach that token to a URL outside the corresponding Key Vault service.
var vaultSecret = regexp.MustCompile(`(?i)^https://[a-z][a-z0-9-]{1,22}[a-z0-9]\.vault\.azure\.net(:443)?/secrets/[a-z0-9-]{1,127}(/[a-z0-9-]+)?/?$`)
var tenantName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)

// helper to allow request stubbing in tests
var newRequest = http.NewRequest

// Prefix returns the identifier prefix used in configuration strings.
func (azureKMSPlugin) Prefix() string { return "azure" }

// Load resolves the secret identified by id using Azure Key Vault. The
// plugin expects a service principal to be configured via the environment
// variables AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET.
func (azureKMSPlugin) Load(ctx context.Context, id string) (string, error) {
	tenantID := os.Getenv("AZURE_TENANT_ID")
	clientID := os.Getenv("AZURE_CLIENT_ID")
	clientSecret := os.Getenv("AZURE_CLIENT_SECRET")
	if tenantID == "" || clientID == "" || clientSecret == "" {
		return "", errors.New("missing azure credentials")
	}

	if !vaultSecret.MatchString(id) || !tenantName.MatchString(tenantID) {
		return "", errors.New("invalid Azure vault URL or tenant")
	}

	token, err := getAzureToken(ctx, tenantID, clientID, clientSecret)
	if err != nil {
		return "", err
	}

	req, err := newRequest(http.MethodGet, id+"?api-version=7.2", nil)
	if err != nil {
		return "", errors.New("invalid Key Vault request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	data, _, err := credentials.Request(HTTPClient, req.WithContext(ctx))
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

func getAzureToken(ctx context.Context, tenant, client, secret string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", client)
	form.Set("client_secret", secret)
	form.Set("scope", "https://vault.azure.net/.default")

	u := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", tenant)
	req, err := newRequest("POST", u, bytes.NewBufferString(form.Encode()))
	if err != nil {
		return "", errors.New("invalid Azure token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	data, _, err := credentials.Request(HTTPClient, req.WithContext(ctx))
	if err != nil {
		return "", err
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(data, &out) != nil || !credentials.ValidToken(out.AccessToken) {
		return "", errors.New("invalid Azure token response")
	}
	return out.AccessToken, nil
}

func init() { secrets.Register(azureKMSPlugin{}) }
