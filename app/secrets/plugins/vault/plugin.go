package plugins

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-json-experiment/json"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// vaultPlugin fetches secrets from HashiCorp Vault using the HTTP API.
// The identifier should be the path to the secret within Vault, e.g.
// "secret/data/myapp" for KVv2.
// It requires the VAULT_ADDR and VAULT_TOKEN environment variables.
type vaultPlugin struct{}

// HTTPClient is used for requests to Vault and can be overridden in tests.
var HTTPClient = &http.Client{Timeout: 5 * time.Second}

// helper to stub request creation in tests
var newRequest = http.NewRequest

func (vaultPlugin) Prefix() string { return "vault" }

func (vaultPlugin) Load(ctx context.Context, id string) (string, error) {
	addr := os.Getenv("VAULT_ADDR")
	token := os.Getenv("VAULT_TOKEN")
	if addr == "" || !credentials.ValidToken(token) {
		return "", errors.New("missing vault configuration")
	}

	base, err := url.Parse(addr)
	if err != nil || !credentials.ValidEndpoint(base) || base.RawQuery != "" || base.ForceQuery {
		return "", errors.New("invalid VAULT_ADDR")
	}
	path := strings.TrimLeft(id, "/")
	for _, segment := range strings.Split(path, "/") {
		if segment == "" || segment == "." || segment == ".." || strings.ContainsAny(segment, "\\?#") {
			return "", errors.New("invalid Vault secret path")
		}
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/v1/" + path
	base.RawPath = ""
	req, err := newRequest(http.MethodGet, base.String(), nil)
	if err != nil {
		return "", errors.New("invalid Vault endpoint")
	}
	req.Header.Set("X-Vault-Token", token)
	data, _, err := credentials.Request(HTTPClient, req.WithContext(ctx))
	if err != nil {
		return "", err
	}
	var out struct {
		Data struct {
			Value *string `json:"value"`
			Data  struct {
				Value *string `json:"value"`
			} `json:"data"`
		} `json:"data"`
	}
	if json.Unmarshal(data, &out) != nil {
		return "", errors.New("invalid Vault response")
	}
	if out.Data.Value != nil {
		return *out.Data.Value, nil
	}
	if out.Data.Data.Value != nil {
		return *out.Data.Data.Value, nil
	}
	return "", errors.New("secret value missing")
}

func init() { secrets.Register(vaultPlugin{}) }
