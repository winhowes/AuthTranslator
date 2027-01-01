package plugins

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// gcpKMSPlugin loads secrets from Google Cloud KMS. The identifier should be in
// the form "projects/.../locations/.../keyRings/.../cryptoKeys/...:ciphertext"
// where the part after the colon is a base64 encoded ciphertext produced by
// Google Cloud KMS. The plugin uses the metadata server for authentication,
// which means it only works when running on GCP with a service account
// attached.
type gcpKMSPlugin struct {
	credentials.ProviderTokens[string]
}

var keyPath = regexp.MustCompile(`^projects/[a-zA-Z0-9_-]+/locations/[a-zA-Z0-9_-]+/keyRings/[a-zA-Z0-9_-]+/cryptoKeys/[a-zA-Z0-9_-]+$`)

var HTTPClient = &http.Client{Timeout: 5 * time.Second}

// helpers overridable in tests
var (
	httpNewRequest = http.NewRequest
	jsonMarshal    = json.Marshal
)

func (*gcpKMSPlugin) Prefix() string { return "gcp" }

func (p *gcpKMSPlugin) Load(ctx context.Context, id string) (string, error) {
	keyName, ciphertext, ok := strings.Cut(id, ":")
	if !ok || ciphertext == "" || !keyPath.MatchString(keyName) {
		return "", fmt.Errorf("invalid gcp kms reference")
	}

	// Call the KMS API to decrypt the ciphertext.
	decryptURL := fmt.Sprintf("https://cloudkms.googleapis.com/v1/%s:decrypt", keyName)
	body, err := jsonMarshal(map[string]string{"ciphertext": ciphertext})
	if err != nil {
		return "", err
	}

	postReq, err := httpNewRequest("POST", decryptURL, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("invalid KMS endpoint")
	}
	postReq.Header.Set("Content-Type", "application/json")

	data, err := p.ReadSecret(HTTPClient, postReq.WithContext(ctx), credentials.GoogleMetadataHost, func() (string, time.Time, error) {
		return credentials.GoogleAccessToken(ctx, HTTPClient, credentials.GoogleMetadataHost)
	})
	if err != nil {
		return "", err
	}
	var result struct {
		Plaintext *string `json:"plaintext"`
	}
	if jsonv2.Unmarshal(data, &result) != nil || result.Plaintext == nil {
		return "", fmt.Errorf("invalid KMS response")
	}
	plaintext, err := base64.StdEncoding.DecodeString(*result.Plaintext)
	if err != nil {
		return "", fmt.Errorf("invalid KMS plaintext")
	}
	return string(plaintext), nil
}

func init() { secrets.Register(&gcpKMSPlugin{}) }
