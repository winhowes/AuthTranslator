package credentials

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
	"golang.org/x/net/http/httpguts"
)

// ProviderTimeout bounds a single request for tokens or signing keys.
const ProviderTimeout = 5 * time.Second

// ValidEndpoint accepts HTTPS and local development services. Fixed cloud
// metadata endpoints have their own network requirements.
func ValidEndpoint(u *url.URL) bool {
	if u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || loopbackHTTP(u)
}

// Do sends a single request without inheriting cookies or following redirects.
// The caller owns the response body and must redact transport errors.
func Do(client *http.Client, req *http.Request) (*http.Response, error) {
	c := *client
	if c.Transport == nil && loopbackHTTP(req.URL) {
		c.Transport = loopbackTransport
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.Jar = nil
	return c.Do(req)
}

// StatusError identifies an explicit non-200 response from a provider.
type StatusError int

func (e StatusError) Error() string { return fmt.Sprintf("credential request failed (HTTP %d)", e) }

// Request performs one credential provider request. Never forward provider
// credentials to redirect targets or expose endpoint URLs and bodies in errors.
// Returned headers are used for the signing key cache lifetime.
func Request(client *http.Client, req *http.Request) ([]byte, http.Header, error) {
	return RequestLimit(client, req, 1<<20)
}

// RequestLimit allows providers with larger documented payloads to set a cap.
func RequestLimit(client *http.Client, req *http.Request, maxBody int64) ([]byte, http.Header, error) {
	resp, err := Do(client, req)
	if err != nil {
		if req.Context().Err() != nil {
			return nil, nil, req.Context().Err()
		}
		return nil, nil, errors.New("credential endpoint unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, StatusError(resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if canceled := req.Context().Err(); canceled != nil {
		return nil, nil, canceled
	}
	if err != nil || int64(len(b)) > maxBody {
		return nil, nil, errors.New("invalid credential endpoint response")
	}
	return b, resp.Header, nil
}

// Metadata services must be reached directly. Share connections without
// inheriting an environment proxy or changing a client's other traffic.
var metadataTransport = &http.Transport{IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 5 * time.Second}

func MetadataRequest(client *http.Client, req *http.Request) ([]byte, http.Header, error) {
	c := *client
	if c.Transport == nil && !loopbackHTTP(req.URL) {
		c.Transport = metadataTransport
	}
	return Request(&c, req)
}

// ValidToken checks that a token is safe to send as one HTTP credential.
func ValidToken(v string) bool {
	return v != "" && httpguts.ValidHeaderFieldValue(v) && !strings.ContainsAny(v, " \t,")
}

// BearerResponse contains the common fields in cloud access token replies.
// Some endpoints omit token_type. A supplied type must explicitly be Bearer.
type BearerResponse struct {
	AccessToken string         `json:"access_token"`
	TokenType   jsontext.Value `json:"token_type"`
	Error       jsontext.Value `json:"error"`
}

func (b BearerResponse) Valid() bool {
	var kind string
	return len(b.Error) == 0 && ValidToken(b.AccessToken) &&
		(len(b.TokenType) == 0 || json.Unmarshal(b.TokenType, &kind) == nil && strings.EqualFold(kind, "Bearer"))
}

const GoogleMetadataHost = "http://metadata.google.internal"

// GoogleAccessToken requests a service-account token for the default identity.
func GoogleAccessToken(ctx context.Context, client *http.Client, host string) (string, time.Time, error) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, host+"/computeMetadata/v1/instance/service-accounts/default/token", nil)
	if err != nil {
		return "", time.Time{}, errors.New("invalid metadata endpoint")
	}
	req.Header.Set("Metadata-Flavor", "Google")
	data, _, err := MetadataRequest(client, req)
	if err != nil {
		return "", time.Time{}, err
	}
	var result struct {
		BearerResponse
		ExpiresIn int64 `json:"expires_in"`
	}
	if json.Unmarshal(data, &result) != nil || !result.Valid() ||
		result.ExpiresIn <= 0 || result.ExpiresIn > math.MaxInt64/int64(time.Second) {
		return "", time.Time{}, errors.New("invalid metadata token response")
	}
	expiry := start.Add(time.Duration(result.ExpiresIn) * time.Second)
	if !time.Now().Before(expiry) {
		return "", time.Time{}, errors.New("expired metadata token")
	}
	return result.AccessToken, expiry, nil
}
