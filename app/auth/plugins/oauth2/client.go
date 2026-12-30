package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/winhowes/AuthTranslator/app/auth/plugins/jwt"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// HTTPClient can be replaced by tests or an embedding application with a
// client that trusts its private CA. Endpoint redirects are always disabled.
var HTTPClient = &http.Client{Timeout: 5 * time.Second}

const maxEndpointResponse = 1 << 20

type assertionConfig struct {
	jwt.SigningOptions
	Secrets []string `json:"secrets"`
}

// clientParams is shared by token and introspection endpoint authentication.
type clientParams struct {
	ClientID        string           `json:"client_id"`
	ClientSecret    string           `json:"client_secret"`
	ClientAuth      string           `json:"client_auth"`
	ClientAssertion *assertionConfig `json:"client_assertion"`
	signer          *jwt.Signer
}

func validEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	// Loopback is useful for local providers and tests.
	return u.Scheme == "http" && (strings.EqualFold(u.Hostname(), "localhost") || net.ParseIP(u.Hostname()).IsLoopback())
}

func (c *clientParams) prepare(endpoint string) error {
	if c.ClientAssertion != nil && c.ClientAuth != "private_key_jwt" && c.ClientAuth != "client_secret_jwt" {
		return errors.New("client_assertion requires JWT client authentication")
	}
	switch c.ClientAuth {
	case "body":
		if c.ClientSecret != "" && c.ClientID == "" {
			return errors.New("client_id is required with client_secret")
		}
	case "basic":
		if c.ClientID == "" || c.ClientSecret == "" {
			return errors.New("basic client_auth requires client_id and client_secret")
		}
	case "none":
		if c.ClientSecret != "" {
			return errors.New("client_secret cannot be used with client_auth none")
		}
	case "private_key_jwt", "client_secret_jwt":
		if c.ClientID == "" {
			return errors.New("JWT client authentication requires client_id")
		}
		var a assertionConfig
		if c.ClientAssertion != nil {
			a = *c.ClientAssertion
		}
		if c.ClientAuth == "private_key_jwt" {
			if c.ClientSecret != "" || len(a.Secrets) == 0 || a.Algorithm == "" || a.Algorithm == "HS256" {
				return errors.New("private_key_jwt requires asymmetric client_assertion secrets and algorithm, without client_secret")
			}
		} else {
			if c.ClientSecret == "" || len(a.Secrets) != 0 || (a.Algorithm != "" && a.Algorithm != "HS256") {
				return errors.New("client_secret_jwt requires client_secret with HS256")
			}
			a.Secrets = []string{c.ClientSecret}
		}
		if (a.Issuer != "" && a.Issuer != c.ClientID) || (a.Subject != "" && a.Subject != c.ClientID) {
			return errors.New("client_assertion issuer and subject must equal client_id")
		}
		a.Issuer = c.ClientID
		a.Subject = c.ClientID
		if len(a.Audience) == 0 {
			a.Audience = []string{endpoint}
		}
		signer, err := jwt.NewSigner(a.Secrets, a.SigningOptions)
		if err != nil {
			return err
		}
		c.signer = signer
	default:
		return errors.New("unsupported client_auth")
	}
	return nil
}

func (c *clientParams) SecretRefs() []string {
	var refs []string
	if c.ClientSecret != "" {
		refs = append(refs, c.ClientSecret)
	}
	if c.ClientAssertion != nil {
		refs = append(refs, c.ClientAssertion.Secrets...)
	}
	return refs
}

// Never include credentials, endpoint URLs or response bodies in returned
// errors. The proxy logs plugin errors and providers may echo inputs.
func credential(ctx context.Context, ref, field string) (string, error) {
	value, err := secrets.LoadSecret(ctx, ref)
	if err != nil || value == "" {
		return "", fmt.Errorf("cannot load OAuth %s", field)
	}
	return value, nil
}

func (c *clientParams) post(ctx context.Context, endpoint string, form url.Values, result any) error {
	var secret string
	if c.signer != nil {
		assertion, err := c.signer.Sign(ctx, "")
		if err != nil {
			return errors.New("cannot sign OAuth client assertion")
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
	} else if c.ClientSecret != "" {
		var err error
		secret, err = credential(ctx, c.ClientSecret, "client_secret")
		if err != nil {
			return err
		}
	}
	if c.ClientAuth != "basic" && c.ClientID != "" {
		form.Set("client_id", c.ClientID)
	}
	if c.ClientAuth == "body" && secret != "" {
		form.Set("client_secret", secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("cannot build OAuth request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.ClientAuth == "basic" {
		// RFC 6749 section 2.3.1 encodes both components before HTTP Basic.
		req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(secret))
	}
	client := *HTTPClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Jar = nil
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("OAuth endpoint unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("OAuth token request failed (HTTP %d)", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEndpointResponse+1))
	if err != nil || len(body) > maxEndpointResponse || json.Unmarshal(body, result) != nil {
		return errors.New("invalid OAuth endpoint response")
	}
	return nil
}
