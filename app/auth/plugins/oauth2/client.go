package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/jwt"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

const providerTimeout = 5 * time.Second

// HTTPClient can be replaced by tests or an embedding application with a
// client that trusts its private CA. Endpoint redirects are always disabled.
var HTTPClient = &http.Client{Timeout: providerTimeout}

type assertionConfig struct {
	jwt.SigningOptions
	Secrets []string `json:"secrets"`
}

// Assertions are nested typed option objects. Apply the same field
// checks as the outer plugin without folding names in the claims map.
func (a *assertionConfig) UnmarshalJSON(data []byte) error {
	var params map[string]json.RawMessage
	if err := json.Unmarshal(data, &params); err != nil {
		return err
	}
	type fields assertionConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode((*fields)(a)); err != nil {
		return err
	}
	return authplugins.ValidateParamNames(params)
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
	return err == nil && credentials.ValidEndpoint(u)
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
			if c.ClientSecret != "" || len(a.Secrets) == 0 || a.Algorithm == "" || jwt.IsHMAC(a.Algorithm) {
				return errors.New("private_key_jwt requires asymmetric client_assertion secrets and algorithm, without client_secret")
			}
		} else {
			if c.ClientSecret == "" || len(a.Secrets) != 0 || (a.Algorithm != "" && !jwt.IsHMAC(a.Algorithm)) {
				return errors.New("client_secret_jwt requires client_secret with HS256, HS384 or HS512")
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
// errors. Providers may echo inputs in their responses.
func credential(ctx context.Context, ref, field string) (string, error) {
	value, err := secrets.LoadSecret(ctx, ref)
	if err != nil || value == "" {
		return "", fmt.Errorf("cannot load OAuth %s", field)
	}
	return value, nil
}

func (c *clientParams) newRequest(ctx context.Context, endpoint string, form url.Values) (*http.Request, error) {
	var secret string
	if c.signer != nil {
		assertion, err := c.signer.Sign(ctx, "")
		if err != nil {
			return nil, errors.New("cannot sign OAuth client assertion")
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
	} else if c.ClientSecret != "" {
		var err error
		secret, err = credential(ctx, c.ClientSecret, "client_secret")
		if err != nil {
			return nil, err
		}
	}
	if c.ClientAuth != "basic" && c.ClientID != "" {
		form.Set("client_id", c.ClientID)
	}
	if c.ClientAuth == "body" && secret != "" {
		form.Set("client_secret", secret)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("cannot build OAuth request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.ClientAuth == "basic" {
		// RFC 6749 section 2.3.1 encodes both components before HTTP Basic.
		req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(secret))
	}
	return req, nil
}

func post(req *http.Request) (map[string]any, error) {
	body, _, err := credentials.Request(HTTPClient, req)
	if err != nil {
		return nil, err
	}
	return oauthObject(body)
}

// OAuth responses use case-sensitive parameter names. Decode each member
// once and reject duplicate parameters before interpreting any credentials
// or authorization decisions. Never include provider data in errors.
func oauthObject(body []byte) (map[string]any, error) {
	invalid := errors.New("invalid OAuth endpoint response")
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	if first, err := d.Token(); err != nil || first != json.Delim('{') || !utf8.Valid(body) {
		return nil, invalid
	}
	fields := make(map[string]any)
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil, invalid
		}
		if _, exists := fields[name]; exists {
			return nil, invalid
		}
		var value any
		if err := d.Decode(&value); err != nil {
			return nil, invalid
		}
		fields[name] = value
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') {
		return nil, invalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, invalid
	}
	return fields, nil
}
