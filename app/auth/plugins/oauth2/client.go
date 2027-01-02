package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/jwt"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/internal/tlsconfig"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// HTTPClient is the default for providers without custom TLS settings.
// Each custom trust bundle or client certificate gets its own transport.
// Endpoint redirects are always disabled.
var HTTPClient = &http.Client{Timeout: credentials.ProviderTimeout}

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
	tlsconfig.Provider
	signer *jwt.Signer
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
	case tlsClientAuth, selfSignedTLSClientAuth:
		if c.ClientID == "" || c.TLSCert == "" || c.ClientSecret != "" {
			return errors.New("certificate client authentication requires client_id, tls_cert and tls_key without client_secret")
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
	return c.ConfigureTLS(endpoint)
}

func (c *clientParams) SecretRefs() []string {
	var refs []string
	if c.ClientSecret != "" {
		refs = append(refs, c.ClientSecret)
	}
	refs = append(refs, c.Provider.SecretRefs()...)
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

// Finish local setup before starting a provider request. Loading a client
// secret or certificate can take longer than a short-lived access token.
type providerRequest struct {
	client  *http.Client
	request *http.Request
}

// Resolve credentials once, before identifying a cached grant. A miss
// must use the same secret or signing key that selected the cache entry.
type preparedClient struct {
	client    *http.Client
	secret    string
	assertion jwt.PreparedSigner
}

func (c *clientParams) resolve(ctx context.Context) (preparedClient, error) {
	p := preparedClient{client: HTTPClient}
	var err error
	if c.TLSClient != nil {
		p.client, err = c.TLSClient()
		if err != nil {
			return preparedClient{}, err
		}
	}
	if c.signer != nil {
		p.assertion, err = c.signer.Prepare(ctx)
		if err != nil {
			return preparedClient{}, errors.New("cannot sign OAuth client assertion")
		}
	} else if c.ClientSecret != "" {
		p.secret, err = credential(ctx, c.ClientSecret, "client_secret")
	}
	return p, err
}

func (c *clientParams) newRequest(ctx context.Context, endpoint string, form url.Values) (providerRequest, error) {
	p, err := c.resolve(ctx)
	if err != nil {
		return providerRequest{}, err
	}
	return c.request(ctx, endpoint, form, p)
}

func (c *clientParams) request(ctx context.Context, endpoint string, form url.Values, p preparedClient) (providerRequest, error) {
	if c.signer != nil {
		assertion, err := p.assertion.Sign("")
		if err != nil {
			return providerRequest{}, errors.New("cannot sign OAuth client assertion")
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
	}
	if c.ClientAuth != "basic" && c.ClientID != "" {
		form.Set("client_id", c.ClientID)
	}
	if c.ClientAuth == "body" && p.secret != "" {
		form.Set("client_secret", p.secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return providerRequest{}, errors.New("cannot build OAuth request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.ClientAuth == "basic" {
		// RFC 6749 section 2.3.1 encodes both components before HTTP Basic.
		req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(p.secret))
	}
	if err := ctx.Err(); err != nil {
		return providerRequest{}, err
	}
	return providerRequest{client: p.client, request: req}, nil
}

func (p providerRequest) post() (map[string]any, error) {
	body, _, err := credentials.Request(p.client, p.request)
	if err != nil {
		return nil, err
	}
	return oauthObject(body)
}

// Keep exact numeric text for lifetimes and introspection claims. The
// default v2 decoder handles all other values, including Unicode validation
// and rejection of duplicate names before a credential can be used.
var exactNumbers = jsonv2.WithUnmarshalers(jsonv2.UnmarshalFromFunc(func(d *jsontext.Decoder, v *any) error {
	if d.PeekKind() != '0' {
		return errors.ErrUnsupported
	}
	token, err := d.ReadToken()
	if err != nil {
		return err
	}
	*v = json.Number(token.String())
	return nil
}))

func oauthObject(body []byte) (map[string]any, error) {
	var fields map[string]any
	if err := jsonv2.Unmarshal(body, &fields, exactNumbers); err != nil || fields == nil {
		// Errors can contain secrets or other provider data.
		return nil, errors.New("invalid OAuth endpoint response")
	}
	return fields, nil
}
