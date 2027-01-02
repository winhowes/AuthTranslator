package tlsconfig

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/internal/tokenbox"
)

// Provider scopes private trust roots and client credentials to one
// configured endpoint. Without either, use the caller's default client.
type Provider struct {
	TLSCA   string `json:"tls_ca"`
	TLSCert string `json:"tls_cert"`
	TLSKey  string `json:"tls_key"`

	// TLSClient is nil without custom TLS. Otherwise it returns the same
	// prepared client (or setup error) for this configuration snapshot.
	TLSClient func() (*http.Client, error) `json:"-"`
	tlsID     *string
}

// SecretRefs reports only the TLS material used by this endpoint.
func (c *Provider) SecretRefs() []string {
	var refs []string
	for _, ref := range []string{c.TLSCA, c.TLSCert, c.TLSKey} {
		if ref != "" {
			refs = append(refs, ref)
		}
	}
	return refs
}

// ConfigureTLS validates the pairing and origin without any secret I/O.
func (c *Provider) ConfigureTLS(endpoint string) error {
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("set both tls_cert and tls_key for the provider")
	}
	if c.TLSCA == "" && c.TLSCert == "" {
		return nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" {
		return errors.New("TLS settings require an HTTPS provider endpoint")
	}
	// The editor validates references without loading them. The proxy
	// prepares one client for this plugin before publishing the route.
	c.tlsID = new(string)
	c.TLSClient = sync.OnceValues(c.newTLSClient)
	return nil
}

func (c Provider) newTLSClient() (*http.Client, error) {
	cfg := &tls.Config{}
	var rootsID, certID string
	if c.TLSCA != "" {
		roots, id, err := loadRoots(c.TLSCA)
		if err != nil {
			return nil, fmt.Errorf("provider: %w", err)
		}
		cfg.RootCAs, rootsID = roots, id
	}
	if c.TLSCert != "" {
		pair, id, err := loadClientCertificate(c.TLSCert, c.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("provider: %w", err)
		}
		certID = id
		cfg.Certificates = []tls.Certificate{pair}
	}
	*c.tlsID = string(tokenbox.Digest("OAuth provider TLS", rootsID, certID))
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment, TLSClientConfig: cfg, ForceAttemptHTTP2: true,
		IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: credentials.ProviderTimeout,
	}
	return &http.Client{Transport: ForOrigin(tr), Timeout: credentials.ProviderTimeout}, nil
}

// TLSIdentity identifies the trust and private key material used by this
// client snapshot, independent of secret reference names.
func (c *Provider) TLSIdentity() string {
	if c.tlsID == nil {
		return ""
	}
	_, _ = c.TLSClient()
	return *c.tlsID
}

// PrepareProvider loads startup material during -check and reload. Direct
// plugin users get the same client on first use.
func (c *Provider) PrepareProvider() error {
	if c.TLSClient == nil {
		return nil
	}
	_, err := c.TLSClient()
	return err
}

// CloseIdleConnections only retires pools owned by this configuration.
func (c *Provider) CloseIdleConnections() {
	if c.TLSClient != nil {
		if client, err := c.TLSClient(); err == nil {
			client.CloseIdleConnections()
		}
	}
}
