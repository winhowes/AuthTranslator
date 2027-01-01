package oauth2

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/winhowes/AuthTranslator/app/internal/tlsconfig"
)

const (
	tlsClientAuth           = "tls_client_auth"
	selfSignedTLSClientAuth = "self_signed_tls_client_auth"
)

func (c *clientParams) certificateAuth() bool {
	return c.ClientAuth == tlsClientAuth || c.ClientAuth == selfSignedTLSClientAuth
}

func (c *clientParams) defaultAuth(fallback string) {
	if c.ClientAuth != "" {
		return
	}
	c.ClientAuth = fallback
	if c.TLSCert != "" && c.ClientSecret == "" {
		c.ClientAuth = tlsClientAuth
	}
}

func (c *clientParams) prepareTLS(endpoint string) error {
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("set both tls_cert and tls_key for the OAuth provider")
	}
	if c.TLSCA == "" && c.TLSCert == "" {
		return nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" {
		return errors.New("OAuth TLS settings require an HTTPS provider endpoint")
	}
	// The editor validates references without loading them. The proxy
	// prepares one client for this plugin before publishing the route.
	c.tlsClient = sync.OnceValues(func() (*http.Client, error) {
		return c.newTLSClient(u, http.ProxyFromEnvironment)
	})
	return nil
}

func (c *clientParams) newTLSClient(endpoint *url.URL, proxyFor func(*http.Request) (*url.URL, error)) (*http.Client, error) {
	cfg := &tls.Config{}
	if c.TLSCA != "" {
		roots, err := tlsconfig.Roots(c.TLSCA)
		if err != nil {
			return nil, fmt.Errorf("OAuth provider: %w", err)
		}
		cfg.RootCAs = roots
	}
	if c.TLSCert != "" {
		pair, err := tlsconfig.ClientCertificate(c.TLSCert, c.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("OAuth provider: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	proxy, err := proxyFor(&http.Request{URL: endpoint})
	if err != nil {
		return nil, errors.New("invalid OAuth provider proxy")
	}
	// This transport is private to one endpoint. Redirects are disabled.
	tr := &http.Transport{
		Proxy: http.ProxyURL(proxy), TLSClientConfig: cfg, ForceAttemptHTTP2: true,
		IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: providerTimeout,
	}
	if proxy != nil && proxy.Scheme == "https" {
		// net/http otherwise uses TLSClientConfig on both TLS hops.
		// The CONNECT proxy gets system trust and no client identity.
		tr.DialTLSContext = (&tls.Dialer{}).DialContext
	}
	return &http.Client{Transport: tr, Timeout: providerTimeout}, nil
}

// PrepareProvider loads startup material during -check and reload. Direct
// plugin users get the same client on first use.
func (c *clientParams) PrepareProvider() error {
	if c.tlsClient == nil {
		return nil
	}
	_, err := c.tlsClient()
	return err
}

// CloseIdleConnections only retires pools owned by this configuration.
func (c *clientParams) CloseIdleConnections() {
	if c.tlsClient != nil {
		if client, err := c.tlsClient(); err == nil {
			client.CloseIdleConnections()
		}
	}
}
