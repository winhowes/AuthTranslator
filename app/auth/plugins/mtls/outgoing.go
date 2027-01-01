package mtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// outParams holds the client credentials and transport for one configuration.
type outParams struct {
	Cert      string          `json:"cert"`
	Key       string          `json:"key"`
	transport *http.Transport `json:"-"`
}

type MTLSAuthOut struct{}

func defaultLikeTransport() *http.Transport {
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		return t.Clone()
	}

	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   http.DefaultMaxIdleConnsPerHost,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func (m *MTLSAuthOut) Name() string             { return "mtls" }
func (m *MTLSAuthOut) RequiredParams() []string { return []string{"cert", "key"} }
func (m *MTLSAuthOut) OptionalParams() []string { return nil }

func (m *MTLSAuthOut) ParseParams(mp map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[outParams](mp)
	if err != nil {
		return nil, err
	}
	if p.Cert == "" || p.Key == "" {
		return nil, fmt.Errorf("missing cert or key")
	}
	certPEM, err := secrets.LoadFresh(context.Background(), p.Cert)
	if err != nil {
		return nil, fmt.Errorf("cannot load client certificate")
	}
	keyPEM, err := secrets.LoadFresh(context.Background(), p.Key)
	if err != nil {
		return nil, fmt.Errorf("cannot load client key")
	}
	tlsCert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("invalid client certificate or key")
	}
	t := defaultLikeTransport()
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{}
	} else {
		t.TLSClientConfig = t.TLSClientConfig.Clone()
	}
	t.TLSClientConfig.Certificates = []tls.Certificate{tlsCert}
	p.transport = t
	return p, nil
}

// AddAuth exposes the configured client certificate's common name to the backend
// via the "X-TLS-Client-CN" header. This allows upstream services to easily
// identify the client certificate used for the mTLS connection.
func (m *MTLSAuthOut) AddAuth(ctx context.Context, r *http.Request, p interface{}) error {
	cfg, ok := p.(*outParams)
	if !ok || cfg == nil || cfg.transport == nil || cfg.transport.TLSClientConfig == nil {
		return fmt.Errorf("invalid config")
	}
	if len(cfg.transport.TLSClientConfig.Certificates) == 0 || len(cfg.transport.TLSClientConfig.Certificates[0].Certificate) == 0 {
		return fmt.Errorf("missing cert")
	}
	pair := &cfg.transport.TLSClientConfig.Certificates[0]
	cert := pair.Leaf
	if cert == nil {
		// Older TLS settings and custom transports may omit the parsed leaf.
		var err error
		cert, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return err
		}
	}
	r.Header.Del("X-TLS-Client-CN")
	if cn := cert.Subject.CommonName; cn != "" {
		if !authplugins.ValidCallerID(cn) {
			return fmt.Errorf("invalid client certificate identity")
		}
		r.Header.Set("X-TLS-Client-CN", cn)
	}
	return nil
}

// Transport exposes the configured mTLS transport for integration usage.
func (m *MTLSAuthOut) Transport(p interface{}) *http.Transport {
	cfg, ok := p.(*outParams)
	if !ok || cfg == nil {
		return nil
	}
	return cfg.transport
}

func init() { authplugins.RegisterOutgoing(&MTLSAuthOut{}) }
