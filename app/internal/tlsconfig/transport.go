package tlsconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
)

// OriginTransport keeps an API's roots and client certificate on the
// destination side of CONNECT. By default net/http uses TLSClientConfig for
// both the HTTPS proxy and the origin, which can disclose a client identity
// or make the proxy unreachable with a private API CA.
type OriginTransport struct {
	*http.Transport
	selectProxy func(*http.Request) (*url.URL, error)
	viaHTTPS    *http.Transport
}

// ForOrigin takes ownership of a transport before its first use.
func ForOrigin(tr *http.Transport) *OriginTransport {
	return newOriginTransport(tr, nil)
}

func newOriginTransport(tr *http.Transport, proxyRoots *x509.CertPool) *OriginTransport {
	t := &OriginTransport{Transport: tr}
	cfg := tr.TLSClientConfig
	if tr.Proxy == nil || cfg == nil || cfg.RootCAs == nil && len(cfg.Certificates) == 0 && cfg.GetClientCertificate == nil {
		return t
	}

	// A wildcard destination may resolve differently for NO_PROXY on
	// each request. Resolve once, before choosing the connection pool.
	t.selectProxy = tr.Proxy
	tr.Proxy = selectedProxy
	t.viaHTTPS = tr.Clone()
	// DialTLSContext handles the first TLS hop only. net/http performs
	// the origin handshake after CONNECT using the original TLS config.
	t.viaHTTPS.DialTLSContext = dialProxyTLS(tr, proxyRoots)
	return t
}

// Preserve the configured TCP dialer and TLS handshake timeout, without
// reusing the origin's roots, server name, client key or session cache.
func dialProxyTLS(tr *http.Transport, roots *x509.CertPool) func(context.Context, string, string) (net.Conn, error) {
	dial := tr.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if tr.TLSHandshakeTimeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, tr.TLSHandshakeTimeout)
			defer cancel()
		}
		proxy := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: roots})
		if err := proxy.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		return proxy, nil
	}
}

type proxyKey struct{}

func selectedProxy(r *http.Request) (*url.URL, error) {
	addr, _ := r.Context().Value(proxyKey{}).(*url.URL)
	return addr, nil
}

func (t *OriginTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.selectProxy == nil {
		return t.Transport.RoundTrip(r)
	}
	addr, err := t.selectProxy(r)
	if err != nil {
		if r.Body != nil {
			r.Body.Close()
		}
		return nil, err
	}
	if addr == nil {
		return t.Transport.RoundTrip(r)
	}
	tr := t.Transport
	if addr.Scheme == "https" {
		tr = t.viaHTTPS
	}
	req := r.WithContext(context.WithValue(r.Context(), proxyKey{}, addr))
	resp, err := tr.RoundTrip(req)
	if resp != nil {
		resp.Request = r
	}
	return resp, err
}

func (t *OriginTransport) CloseIdleConnections() {
	t.Transport.CloseIdleConnections()
	if t.viaHTTPS != nil {
		t.viaHTTPS.CloseIdleConnections()
	}
}
