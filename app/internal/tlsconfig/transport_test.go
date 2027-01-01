package tlsconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestProxySelectionPerRequest(t *testing.T) {
	var direct, proxied, selected atomic.Int32
	serve := func(hits *atomic.Int32) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(s.Close)
		return s
	}
	api, proxy := serve(&direct), serve(&proxied)
	proxyAddress, _ := url.Parse(proxy.URL)
	choose := func(r *http.Request) (*url.URL, error) {
		selected.Add(1)
		if r.URL.Path == "/direct" {
			return nil, nil
		}
		return proxyAddress, nil
	}
	var dials atomic.Int32
	tr := ForOrigin(&http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()},
		Proxy:           choose,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	})
	defer tr.CloseIdleConnections()
	fetch := func(path string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), "GET", api.URL+path, nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.Request != req || resp.StatusCode != 204 {
			t.Fatal("response did not preserve original request")
		}
	}
	for _, path := range []string{"/direct", "/proxy", "/proxy", "/direct"} {
		fetch(path)
	}
	if dials.Load() != 2 {
		t.Fatal("expected one connection to each peer", dials.Load())
	}
	if direct.Load() != 2 || proxied.Load() != 2 || selected.Load() != 4 {
		t.Fatalf("direct=%d proxied=%d selected=%d", direct.Load(), proxied.Load(), selected.Load())
	}
	tr.CloseIdleConnections()
	fetch("/proxy")
	if dials.Load() != 3 {
		t.Fatal("expected a fresh connection after close")
	}
	plain := ForOrigin(&http.Transport{Proxy: choose})
	defer plain.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(t.Context(), "GET", api.URL+"/direct", nil)
	resp, err := plain.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if direct.Load() != 3 || plain.viaHTTPS != nil {
		t.Fatal("unexpected extra pool for an ordinary transport")
	}
}

type closingBody struct {
	io.Reader
	closed bool
}

func (b *closingBody) Close() error { b.closed = true; return nil }

func TestProxyFailureClosesBody(t *testing.T) {
	expected := errors.New("proxy unavailable")
	tr := ForOrigin(&http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return nil, expected }, TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}})
	defer tr.CloseIdleConnections()
	b := &closingBody{Reader: strings.NewReader("post")}
	r, _ := http.NewRequestWithContext(t.Context(), "POST", "https://api.example", b)
	if _, err := tr.RoundTrip(r); err != expected || !b.closed {
		t.Fatalf("body closed=%v err=%v", b.closed, err)
	}
}

func TestProxyTLSErrors(t *testing.T) {
	tr := &http.Transport{TLSHandshakeTimeout: time.Second}
	if _, err := dialProxyTLS(tr, nil)(t.Context(), "tcp", "invalid"); err == nil {
		t.Fatal("accepted invalid address")
	}
	var calls atomic.Int32
	tr.DialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			return nil, io.ErrUnexpectedEOF
		}
		left, right := net.Pipe()
		right.Close()
		return left, nil
	}
	dial := dialProxyTLS(tr, nil)
	if _, err := dial(t.Context(), "tcp", "proxy.test:443"); err != io.ErrUnexpectedEOF {
		t.Fatal("lost dial failure", err)
	}
	if _, err := dial(t.Context(), "tcp", "proxy.test:443"); err == nil {
		t.Fatal("expected handshake failure")
	}
}

func TestProxyHandshakeTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		tr := &http.Transport{
			TLSHandshakeTimeout: 2 * time.Second,
			DialContext:         func(context.Context, string, string) (net.Conn, error) { return client, nil },
		}
		start := time.Now()
		_, err := dialProxyTLS(tr, nil)(t.Context(), "tcp", "proxy.test:443")
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != tr.TLSHandshakeTimeout {
			t.Fatalf("timeout: %v after %v", err, time.Since(start))
		}
		if _, err := server.Read(make([]byte, 1)); err != io.EOF {
			t.Fatal("connection not closed", err)
		}
	})
}

func TestHTTPSProxyIdentity(t *testing.T) {
	var connections atomic.Int32
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connections.Add(1)
		if r.Method != "CONNECT" || r.Host != "private.test:443" || len(r.TLS.PeerCertificates) != 0 {
			t.Error("unexpected upstream client identity or target at proxy")
		}
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	proxy.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	proxy.StartTLS()
	defer proxy.Close()
	pool := x509.NewCertPool()
	pool.AddCert(proxy.Certificate())
	addr, _ := url.Parse(proxy.URL)
	var offered atomic.Bool
	// Trust the test proxy separately. The API's empty trust pool
	// would reject the proxy and its client identity must stay private.
	tr := newOriginTransport(&http.Transport{
		Proxy: http.ProxyURL(addr),
		TLSClientConfig: &tls.Config{
			RootCAs: x509.NewCertPool(),
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				offered.Store(true)
				return &proxy.TLS.Certificates[0], nil
			},
		},
	}, pool)
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "https://private.test/resource", nil)
	if _, err := tr.RoundTrip(req); err == nil || connections.Load() != 1 || offered.Load() {
		t.Fatalf("CONNECT count %d offered cert %v, %v", connections.Load(), offered.Load(), err)
	}
}

// Exercise both TLS handshakes. HTTP/2 belongs inside the CONNECT tunnel.
func TestHTTPSProxyHTTP2(t *testing.T) {
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || len(r.TLS.PeerCertificates) == 0 {
			t.Error("lost HTTP/2 or client certificate at API")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	api.EnableHTTP2 = true
	api.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	api.StartTLS()
	defer api.Close()

	var tunnels atomic.Int32
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != api.Listener.Addr().String() || len(r.TLS.PeerCertificates) != 0 {
			t.Error("unexpected CONNECT request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		upstream, err := net.DialTimeout("tcp", api.Listener.Addr().String(), 3*time.Second)
		if err != nil {
			t.Error(err)
			return
		}
		defer upstream.Close()
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		tunnels.Add(1)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		go func() {
			_, _ = io.Copy(upstream, rw)
			upstream.Close()
		}()
		_, _ = io.Copy(conn, upstream)
	}))
	proxy.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	proxy.StartTLS()
	defer proxy.Close()

	addr, _ := url.Parse(proxy.URL)
	tr := api.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(addr)
	tr.TLSClientConfig.Certificates = api.TLS.Certificates
	roots := x509.NewCertPool()
	roots.AddCert(proxy.Certificate())
	client := &http.Client{Transport: newOriginTransport(tr, roots), Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	for _, want := range []int32{1, 1, 2} {
		if want == 2 {
			client.CloseIdleConnections()
		}
		req, _ := http.NewRequestWithContext(t.Context(), "GET", api.URL, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 204 || tunnels.Load() != want {
			t.Fatalf("status %d, tunnels %d want %d", resp.StatusCode, tunnels.Load(), want)
		}
	}
}
