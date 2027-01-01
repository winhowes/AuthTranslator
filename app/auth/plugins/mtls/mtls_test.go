package mtls

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMTLSAuth(t *testing.T) {
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "client"}}
	r := &http.Request{TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}
	p := MTLSAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"subjects": []string{"client"}})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.(*mtlsParams).IncomingFields().RequiresClientCertificate {
		t.Fatal("missing listener client CA requirement")
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}
	id, ok := p.Identify(r, cfg)
	if !ok || id != "client" {
		t.Fatalf("unexpected id %s", id)
	}
}

func TestMTLSAuthFail(t *testing.T) {
	r := &http.Request{}
	p := MTLSAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"subjects": []string{"client"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected failure without TLS")
	}
}

func TestMTLSAuthSubjectMismatch(t *testing.T) {
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "other"}}
	r := &http.Request{TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}
	p := MTLSAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"subjects": []string{"client"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail")
	}
}

func TestMTLSOutgoingParse(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	p := MTLSAuthOut{}
	t.Setenv("CERT", string(certPEM))
	t.Setenv("KEY", string(keyPEM))
	cfg, err := p.ParseParams(map[string]interface{}{"cert": "env:CERT", "key": "env:KEY"})
	if err != nil {
		t.Fatal(err)
	}
	params, ok := cfg.(*outParams)
	if !ok || params.Cert != "env:CERT" || params.Key != "env:KEY" {
		t.Fatalf("unexpected config %+v", cfg)
	}
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("X-TLS-Client-CN"); got != "client" {
		t.Fatalf("expected client CN header, got %s", got)
	}
}

func TestMTLSOutgoingAddAuth(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	p := MTLSAuthOut{}
	t.Setenv("CERT", string(certPEM))
	t.Setenv("KEY", string(keyPEM))
	cfg, err := p.ParseParams(map[string]interface{}{"cert": "env:CERT", "key": "env:KEY"})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("X-TLS-Client-CN"); got != "client" {
		t.Fatalf("expected client CN header, got %s", got)
	}
}

func TestMTLSOutgoingParseMissingSecrets(t *testing.T) {
	p := MTLSAuthOut{}
	if _, err := p.ParseParams(map[string]interface{}{"cert": "env:C", "key": "env:K"}); err == nil {
		t.Fatal("expected error for missing cert or key")
	}
}

func TestMTLSOutgoingTransport(t *testing.T) {
	// Generate CA, server, and client certificates.
	caKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ca"},
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)

	srvKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "srv"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(srvKey)})
	srvTLS, _ := tls.X509KeyPair(srvCertPEM, srvKeyPEM)

	cliKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "client"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	cliDER, _ := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	cliCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})
	cliKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(cliKey)})

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	hit := false
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		if r.TLS.PeerCertificates[0].Subject.CommonName != "client" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{srvTLS}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	ts.StartTLS()
	defer ts.Close()

	t.Setenv("CCERT", string(cliCertPEM))
	t.Setenv("CKEY", string(cliKeyPEM))

	p := MTLSAuthOut{}
	cfgIntf, err := p.ParseParams(map[string]interface{}{"cert": "env:CCERT", "key": "env:CKEY"})
	if err != nil {
		t.Fatal(err)
	}
	tr := p.Transport(cfgIntf)
	if tr == nil {
		t.Fatal("missing transport")
	}
	tr.TLSClientConfig.RootCAs = pool

	c := http.Client{Transport: tr}
	resp, err := c.Get(ts.URL)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp.Body.Close()
	if !hit {
		t.Fatal("server not hit")
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestMTLSOutgoingTransportUsesDefaultTimeouts(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	t.Setenv("CERT", string(certPEM))
	t.Setenv("KEY", string(keyPEM))

	p := MTLSAuthOut{}
	cfg, err := p.ParseParams(map[string]interface{}{"cert": "env:CERT", "key": "env:KEY"})
	if err != nil {
		t.Fatal(err)
	}

	tr := p.Transport(cfg)
	if tr == nil {
		t.Fatal("missing transport")
	}
	if tr.Proxy == nil {
		t.Fatal("expected proxy function from default transport")
	}
	if tr.DialContext == nil {
		t.Fatal("expected dialer from default transport")
	}
	if tr.TLSHandshakeTimeout <= 0 {
		t.Fatal("expected TLS handshake timeout from default transport")
	}
}

func TestMTLSOutgoingTransportFallsBackWhenDefaultWrapped(t *testing.T) {
	orig := http.DefaultTransport
	http.DefaultTransport = roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("unexpected call")
	})
	defer func() { http.DefaultTransport = orig }()

	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	t.Setenv("CERT", string(certPEM))
	t.Setenv("KEY", string(keyPEM))

	p := MTLSAuthOut{}
	cfg, err := p.ParseParams(map[string]interface{}{"cert": "env:CERT", "key": "env:KEY"})
	if err != nil {
		t.Fatal(err)
	}

	tr := p.Transport(cfg)
	if tr == nil {
		t.Fatal("missing transport")
	}
	if tr.Proxy == nil {
		t.Fatal("expected fallback proxy function")
	}
	if tr.DialContext == nil {
		t.Fatal("expected fallback dialer")
	}
	if tr.TLSHandshakeTimeout <= 0 {
		t.Fatal("expected fallback TLS handshake timeout")
	}
	if tr.MaxIdleConns != 100 {
		t.Fatalf("expected fallback MaxIdleConns=100, got %d", tr.MaxIdleConns)
	}
	if tr.MaxIdleConnsPerHost != http.DefaultMaxIdleConnsPerHost {
		t.Fatalf("expected fallback MaxIdleConnsPerHost=%d, got %d", http.DefaultMaxIdleConnsPerHost, tr.MaxIdleConnsPerHost)
	}
}

func TestMTLSAuthNoSubjects(t *testing.T) {
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "any"}}
	r := &http.Request{TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}
	p := MTLSAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed without subject filter")
	}
	if id, ok := p.Identify(r, cfg); !ok || id != "any" {
		t.Fatalf("unexpected identifier %q", id)
	}
}

func TestMTLSAuthMissingPeerCert(t *testing.T) {
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "foo"}}
	r := &http.Request{TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}}
	p := MTLSAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"subjects": []string{"foo"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail without peer certs")
	}
	if id, ok := p.Identify(r, cfg); ok || id != "" {
		t.Fatalf("unexpected identifier %q", id)
	}
}

func TestMTLSParseParamsErrors(t *testing.T) {
	p := MTLSAuth{}
	if _, err := p.ParseParams(map[string]interface{}{"subjects": "bad"}); err == nil {
		t.Fatal("expected type mismatch error")
	}
	if _, err := p.ParseParams(map[string]interface{}{"unknown": true}); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestMTLSOutgoingParseMissingFields(t *testing.T) {
	p := MTLSAuthOut{}
	t.Setenv("CERT", "dummy")
	if _, err := p.ParseParams(map[string]interface{}{"cert": "env:CERT"}); err == nil {
		t.Fatal("expected error for missing cert or key")
	}
}

func TestMTLSOutgoingAddAuthInvalidCfg(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	p := MTLSAuthOut{}
	if err := p.AddAuth(context.Background(), r, nil); err == nil {
		t.Fatal("expected error")
	}
	if got := r.Header.Get("X-TLS-Client-CN"); got != "" {
		t.Fatalf("expected empty header, got %s", got)
	}
	if err := p.AddAuth(context.Background(), r, &outParams{}); err == nil {
		t.Fatal("expected error")
	}
	if got := r.Header.Get("X-TLS-Client-CN"); got != "" {
		t.Fatalf("expected empty header, got %s", got)
	}
}

func TestMTLSOutgoingTransportInvalid(t *testing.T) {
	p := MTLSAuthOut{}
	if tr := p.Transport(nil); tr != nil {
		t.Fatal("expected nil transport for invalid config")
	}
}

func TestMTLSOutgoingParseInvalidPair(t *testing.T) {
	secrets.ClearCache()
	p := MTLSAuthOut{}
	t.Setenv("CERT", "invalid")
	t.Setenv("KEY", "invalid")
	if _, err := p.ParseParams(map[string]interface{}{"cert": "env:CERT", "key": "env:KEY"}); err == nil {
		t.Fatal("expected error for invalid tls pair")
	}
}

func TestMTLSOutgoingParseUnknownSecret(t *testing.T) {
	secrets.ClearCache()
	p := MTLSAuthOut{}
	if _, err := p.ParseParams(map[string]interface{}{"cert": "unknown:CERT", "key": "unknown:KEY"}); err == nil {
		t.Fatal("expected error for unknown secret source")
	}
}

func TestMTLSOutgoingAddAuthBadCert(t *testing.T) {
	cfg := &outParams{transport: &http.Transport{TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{[]byte("bad")}}}}}}
	r := &http.Request{Header: http.Header{}}
	p := MTLSAuthOut{}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
	if got := r.Header.Get("X-TLS-Client-CN"); got != "" {
		t.Fatalf("expected empty header, got %s", got)
	}
}

func TestMTLSOutgoingAddAuthNoCerts(t *testing.T) {
	cfg := &outParams{transport: &http.Transport{TLSClientConfig: &tls.Config{}}}
	r := &http.Request{Header: http.Header{}}
	p := MTLSAuthOut{}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
	if got := r.Header.Get("X-TLS-Client-CN"); got != "" {
		t.Fatalf("expected empty header, got %s", got)
	}
}

func TestMTLSIdentifyPeerOnly(t *testing.T) {
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "cn"}}
	r := &http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}}
	p := MTLSAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	id, ok := p.Identify(r, cfg)
	if ok || id != "" {
		t.Fatalf("unverified certificate produced identity %s", id)
	}
}

// failPlugin is used to simulate secret provider failures.
type failPlugin struct{}

func (failPlugin) Prefix() string { return "fail" }
func (failPlugin) Load(context.Context, string) (string, error) {
	return "", errors.New("fail")
}

func TestMTLSParamMethods(t *testing.T) {
	in := MTLSAuth{}
	out := MTLSAuthOut{}
	if rp := in.RequiredParams(); len(rp) != 0 {
		t.Fatalf("unexpected required params: %v", rp)
	}
	if op := in.OptionalParams(); len(op) != 2 || op[0] != "subjects" || op[1] != "identity" {
		t.Fatalf("unexpected optional params: %v", op)
	}
	if rp := out.RequiredParams(); len(rp) != 2 || rp[0] != "cert" || rp[1] != "key" {
		t.Fatalf("unexpected required params: %v", rp)
	}
	if op := out.OptionalParams(); op != nil {
		t.Fatalf("unexpected optional params: %v", op)
	}
}

func TestMTLSOutgoingParseSecretErrors(t *testing.T) {
	secrets.Register(failPlugin{})
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "c"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	t.Setenv("CERT", string(certPEM))
	t.Setenv("KEY", string(keyPEM))

	p := MTLSAuthOut{}
	if _, err := p.ParseParams(map[string]interface{}{"cert": "fail:c", "key": "env:KEY"}); err == nil {
		t.Fatal("expected error for failing cert secret")
	}
	if _, err := p.ParseParams(map[string]interface{}{"cert": "env:CERT", "key": "fail:k"}); err == nil {
		t.Fatal("expected error for failing key secret")
	}
}

func TestMTLSAuthenticateWrongParams(t *testing.T) {
	r := &http.Request{}
	p := MTLSAuth{}
	if p.Authenticate(context.Background(), r, struct{}{}) {
		t.Fatal("expected failure")
	}
}

func TestMTLSOutgoingParseUnknownField(t *testing.T) {
	p := MTLSAuthOut{}
	if _, err := p.ParseParams(map[string]interface{}{"cert": "env:C", "key": "env:K", "extra": true}); err == nil {
		t.Fatal("expected error")
	}
}

func TestMTLSReloadUsesFreshPair(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	setPair := func(cn string) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("ROT_CERT", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
		t.Setenv("ROT_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})))
	}
	plugin := MTLSAuthOut{}
	params := map[string]any{"cert": "env:ROT_CERT", "key": "env:ROT_KEY"}
	parse := func() *outParams {
		value, err := plugin.ParseParams(params)
		if err != nil {
			t.Fatal(err)
		}
		return value.(*outParams)
	}
	setPair("old")
	before := parse()
	for _, ref := range []string{"env:ROT_CERT", "env:ROT_KEY"} {
		if _, err := secrets.LoadSecret(t.Context(), ref); err != nil {
			t.Fatal(err)
		}
	}
	setPair("new")
	after := parse()
	t.Setenv("ROT_KEY", "invalid")
	if _, err := plugin.ParseParams(params); err == nil {
		t.Fatal("bad rotation accepted")
	}
	for cfg, want := range map[*outParams]string{before: "old", after: "new"} {
		r := &http.Request{Header: http.Header{}}
		if err := plugin.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("X-TLS-Client-CN") != want {
			t.Fatalf("wanted %q certificate after reload: %v", want, err)
		}
	}
}

func TestMTLSRequiresConsistentVerifiedIdentity(t *testing.T) {
	p := MTLSAuth{}
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "user"}}
	other := &x509.Certificate{Subject: pkix.Name{CommonName: "other"}}
	peer := []*x509.Certificate{cert}
	for _, state := range []*tls.ConnectionState{
		{PeerCertificates: peer, VerifiedChains: [][]*x509.Certificate{nil}},
		{PeerCertificates: peer, VerifiedChains: [][]*x509.Certificate{{nil}}},
		{PeerCertificates: peer, VerifiedChains: [][]*x509.Certificate{{other, cert}}},
		{PeerCertificates: []*x509.Certificate{nil}, VerifiedChains: [][]*x509.Certificate{{cert}}},
		{VerifiedChains: [][]*x509.Certificate{{cert}}},
	} {
		req := &http.Request{TLS: state}
		if id, ok := p.Identify(req, &mtlsParams{}); ok || id != "" || p.Authenticate(t.Context(), req, &mtlsParams{}) {
			t.Fatal("inconsistent certificate identity accepted")
		}
	}
	for _, invalid := range []string{"", "*", " user", "a\nb"} {
		if _, err := p.ParseParams(map[string]any{"subjects": []string{invalid}}); err == nil {
			t.Fatal("invalid subject accepted")
		}
		cert.Subject.CommonName = invalid
		req := &http.Request{TLS: &tls.ConnectionState{PeerCertificates: peer, VerifiedChains: [][]*x509.Certificate{{cert}}}}
		if p.Authenticate(t.Context(), req, &mtlsParams{}) {
			t.Fatal("invalid common name accepted")
		}
	}
}

func TestMTLSChecksCertificateExpiryOnReusedConnection(t *testing.T) {
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "client"}, NotAfter: time.Now().Add(-time.Second)}
	req := &http.Request{TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}
	if (&MTLSAuth{}).Authenticate(t.Context(), req, &mtlsParams{}) {
		t.Fatal("expired identity accepted")
	}
}

func TestMTLSVerifiedURI(t *testing.T) {
	p := MTLSAuth{}
	const id = "spiffe://example.org/workload"
	uri, _ := url.Parse(id)
	cert := &x509.Certificate{URIs: []*url.URL{uri}}
	req := &http.Request{TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}
	cfg, err := p.ParseParams(map[string]any{"subjects": []string{id}, "identity": "uri"})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := p.Identify(req, cfg); !ok || got != id {
		t.Fatal("verified URI not identified")
	}
	for _, uris := range [][]*url.URL{nil, {nil}, {uri, uri}, {{Path: "/relative"}}, {{Scheme: "https", Host: "example.org", User: url.User("name")}}} {
		cert.URIs = uris
		if p.Authenticate(t.Context(), req, cfg) {
			t.Fatal("accepted missing or ambiguous URI")
		}
	}
	if _, err := p.ParseParams(map[string]any{"identity": "unknown"}); err == nil {
		t.Fatal("unknown identity mode")
	}
}

func TestOutgoingCertificateIdentityField(t *testing.T) {
	for _, cn := range []string{"", "client", "line\nbreak"} {
		t.Run(cn, func(t *testing.T) {
			cert := tls.Certificate{Certificate: [][]byte{{1}}, Leaf: &x509.Certificate{Subject: pkix.Name{CommonName: cn}}}
			cfg := &outParams{transport: &http.Transport{TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}}
			req := httptest.NewRequest(http.MethodGet, "https://example.com", nil)
			req.Header.Set("X-TLS-Client-CN", "incoming")
			err := (&MTLSAuthOut{}).AddAuth(t.Context(), req, cfg)
			if (err != nil) != (cn == "line\nbreak") {
				t.Errorf("unexpected identity result: %v", err)
			}
			values := req.Header.Values("X-TLS-Client-CN")
			if cn == "client" {
				if len(values) != 1 || values[0] != cn {
					t.Fatalf("unexpected common name %q", values)
				}
			} else if len(values) != 0 {
				t.Fatal("forwarded an invalid or caller-supplied identity")
			}
		})
	}
}

func TestMTLSCurrentVerifiedPaths(t *testing.T) {
	p := &MTLSAuth{}
	leaf := &x509.Certificate{Raw: []byte("leaf"), Subject: pkix.Name{CommonName: "client"}}
	verified := *leaf
	now := time.Now()
	expired := &x509.Certificate{NotAfter: now.Add(-time.Minute)}
	future := &x509.Certificate{NotBefore: now.Add(time.Minute)}
	current := &x509.Certificate{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	state := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	r := &http.Request{TLS: state}
	for _, invalid := range []*x509.Certificate{nil, expired, future} {
		state.VerifiedChains = [][]*x509.Certificate{{&verified, invalid, current}, {&verified, current, invalid}}
		if got, ok := p.AuthenticateCaller(t.Context(), r, &mtlsParams{}); ok || got != "" {
			t.Fatal("accepted an incomplete or out-of-date certificate chain")
		}
		state.VerifiedChains = append(state.VerifiedChains, []*x509.Certificate{&verified, current})
		if got, ok := p.AuthenticateCaller(t.Context(), r, &mtlsParams{}); !ok || got != "client" {
			t.Fatal("failed to use alternative current path to the same peer")
		}
	}
}

func TestMTLSRejectsAmbiguousURIsWithoutSubjectList(t *testing.T) {
	p := &MTLSAuth{}
	for _, raw := range []string{"spiffe://example/ns/../other", "spiffe://example/a%2Fb", "spiffe://example:443/name", "https://example.org/id?", "https://me@example.org", "/relative"} {
		if _, err := p.ParseParams(map[string]any{"identity": "uri", "subjects": []string{raw}}); err == nil {
			t.Errorf("configured ambiguous URI %q", raw)
		}
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{URIs: []*url.URL{u}}
		r := &http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}}
		if got, ok := p.Identify(r, &mtlsParams{Identity: "uri"}); ok || got != "" {
			t.Errorf("accepted %q as identity %q", raw, got)
		}
	}
}
