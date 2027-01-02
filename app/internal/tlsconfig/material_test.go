package tlsconfig

import (
	"crypto/x509"
	"encoding/pem"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func TestSnapshotTLSMaterial(t *testing.T) {
	s := httptest.NewTLSServer(nil)
	defer s.Close()
	cert := s.Certificate()
	key, err := x509.MarshalPKCS8PrivateKey(s.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AT_TLS_CERT", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})))
	t.Setenv("AT_TLS_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
	t.Setenv("AT_TLS_INVALID", "private-material")
	const crt, k, bad, missing = "env:AT_TLS_CERT", "env:AT_TLS_KEY", "env:AT_TLS_INVALID", "file:/nonexistent/private-material"
	roots, err := Roots(crt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
		t.Fatal(err)
	}
	pair, err := ClientCertificate(crt, k)
	if err != nil || len(pair.Certificate) != 1 {
		t.Fatal("expected matching client pair", err)
	}
	rejected := func(err error) {
		t.Helper()
		if err == nil || strings.Contains(err.Error(), "private-material") {
			t.Errorf("invalid diagnostic: %v", err)
		}
	}
	for _, ref := range []string{bad, missing} {
		_, err = Roots(ref)
		rejected(err)
	}
	for _, refs := range [][2]string{{crt, bad}, {missing, k}, {crt, missing}} {
		_, err = ClientCertificate(refs[0], refs[1])
		rejected(err)
	}
	t.Run("provider", func(t *testing.T) {
		var provider Provider
		if err := provider.ConfigureTLS("http://localhost"); err != nil || provider.TLSClient != nil || provider.TLSIdentity() != "" || provider.PrepareProvider() != nil || len(provider.SecretRefs()) != 0 {
			t.Fatal("unexpected provider settings without TLS material")
		}
		provider.CloseIdleConnections()
		for _, invalid := range []Provider{{TLSCert: crt}, {TLSKey: k}, {TLSCA: crt}} {
			if invalid.ConfigureTLS("http://localhost") == nil {
				t.Fatal("accepted partial or insecure TLS settings")
			}
		}
		for _, broken := range []Provider{{TLSCA: bad}, {TLSCert: crt, TLSKey: bad}} {
			if err := broken.ConfigureTLS(s.URL); err != nil {
				t.Fatal("read secrets while parsing", err)
			}
			rejected(broken.PrepareProvider())
			broken.CloseIdleConnections()
		}
		provider = Provider{TLSCA: crt, TLSCert: crt, TLSKey: k}
		if err := provider.ConfigureTLS(s.URL); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(provider.SecretRefs(), []string{crt, crt, k}) {
			t.Fatal("missing TLS material")
		}
		if err := provider.PrepareProvider(); err != nil {
			t.Fatal(err)
		}
		defer provider.CloseIdleConnections()
		id := provider.TLSIdentity()
		if len(id) != 32 || strings.Contains(id, "PRIVATE KEY") {
			t.Fatal("invalid TLS identity")
		}
		reloaded := func(p Provider) string {
			t.Helper()
			if err := p.ConfigureTLS(s.URL); err != nil {
				t.Fatal(err)
			}
			defer p.CloseIdleConnections()
			return p.TLSIdentity()
		}
		t.Setenv("AT_TLS_ALIAS", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})))
		if id != reloaded(Provider{TLSCA: "env:AT_TLS_ALIAS", TLSCert: crt, TLSKey: k}) ||
			id == reloaded(Provider{TLSCA: crt}) || id == reloaded(Provider{TLSCert: crt, TLSKey: k}) {
			t.Fatal("identity should reflect actual trust and client material")
		}
		t.Setenv("AT_TLS_CERT", "updated")
		if id != provider.TLSIdentity() {
			t.Fatal("identity did not follow the client snapshot")
		}
		client, err := provider.TLSClient()
		if err != nil || client.Timeout != credentials.ProviderTimeout || client.Transport == nil {
			t.Fatal("TLS client changed after preparation")
		}
		resp, err := client.Get(s.URL)
		if err != nil {
			t.Fatal("did not retain private CA", err)
		}
		resp.Body.Close()
	})
}
