package tlsconfig

import (
	"crypto/x509"
	"encoding/pem"
	"net/http/httptest"
	"strings"
	"testing"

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
}
