package oauth2

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/winhowes/AuthTranslator/app/secrets"
)

func TestProviderTLSOptions(t *testing.T) {
	base := map[string]any{"token_url": "https://login.test/token", "client_id": "reader", "tls_cert": "env:CLIENT_CERT", "tls_key": "env:CLIENT_KEY"}
	plugin := OAuth2{}
	for _, invalid := range []map[string]any{
		{"tls_key": ""}, {"tls_cert": ""}, {"tls_cert": "", "tls_key": "", "client_auth": tlsClientAuth},
		{"client_id": ""}, {"client_auth": selfSignedTLSClientAuth, "client_secret": "env:SECRET"},
		{"token_url": "http://localhost/token"},
	} {
		params := maps.Clone(base)
		maps.Copy(params, invalid)
		if _, err := plugin.ParseParams(params); err == nil {
			t.Errorf("accepted invalid TLS options %v", invalid)
		}
	}
	for _, plugin := range []interface{ OptionalParams() []string }{&OAuth2{}, &Introspection{}} {
		for _, field := range []string{"tls_ca", "tls_cert", "tls_key"} {
			if !slices.Contains(plugin.OptionalParams(), field) {
				t.Errorf("missing %s", field)
			}
		}
	}
	cfg := &clientParams{}
	if err := cfg.PrepareProvider(); err != nil {
		t.Fatal(err)
	}
	cfg.CloseIdleConnections()
	endpoint, _ := url.Parse("https://identity.test")
	if _, err := cfg.newTLSClient(endpoint, func(*http.Request) (*url.URL, error) { return nil, errors.New("private") }); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatalf("unexpected proxy error: %v", err)
	}
	proxy, _ := url.Parse("https://proxy.test")
	client, err := cfg.newTLSClient(endpoint, http.ProxyURL(proxy))
	if err != nil || client.Transport.(*http.Transport).DialTLSContext == nil {
		t.Fatal("missing separate HTTPS proxy TLS setup", err)
	}
	client.CloseIdleConnections()
}

func TestBadProviderTLSDoesNotFallBack(t *testing.T) {
	t.Setenv("BAD_PEM", "private-material")
	plugin := &OAuth2{}
	for _, fields := range []map[string]any{
		{"tls_ca": "env:BAD_PEM", "client_secret": "env:CLIENT_SECRET"},
		{"tls_cert": "env:BAD_PEM", "tls_key": "env:BAD_PEM"},
	} {
		opts := maps.Clone(fields)
		opts["client_id"] = "reader"
		opts["token_url"] = "https://identity.test/"
		raw, err := plugin.ParseParams(opts)
		if err != nil {
			t.Fatal(err)
		}
		p := raw.(*oauth2Params)
		if err := p.PrepareProvider(); err == nil || strings.Contains(err.Error(), "private-material") {
			t.Fatalf("expected a safe error: %v", err)
		}
		if _, err := p.post(httptest.NewRequest("POST", "/", nil)); err == nil {
			t.Fatal("failed preparation used default trust")
		}
		p.CloseIdleConnections()
	}
}

func TestMutualTLSAtBothOAuthEndpoints(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	// Use an ephemeral loopback identity, verified here by exact leaf.
	identity := httptest.NewTLSServer(nil)
	defer identity.Close()
	key, err := x509.MarshalPKCS8PrivateKey(identity.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OAUTH_CERT", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.Certificate().Raw})))
	t.Setenv("OAUTH_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
	var grants, checks atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 1 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, identity.Certificate().Raw) {
			t.Error("wrong provider client certificate")
		}
		if r.FormValue("client_id") != "reader" || r.Header.Get("Authorization") != "" || r.PostForm.Has("client_secret") || r.PostForm.Has("client_assertion") {
			t.Error("unexpected extra client credentials")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			grants.Add(1)
			if r.FormValue("grant_type") != "client_credentials" {
				t.Error("wrong grant")
			}
			fmt.Fprint(w, `{"token_type":"Bearer","access_token":"local-access","expires_in":300}`)
		case "/check":
			checks.Add(1)
			if r.FormValue("token") != "caller" {
				t.Error("wrong token")
			}
			fmt.Fprint(w, `{"active":true,"sub":"worker"}`)
		default:
			t.Error("wrong endpoint")
		}
	}))
	s.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	s.StartTLS()
	defer s.Close()
	t.Setenv("OAUTH_CA", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})))
	settings := map[string]any{"client_id": "reader", "tls_ca": "env:OAUTH_CA", "tls_cert": "env:OAUTH_CERT", "tls_key": "env:OAUTH_KEY", "token_url": s.URL + "/token"}
	out := &OAuth2{}
	in := &Introspection{}
	for _, mode := range []string{"", tlsClientAuth, selfSignedTLSClientAuth} {
		params := maps.Clone(settings)
		params["client_auth"] = mode
		cfg, err := out.ParseParams(params)
		if err != nil {
			t.Fatal(err)
		}
		token := cfg.(*oauth2Params)
		if !slices.Equal(token.SecretRefs(), []string{"env:OAUTH_CA", "env:OAUTH_CERT", "env:OAUTH_KEY"}) {
			t.Fatal("missing provider TLS references")
		}
		if err := token.PrepareProvider(); err != nil {
			t.Fatal(err)
		}
		delete(params, "token_url")
		params["introspection_url"] = s.URL + "/check"
		raw, err := in.ParseParams(params)
		if err != nil {
			t.Fatal(err)
		}
		verify := raw.(*incomingParams)
		for range 3 {
			req := httptest.NewRequest("GET", "/", nil)
			req.Header.Set("Authorization", "Bearer caller")
			if !in.Authenticate(t.Context(), req, verify) {
				t.Fatal("introspection failed")
			}
			in.StripAuth(req, verify)
			if err := out.AddAuth(t.Context(), req, token); err != nil || req.Header.Get("Authorization") != "Bearer local-access" {
				t.Fatal("token request failed", err)
			}
		}
		a, _ := token.tlsClient()
		b, _ := verify.tlsClient()
		if a == b || a.Transport == b.Transport || a.Transport == HTTPClient.Transport {
			t.Fatal("shared TLS transport")
		}
		token.CloseIdleConnections()
		verify.CloseIdleConnections()
	}
	if grants.Load() != 3 || checks.Load() != 9 {
		t.Fatalf("grants %d, checks %d", grants.Load(), checks.Load())
	}
}
