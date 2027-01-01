package plugins

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

type rewriteTransport struct {
	rt     http.RoundTripper
	scheme string
	host   string
}

func (t *rewriteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r.URL.Scheme = t.scheme
	r.URL.Host = t.host
	return t.rt.RoundTrip(r)
}

func setTestClient(ts *httptest.Server) func() {
	oldClient := httpClient
	u, _ := url.Parse(ts.URL)
	httpClient = &http.Client{Transport: &rewriteTransport{rt: ts.Client().Transport, scheme: u.Scheme, host: u.Host}}
	return func() { httpClient = oldClient }
}

func writeFiles(t *testing.T, token, ca string) func() {
	t.Helper()
	oldTok := tokenPath
	oldCA := caPath
	tokFile := t.TempDir() + "/token"
	caFile := t.TempDir() + "/ca.crt"
	if err := os.WriteFile(tokFile, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caFile, []byte(ca), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenPath = tokFile
	caPath = caFile
	return func() {
		tokenPath = oldTok
		caPath = oldCA
	}
}

func TestK8sLoad(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("missing auth header")
		}
		if r.URL.Path != "/api/v1/namespaces/ns/secrets/sec" {
			t.Errorf("bad path: %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"data":{"foo":"YmFy","FOO":"Zm9v","empty":""},"Data":{"foo":"Zm9v"}}`)
	}))
	defer ts.Close()
	restoreClient := setTestClient(ts)
	defer restoreClient()
	restoreFiles := writeFiles(t, "tok", "")
	defer restoreFiles()
	t.Setenv("KUBERNETES_SERVICE_HOST", "k8s")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	p := k8sPlugin{}
	got, err := p.Load(context.Background(), "ns/sec#foo")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "bar" {
		t.Fatalf("expected bar, got %s", got)
	}
	if got, err := p.Load(t.Context(), "ns/sec#empty"); err != nil || got != "" {
		t.Fatalf("expected explicit empty value, got %q, %v", got, err)
	}
}

func TestK8sLoadMissingKey(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"foo":"YmFy","null":null}}`)
	}))
	defer ts.Close()
	restoreClient := setTestClient(ts)
	defer restoreClient()
	restoreFiles := writeFiles(t, "tok", "")
	defer restoreFiles()
	t.Setenv("KUBERNETES_SERVICE_HOST", "k8s")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	p := k8sPlugin{}
	for _, key := range []string{"missing", "null"} {
		if _, err := p.Load(t.Context(), "ns/sec#"+key); err == nil {
			t.Errorf("accepted %s value", key)
		}
	}
}

func TestK8sLoadBadID(t *testing.T) {
	p := k8sPlugin{}
	if _, err := p.Load(context.Background(), "badid"); err == nil {
		t.Fatal("expected error")
	}
}

func TestK8sRequestError(t *testing.T) {
	oldReq := newRequest
	newRequest = func(context.Context, string, string, io.Reader) (*http.Request, error) {
		return nil, fmt.Errorf("req")
	}
	defer func() { newRequest = oldReq }()
	restoreFiles := writeFiles(t, "tok", "")
	defer restoreFiles()
	t.Setenv("KUBERNETES_SERVICE_HOST", "k8s")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	p := k8sPlugin{}
	if _, err := p.Load(context.Background(), "ns/sec#foo"); err == nil {
		t.Fatal("expected error")
	}
}

func TestK8sNotInCluster(t *testing.T) {
	restoreFiles := writeFiles(t, "tok", "")
	defer restoreFiles()
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")

	p := k8sPlugin{}
	if _, err := p.Load(context.Background(), "ns/sec#foo"); err == nil {
		t.Fatal("expected error")
	}
}

func TestK8sTokenReadError(t *testing.T) {
	restoreFiles := writeFiles(t, "tok", "")
	defer restoreFiles()
	os.Remove(tokenPath)
	t.Setenv("KUBERNETES_SERVICE_HOST", "k8s")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	p := k8sPlugin{}
	if _, err := p.Load(context.Background(), "ns/sec#foo"); err == nil {
		t.Fatal("expected error")
	}
}

func TestK8sCAReadError(t *testing.T) {
	restoreFiles := writeFiles(t, "tok", "ca")
	defer restoreFiles()
	os.Remove(caPath)
	t.Setenv("KUBERNETES_SERVICE_HOST", "k8s")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	p := k8sPlugin{}
	if _, err := p.Load(context.Background(), "ns/sec#foo"); err == nil {
		t.Fatal("expected error")
	}
}

func TestK8sStatusError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("fail"))
	}))
	defer ts.Close()
	restoreClient := setTestClient(ts)
	defer restoreClient()
	restoreFiles := writeFiles(t, "tok", "")
	defer restoreFiles()
	t.Setenv("KUBERNETES_SERVICE_HOST", "k8s")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	p := k8sPlugin{}
	if _, err := p.Load(context.Background(), "ns/sec#foo"); err == nil {
		t.Fatal("expected error")
	}
}

func TestK8sInvalidJSON(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("{bad"))
	}))
	defer ts.Close()
	restoreClient := setTestClient(ts)
	defer restoreClient()
	restoreFiles := writeFiles(t, "tok", "")
	defer restoreFiles()
	t.Setenv("KUBERNETES_SERVICE_HOST", "k8s")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	p := k8sPlugin{}
	if _, err := p.Load(context.Background(), "ns/sec#foo"); err == nil {
		t.Fatal("expected error")
	}
}

func TestK8sBadBase64(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]map[string]string{"data": {"foo": "%%%"}})
	}))
	defer ts.Close()
	restoreClient := setTestClient(ts)
	defer restoreClient()
	restoreFiles := writeFiles(t, "tok", "")
	defer restoreFiles()
	t.Setenv("KUBERNETES_SERVICE_HOST", "k8s")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	p := k8sPlugin{}
	if _, err := p.Load(context.Background(), "ns/sec#foo"); err == nil {
		t.Fatal("expected error")
	}
}

// TestK8sLoadBadIDMissingKey exercises the invalid id path when the identifier
// contains a separator but one of the components is empty.
func TestK8sLoadBadIDMissingKey(t *testing.T) {
	p := k8sPlugin{}
	if _, err := p.Load(context.Background(), "ns/sec#"); err == nil {
		t.Fatal("expected error")
	}
}

type errorTransport struct{}

func (errorTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("doerr")
}

// TestK8sDoError ensures that errors returned from the HTTP client are
// propagated.
func TestK8sDoError(t *testing.T) {
	restoreFiles := writeFiles(t, "tok", "")
	defer restoreFiles()
	t.Setenv("KUBERNETES_SERVICE_HOST", "k8s")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	oldClient := httpClient
	httpClient = &http.Client{Transport: errorTransport{}}
	defer func() { httpClient = oldClient }()

	p := k8sPlugin{}
	if _, err := p.Load(context.Background(), "ns/sec#foo"); err == nil {
		t.Fatal("expected error")
	}
}

func TestClusterTransportAndRotation(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Bearer first"
		if calls.Add(1) > 1 {
			want = "Bearer second"
		}
		if r.Header.Get("Authorization") != want {
			t.Error("did not reread the service account token")
		}
		fmt.Fprint(w, `{"data":{"foo":"YmFy"}}`)
	}))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	restore := writeFiles(t, "first\n", string(ca))
	defer restore()
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT", port)
	p := k8sPlugin{}
	load := func() {
		t.Helper()
		if result, err := p.Load(t.Context(), "ns/sec#foo"); err != nil || result != "bar" {
			t.Fatalf("got %q %v", result, err)
		}
	}
	load()
	first := cluster.transport
	if err := os.WriteFile(tokenPath, []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	load()
	if first != cluster.transport {
		t.Fatal("discarded a reusable transport")
	}
	if err := os.WriteFile(caPath, append(ca, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	load()
	if first == cluster.transport {
		t.Fatal("did not replace transport for updated CA")
	}
	if err := os.WriteFile(caPath, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Load(t.Context(), "ns/sec#foo"); err == nil {
		t.Fatal("used stale CA")
	}
	if err := os.WriteFile(tokenPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Load(t.Context(), "ns/sec#foo"); err == nil || !strings.Contains(err.Error(), "service account") {
		t.Fatal("accepted an empty token")
	}
}

func TestClusterReferenceValidation(t *testing.T) {
	for _, id := range []string{"a/../private#key", "ns/secret/other#key", "ns/secret?private#key", "ns/secret#invalid/private"} {
		if _, err := (k8sPlugin{}).Load(t.Context(), id); err == nil || !strings.Contains(err.Error(), "reference") || strings.Contains(err.Error(), "private") {
			t.Fatalf("expected a generic reference error, got %v", err)
		}
	}
}
