package plugins

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-json-experiment/json"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// k8sPlugin retrieves secrets from the Kubernetes API using the
// service account credentials available when running inside a
// cluster. The identifier has the form "<namespace>/<name>#<key>".
// The secret data is assumed to be base64 encoded as returned by the
// Kubernetes API.
type k8sPlugin struct{}

var (
	dnsName    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	secretKey  = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	httpClient = &http.Client{Timeout: 5 * time.Second}
	tokenPath  = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	caPath     = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"

	readFile   = os.ReadFile
	newRequest = http.NewRequestWithContext
)

// Reuse the pool for successive reads but reload the CA and service-account
// token on every lookup. Retire idle connections when the CA changes.
var cluster struct {
	sync.Mutex
	ca        []byte
	transport *http.Transport
}

func clusterTransport(ca []byte) (*http.Transport, error) {
	cluster.Lock()
	defer cluster.Unlock()
	if cluster.transport != nil && bytes.Equal(cluster.ca, ca) {
		return cluster.transport, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("invalid cluster CA")
	}
	if cluster.transport != nil {
		cluster.transport.CloseIdleConnections()
	}
	cluster.ca = bytes.Clone(ca)
	cluster.transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, IdleConnTimeout: 90 * time.Second}
	return cluster.transport, nil
}

func (k8sPlugin) Prefix() string { return "k8s" }

func (k8sPlugin) Load(ctx context.Context, id string) (string, error) {
	ref, key, _ := strings.Cut(id, "#")
	namespace, name, _ := strings.Cut(ref, "/")
	if !dnsName.MatchString(namespace) || strings.Contains(namespace, ".") || !dnsName.MatchString(name) || !secretKey.MatchString(key) {
		return "", fmt.Errorf("invalid k8s reference")
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || net.ParseIP(host) == nil && !dnsName.MatchString(host) {
		return "", fmt.Errorf("invalid cluster address")
	}

	token, err := readFile(tokenPath)
	if err != nil {
		return "", err
	}
	caData, err := readFile(caPath)
	if err != nil {
		return "", err
	}

	bearer := strings.TrimSpace(string(token))
	if !credentials.ValidToken(bearer) {
		return "", fmt.Errorf("invalid service account token")
	}
	apiURL := fmt.Sprintf("https://%s/api/v1/namespaces/%s/secrets/%s", net.JoinHostPort(host, port), namespace, name)
	req, err := newRequest(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", fmt.Errorf("invalid Kubernetes endpoint")
	}
	req.Header.Set("Authorization", "Bearer "+bearer)

	client := *httpClient
	if client.Transport == nil {
		client.Transport, err = clusterTransport(caData)
		if err != nil {
			return "", err
		}
	}

	// A 1 MiB Secret expands when represented as base64 in JSON.
	data, _, err := credentials.RequestLimit(&client, req, 2<<20)
	if err != nil {
		return "", err
	}
	var out struct {
		Data map[string]*string `json:"data"`
	}
	if json.Unmarshal(data, &out) != nil {
		return "", fmt.Errorf("invalid Kubernetes response")
	}
	valB64 := out.Data[key]
	if valB64 == nil {
		return "", fmt.Errorf("key not found in Kubernetes Secret")
	}
	val, err := base64.StdEncoding.DecodeString(*valB64)
	if err != nil {
		return "", fmt.Errorf("invalid Kubernetes secret data")
	}
	return string(val), nil
}

func init() { secrets.Register(k8sPlugin{}) }
