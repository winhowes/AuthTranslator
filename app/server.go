package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/winhowes/AuthTranslator/app/metrics"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// healthzHandler reports server readiness.
func healthzHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Last-Reload", metrics.LastReloadTime.Value())
	w.WriteHeader(http.StatusOK)
}

// metricsHandler exposes Prometheus metrics with optional basic auth.
func metricsHandler(w http.ResponseWriter, r *http.Request) {
	metrics.Handler(w, r, *metricsUser, *metricsPass)
}

type server interface {
	ListenAndServe() error
	ListenAndServeTLS(certFile, keyFile string) error
}

type shutdowner interface {
	Shutdown(context.Context) error
}

type closer interface {
	Close() error
}

// Load the key pair once. Both listeners use this same set of trust roots.
func listenerTLS(cert, key, ca string) (*tls.Config, error) {
	if cert == "" && key == "" && ca == "" {
		return nil, nil
	}
	if cert == "" || key == "" {
		return nil, errors.New("both -tls-cert and -tls-key must be provided to enable TLS")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, fmt.Errorf("load server TLS key pair: %w", err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}}
	if ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("load client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("no certificates in client CA bundle")
		}
		// Integrations can share a listener. The mtls plugin requires a
		// verified certificate on protected routes, including upgrades.
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return cfg, nil
}

func serve(s server, withTLS bool) error {
	if withTLS {
		return s.ListenAndServeTLS("", "")
	}
	return s.ListenAndServe()
}

func shutdownHTTPServer(ctx context.Context, srv shutdowner) {
	if err := srv.Shutdown(ctx); err != nil {
		logger.Error("server shutdown", "error", err)
	}
}

func closeHTTP3Server(s closer) {
	if err := s.Close(); err != nil {
		logger.Error("http3 shutdown", "error", err)
	}
}

// Both transports serve only this application's routes. Package-level
// registrations on http.DefaultServeMux must have no effect on the listener.
func serveRequest(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path != "/_at_internal" && !strings.HasPrefix(path, "/_at_internal/") {
		proxyHandler(w, r)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	var handler http.HandlerFunc
	switch {
	case path == "/_at_internal/healthz":
		handler = healthzHandler
	case path == "/_at_internal/metrics" && *enableMetrics:
		handler = metricsHandler
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	handler(w, r)
}

func metricsPassword(user, password, ref string) (string, error) {
	hasPassword := password != "" || ref != ""
	if (user != "") != hasPassword || (password != "" && ref != "") || strings.ContainsRune(user, ':') {
		return "", errors.New("use -metrics-user without a colon and exactly one of -metrics-pass or -metrics-pass-ref")
	}
	if ref == "" {
		return password, nil
	}
	value, err := secrets.LoadFresh(context.Background(), ref)
	if err != nil || value == "" {
		return "", errors.New("cannot load metrics password")
	}
	return value, nil
}

func newHTTPServer(addr string) *http.Server {
	header, idle := *readHeaderTimeout, *idleTimeout
	if *readTimeout > 0 {
		header = min(header, *readTimeout)
		idle = min(idle, *readTimeout)
	}
	return &http.Server{
		Handler:           http.HandlerFunc(serveRequest),
		ReadHeaderTimeout: header, IdleTimeout: idle,
		Addr:         addr,
		ReadTimeout:  *readTimeout,
		WriteTimeout: *writeTimeout,
	}
}
