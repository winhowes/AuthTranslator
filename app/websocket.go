package main

import (
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// Keep the configured scheme for wildcard and upgrade checks. net/http uses
// the corresponding HTTP transport for the opening handshake.
func transportScheme(scheme string) string {
	switch scheme {
	case "ws":
		return "http"
	case "wss":
		return "https"
	default:
		return scheme
	}
}

func validDestination(u *url.URL) bool {
	scheme := transportScheme(u.Scheme)
	return (scheme == "http" || scheme == "https") && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

// An HTTP/1.1 Upgrade must never negotiate HTTP/2, including on mixed HTTPS
// integrations that also proxy gRPC. Clone once and retain TLS/mTLS settings.
func newWebSocketProxy(proxy *httputil.ReverseProxy, tr *http.Transport) *httputil.ReverseProxy {
	transport := tr.Clone()
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP1(true)
	transport.TLSNextProto = nil
	transport.ForceAttemptHTTP2 = false
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{}
	}
	transport.TLSClientConfig.NextProtos = []string{"http/1.1"}
	ws := *proxy
	ws.Transport = transport
	return &ws
}

// Remove connection-nominated fields before adding credentials. Otherwise
// ReverseProxy would strip freshly injected headers at the caller's direction.
func stripConnectionHeaders(h http.Header) {
	connection := h.Values("Connection")
	if len(connection) == 0 {
		return
	}
	upgrade := httpguts.HeaderValuesContainsToken(connection, "upgrade")
	for _, value := range connection {
		for name := range strings.SplitSeq(value, ",") {
			name = strings.TrimSpace(name)
			if !strings.EqualFold(name, "Upgrade") {
				h.Del(name)
			}
		}
	}
	if upgrade {
		h.Set("Connection", "Upgrade")
	} else {
		h.Del("Connection")
	}
}

func webSocketHandshake(r *http.Request, scheme string) (bool, int) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		if scheme == "ws" || scheme == "wss" {
			return false, http.StatusUpgradeRequired
		}
		return false, 0
	}
	if r.Method != http.MethodGet || r.ProtoMajor != 1 || r.ProtoMinor != 1 ||
		!httpguts.HeaderValuesContainsToken(r.Header.Values("Connection"), "upgrade") ||
		len(r.Header.Values("Upgrade")) != 1 || len(r.Header.Values("Sec-WebSocket-Key")) != 1 ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		return false, http.StatusBadRequest
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if len(key) != 24 {
		return false, http.StatusBadRequest
	}
	if decoded, err := base64.StdEncoding.Strict().DecodeString(key); err != nil || len(decoded) != 16 {
		return false, http.StatusBadRequest
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" || len(r.Header.Values("Sec-WebSocket-Version")) != 1 {
		return false, http.StatusUpgradeRequired
	}
	return true, 0
}
