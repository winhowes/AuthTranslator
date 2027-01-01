package main

import (
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"net/http/httputil"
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
func stripConnectionHeaders(h http.Header) bool {
	connection := h.Values("Connection")
	if len(connection) == 0 {
		return true
	}
	upgrade := httpguts.HeaderValuesContainsToken(connection, "upgrade")
	for _, value := range connection {
		for name := range strings.SplitSeq(value, ",") {
			name = http.CanonicalHeaderKey(strings.TrimSpace(name))
			// Reject ambiguous routing, framing and origin metadata instead
			// of silently changing the meaning of the authenticated request.
			switch name {
			case "Upgrade":
				continue
			case "Host", "Origin", "Content-Type", "Content-Encoding", "Content-Length", "Transfer-Encoding", "Trailer", "X-At-Int", "X-At-Destination":
				return false
			}
			if strings.HasPrefix(name, "Sec-Websocket-") {
				return false
			}
			h.Del(name)
		}
	}
	if upgrade {
		h.Set("Connection", "Upgrade")
	} else {
		h.Del("Connection")
	}
	return true
}

func webSocketHandshake(r *http.Request, scheme string) (bool, int) {
	if len(r.Header.Values("Upgrade")) == 0 {
		if scheme == "ws" || scheme == "wss" {
			return false, http.StatusUpgradeRequired
		}
		if httpguts.HeaderValuesContainsToken(r.Header.Values("Connection"), "upgrade") || len(r.Header.Values("Sec-WebSocket-Key")) > 0 {
			return false, http.StatusBadRequest
		}
		return false, 0
	}
	if r.Method != http.MethodGet || r.ProtoMajor != 1 || r.ProtoMinor != 1 ||
		!httpguts.HeaderValuesContainsToken(r.Header.Values("Connection"), "upgrade") ||
		len(r.Header.Values("Upgrade")) != 1 || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		len(r.Header.Values("Sec-WebSocket-Key")) != 1 || len(r.Header.Values("Origin")) > 1 ||
		strings.Contains(r.Header.Get("Origin"), ",") ||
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
	if _, ok := offeredProtocols(r.Header); !ok {
		return false, http.StatusBadRequest
	}
	return true, 0
}

// RFC 6455 section 4.1 allows multiple header fields, with unique,
// case-sensitive HTTP tokens across the entire offer.
func offeredProtocols(h http.Header) (map[string]bool, bool) {
	values := h.Values("Sec-WebSocket-Protocol")
	if len(values) == 0 {
		return nil, true
	}
	offered := make(map[string]bool)
	for _, line := range values {
		for p := range strings.SplitSeq(line, ",") {
			p = strings.Trim(p, " \t")
			if !httpguts.ValidHeaderFieldName(p) || offered[p] {
				return nil, false
			}
			offered[p] = true
		}
	}
	return offered, true
}

// A 101 makes ReverseProxy hand off both connections. Check the opening
// response first so an unrelated upgrade cannot become an authenticated stream.
func validWebSocketResponse(resp *http.Response) bool {
	req, h := resp.Request, resp.Header
	if req.Method != http.MethodGet || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") ||
		len(req.Header.Values("Sec-WebSocket-Key")) != 1 ||
		len(h.Values("Upgrade")) != 1 || !strings.EqualFold(h.Get("Upgrade"), "websocket") ||
		!httpguts.HeaderValuesContainsToken(h.Values("Connection"), "upgrade") ||
		len(h.Values("Sec-WebSocket-Accept")) != 1 {
		return false
	}
	// RFC 6455 section 4.2.2 mandates this challenge response.
	challenge := req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	digest := sha1.Sum([]byte(challenge))
	if h.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(digest[:]) {
		return false
	}
	if selected := h.Values("Sec-WebSocket-Protocol"); len(selected) > 0 {
		offers, ok := offeredProtocols(req.Header)
		return ok && len(selected) == 1 && offers[selected[0]]
	}
	return true
}
