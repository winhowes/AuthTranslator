package main

import (
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"net/http/httputil"
	"strings"

	"github.com/winhowes/AuthTranslator/app/internal/cryptopolicy"
	"github.com/winhowes/AuthTranslator/app/internal/tlsconfig"
	"golang.org/x/net/http/httpguts"
)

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
	ws.Transport = upstreamTransport{tlsconfig.ForOrigin(transport)}
	return &ws
}

// Identify WebSocket attempts before authentication. The full handshake
// is validated only after the route and caller have been checked.
func wantsWebSocket(r *http.Request) bool {
	return r.Method == http.MethodGet && r.ProtoMajor == 1 && r.ProtoMinor == 1 &&
		strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// A non-101 reply ends this WebSocket attempt. Some clients wait for
// EOF even after reading an HTTP error, delaying retries until timeout.
func closeFailedHandshake(h http.Header, status int) {
	if status == http.StatusUpgradeRequired && h.Get("Upgrade") != "" {
		h.Set("Connection", "Upgrade, close")
	} else {
		h.Set("Connection", "close")
	}

	// For our short, local error messages let EOF finish the body and
	// the TLS session together. net/http consumes this directive without
	// emitting it. Preserve upstream body framing and trailers.
	if h.Get(upstreamErrorHeader) == "false" {
		h.Set("Transfer-Encoding", "identity")
	}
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
			case "Host", "Origin", "Content-Type", "Content-Encoding", "Content-Length", "Transfer-Encoding", "Trailer", integrationHeader, destinationHeader:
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

// RFC 6455 requires SHA-1 for the public challenge. The runtime policy
// cannot change after startup.
var webSocketAvailable = cryptopolicy.SHA1Available()

func webSocketHandshake(r *http.Request, scheme string) (bool, int) {
	if len(r.Header.Values("Upgrade")) == 0 {
		if scheme == "ws" || scheme == "wss" {
			return false, http.StatusUpgradeRequired
		}
		if httpguts.HeaderValuesContainsToken(r.Header.Values("Connection"), "upgrade") || len(r.Header.Values("Sec-Websocket-Key")) > 0 {
			return false, http.StatusBadRequest
		}
		return false, 0
	}
	if !wantsWebSocket(r) || len(r.Header.Values("Upgrade")) != 1 ||
		!httpguts.HeaderValuesContainsToken(r.Header.Values("Connection"), "upgrade") ||
		len(r.Header.Values("Sec-Websocket-Key")) != 1 || len(r.Header.Values("Origin")) > 1 ||
		strings.Contains(r.Header.Get("Origin"), ",") ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		return false, http.StatusBadRequest
	}
	key := r.Header.Get("Sec-Websocket-Key")
	if len(key) != 24 {
		return false, http.StatusBadRequest
	}
	if decoded, err := base64.StdEncoding.Strict().DecodeString(key); err != nil || len(decoded) != 16 {
		return false, http.StatusBadRequest
	}
	if r.Header.Get("Sec-Websocket-Version") != "13" || len(r.Header.Values("Sec-Websocket-Version")) != 1 {
		return false, http.StatusUpgradeRequired
	}
	if _, ok := offeredProtocols(r.Header); !ok || !validExtensions(r.Header.Values("Sec-Websocket-Extensions"), nil) {
		return false, http.StatusBadRequest
	}
	if !webSocketAvailable {
		return false, http.StatusNotImplemented
	}
	return true, 0
}

// RFC 6455 section 4.1 allows multiple header fields, with unique,
// case-sensitive HTTP tokens across the entire offer.
func offeredProtocols(h http.Header) (map[string]bool, bool) {
	values := h.Values("Sec-Websocket-Protocol")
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

// RFC 6455 section 9.1 requires each unescaped parameter value to be
// an HTTP token, even when quoted. Delimiters cannot occur in a valid
// value, so splitting on commas and semicolons needs no quoted-string state.
func validExtensions(lines []string, accept func(string) bool) bool {
	for _, line := range lines {
		for item := range strings.SplitSeq(line, ",") {
			name, params, more := strings.Cut(item, ";")
			name = strings.Trim(name, " \t")
			if !httpguts.ValidHeaderFieldName(name) || accept != nil && !accept(name) {
				return false
			}
			for more {
				var param string
				param, params, more = strings.Cut(params, ";")
				key, value, hasValue := strings.Cut(param, "=")
				if !httpguts.ValidHeaderFieldName(strings.Trim(key, " \t")) ||
					hasValue && !validExtensionValue(strings.Trim(value, " \t")) {
					return false
				}
			}
		}
	}
	return true
}

func validExtensionValue(value string) bool {
	if len(value) < 3 || value[0] != '"' || value[len(value)-1] != '"' {
		return httpguts.ValidHeaderFieldName(value)
	}
	for value = value[1 : len(value)-1]; len(value) > 0; value = value[1:] {
		if value[0] == '\\' {
			value = value[1:]
		}
		if len(value) == 0 || !httpguts.IsTokenRune(rune(value[0])) {
			return false
		}
	}
	return true
}

// Complete the upstream handshake before preparing the client's 101. If a
// Connection option removed a negotiated setting, the peers could interpret
// the same frames differently. Fail before either connection is handed off.
func prepareWebSocketResponse(resp *http.Response) bool {
	if !validWebSocketResponse(resp) {
		return false
	}
	h := resp.Header
	protocol := h.Get("Sec-Websocket-Protocol")
	extensions := h.Values("Sec-Websocket-Extensions")
	stripResponseHopHeaders(h, h.Values("Connection"))
	if h.Get("Sec-Websocket-Accept") == "" || h.Get("Sec-Websocket-Protocol") != protocol ||
		len(h.Values("Sec-Websocket-Extensions")) != len(extensions) {
		return false
	}
	h.Set("Connection", "Upgrade")
	h.Set("Upgrade", "websocket")
	if len(extensions) > 1 {
		// RFC 6455 section 11.3.2 permits just one response field.
		h.Set("Sec-Websocket-Extensions", strings.Join(extensions, ", "))
	}
	return true
}

// A 101 makes ReverseProxy hand off both connections. Check the opening
// response first so an unrelated upgrade cannot become an authenticated stream.
func validWebSocketResponse(resp *http.Response) bool {
	req, h := resp.Request, resp.Header
	// Upgrades require HTTP/1.1. Informational responses have no HTTP
	// message body, including a 101 followed by WebSocket frames.
	if !webSocketAvailable || resp.ProtoMajor != 1 || resp.ProtoMinor != 1 || resp.ContentLength > 0 ||
		req.Method != http.MethodGet || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") ||
		len(req.Header.Values("Sec-Websocket-Key")) != 1 ||
		len(h.Values("Upgrade")) != 1 || !strings.EqualFold(h.Get("Upgrade"), "websocket") ||
		!httpguts.HeaderValuesContainsToken(h.Values("Connection"), "upgrade") ||
		len(h.Values("Content-Length")) != 0 || len(h.Values("Transfer-Encoding")) != 0 ||
		len(resp.TransferEncoding) != 0 || len(h.Values("Sec-Websocket-Accept")) != 1 {
		return false
	}
	// RFC 6455 section 4.2.2 mandates this challenge response.
	challenge := req.Header.Get("Sec-Websocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	digest := sha1.Sum([]byte(challenge))
	if h.Get("Sec-Websocket-Accept") != base64.StdEncoding.EncodeToString(digest[:]) {
		return false
	}
	if selected := h.Values("Sec-Websocket-Protocol"); len(selected) > 0 {
		offers, ok := offeredProtocols(req.Header)
		if !ok || len(selected) != 1 || !offers[selected[0]] {
			return false
		}
	}
	selected := h.Values("Sec-Websocket-Extensions")
	if len(selected) == 0 {
		return true
	}
	// Clients may offer alternatives for one extension. A server selects
	// at most one, with parameters governed by the particular extension.
	offered := make(map[string]bool)
	if !validExtensions(req.Header.Values("Sec-Websocket-Extensions"), func(name string) bool {
		offered[name] = true
		return true
	}) {
		return false
	}
	return validExtensions(selected, func(name string) bool {
		ok := offered[name]
		delete(offered, name)
		return ok
	})
}
