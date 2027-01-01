package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/golang-jwt/jwt/v5"
	"golang.org/x/net/websocket"
)

func wsAccept(key string) string {
	h := sha1.New()
	h.Write([]byte(key))
	h.Write([]byte("258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// httptest drops a connection from its wait group at Hijack. The handler
// can still be forwarding frames or logging the final status when Close
// returns. Wait for both ends before later tests replace shared state.
func startUpgradeServer(t *testing.T, useTLS bool, handler http.Handler) *httptest.Server {
	t.Helper()
	var active sync.WaitGroup
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		active.Add(1)
		defer active.Done()
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		// After Close, every handler that can hijack has already called Add.
		srv.Close()
		active.Wait()
	})
	if useTLS {
		srv.EnableHTTP2 = true
		srv.StartTLS()
	} else {
		srv.Start()
	}
	return srv
}

func TestProxyHandlerWebSocket(t *testing.T) {
	upstream := startUpgradeServer(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			t.Errorf("expected websocket upgrade, got %q", r.Header.Get("Upgrade"))
			return
		}
		hij, ok := w.(http.Hijacker)
		if !ok {
			t.Error("hijacking not supported")
			return
		}
		conn, buf, err := hij.Hijack()
		if err != nil {
			t.Errorf("hijack failed: %v", err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if r.Header.Get("Sec-WebSocket-Extensions") != "permessage-deflate; client_max_window_bits" {
			t.Error("extension offer lost")
		}
		accept := wsAccept(r.Header.Get("Sec-WebSocket-Key"))
		fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\n")
		fmt.Fprintf(buf, "Upgrade: websocket\r\n")
		fmt.Fprintf(buf, "Connection: Upgrade, X-Hop\r\nConnection: keep-alive, x-second-hop\r\n")
		fmt.Fprintf(buf, "X-Hop: private\r\nX-Second-Hop: private\r\nKeep-Alive: timeout=7\r\n")
		fmt.Fprintf(buf, "Proxy-Authenticate: private\r\nProxy-Authorization: private\r\nProxy-Connection: close\r\n")
		fmt.Fprintf(buf, "Set-Cookie: session=example\r\nX-AT-Error-Reason: forged\r\n")
		fmt.Fprintf(buf, "Sec-WebSocket-Extensions: example; level=1\r\n")
		fmt.Fprintf(buf, "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover\r\n")
		fmt.Fprintf(buf, "Sec-WebSocket-Accept: %s\r\n\r\n", accept)
		buf.Flush()
	}))

	integ := Integration{Name: "wsint", Destination: upstream.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	proxy := startUpgradeServer(t, false, http.HandlerFunc(proxyHandler))

	conn, err := net.DialTimeout("tcp", proxy.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	fmt.Fprintf(conn, "GET / HTTP/1.1\r\n")
	fmt.Fprintf(conn, "Host: wsint\r\n")
	fmt.Fprintf(conn, "Upgrade: websocket\r\n")
	fmt.Fprintf(conn, "Connection: keep-alive, Upgrade\r\n")
	fmt.Fprintf(conn, "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")
	fmt.Fprintf(conn, "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n")
	fmt.Fprintf(conn, "Sec-WebSocket-Extensions: example\r\n")
	fmt.Fprintf(conn, "Sec-WebSocket-Version: 13\r\n\r\n")

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if values := resp.Header.Values("Sec-WebSocket-Extensions"); len(values) != 1 || values[0] != "example; level=1, permessage-deflate; server_no_context_takeover" {
		t.Errorf("expected one ordered extension selection, got %v", values)
	}
	if lines := resp.Header.Values("Connection"); len(lines) != 1 || lines[0] != "Upgrade" || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		t.Errorf("unexpected upgrade headers: %v", resp.Header)
	}
	for _, name := range []string{"X-Hop", "X-Second-Hop", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", errorReasonHeader} {
		if resp.Header.Get(name) != "" {
			t.Errorf("forwarded private response field %s", name)
		}
	}
	if resp.Header.Get("Set-Cookie") != "session=example" {
		t.Error("lost end-to-end handshake header")
	}
	if resp.Header.Get("X-AT-Upstream-Error") != "" {
		t.Fatal("successful upgrade marked as an upstream error")
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %d", resp.StatusCode)
	}
}

func TestProxyHandlerWebSocketEcho(t *testing.T) {
	message := []byte{0x81, 0x05, 'h', 'e', 'l', 'l', 'o'}
	upstream := startUpgradeServer(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			t.Errorf("expected websocket upgrade, got %q", r.Header.Get("Upgrade"))
			return
		}
		hij, ok := w.(http.Hijacker)
		if !ok {
			t.Error("hijacking not supported")
			return
		}
		conn, buf, err := hij.Hijack()
		if err != nil {
			t.Errorf("hijack failed: %v", err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		accept := wsAccept(r.Header.Get("Sec-WebSocket-Key"))
		fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\n")
		fmt.Fprintf(buf, "Upgrade: websocket\r\n")
		fmt.Fprintf(buf, "Connection: Upgrade\r\n")
		fmt.Fprintf(buf, "Sec-WebSocket-Accept: %s\r\n\r\n", accept)
		buf.Flush()

		echo := make([]byte, len(message))
		if _, err := io.ReadFull(buf, echo); err != nil {
			t.Errorf("read message: %v", err)
			return
		}
		if !bytes.Equal(echo, message) {
			t.Errorf("server received %v, want %v", echo, message)
			return
		}
		if _, err := conn.Write(echo); err != nil {
			t.Errorf("write echo: %v", err)
			return
		}
	}))

	integ := Integration{Name: "wsecho", Destination: upstream.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("add integration: %v", err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })

	proxy := startUpgradeServer(t, false, http.HandlerFunc(proxyHandler))

	conn, err := net.DialTimeout("tcp", proxy.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	fmt.Fprintf(conn, "GET / HTTP/1.1\r\n")
	fmt.Fprintf(conn, "Host: wsecho\r\n")
	fmt.Fprintf(conn, "Upgrade: websocket\r\n")
	fmt.Fprintf(conn, "Connection: keep-alive, Upgrade\r\n")
	fmt.Fprintf(conn, "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")
	fmt.Fprintf(conn, "Sec-WebSocket-Version: 13\r\n\r\n")

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.Header.Get("X-AT-Upstream-Error") != "" {
		t.Fatal("successful upgrade marked as an upstream error")
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %d", resp.StatusCode)
	}

	if _, err := conn.Write(message); err != nil {
		t.Fatalf("write message: %v", err)
	}

	reply := make([]byte, len(message))
	if _, err := io.ReadFull(br, reply); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if !bytes.Equal(reply, message) {
		t.Fatalf("expected echo %v, got %v", message, reply)
	}
}

func TestAuthenticatedWebSocket(t *testing.T) {
	t.Setenv("SOCKET_CALLER", "client")
	t.Setenv("SOCKET_SERVICE", "service")
	for _, scheme := range []string{"ws", "wss", "https"} {
		t.Run(scheme, func(t *testing.T) {
			handshake := make(chan *http.Request, 1)
			upstream := startUpgradeServer(t, scheme != "ws", websocket.Handler(func(c *websocket.Conn) {
				handshake <- c.Request()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				for range 2 {
					var data []byte
					if err := websocket.Message.Receive(c, &data); err != nil {
						t.Error(err)
						return
					}
					if err := websocket.Message.Send(c, data); err != nil {
						t.Error(err)
						return
					}
				}
			}))
			var trust string
			if scheme != "ws" {
				trust = upstreamCARef(t, upstream)
			}
			host := upstream.Listener.Addr().String()
			name := "events-" + scheme
			integ := &Integration{
				Name: name, Destination: scheme + "://" + host + "/api?region=us",
				TLSCA:        trust,
				IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{"header": "X-Client", "secrets": []string{"env:SOCKET_CALLER"}}}},
				OutgoingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{"header": "Authorization", "prefix": "Bearer ", "secrets": []string{"env:SOCKET_SERVICE"}}}},
			}
			if err := AddIntegration(integ); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { DeleteIntegration(name) })
			handshakeRule := CallRule{Path: "/events/**", Methods: map[string]RequestConstraint{
				"GET": {Protocol: "websocket", Headers: map[string][]string{"Origin": {"https://app.example"}}},
			}}
			if err := SetAllowlist(name, []CallerConfig{{Rules: []CallRule{handshakeRule}}}); err != nil {
				t.Fatal(err)
			}
			proxy := startUpgradeServer(t, false, http.HandlerFunc(proxyHandler))
			cfg, err := websocket.NewConfig("ws://"+proxy.Listener.Addr().String()+"/events/a%2Fb?room=42", "https://app.example")
			if err != nil {
				t.Fatal(err)
			}
			cfg.Protocol = []string{"chat.v1"}
			cfg.Header.Set("X-AT-Int", name)
			cfg.Header.Set("X-Client", "client")
			cfg.Header.Set("Authorization", "client-value")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := cfg.DialContext(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			select {
			case r := <-handshake:
				if r.Proto != "HTTP/1.1" || r.Host != host || r.URL.RequestURI() != "/api/events/a%2Fb?region=us&room=42" || (r.TLS != nil) != (scheme != "ws") {
					t.Fatalf("wrong upstream destination: %s %s %s TLS=%t", r.Proto, r.Host, r.URL.RequestURI(), r.TLS != nil)
				}
				if r.Header.Get("X-Client") != "" || r.Header.Get("X-AT-Int") != "" || r.Header.Get("Authorization") != "Bearer service" || r.Header.Get("Sec-WebSocket-Protocol") != "chat.v1" {
					t.Error("unexpected credential or protocol headers")
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			for _, data := range [][]byte{[]byte("hello"), bytes.Repeat([]byte{0, 1, 255}, 32768)} {
				if err := websocket.Message.Send(conn, data); err != nil {
					t.Fatal(err)
				}
				var reply []byte
				if err := websocket.Message.Receive(conn, &reply); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(reply, data) {
					t.Fatal("binary echo mismatch")
				}
			}
		})
	}
}

func TestWebSocketHandshakeGates(t *testing.T) {
	t.Setenv("WS_GATE", "key")
	integ := &Integration{Name: "ws-gate", Destination: "ws://localhost:1", IncomingAuth: []AuthPluginConfig{
		{Type: "token", Params: map[string]any{"secrets": []string{"env:WS_GATE"}, "header": "X-Client"}},
	}}
	if err := AddIntegration(integ); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(integ.Name) })
	if err := SetAllowlist(integ.Name, []CallerConfig{{Rules: []CallRule{{Path: "/events", Methods: map[string]RequestConstraint{"GET": {}}}}}}); err != nil {
		t.Fatal(err)
	}
	integ.proxy.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid handshake reached upstream")
		return nil, nil
	})
	for _, tc := range []struct {
		name   string
		edit   func(*http.Request)
		status int
	}{
		{"unauthorized", func(r *http.Request) { r.Header.Del("X-Client") }, 401},
		{"forbidden", func(r *http.Request) { r.URL.Path = "/other" }, 403},
		{"missing upgrade", func(r *http.Request) { r.Header.Del("Upgrade") }, 426},
		{"missing connection", func(r *http.Request) { r.Header.Del("Connection") }, 400},
		{"bad key", func(r *http.Request) { r.Header.Set("Sec-WebSocket-Key", "abc") }, 400},
		{"invalid base64", func(r *http.Request) { r.Header.Set("Sec-WebSocket-Key", strings.Repeat("!", 24)) }, 400},
		{"invalid extension", func(r *http.Request) { r.Header.Set("Sec-WebSocket-Extensions", "broken; x=") }, 400},
		{"bad version", func(r *http.Request) { r.Header.Set("Sec-WebSocket-Version", "12") }, 426},
		{"http2", func(r *http.Request) { r.ProtoMajor = 2 }, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://WS-gate:8080/events", nil)
			r.Header.Set("X-Client", "key")
			r.Header.Set("Connection", "keep-alive, upGRade")
			r.Header.Set("Upgrade", "WebSocket")
			r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
			r.Header.Set("Sec-WebSocket-Version", "13")
			tc.edit(r)
			w := httptest.NewRecorder()
			proxyHandler(w, r)
			if w.Code != tc.status {
				t.Fatalf("got %d want %d", w.Code, tc.status)
			}
		})
	}
}

func TestWebSocketUnavailable(t *testing.T) {
	available := webSocketAvailable
	webSocketAvailable = false
	t.Cleanup(func() { webSocketAvailable = available })
	route := &Integration{Name: "no-websockets", Destination: "http://localhost:1"}
	if err := AddIntegration(route); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(route.Name) })
	route.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Upgrade") != "" {
			t.Fatal("unsupported upgrade reached upstream")
		}
		return &http.Response{StatusCode: http.StatusNoContent, Request: r, Header: make(http.Header), Body: http.NoBody}, nil
	})
	req := openingRequest()
	req.Host = route.Name
	w := httptest.NewRecorder()
	proxyHandler(w, req)
	if w.Code != 501 || w.Header().Get(errorReasonHeader) != "websocket handshake unavailable" || w.Header().Get("Upgrade") != "" {
		t.Fatalf("unsupported handshake: %d %v", w.Code, w.Header())
	}
	response := &http.Response{ProtoMajor: 1, ProtoMinor: 1, Request: openingRequest(), Header: make(http.Header)}
	response.Header.Set("Connection", "Upgrade")
	response.Header.Set("Upgrade", "websocket")
	response.Header.Set("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
	if validWebSocketResponse(response) {
		t.Fatal("accepted a response without challenge verification")
	}
	w = httptest.NewRecorder()
	proxyHandler(w, httptest.NewRequest("GET", "http://no-websockets/", nil))
	if w.Code != 204 {
		t.Fatalf("ordinary HTTP failed: %d", w.Code)
	}
}

func TestWebSocketWildcardDestination(t *testing.T) {
	i := &Integration{Name: "wild-socket", Destination: "wss://*.example.com:8443/v1"}
	if err := prepareIntegration(i); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://wild-socket/events", nil)
	r.Header.Set("X-AT-Destination", "ws://team.example.com")
	if _, err := i.resolveRequestDestination(r); err == nil {
		t.Fatal("accepted a downgrade")
	}
	r.Header.Set("X-AT-Destination", "wss://team.example.com")
	dest, err := i.resolveRequestDestination(r)
	if err != nil {
		t.Fatal(err)
	}
	applyResolvedDestination(r, dest)
	if r.URL.String() != "https://team.example.com:8443/v1/events" {
		t.Fatal(r.URL)
	}
}

func TestWebSocketTransportWithCustomHTTP1Client(t *testing.T) {
	transport := &http.Transport{DisableKeepAlives: true, DialContext: (&net.Dialer{}).DialContext}
	proxy := newWebSocketProxy(&httputil.ReverseProxy{}, transport)
	got := proxy.Transport.(upstreamTransport).Transport
	if got == transport || !got.DisableKeepAlives || got.TLSClientConfig == nil || len(got.TLSClientConfig.NextProtos) != 1 || got.TLSClientConfig.NextProtos[0] != "http/1.1" || transport.TLSClientConfig != nil {
		t.Fatal("WebSocket TLS configuration must remain independent")
	}
}

func TestSignedWebSocketExample(t *testing.T) {
	caller, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&caller.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	keyRef := func(name, kind string, der []byte) []string {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		return []string{"file:" + path}
	}
	upstream := startUpgradeServer(t, true, websocket.Handler(func(conn *websocket.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		r := conn.Request()
		if r.Header.Get("Cookie") != "affinity=blue" {
			t.Error("wrong upstream cookies")
			return
		}
		auth := r.Header.Values("Authorization")
		if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") || r.URL.Path != "/v1/alerts" {
			t.Error("wrong upstream WebSocket request")
			return
		}
		token, err := jose.Parse(strings.TrimPrefix(auth[0], "Bearer "), func(*jose.Token) (any, error) { return pub, nil }, jose.WithValidMethods([]string{"EdDSA"}), jose.WithIssuer("events-proxy"), jose.WithAudience("events-api"), jose.WithSubject("worker"), jose.WithExpirationRequired())
		if err != nil {
			t.Error(err)
			return
		}
		claims := token.Claims.(jose.MapClaims)
		if token.Header["kid"] != "events-1" || claims["scope"] != "events.read" || claims["exp"].(float64)-claims["iat"].(float64) != 120 || claims["private"] != nil {
			t.Error("unexpected outgoing JWT claims")
			return
		}
		if err := websocket.Message.Send(conn, claims["jti"]); err != nil {
			t.Error(err)
		}
	}))
	config, err := loadConfig("../examples/signed-websocket.yaml")
	if err != nil {
		t.Fatal(err)
	}
	i := &config.Integrations[0]
	i.Destination = "wss://" + upstream.Listener.Addr().String() + "/v1"
	i.TLSCA = upstreamCARef(t, upstream)
	i.IncomingAuth[0].Params["secrets"] = keyRef("verify.pem", "PUBLIC KEY", publicDER)
	i.IncomingAuth[0].Params["websocket_cookie"] = "__Host-events"
	i.IncomingAuth[0].Params["websocket_origins"] = []string{"https://app.example"}
	i.OutgoingAuth[0].Params["secrets"] = keyRef("sign.pem", "PRIVATE KEY", privateDER)
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	proxy := startUpgradeServer(t, false, http.HandlerFunc(proxyHandler))
	cfg, err := websocket.NewConfig("ws://"+proxy.Listener.Addr().String()+"/alerts", "https://app.example")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Header.Set("X-AT-Int", i.Name)
	incoming, err := jose.NewWithClaims(jose.SigningMethodRS256, jose.MapClaims{"iss": "https://identity.example.com", "aud": "events-proxy", "exp": time.Now().Add(time.Minute).Unix(), "sub": "worker", "private": "do-not-copy"}).SignedString(caller)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Header.Set("Authorization", "Bearer "+incoming)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var last string
	for attempt := range 3 {
		cfg.Header.Set("Cookie", "affinity=blue")
		if attempt == 1 {
			cfg.Header.Del("Authorization")
			cfg.Header.Set("Cookie", "__Host-events="+incoming+"; affinity=blue")
		}
		if attempt == 2 {
			cfg.Header.Set("Authorization", "Bearer "+incoming)
			cfg.Header.Set("Cookie", "affinity=blue; __Host-events=stale")
		}
		conn, err := cfg.DialContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		var id string
		err = websocket.Message.Receive(conn, &id)
		conn.Close()
		if err != nil || id == "" || id == last {
			t.Fatal("missing or duplicate signed assertion", err)
		}
		last = id
	}
}

func openingRequest() *http.Request {
	r := httptest.NewRequest("GET", "http://socket/events", nil)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	return r
}

func TestHTTPWithUpgradeConnectionOption(t *testing.T) {
	// A gateway can always set Connection: upgrade but forward Upgrade
	// only when the client supplied it. The first case is ordinary HTTP.
	for _, tc := range []struct {
		scheme string
		key    bool
		status int
	}{
		{"https", false, 0},
		{"http", true, 400},
		{"ws", false, 426},
		{"wss", false, 426},
	} {
		r := httptest.NewRequest("GET", "/events", nil)
		r.Header.Set("Connection", "keep-alive, Upgrade, X-Private")
		r.Header.Set("X-Private", "gateway")
		if tc.key {
			r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		}
		if !stripConnectionHeaders(r.Header) || r.Header.Get("Connection") != "" || r.Header.Get("X-Private") != "" {
			t.Errorf("gateway headers survived cleanup: %v", r.Header)
		}
		if upgrade, code := webSocketHandshake(r, tc.scheme); upgrade || code != tc.status {
			t.Errorf("%s key=%t: upgrade=%t code=%d, want HTTP with status %d", tc.scheme, tc.key, upgrade, code, tc.status)
		}
	}
}

func TestUpgradeRequests(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"unrelated upgrade", func(r *http.Request) { r.Header.Set("Upgrade", "other") }},
		{"multiple upgrades", func(r *http.Request) { r.Header.Add("Upgrade", "other") }},
		{"incomplete upgrade", func(r *http.Request) { r.Header.Del("Upgrade") }},
		{"duplicate origin", func(r *http.Request) {
			r.Header.Add("Origin", "https://one.example")
			r.Header.Add("Origin", "https://two.example")
		}},
		{"merged origin", func(r *http.Request) { r.Header.Set("Origin", "https://one.example, https://two.example") }},
		{"duplicate protocol", func(r *http.Request) {
			r.Header.Add("Sec-WebSocket-Protocol", "one, two")
			r.Header.Add("Sec-WebSocket-Protocol", "one")
		}},
		{"invalid protocol", func(r *http.Request) { r.Header.Set("Sec-WebSocket-Protocol", "a b") }},
		{"empty protocol", func(r *http.Request) { r.Header.Set("Sec-WebSocket-Protocol", ",ok") }},
		{"ambiguous key", func(r *http.Request) { r.Header.Add("Sec-WebSocket-Key", "unused") }},
		{"chunked", func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := openingRequest()
			tc.change(r)
			if ok, status := webSocketHandshake(r, "https"); ok || status != 400 {
				t.Fatalf("unexpected outcome %t %d", ok, status)
			}
		})
	}
	req := openingRequest()
	req.Header.Add("Sec-WebSocket-Protocol", "app.v1, app.v2")
	req.Header.Add("Sec-WebSocket-Protocol", "APP.v1")
	req.Header.Add("Sec-WebSocket-Protocol", "text,\tchat\t")
	offers, ok := offeredProtocols(req.Header)
	if !ok || !offers["text"] || !offers["chat"] {
		t.Fatal("optional whitespace changed subprotocol names")
	}
	if ok, code := webSocketHandshake(req, "https"); !ok || code != 0 {
		t.Fatalf("valid offers rejected: %d", code)
	}
}

func TestUpgradeResponseValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(*http.Response)
		valid bool
	}{
		{"no selection", nil, true},
		{"offered protocol", func(r *http.Response) { r.Header.Set("Sec-WebSocket-Protocol", "chat.v2") }, true},
		{"no offer", func(r *http.Response) {
			r.Request.Header.Del("Sec-WebSocket-Protocol")
			r.Header.Set("Sec-WebSocket-Protocol", "chat.v1")
		}, false},
		{"different case", func(r *http.Response) { r.Header.Set("Sec-WebSocket-Protocol", "Chat.v1") }, false},
		{"multiple selections", func(r *http.Response) {
			r.Header.Add("Sec-WebSocket-Protocol", "chat.v1")
			r.Header.Add("Sec-WebSocket-Protocol", "chat.v2")
		}, false},
		{"malformed offer at handoff", func(r *http.Response) {
			r.Request.Header.Set("Sec-WebSocket-Extensions", "chat;")
			r.Header.Set("Sec-WebSocket-Extensions", "chat")
		}, false},
		{"old HTTP version", func(r *http.Response) { r.ProtoMinor = 0 }, false},
		{"nonzero length", func(r *http.Response) { r.ContentLength = 1 }, false},
		{"content length", func(r *http.Response) { r.Header.Set("Content-Length", "0") }, false},
		{"chunked", func(r *http.Response) { r.TransferEncoding = []string{"chunked"} }, false},
		{"response framing header", func(r *http.Response) { r.Header.Set("Transfer-Encoding", "chunked") }, false},
		{"missing accept", func(r *http.Response) { r.Header.Del("Sec-WebSocket-Accept") }, false},
		{"wrong accept", func(r *http.Response) { r.Header.Set("Sec-WebSocket-Accept", wsAccept("another")) }, false},
		{"two accepts", func(r *http.Response) { r.Header.Add("Sec-WebSocket-Accept", r.Header.Get("Sec-WebSocket-Accept")) }, false},
		{"unrelated upgrade", func(r *http.Response) { r.Header.Set("Upgrade", "other") }, false},
		{"missing connection", func(r *http.Response) { r.Header.Del("Connection") }, false},
		{"ordinary request", func(r *http.Response) { r.Request = httptest.NewRequest("GET", "/", nil) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 101, ProtoMajor: 1, ProtoMinor: 1, Request: openingRequest(), Header: make(http.Header)}
			resp.Request.Header.Set("Sec-WebSocket-Protocol", "chat.v1, chat.v2")
			resp.Header.Set("Connection", "keep-alive, Upgrade")
			resp.Header.Set("Upgrade", "WebSocket")
			resp.Header.Set("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
			if tc.edit != nil {
				tc.edit(resp)
			}
			if validWebSocketResponse(resp) != tc.valid {
				t.Fatal("unexpected handshake outcome")
			}
		})
	}
}

func TestInvalidUpgradeClosedBeforeHandoff(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response string
	}{
		{"wrong challenge", "Sec-WebSocket-Accept: invalid"},
		{"connection removes challenge", "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nConnection: Sec-WebSocket-Accept"},
		{"connection removes extension", "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nConnection: Sec-WebSocket-Extensions\r\nSec-WebSocket-Extensions: example"},
		{"connection removes protocol", "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nConnection: Sec-WebSocket-Protocol\r\nSec-WebSocket-Protocol: chat"},
		{"unsolicited extension", "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Extensions: permessage-deflate"},
		{"transfer encoding", "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nTransfer-Encoding: chunked"},
		{"response framing", "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nContent-Length: 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			closed := make(chan error, 1)
			srv := startUpgradeServer(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, rw, err := w.(http.Hijacker).Hijack()
				if err != nil {
					closed <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(4 * time.Second))
				fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n%s\r\n\r\n", tc.response)
				if err := rw.Flush(); err != nil {
					closed <- err
					return
				}
				_, err = rw.ReadByte()
				closed <- err
			}))
			i := &Integration{Name: "bad-handshake", Destination: srv.URL}
			if err := AddIntegration(i); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { DeleteIntegration(i.Name) })
			r := openingRequest()
			r.Header.Set("Sec-WebSocket-Extensions", "example")
			r.Header.Set("Sec-WebSocket-Protocol", "chat")
			r.Host = i.Name
			w := httptest.NewRecorder()
			proxyHandler(w, r)
			if w.Code != 502 || w.Header().Get("X-AT-Upstream-Error") != "false" || w.Header().Get("X-AT-Error-Reason") != "invalid websocket response" || w.Header().Get("Upgrade") != "" {
				t.Fatalf("unexpected error %d %v", w.Code, w.Header())
			}
			select {
			case err := <-closed:
				if err != io.EOF {
					t.Fatalf("expected upstream close: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("upstream left open")
			}
		})
	}
}

func TestWebSocketExtensions(t *testing.T) {
	const ext = "Sec-WebSocket-Extensions"
	for _, bad := range []string{
		"", "a b", "a,", "a,,b", "a;", "a;=b", "a;x=", "a;x=b=c", "a;x=y z",
		`a;x=""`, `a;x="y z"`, `a;x="y,z"`, `a;x="y;z"`, `a;x="unterminated`,
		`a;x="y\"`, `a;x="y\;z"`, `a;x="y\\z"`, `a;x="x"y"`,
	} {
		req := openingRequest()
		req.Header.Add(ext, "valid")
		req.Header.Add(ext, bad)
		if ok, status := webSocketHandshake(req, "ws"); ok || status != 400 {
			t.Errorf("invalid extension value %q accepted", bad)
		}
	}
	for _, tc := range []struct {
		name             string
		offers, selected []string
		valid            bool
	}{
		{"declined", []string{"permessage-deflate"}, nil, true},
		{"fallback", []string{"permessage-deflate; server_max_window_bits=10, permessage-deflate"}, []string{"permessage-deflate; server_no_context_takeover"}, true},
		{"split selections", []string{"one, two; flag", "three; key = \"value\""}, []string{"two", `three; k="a\b"`}, true},
		{"empty offer", nil, []string{"one"}, false},
		{"case", []string{"one"}, []string{"ONE"}, false},
		{"additional", []string{"one"}, []string{"one, two"}, false},
		{"duplicate selection", []string{"one"}, []string{"one", "one; k=v"}, false},
		{"malformed response", []string{"one"}, []string{"one; =x"}, false},
		{"empty selection", []string{"one"}, []string{""}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := openingRequest()
			req.Header.Set("Sec-WebSocket-Protocol", "chat")
			for _, line := range tc.offers {
				req.Header.Add(ext, line)
			}
			if ok, status := webSocketHandshake(req, "wss"); !ok || status != 0 {
				t.Fatalf("valid offer rejected: %d", status)
			}
			resp := &http.Response{Request: req, StatusCode: 101, ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header)}
			resp.Header.Set("Connection", "Upgrade")
			resp.Header.Set("Upgrade", "websocket")
			resp.Header.Set("Sec-WebSocket-Accept", wsAccept(req.Header.Get("Sec-WebSocket-Key")))
			resp.Header.Set("Sec-WebSocket-Protocol", "chat")
			for _, line := range tc.selected {
				resp.Header.Add(ext, line)
			}
			if validWebSocketResponse(resp) != tc.valid {
				t.Error("unexpected negotiation outcome")
			}
		})
	}
}

// Read until EOF on a real socket. A status alone doesn't show whether
// clients waiting for the server to finish the handshake can retry.
func readFailedUpgrade(t *testing.T, proxy *httptest.Server, req *http.Request) (*http.Response, string) {
	t.Helper()
	addr := proxy.Listener.Addr().String()
	d := &net.Dialer{Timeout: 5 * time.Second}
	var conn net.Conn
	var err error
	if proxy.TLS != nil {
		pool := x509.NewCertPool()
		pool.AddCert(proxy.Certificate())
		conn, err = tls.DialWithDialer(d, "tcp", addr, &tls.Config{RootCAs: pool})
	} else {
		conn, err = d.DialContext(t.Context(), "tcp", addr)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	wire, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal("waiting for EOF", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(wire)), req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || !resp.Close || len(body) == 0 || bytes.Contains(wire, []byte("Transfer-Encoding: identity")) {
		t.Fatalf("unexpected handshake status %d close %v, %v", resp.StatusCode, resp.Close, err)
	}
	if resp.StatusCode == 426 && !bytes.Contains(wire, []byte("Connection: Upgrade, close\r\n")) {
		t.Fatal("missing connection options on 426")
	}
	return resp, string(body)
}

func TestRejectedWebSocketClosesConnection(t *testing.T) {
	t.Setenv("UPGRADE_TOKEN", "key")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.Header().Set(upstreamErrorHeader, "false")
		if r.URL.Path == "/trailer" {
			w.Header().Set("Trailer", "X-Final")
			w.WriteHeader(503)
			fmt.Fprint(w, "busy")
			w.Header().Set("X-Final", "done")
			return
		}
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(503)
		fmt.Fprint(w, "busy")
	}))
	t.Cleanup(upstream.Close)
	route := &Integration{Name: "ws-retry", Destination: upstream.URL, IncomingAuth: []AuthPluginConfig{
		{Type: "token", Params: map[string]any{"secrets": []string{"env:UPGRADE_TOKEN"}}},
	}}
	if err := AddIntegration(route); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(route.Name) })
	for _, secure := range []bool{false, true} {
		proxy := startUpgradeServer(t, secure, http.HandlerFunc(proxyHandler))
		for _, tc := range []struct {
			path, version, token string
			want                 int
		}{
			{"/", "13", "wrong", 401},
			{"/", "12", "key", 426},
			{"/busy", "13", "key", 503},
			{"/trailer", "13", "key", 503},
		} {
			t.Run(fmt.Sprintf("tls=%t/status=%d%s", secure, tc.want, tc.path), func(t *testing.T) {
				req := openingRequest()
				req.Host = route.Name
				req.URL.Path = tc.path
				req.Header.Set("Authorization", "Bearer "+tc.token)
				req.Header.Set("Sec-WebSocket-Version", tc.version)
				resp, body := readFailedUpgrade(t, proxy, req)
				if resp.StatusCode != tc.want {
					t.Fatalf("got %d, want %d", resp.StatusCode, tc.want)
				}
				switch tc.want {
				case 401:
					if resp.Header.Get("WWW-Authenticate") != `Bearer realm="ws-retry"` || resp.ContentLength != -1 || len(resp.TransferEncoding) != 0 {
						t.Fatal("invalid challenge or error framing", resp.Header)
					}
				case 426:
					if resp.Header.Get("Sec-Websocket-Version") != "13" || resp.Header.Get("Upgrade") != "websocket" {
						t.Fatal("lost upgrade instructions")
					}
				case 503:
					if resp.Header.Get("Retry-After") != "30" || body != "busy" || resp.Header.Get(upstreamErrorHeader) != "true" {
						t.Fatal("lost upstream error details")
					}
					if tc.path == "/trailer" && resp.Trailer.Get("X-Final") != "done" || tc.path == "/busy" && resp.ContentLength != 4 {
						t.Fatal("lost upstream framing")
					}
				}
			})
		}

		// The same route also serves ordinary HTTP, including challenge/retry.
		client := proxy.Client()
		for i := range 2 {
			req, _ := http.NewRequestWithContext(t.Context(), "GET", proxy.URL, nil)
			req.Host = route.Name
			trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
				if i == 1 && !info.Reused {
					t.Error("HTTP challenge closed the connection")
				}
			}}
			resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != 401 || resp.Close || resp.ContentLength < 1 || resp.Header.Get("WWW-Authenticate") == "" {
				t.Fatalf("ordinary HTTP challenge changed: %d, %v", resp.StatusCode, err)
			}
		}
	}
}

func TestBrowserCookieHandshake(t *testing.T) {
	t.Setenv("WS_COOKIE_IN", "client")
	route := &Integration{Name: "events.example", Destination: "http://service.example", IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{
		"secrets": []string{"env:WS_COOKIE_IN"}, "caller_id": "user", "websocket_cookie": "sid", "websocket_origins": []string{"https://app.example"},
	}}}}
	if err := AddIntegration(route); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(route.Name) })
	var hits int
	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hits++
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "lang=en; site=blue" {
			t.Error("unexpected upstream credentials")
		}
		return &http.Response{Request: r, StatusCode: 204, Body: http.NoBody, Header: http.Header{}}, nil
	})
	route.proxy.Transport = tr
	if route.webSocketProxy != nil {
		route.webSocketProxy.Transport = tr
	}
	for _, tc := range []struct {
		name   string
		edit   func(*http.Request)
		status int
	}{
		{"cookie", func(*http.Request) {}, 204},
		{"ordinary HTTP", func(r *http.Request) {
			r.Header.Del("Upgrade")
			r.Header.Del("Connection")
			r.Header.Del("Sec-WebSocket-Key")
		}, 401},
		{"HTTP with header", func(r *http.Request) {
			r.Header = http.Header{"Authorization": {"Bearer client"}, "Cookie": {"lang=en; sid=unused; site=blue"}}
		}, 204},
		{"bad header", func(r *http.Request) { r.Header.Set("Authorization", "Bearer bad") }, 401},
		{"wrong origin", func(r *http.Request) { r.Header.Set("Origin", "https://another.example") }, 401},
		{"bad cookie", func(r *http.Request) { r.Header.Set("Cookie", "sid=wrong") }, 401},
		{"ambiguous", func(r *http.Request) { r.Header.Add("Cookie", "sid=other") }, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := openingRequest()
			r.Host = route.Name
			r.Header.Set("Cookie", "lang=en; sid=client; site=blue")
			r.Header.Set("Origin", "https://app.example")
			tc.edit(r)
			w := httptest.NewRecorder()
			proxyHandler(w, r)
			if w.Code != tc.status {
				t.Fatalf("got %d, want %d", w.Code, tc.status)
			}
		})
	}
	if hits != 2 {
		t.Fatalf("got %d requests", hits)
	}
}

func TestWebSocketCredentialAffinity(t *testing.T) {
	seen := make(chan string, 3)
	observe := func(r *http.Request) {
		if len(r.Header.Values(affinityHeader)) != 0 || r.Header.Get("X-Client") != "" {
			t.Error("upstream received caller or session data")
		}
		seen <- r.Header.Get("Authorization")
	}
	ws := websocket.Handler(func(c *websocket.Conn) {
		observe(c.Request())
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_ = websocket.Message.Send(c, "ready")
	})
	upstream := startUpgradeServer(t, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" {
			ws.ServeHTTP(w, r)
			return
		}
		observe(r)
		w.WriteHeader(204)
	}))
	i := &Integration{Name: "session-socket", Destination: upstream.URL, TLSCA: upstreamCARef(t, upstream), CredentialSelection: "sticky_header",
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{"header": "X-Client", "secrets": []string{"dangerousLiteral:caller"}}}},
		OutgoingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{"secrets": []string{"dangerousLiteral:key1", "dangerousLiteral:key2"}}}}}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	proxy := startUpgradeServer(t, false, http.HandlerFunc(proxyHandler))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", proxy.URL+"/start", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(integrationHeader, i.Name)
	req.Header.Set("X-Client", "caller")
	req.Header.Set(affinityHeader, "session-id")
	resp, err := proxy.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatal(resp.StatusCode)
	}
	first := <-seen
	if first != "Bearer key1" && first != "Bearer key2" {
		t.Fatal("unexpected HTTP credential")
	}
	for range 2 {
		cfg, err := websocket.NewConfig("ws://"+proxy.Listener.Addr().String()+"/events", "https://app.example")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Header = req.Header.Clone()
		c, err := cfg.DialContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		var msg string
		err = websocket.Message.Receive(c, &msg)
		c.Close()
		if err != nil || msg != "ready" {
			t.Fatal(msg, err)
		}
		if <-seen != first {
			t.Fatal("credential changed on WebSocket reconnect")
		}
	}
}
