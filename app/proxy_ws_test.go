package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func wsAccept(key string) string {
	h := sha1.New()
	h.Write([]byte(key))
	h.Write([]byte("258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func TestProxyHandlerWebSocket(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			t.Fatalf("expected websocket upgrade, got %q", r.Header.Get("Upgrade"))
		}
		hij, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("hijacking not supported")
		}
		conn, buf, err := hij.Hijack()
		if err != nil {
			t.Fatalf("hijack failed: %v", err)
		}
		defer conn.Close()
		accept := wsAccept(r.Header.Get("Sec-WebSocket-Key"))
		fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\n")
		fmt.Fprintf(buf, "Upgrade: websocket\r\n")
		fmt.Fprintf(buf, "Connection: Upgrade\r\n")
		fmt.Fprintf(buf, "Sec-WebSocket-Accept: %s\r\n\r\n", accept)
		buf.Flush()
	}))
	defer upstream.Close()

	integ := Integration{Name: "wsint", Destination: upstream.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("add integration: %v", err)
	}
	t.Cleanup(func() { integ.inLimiter.Stop(); integ.outLimiter.Stop() })

	proxy := httptest.NewServer(http.HandlerFunc(proxyHandler))
	defer proxy.Close()

	conn, err := net.Dial("tcp", proxy.Listener.Addr().String())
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
}

func TestProxyHandlerWebSocketEcho(t *testing.T) {
	message := []byte{0x81, 0x05, 'h', 'e', 'l', 'l', 'o'}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			t.Fatalf("expected websocket upgrade, got %q", r.Header.Get("Upgrade"))
		}
		hij, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("hijacking not supported")
		}
		conn, buf, err := hij.Hijack()
		if err != nil {
			t.Fatalf("hijack failed: %v", err)
		}
		defer conn.Close()
		accept := wsAccept(r.Header.Get("Sec-WebSocket-Key"))
		fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\n")
		fmt.Fprintf(buf, "Upgrade: websocket\r\n")
		fmt.Fprintf(buf, "Connection: Upgrade\r\n")
		fmt.Fprintf(buf, "Sec-WebSocket-Accept: %s\r\n\r\n", accept)
		buf.Flush()

		echo := make([]byte, len(message))
		if _, err := io.ReadFull(conn, echo); err != nil {
			t.Fatalf("read message: %v", err)
		}
		if !bytes.Equal(echo, message) {
			t.Fatalf("server received %v, want %v", echo, message)
		}
		if _, err := conn.Write(echo); err != nil {
			t.Fatalf("write echo: %v", err)
		}
	}))
	defer upstream.Close()

	integ := Integration{Name: "wsecho", Destination: upstream.URL, InRateLimit: 1, OutRateLimit: 1}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("add integration: %v", err)
	}
	t.Cleanup(func() { integ.inLimiter.Stop(); integ.outLimiter.Stop() })

	proxy := httptest.NewServer(http.HandlerFunc(proxyHandler))
	defer proxy.Close()

	conn, err := net.Dial("tcp", proxy.Listener.Addr().String())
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
			upstream := httptest.NewUnstartedServer(websocket.Handler(func(c *websocket.Conn) {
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
			if scheme == "ws" {
				upstream.Start()
			} else {
				upstream.EnableHTTP2 = true
				upstream.StartTLS()
			}
			defer upstream.Close()
			host := upstream.Listener.Addr().String()
			name := "events-" + scheme
			integ := &Integration{
				Name: name, Destination: scheme + "://" + host + "/api?region=us",
				TLSInsecureSkipVerify: true,
				IncomingAuth:          []AuthPluginConfig{{Type: "token", Params: map[string]any{"header": "X-Client", "secrets": []string{"env:SOCKET_CALLER"}}}},
				OutgoingAuth:          []AuthPluginConfig{{Type: "token", Params: map[string]any{"header": "Authorization", "prefix": "Bearer ", "secrets": []string{"env:SOCKET_SERVICE"}}}},
			}
			if err := AddIntegration(integ); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { DeleteIntegration(name) })
			if err := SetAllowlist(name, []CallerConfig{{Rules: []CallRule{{Path: "/events/**", Methods: map[string]RequestConstraint{"GET": {Headers: map[string][]string{"Origin": {"https://app.example"}}}}}}}}); err != nil {
				t.Fatal(err)
			}
			proxy := httptest.NewServer(http.HandlerFunc(proxyHandler))
			defer proxy.Close()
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
	got := proxy.Transport.(*http.Transport)
	if got == transport || !got.DisableKeepAlives || got.TLSClientConfig == nil || len(got.TLSClientConfig.NextProtos) != 1 || got.TLSClientConfig.NextProtos[0] != "http/1.1" || transport.TLSClientConfig != nil {
		t.Fatal("WebSocket TLS configuration must remain independent")
	}
}
