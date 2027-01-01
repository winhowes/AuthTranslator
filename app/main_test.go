package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/websocket"
)

func TestAddrFlagDefault(t *testing.T) {
	if *addr != ":8080" {
		t.Fatalf("expected default :8080, got %s", *addr)
	}
}

func TestAddrFlagSet(t *testing.T) {
	old := *addr
	t.Cleanup(func() { flag.Set("addr", old) })

	if err := flag.Set("addr", "127.0.0.1:9000"); err != nil {
		t.Fatal(err)
	}
	if *addr != "127.0.0.1:9000" {
		t.Fatalf("expected addr 127.0.0.1:9000, got %s", *addr)
	}
}

func TestConfigFlagDefault(t *testing.T) {
	if *configFile != "config.yaml" {
		t.Fatalf("expected default config.yaml, got %s", *configFile)
	}
}

func TestConfigFlagSet(t *testing.T) {
	old := *configFile
	t.Cleanup(func() { flag.Set("config", old) })

	if err := flag.Set("config", "custom.yaml"); err != nil {
		t.Fatal(err)
	}
	if *configFile != "custom.yaml" {
		t.Fatalf("expected config custom.yaml, got %s", *configFile)
	}
}

func TestHTTP3FlagDefault(t *testing.T) {
	if *enableHTTP3 {
		t.Fatalf("expected default false, got %v", *enableHTTP3)
	}
}

func TestHTTP3FlagSet(t *testing.T) {
	old := *enableHTTP3
	t.Cleanup(func() { flag.Set("enable-http3", strconv.FormatBool(old)) })
	if err := flag.Set("enable-http3", "true"); err != nil {
		t.Fatal(err)
	}
	if !*enableHTTP3 {
		t.Fatal("expected enable-http3 true")
	}
}

func TestReadTimeoutFlagDefault(t *testing.T) {
	if *readTimeout != 0 {
		t.Fatalf("expected default 0, got %v", *readTimeout)
	}
}

func TestReadTimeoutFlagSet(t *testing.T) {
	old := *readTimeout
	t.Cleanup(func() { flag.Set("read-timeout", old.String()) })
	if err := flag.Set("read-timeout", "5s"); err != nil {
		t.Fatal(err)
	}
	if *readTimeout != 5*time.Second {
		t.Fatalf("expected 5s, got %v", *readTimeout)
	}
}

func TestWriteTimeoutFlagDefault(t *testing.T) {
	if *writeTimeout != 0 {
		t.Fatalf("expected default 0, got %v", *writeTimeout)
	}
}

func TestWriteTimeoutFlagSet(t *testing.T) {
	old := *writeTimeout
	t.Cleanup(func() { flag.Set("write-timeout", old.String()) })
	if err := flag.Set("write-timeout", "6s"); err != nil {
		t.Fatal(err)
	}
	if *writeTimeout != 6*time.Second {
		t.Fatalf("expected 6s, got %v", *writeTimeout)
	}
}

func TestRemoteFetchTimeoutFlagDefault(t *testing.T) {
	if *remoteFetchTimeout != 10*time.Second {
		t.Fatalf("expected default 10s, got %v", *remoteFetchTimeout)
	}
	if httpClient.Timeout != 10*time.Second {
		t.Fatalf("expected default client timeout 10s, got %v", httpClient.Timeout)
	}
}

func TestRemoteFetchTimeoutFlagSet(t *testing.T) {
	oldFlag := *remoteFetchTimeout
	oldTimeout := httpClient.Timeout
	t.Cleanup(func() {
		*remoteFetchTimeout = oldFlag
		httpClient.Timeout = oldTimeout
		if err := flag.Set("remote-fetch-timeout", oldFlag.String()); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})

	if err := flag.Set("remote-fetch-timeout", "42s"); err != nil {
		t.Fatal(err)
	}

	applyRemoteFetchTimeout()

	if *remoteFetchTimeout != 42*time.Second {
		t.Fatalf("expected 42s flag value, got %v", *remoteFetchTimeout)
	}

	if httpClient.Timeout != 42*time.Second {
		t.Fatalf("expected client timeout 42s, got %v", httpClient.Timeout)
	}
}

type stubServer struct{ tls bool }

func (s *stubServer) ListenAndServe() error                    { return nil }
func (s *stubServer) ListenAndServeTLS(cert, key string) error { s.tls = true; return nil }

type plainServer struct{ tls, plain bool }

func (s *plainServer) ListenAndServe() error                    { s.plain = true; return nil }
func (s *plainServer) ListenAndServeTLS(cert, key string) error { s.tls = true; return nil }

func TestServeUsesTLS(t *testing.T) {
	srv := &stubServer{}
	if err := serve(srv, true); err != nil {
		t.Fatal(err)
	}
	if !srv.tls {
		t.Fatal("expected ListenAndServeTLS to be called")
	}
}

func TestServeMissingTLSArgs(t *testing.T) {
	cases := []struct {
		cert string
		key  string
	}{
		{cert: "c", key: ""},
		{cert: "", key: "k"},
	}
	for i, tc := range cases {
		if _, err := listenerTLS(tc.cert, tc.key, ""); err == nil {
			t.Fatalf("case %d: expected error", i)
		}
	}
}

func TestServeNoTLS(t *testing.T) {
	srv := &plainServer{}
	if err := serve(srv, false); err != nil {
		t.Fatal(err)
	}
	if !srv.plain {
		t.Fatal("expected ListenAndServe to be called")
	}
	if srv.tls {
		t.Fatal("unexpected TLS start")
	}
}

func TestNewHTTPServerTimeouts(t *testing.T) {
	oldR := *readTimeout
	oldW := *writeTimeout
	t.Cleanup(func() {
		flag.Set("read-timeout", oldR.String())
		flag.Set("write-timeout", oldW.String())
	})
	flag.Set("read-timeout", "2s")
	flag.Set("write-timeout", "3s")
	srv := newHTTPServer("localhost:0")
	if srv.ReadTimeout != 2*time.Second {
		t.Fatalf("expected 2s read timeout, got %v", srv.ReadTimeout)
	}
	if srv.WriteTimeout != 3*time.Second {
		t.Fatalf("expected 3s write timeout, got %v", srv.WriteTimeout)
	}
}

func TestNewHTTPServerDefaultTimeouts(t *testing.T) {
	oldR := *readTimeout
	oldW := *writeTimeout
	t.Cleanup(func() {
		flag.Set("read-timeout", oldR.String())
		flag.Set("write-timeout", oldW.String())
	})
	flag.Set("read-timeout", "0")
	flag.Set("write-timeout", "0")
	srv := newHTTPServer("localhost:0")
	if srv.ReadTimeout != 0 {
		t.Fatalf("expected 0 read timeout, got %v", srv.ReadTimeout)
	}
	if srv.WriteTimeout != 0 {
		t.Fatalf("expected 0 write timeout, got %v", srv.WriteTimeout)
	}
}

func captureUsage() string {
	var buf bytes.Buffer
	old := flag.CommandLine.Output()
	flag.CommandLine.SetOutput(&buf)
	defer flag.CommandLine.SetOutput(old)
	usage()
	return buf.String()
}

func TestUsageOutput(t *testing.T) {
	out := captureUsage()
	if !strings.Contains(out, "Usage: authtranslator") || !strings.Contains(out, "Options:") {
		t.Fatalf("unexpected usage output: %s", out)
	}
}

func TestOpenSourceHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	rc, err := openSource(srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read error: %v", err)
	}
	if string(data) != "ok" {
		t.Fatalf("unexpected body %q", data)
	}
}

func TestOpenSourceHTTPStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "fail", http.StatusTeapot)
	}))
	defer srv.Close()

	rc, err := openSource(srv.URL)
	if err == nil {
		rc.Close()
		t.Fatal("expected error")
	}
	want := fmt.Sprintf("remote fetch %s failed: HTTP 418", srv.URL)
	if err.Error() != want {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestOpenSourceHTTPDialError(t *testing.T) {
	addr := freeAddr(t)
	if _, err := openSource("http://" + addr + "/"); err == nil {
		t.Fatal("expected error")
	}
}

func TestOpenSourceHTTPDialErrorPreservesErrorChain(t *testing.T) {
	addr := freeAddr(t)
	_, err := openSource("http://" + addr + "/")
	if err == nil {
		t.Fatal("expected error")
	}
	var uerr *url.Error
	if !errors.As(err, &uerr) {
		t.Fatalf("expected wrapped *url.Error, got %T (%v)", err, err)
	}
}

func TestOpenSourceHTTPRequestError(t *testing.T) {
	_, err := openSource("http://[::1")
	if err == nil {
		t.Fatal("expected error for invalid URL")
	}
	if !strings.Contains(err.Error(), "invalid configuration URL") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestOpenSourceHTTPDialErrorRedactsSecrets(t *testing.T) {
	addr := freeAddr(t)
	_, err := openSource("http://user:pass@" + addr + "/config.yaml?token=abc#frag")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "user:pass@") {
		t.Fatalf("expected raw credentials to be redacted: %v", err)
	}
	if strings.Contains(err.Error(), "token=abc") || strings.Contains(err.Error(), "#frag") {
		t.Fatalf("expected query/fragment to be redacted: %v", err)
	}
	if !strings.Contains(err.Error(), "userinfo") {
		t.Fatalf("expected userinfo error: %v", err)
	}
}

func TestOpenSourceFileURL(t *testing.T) {
	f, err := os.CreateTemp("", "src*.txt")
	if err != nil {
		t.Fatal(err)
	}
	name := f.Name()
	if _, err := f.WriteString("ok"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	defer os.Remove(name)

	rc, err := openSource("file://" + name)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	data, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatalf("read error: %v", err)
	}
	if string(data) != "ok" {
		t.Fatalf("unexpected body %q", data)
	}
}

func TestOpenSourceLocalPath(t *testing.T) {
	f, err := os.CreateTemp("", "src*.txt")
	if err != nil {
		t.Fatal(err)
	}
	name := f.Name()
	if _, err := f.WriteString("ok"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	defer os.Remove(name)

	rc, err := openSource(name)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	data, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatalf("read error: %v", err)
	}
	if string(data) != "ok" {
		t.Fatalf("unexpected body %q", data)
	}
}

func TestRedactConfigSource(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "non-url path is unchanged",
			input: "/etc/authtranslator/config.yaml",
			want:  "/etc/authtranslator/config.yaml",
		},
		{
			name:  "url userinfo query and fragment are redacted",
			input: "https://user:pass@example.com/config.yaml?token=signed#frag",
			want:  "https://example.com",
		},
		{
			name:  "url path may be sensitive",
			input: "https://example.com/config.yaml",
			want:  "https://example.com",
		},
		{
			name:  "file url with query is redacted",
			input: "file:///tmp/config.yaml?sig=abc",
			want:  "[redacted source]",
		},
		{
			name:  "invalid remote url is redacted",
			input: "http://[::1",
			want:  "[redacted source]",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := redactConfigSource(tc.input)
			if got != tc.want {
				t.Fatalf("redactConfigSource(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestSourceErrorPreservesCauseWithoutPrintingIt(t *testing.T) {
	for _, raw := range []string{"https://user:pass@example.com/config.yaml?token=abc#frag", "https://user:***@example.com/config.yaml?token=abc#frag", "invalid % URL"} {
		cause := fmt.Errorf("Get %q: dial tcp: i/o timeout", raw)
		err := &sourceError{"configuration unavailable", cause}
		if err.Error() != "configuration unavailable" || !errors.Is(err, cause) {
			t.Fatalf("lost the error chain or exposed a source: %v", err)
		}
	}
}

func TestConfigurationSourcesRejectUnsafeURLs(t *testing.T) {
	for _, src := range []string{
		"https://private:private@[::1/private?private", "http://example.org/private",
		"file://private/path", "file:///path?value=private", "file://user:private@/path",
		"ftp://example.org/private", "https://:1234/private",
	} {
		if _, err := openSource(src); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("expected a safe error for invalid source, got %v", err)
		}
	}
}

func TestConfigurationRejectsRedirects(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/target" {
			w.Write([]byte("integrations: []"))
			return
		}
		http.Redirect(w, r, "/target", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	_, err := loadConfig(srv.URL + "/private?token=private")
	if err == nil || !strings.Contains(err.Error(), "307") || strings.Contains(err.Error(), "private") || calls.Load() != 1 {
		t.Fatalf("unexpected redirect outcome (%d requests): %v", calls.Load(), err)
	}
}

func TestConfigurationRedactsTransportFailure(t *testing.T) {
	addr := freeAddr(t)
	_, err := openSource("http://" + addr + "/private?sig=private")
	var urlErr *url.Error
	if !errors.As(err, &urlErr) || strings.Contains(err.Error(), "private") || !strings.Contains(err.Error(), addr) {
		t.Fatalf("expected a redacted transport error with origin, got %v", err)
	}
}

func TestConfigurationTimeoutMustBePositive(t *testing.T) {
	out, err := runMainCmd("-remote-fetch-timeout=0", "-version").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "must be positive") {
		t.Fatalf("invalid timeout was not rejected: %v, %s", err, out)
	}
}

func TestIsRemoteWindowsPath(t *testing.T) {
	if isRemote("C:\\path\\to\\file.yaml") {
		t.Fatal("windows path detected as remote")
	}
}

type errServer struct{}

func (e *errServer) ListenAndServe() error                    { return fmt.Errorf("plain err") }
func (e *errServer) ListenAndServeTLS(cert, key string) error { return fmt.Errorf("tls err") }

func TestServeError(t *testing.T) {
	srv := &errServer{}
	if err := serve(srv, true); err == nil || err.Error() != "tls err" {
		t.Fatalf("expected tls error, got %v", err)
	}
	if err := serve(srv, false); err == nil || err.Error() != "plain err" {
		t.Fatalf("expected plain error, got %v", err)
	}
}

type shutdownErrServer struct{}

func (shutdownErrServer) Shutdown(context.Context) error { return fmt.Errorf("shutdown err") }

type closeErrServer struct{}

func (closeErrServer) Close() error { return fmt.Errorf("close err") }

func TestShutdownHTTPServerError(t *testing.T) {
	shutdownHTTPServer(context.Background(), shutdownErrServer{})
}

func TestCloseHTTP3ServerError(t *testing.T) {
	closeHTTP3Server(closeErrServer{})
}

func TestRateLimiterStopClosesConnections(t *testing.T) {
	old := *redisAddr
	*redisAddr = "dummy"
	rl := NewRateLimiter(1, time.Hour, "")
	defer func() { *redisAddr = old }()

	c1, c2 := net.Pipe()
	rl.conns <- c1
	rl.Stop()

	if _, err := c2.Write([]byte("x")); err == nil {
		t.Fatal("expected closed connection")
	}
}

type recordingConn struct {
	net.Conn
	closed atomic.Bool
}

func (r *recordingConn) Close() error {
	r.closed.Store(true)
	return r.Conn.Close()
}

// readRedisRequest consumes one Redis request from br.
func readRedisRequest(br *bufio.Reader) error {
	line, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if len(line) < 2 || line[0] != '*' {
		return nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
	if err != nil {
		return err
	}
	for i := 0; i < n; i++ {
		bulkLenLine, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if len(bulkLenLine) == 0 || bulkLenLine[0] != '$' {
			return fmt.Errorf("bad bulk prefix %q", bulkLenLine)
		}
		sz, err := strconv.Atoi(strings.TrimSpace(bulkLenLine[1:]))
		if err != nil {
			return err
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(br, buf); err != nil {
			return err
		}
	}
	return nil
}

// parseRedisCommand reads one Redis command from br and returns the command
// name and arguments. It fails the test on protocol errors.
func parseRedisCommand(t *testing.T, br *bufio.Reader) (string, []string) {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if len(line) == 0 || line[0] != '*' {
		t.Fatalf("bad prefix %q", line)
	}
	count, err := strconv.Atoi(strings.TrimSpace(line[1:]))
	if err != nil {
		t.Fatal(err)
	}
	args := make([]string, 0, count)
	for i := 0; i < count; i++ {
		lenLine, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if len(lenLine) == 0 || lenLine[0] != '$' {
			t.Fatalf("bad bulk prefix %q", lenLine)
		}
		sz, err := strconv.Atoi(strings.TrimSpace(lenLine[1:]))
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(br, buf); err != nil {
			t.Fatal(err)
		}
		args = append(args, string(buf[:sz]))
	}
	if len(args) == 0 {
		t.Fatal("no command received")
	}
	cmd := strings.ToUpper(args[0])
	return cmd, args[1:]
}

func TestAllowRedisUnsupportedScheme(t *testing.T) {
	old := *redisAddr
	*redisAddr = "foo://localhost"
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})
	if _, err := rl.allowRedis("k"); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
}

func TestAllowRedisParseError(t *testing.T) {
	old := *redisAddr
	*redisAddr = "://bad"
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})
	if _, err := rl.allowRedis("k"); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestAllowRedisTLSCAError(t *testing.T) {
	oldAddr, oldCA := *redisAddr, *redisCA
	*redisAddr = "rediss://localhost:1"
	*redisCA = "does_not_exist.pem"
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = oldAddr
		*redisCA = oldCA
		rl.Stop()
	})
	if _, err := rl.allowRedis("k"); err == nil {
		t.Fatal("expected error reading CA file")
	}
}

func TestAllowRedisErrorResponse(t *testing.T) {
	old := *redisAddr
	*redisAddr = "dummy"
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})
	srv, cli := net.Pipe()
	rl.conns <- cli
	go func() {
		br := bufio.NewReader(srv)
		readRedisRequest(br)
		srv.Write([]byte("-ERR fail\r\n"))
		srv.Close()
	}()
	if ok, err := rl.allowRedis("k"); err == nil || ok {
		t.Fatalf("expected error response, got ok=%v err=%v", ok, err)
	}
}

func TestAllowRedisSuccess(t *testing.T) {
	old := *redisAddr
	*redisAddr = "dummy"
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})

	srv, cli := net.Pipe()
	rl.conns <- cli
	done := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		defer srv.Close()
		br := bufio.NewReader(srv)
		// One atomic command sets both the counter and its expiry.
		if err := readRedisRequest(br); err != nil {
			errCh <- err
			return
		}
		srv.Write([]byte(":1\r\n"))
		close(done)
	}()

	ok, err := rl.allowRedis("k")
	if err != nil {
		t.Fatalf("allowRedis returned error: %v", err)
	}
	if !ok {
		t.Fatal("expected allowRedis to return true")
	}
	select {
	case c := <-rl.conns:
		if c != cli {
			t.Fatal("unexpected connection returned")
		}
	default:
		t.Fatal("connection was not returned to pool")
	}
	<-done
	select {
	case err := <-errCh:
		t.Fatalf("goroutine error: %v", err)
	default:
	}
}

func TestAllowRedisFixedWindowErrorClosesConnection(t *testing.T) {
	old := *redisAddr
	*redisAddr = "dummy"
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})

	srv, cli := net.Pipe()
	rc := &recordingConn{Conn: cli}
	rl.conns <- rc
	done := make(chan struct{})
	go func() {
		defer func() {
			srv.Close()
			close(done)
		}()
		br := bufio.NewReader(srv)
		if err := readRedisRequest(br); err != nil {
			t.Errorf("read atomic increment: %v", err)
			return
		}
		srv.Write([]byte("-ERR expire failed\r\n"))
	}()

	if ok, err := rl.allowRedis("k"); err == nil || ok {
		t.Fatalf("expected expire error, got ok=%v err=%v", ok, err)
	}
	<-done
	if !rc.closed.Load() {
		t.Fatal("expected connection to be closed")
	}
}

func TestAllowRedisNoPoolClosesConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	old := *redisAddr
	*redisAddr = ln.Addr().String()
	rl := NewRateLimiter(1, time.Second, "")
	rl.conns = nil
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(conn)
		checkFixedWindowCommand(t, br, "k", "1000")
		conn.Write([]byte(":1\r\n"))
		buf := make([]byte, 1)
		if n, err := conn.Read(buf); err == nil || n != 0 {
			t.Errorf("expected connection close, got n=%d err=%v", n, err)
		}
		conn.Close()
	}()

	ok, err := rl.allowRedis("k")
	if err != nil {
		t.Fatalf("allowRedis returned error: %v", err)
	}
	if !ok {
		t.Fatal("expected allowRedis to return true")
	}
	<-done
}

func TestAllowRedisTokenBucketErrorClosesConnection(t *testing.T) {
	old := *redisAddr
	*redisAddr = "dummy"
	rl := NewRateLimiter(1, time.Second, "token_bucket")
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})

	srv, cli := net.Pipe()
	rc := &recordingConn{Conn: cli}
	rl.conns <- rc
	done := make(chan struct{})
	go func() {
		defer func() {
			srv.Close()
			close(done)
		}()
		br := bufio.NewReader(srv)
		if err := readRedisRequest(br); err == nil {
			srv.Write([]byte("-ERR boom\r\n"))
		}
	}()

	if ok, err := rl.allowRedis("k"); err == nil || ok {
		t.Fatalf("expected error response, got ok=%v err=%v", ok, err)
	}
	<-done
	if !rc.closed.Load() {
		t.Fatal("expected connection to be closed")
	}
}

func TestAllowRedisTokenBucket(t *testing.T) {
	rl := NewRateLimiter(2, time.Second, "token_bucket")
	t.Cleanup(rl.Stop)
	srv, cli := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer func() { srv.Close(); close(done) }()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || args[1] != "1" || args[2] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		srv.Write([]byte(":1\r\n"))
	}()
	ok, err := rl.allowRedisTokenBucket(cli, "k")
	if err != nil {
		t.Fatalf("allowRedisTokenBucket error: %v", err)
	}
	if !ok {
		t.Fatal("expected token bucket allow")
	}
	<-done
}

func TestAllowRedisTokenBucketReject(t *testing.T) {
	rl := NewRateLimiter(1, time.Hour, "token_bucket")
	t.Cleanup(rl.Stop)
	srv, cli := net.Pipe()
	done := make(chan struct{})
	ts := time.Now().UnixNano()
	go func() {
		defer func() { srv.Close(); close(done) }()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || args[1] != "1" || args[2] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		_ = ts
		srv.Write([]byte(":0\r\n"))
	}()
	ok, err := rl.allowRedisTokenBucket(cli, "k")
	if err != nil {
		t.Fatalf("allowRedisTokenBucket error: %v", err)
	}
	if ok {
		t.Fatal("expected token bucket reject")
	}
	<-done
}

func TestAllowRedisTokenBucketTTLEdges(t *testing.T) {
	cases := []struct {
		name   string
		window time.Duration
		ttl    string
	}{
		{name: "zero", window: 0, ttl: "0"},
		{name: "submillisecond", window: 500 * time.Microsecond, ttl: "1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rl := NewRateLimiter(1, tc.window, "token_bucket")
			t.Cleanup(rl.Stop)
			srv, cli := net.Pipe()
			defer cli.Close()
			done := make(chan struct{})
			go func() {
				defer func() { srv.Close(); close(done) }()
				br := bufio.NewReader(srv)
				cmd, args := parseRedisCommand(t, br)
				if cmd != "EVAL" || len(args) < 7 || args[6] != tc.ttl {
					t.Errorf("unexpected command %s %v", cmd, args)
					return
				}
				srv.Write([]byte(":1\r\n"))
			}()

			ok, err := rl.allowRedisTokenBucket(cli, "k")
			if err != nil {
				t.Fatalf("allowRedisTokenBucket error: %v", err)
			}
			if !ok {
				t.Fatal("expected token bucket allow")
			}
			<-done
		})
	}
}

func TestAllowRedisLeakyBucketPoolFullClosesConnection(t *testing.T) {
	old := *redisAddr
	*redisAddr = "dummy"
	rl := NewRateLimiter(1, time.Second, "leaky_bucket")
	rl.conns = make(chan net.Conn, 1)
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})

	srv, cli := net.Pipe()
	rc := &recordingConn{Conn: cli}
	rl.conns <- rc
	phReady := make(chan struct{})
	phInserted := make(chan struct{})
	phSrv, phCli := net.Pipe()
	go func() {
		<-phReady
		rl.conns <- phCli
		close(phInserted)
	}()
	done := make(chan struct{})
	go func() {
		defer func() {
			srv.Close()
			close(done)
		}()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || args[1] != "1" || args[2] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		phReady <- struct{}{}
		<-phInserted
		srv.Write([]byte(":1\r\n"))
	}()

	ok, err := rl.allowRedis("k")
	<-done
	if err != nil {
		t.Fatalf("allowRedis returned error: %v", err)
	}
	if !ok {
		t.Fatal("expected leaky bucket allow")
	}
	if !rc.closed.Load() {
		t.Fatal("expected pooled connection to be closed when pool is full")
	}
	select {
	case c := <-rl.conns:
		c.Close()
		phSrv.Close()
	default:
		phSrv.Close()
	}
}
func TestAllowRedisLeakyBucketReject(t *testing.T) {
	rl := NewRateLimiter(1, time.Hour, "leaky_bucket")
	t.Cleanup(rl.Stop)
	srv, cli := net.Pipe()
	done := make(chan struct{})
	ts := time.Now().UnixNano()
	go func() {
		defer func() { srv.Close(); close(done) }()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || args[1] != "1" || args[2] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		_ = ts
		srv.Write([]byte(":0\r\n"))
	}()
	ok, err := rl.allowRedisLeakyBucket(cli, "k")
	if err != nil {
		t.Fatalf("allowRedisLeakyBucket error: %v", err)
	}
	if ok {
		t.Fatal("expected leaky bucket reject")
	}
	<-done
}

func TestAllowRedisLeakyBucketAllow(t *testing.T) {
	rl := NewRateLimiter(1, time.Hour, "leaky_bucket")
	t.Cleanup(rl.Stop)
	srv, cli := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer func() { srv.Close(); close(done) }()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || args[1] != "1" || args[2] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		srv.Write([]byte(":1\r\n"))
	}()
	ok, err := rl.allowRedisLeakyBucket(cli, "k")
	if err != nil {
		t.Fatalf("allowRedisLeakyBucket error: %v", err)
	}
	if !ok {
		t.Fatal("expected leaky bucket allow")
	}
	<-done
}

func TestAllowRedisLeakyBucketErrorClosesConnection(t *testing.T) {
	old := *redisAddr
	*redisAddr = "dummy"
	rl := NewRateLimiter(1, time.Second, "leaky_bucket")
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})

	srv, cli := net.Pipe()
	rc := &recordingConn{Conn: cli}
	rl.conns <- rc
	done := make(chan struct{})
	go func() {
		defer func() {
			srv.Close()
			close(done)
		}()
		br := bufio.NewReader(srv)
		if err := readRedisRequest(br); err == nil {
			srv.Write([]byte("-ERR boom\r\n"))
		}
	}()

	if ok, err := rl.allowRedis("k"); err == nil || ok {
		t.Fatalf("expected error response, got ok=%v err=%v", ok, err)
	}
	<-done
	if !rc.closed.Load() {
		t.Fatal("expected connection to be closed")
	}
}

func TestAllowRedisLeakyBucketTTLEdges(t *testing.T) {
	cases := []struct {
		name   string
		window time.Duration
		ttl    string
	}{
		{name: "zero", window: 0, ttl: "0"},
		{name: "submillisecond", window: 500 * time.Microsecond, ttl: "1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rl := NewRateLimiter(1, tc.window, "leaky_bucket")
			t.Cleanup(rl.Stop)
			srv, cli := net.Pipe()
			defer cli.Close()
			done := make(chan struct{})
			go func() {
				defer func() { srv.Close(); close(done) }()
				br := bufio.NewReader(srv)
				cmd, args := parseRedisCommand(t, br)
				if cmd != "EVAL" || len(args) < 7 || args[6] != tc.ttl {
					t.Errorf("unexpected command %s %v", cmd, args)
					return
				}
				srv.Write([]byte(":1\r\n"))
			}()

			ok, err := rl.allowRedisLeakyBucket(cli, "k")
			if err != nil {
				t.Fatalf("allowRedisLeakyBucket error: %v", err)
			}
			if !ok {
				t.Fatal("expected leaky bucket allow")
			}
			<-done
		})
	}
}

func TestRetryAfterRedisUnsupportedScheme(t *testing.T) {
	old := *redisAddr
	*redisAddr = "foo://localhost"
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})
	if _, err := rl.retryAfterRedis("k"); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
}

func TestRetryAfterRedisParseError(t *testing.T) {
	old := *redisAddr
	*redisAddr = "://bad"
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})
	if _, err := rl.retryAfterRedis("k"); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestRetryAfterRedisTLSCAError(t *testing.T) {
	oldAddr, oldCA := *redisAddr, *redisCA
	*redisAddr = "rediss://localhost:1"
	*redisCA = "does_not_exist.pem"
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = oldAddr
		*redisCA = oldCA
		rl.Stop()
	})
	if _, err := rl.retryAfterRedis("k"); err == nil {
		t.Fatal("expected error reading CA file")
	}
}

func TestRetryAfterRedisInvalidCAFile(t *testing.T) {
	ca, err := os.CreateTemp("", "ca*.pem")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(ca.Name())
	if _, err := ca.WriteString("not pem"); err != nil {
		t.Fatal(err)
	}
	if err := ca.Close(); err != nil {
		t.Fatal(err)
	}

	oldAddr, oldCA := *redisAddr, *redisCA
	*redisAddr = "rediss://localhost:1"
	*redisCA = ca.Name()
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = oldAddr
		*redisCA = oldCA
		rl.Stop()
	})
	if _, err := rl.retryAfterRedis("k"); err == nil {
		t.Fatal("expected invalid CA error")
	}
}

func TestRetryAfterRedisTLSUsesCAFile(t *testing.T) {
	cert, _ := generateTLSFiles(t)

	oldAddr, oldCA, oldTimeout := *redisAddr, *redisCA, *redisTimeout
	*redisAddr = "rediss://127.0.0.1:1"
	*redisCA = cert
	*redisTimeout = 10 * time.Millisecond
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = oldAddr
		*redisCA = oldCA
		*redisTimeout = oldTimeout
		rl.Stop()
	})
	if _, err := rl.retryAfterRedis("k"); err == nil {
		t.Fatal("expected TLS dial error")
	}
}

func TestRetryAfterRedisErrorResponse(t *testing.T) {
	old := *redisAddr
	*redisAddr = "dummy"
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})
	srv, cli := net.Pipe()
	rl.conns <- cli
	done := make(chan struct{})
	go func() {
		defer func() { srv.Close(); close(done) }()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "PTTL" || args[0] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		srv.Write([]byte("-ERR fail\r\n"))
	}()
	if _, err := rl.retryAfterRedis("k"); err == nil {
		t.Fatal("expected error response")
	}
	<-done
	select {
	case <-rl.conns:
		t.Fatal("connection was returned on error")
	default:
	}
}

func TestRetryAfterRedisTTL(t *testing.T) {
	old := *redisAddr
	*redisAddr = "dummy"
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})
	srv, cli := net.Pipe()
	rl.conns <- cli
	done := make(chan struct{})
	go func() {
		defer func() { srv.Close(); close(done) }()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "PTTL" || args[0] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		srv.Write([]byte(":1500\r\n"))
	}()
	d, err := rl.retryAfterRedis("k")
	if err != nil {
		t.Fatalf("retryAfterRedis returned error: %v", err)
	}
	if d != 1500*time.Millisecond {
		t.Fatalf("expected 1500ms, got %v", d)
	}
	<-done
	select {
	case c := <-rl.conns:
		if c != cli {
			t.Fatal("unexpected connection returned")
		}
	default:
		t.Fatal("connection was not returned to pool")
	}
}

func TestRetryAfterRedisPoolFullClosesConnection(t *testing.T) {
	old := *redisAddr
	*redisAddr = "dummy"
	rl := NewRateLimiter(1, time.Second, "")
	rl.conns = make(chan net.Conn, 1)
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})

	srv, cli := net.Pipe()
	rc := &recordingConn{Conn: cli}
	rl.conns <- rc
	phReady := make(chan struct{})
	phInserted := make(chan struct{})
	phSrv, phCli := net.Pipe()
	go func() {
		<-phReady
		rl.conns <- phCli
		close(phInserted)
	}()
	done := make(chan struct{})
	go func() {
		defer func() {
			srv.Close()
			close(done)
		}()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "PTTL" || args[0] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		phReady <- struct{}{}
		<-phInserted
		srv.Write([]byte(":1\r\n"))
	}()

	d, err := rl.retryAfterRedis("k")
	<-done
	if err != nil {
		t.Fatalf("retryAfterRedis returned error: %v", err)
	}
	if d != time.Millisecond {
		t.Fatalf("expected 1ms, got %v", d)
	}
	if !rc.closed.Load() {
		t.Fatal("expected connection to be closed when pool is full")
	}
	select {
	case c := <-rl.conns:
		c.Close()
		phSrv.Close()
	default:
		phSrv.Close()
	}
}

func TestRetryAfterRedisNoTTL(t *testing.T) {
	old := *redisAddr
	*redisAddr = "dummy"
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})

	srv, cli := net.Pipe()
	rl.conns <- cli
	done := make(chan struct{})
	go func() {
		defer func() { srv.Close(); close(done) }()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "PTTL" || args[0] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		srv.Write([]byte(":-1\r\n"))
	}()

	d, err := rl.retryAfterRedis("k")
	if err != nil {
		t.Fatalf("retryAfterRedis returned error: %v", err)
	}
	if d != 0 {
		t.Fatalf("expected 0 duration, got %v", d)
	}
	<-done
	select {
	case c := <-rl.conns:
		if c != cli {
			t.Fatal("unexpected connection returned")
		}
	default:
		t.Fatal("connection was not returned to pool")
	}
}

func TestRetryAfterRedisNoPool(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	old := *redisAddr
	*redisAddr = ln.Addr().String()
	rl := NewRateLimiter(1, time.Second, "")
	rl.conns = nil
	t.Cleanup(func() {
		*redisAddr = old
		rl.Stop()
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(conn)
		if cmd, args := parseRedisCommand(t, br); cmd != "PTTL" || args[0] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
		}
		conn.Write([]byte(":0\r\n"))
		conn.Close()
	}()

	d, err := rl.retryAfterRedis("k")
	if err != nil {
		t.Fatalf("retryAfterRedis returned error: %v", err)
	}
	if d != 0 {
		t.Fatalf("expected 0 duration, got %v", d)
	}
	<-done
}

func TestRetryAfterRedisDialError(t *testing.T) {
	oldAddr, oldTimeout := *redisAddr, *redisTimeout
	*redisAddr = "127.0.0.1:1"
	*redisTimeout = 10 * time.Millisecond
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = oldAddr
		*redisTimeout = oldTimeout
		rl.Stop()
	})
	if _, err := rl.retryAfterRedis("k"); err == nil {
		t.Fatal("expected dial error")
	}
}

func TestRetryAfterRedisAuth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(c)
		if cmd, args := parseRedisCommand(t, br); cmd != "AUTH" || len(args) != 2 || args[0] != "user" || args[1] != "pw" {
			t.Errorf("unexpected auth command %s %v", cmd, args)
			return
		}
		c.Write([]byte("+OK\r\n"))
		if cmd, args := parseRedisCommand(t, br); cmd != "PTTL" || args[0] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		c.Write([]byte(":42\r\n"))
	}()

	oldAddr, oldTimeout := *redisAddr, *redisTimeout
	*redisAddr = "redis://user:pw@" + ln.Addr().String()
	*redisTimeout = time.Second
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = oldAddr
		*redisTimeout = oldTimeout
		rl.Stop()
	})

	d, err := rl.retryAfterRedis("k")
	if err != nil {
		t.Fatalf("retryAfterRedis error: %v", err)
	}
	if d != 42*time.Millisecond {
		t.Fatalf("expected 42ms, got %v", d)
	}
	<-done
	select {
	case c := <-rl.conns:
		c.Close()
	default:
		t.Fatal("connection was not returned to pool")
	}
}

func TestRetryAfterRedisPasswordOnlyAuth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if cmd, args := parseRedisCommand(t, br); cmd != "AUTH" || len(args) != 1 || args[0] != "pw" {
			t.Errorf("unexpected auth command %s %v", cmd, args)
			return
		}
		c.Write([]byte("+OK\r\n"))
		if cmd, args := parseRedisCommand(t, br); cmd != "PTTL" || args[0] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		c.Write([]byte(":7\r\n"))
	}()

	oldAddr, oldTimeout := *redisAddr, *redisTimeout
	*redisAddr = "redis://:pw@" + ln.Addr().String()
	*redisTimeout = time.Second
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = oldAddr
		*redisTimeout = oldTimeout
		rl.Stop()
	})

	d, err := rl.retryAfterRedis("k")
	if err != nil {
		t.Fatalf("retryAfterRedis error: %v", err)
	}
	if d != 7*time.Millisecond {
		t.Fatalf("expected 7ms, got %v", d)
	}
	<-done
	select {
	case c := <-rl.conns:
		c.Close()
	default:
		t.Fatal("connection was not returned to pool")
	}
}

func TestRetryAfterRedisAuthError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if cmd, args := parseRedisCommand(t, br); cmd != "AUTH" || len(args) != 2 || args[0] != "user" || args[1] != "pw" {
			t.Errorf("unexpected auth command %s %v", cmd, args)
			return
		}
		c.Write([]byte("-ERR nope\r\n"))
	}()

	oldAddr, oldTimeout := *redisAddr, *redisTimeout
	*redisAddr = "redis://user:pw@" + ln.Addr().String()
	*redisTimeout = time.Second
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = oldAddr
		*redisTimeout = oldTimeout
		rl.Stop()
	})

	if _, err := rl.retryAfterRedis("k"); err == nil {
		t.Fatal("expected auth error")
	}
	<-done
}

func TestAllowRedisDialError(t *testing.T) {
	oldAddr, oldTimeout := *redisAddr, *redisTimeout
	*redisAddr = "127.0.0.1:1"
	*redisTimeout = 10 * time.Millisecond
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = oldAddr
		*redisTimeout = oldTimeout
		rl.Stop()
	})
	if _, err := rl.allowRedis("k"); err == nil {
		t.Fatal("expected dial error")
	}
}

func TestAllowRedisAuthError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if cmd, args := parseRedisCommand(t, br); cmd != "AUTH" || len(args) != 2 || args[0] != "user" || args[1] != "pw" {
			t.Errorf("unexpected auth command %s %v", cmd, args)
			return
		}
		c.Write([]byte("-ERR nope\r\n"))
	}()

	oldAddr, oldTimeout := *redisAddr, *redisTimeout
	*redisAddr = "redis://user:pw@" + ln.Addr().String()
	*redisTimeout = time.Second
	rl := NewRateLimiter(1, time.Second, "")
	t.Cleanup(func() {
		*redisAddr = oldAddr
		*redisTimeout = oldTimeout
		rl.Stop()
	})

	if _, err := rl.allowRedis("k"); err == nil {
		t.Fatal("expected auth error")
	}
	<-done
}

// Helper process used for testing main().
func TestMainHelper(t *testing.T) {
	if os.Getenv("GO_WANT_MAIN_HELPER") != "1" {
		return
	}
	for i, a := range os.Args {
		if a == "--" {
			os.Args = append([]string{os.Args[0]}, os.Args[i+1:]...)
			break
		}
	}
	// Simulate an imported package registering a process-global endpoint.
	http.HandleFunc("/library-status", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	flag.CommandLine.Parse(os.Args[1:])
	main()
	os.Exit(0)
}

func TestMainVersionFlag(t *testing.T) {
	oldArgs := os.Args
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	os.Args = []string{"cmd", "-version"}
	main()
	w.Close()
	os.Stdout = oldStdout
	os.Args = oldArgs
	out, _ := io.ReadAll(r)
	if strings.TrimSpace(string(out)) != version {
		t.Fatalf("expected %q got %q", version, strings.TrimSpace(string(out)))
	}
}

func TestMainReloadFailure(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestMainHelper", "--", "-config", "no_such_file")
	cmd.Env = append(os.Environ(), "GO_WANT_MAIN_HELPER=1")
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected process to exit with error")
	}
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() == 0 {
		t.Fatalf("unexpected exit status: %v", err)
	}
}

func writeTempFile(t *testing.T, data string) string {
	f, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return f.Name()
}

func runMainCmd(args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=TestMainHelper", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "GO_WANT_MAIN_HELPER=1")
	return cmd
}

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// A TCP auto-assigned port can already have a UDP listener.
// Probe both protocols on the same address before launching HTTP/3.
func freeHTTP3Addr(t *testing.T) string {
	t.Helper()
	for range 32 {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := tcp.Addr().String()
		udp, err := net.ListenPacket("udp", addr)
		tcp.Close()
		if err == nil {
			udp.Close()
			return addr
		}
	}
	t.Fatal("no available loopback port for both TCP and UDP")
	return ""
}

func generateTLSFiles(t *testing.T) (string, string) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "srv"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	certFile := writeTempFile(t, string(certPEM))
	keyFile := writeTempFile(t, string(keyPEM))
	t.Cleanup(func() {
		os.Remove(certFile)
		os.Remove(keyFile)
	})
	return certFile, keyFile
}

func cleanupMainCmd(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	// One cleanup owns shutdown and Wait, including early test failures.
	// Allow the server's five-second shutdown grace period and race runtime.
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("process exit: %v", err)
			}
		case <-time.After(8 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("timed out stopping proxy")
		}
	})
}

// Wait for the helper to actually serve requests before sending signals.
// Cold CI runs and race builds can take longer than a fixed sleep.
func waitForHTTP(t *testing.T, cmd *exec.Cmd, addr string) {
	t.Helper()
	cleanupMainCmd(t, cmd)
	client := http.Client{Timeout: 200 * time.Millisecond}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if resp, err := client.Get("http://" + addr + "/_at_internal/healthz"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for proxy readiness")
}

func TestMainRunAndShutdown(t *testing.T) {
	cfg := writeTempFile(t, `{"integrations":[{"name":"test","destination":"http://example.com"}]}`)
	defer os.Remove(cfg)
	al := writeTempFile(t, `[]`)
	defer os.Remove(al)

	addr := freeAddr(t)
	cmd := runMainCmd("-config", cfg, "-allowlist", al, "-addr", addr, "-log-format", "json")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	waitForHTTP(t, cmd, addr)
}

func TestMainReloadSignal(t *testing.T) {
	cfg := writeTempFile(t, `{"integrations":[]}`)
	defer os.Remove(cfg)
	al := writeTempFile(t, `[]`)
	defer os.Remove(al)

	addr := freeAddr(t)
	cmd := runMainCmd("-config", cfg, "-allowlist", al, "-addr", addr)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	waitForHTTP(t, cmd, addr)
	if err := os.WriteFile(cfg, []byte(`{"integrations":[{"name":"test","destination":"http://127.0.0.1"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(al, []byte(`[{"integration":"test","callers":[]}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("signal failed: %v", err)
	}
	client := &http.Client{Timeout: time.Second}
	for deadline := time.Now().Add(5 * time.Second); ; {
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "test"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-AT-Error-Reason") == "no allowlist match" {
			break
		}
		if resp.StatusCode != http.StatusNotFound || time.Now().After(deadline) {
			t.Fatalf("unexpected status while waiting for updated policy: %d", resp.StatusCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMainReloadSignalFailureKeepsRunning(t *testing.T) {
	cfg := writeTempFile(t, `{"integrations":[{"name":"test","destination":"http://example.com"}]}`)
	defer os.Remove(cfg)
	al := writeTempFile(t, `[]`)
	defer os.Remove(al)

	addr := freeAddr(t)
	cmd := runMainCmd("-config", cfg, "-allowlist", al, "-addr", addr)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	waitForHTTP(t, cmd, addr)
	if err := os.WriteFile(cfg, []byte("{"), 0o644); err != nil {
		t.Fatalf("write bad config: %v", err)
	}
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("signal failed: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("process exited unexpectedly: %v", err)
	}
}

func TestMainMetricsDisabled(t *testing.T) {
	cfg := writeTempFile(t, `{"integrations":[{"name":"test","destination":"http://example.com"}]}`)
	defer os.Remove(cfg)
	al := writeTempFile(t, `[]`)
	defer os.Remove(al)

	addr := freeAddr(t)
	cmd := runMainCmd("-config", cfg, "-allowlist", al, "-addr", addr, "-enable-metrics=false")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	waitForHTTP(t, cmd, addr)
	resp, err := httpClient.Get("http://" + addr + "/_at_internal/metrics")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when metrics disabled, got %d", resp.StatusCode)
	}
}

func TestMainMetricsEnabled(t *testing.T) {
	cfg := writeTempFile(t, `{"integrations":[{"name":"test","destination":"http://example.com"}]}`)
	defer os.Remove(cfg)
	al := writeTempFile(t, `[]`)
	defer os.Remove(al)

	addr := freeAddr(t)
	cmd := runMainCmd("-config", cfg, "-allowlist", al, "-addr", addr)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	waitForHTTP(t, cmd, addr)
	resp, err := httpClient.Get("http://" + addr + "/_at_internal/metrics")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 when metrics enabled, got %d", resp.StatusCode)
	}
}

func TestMainTLSMissingKey(t *testing.T) {
	cfg := writeTempFile(t, `{"integrations":[{"name":"test","destination":"http://example.com"}]}`)
	defer os.Remove(cfg)
	al := writeTempFile(t, `[]`)
	defer os.Remove(al)
	cert := writeTempFile(t, "dummy")
	defer os.Remove(cert)

	addr := freeAddr(t)
	cmd := runMainCmd("-config", cfg, "-allowlist", al, "-addr", addr, "-tls-cert", cert)
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected process to exit with error")
	}
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() == 0 {
		t.Fatalf("unexpected exit status: %v", err)
	}
}

func TestMainWatchReload(t *testing.T) {
	cfg := writeTempFile(t, `{"integrations":[{"name":"test","destination":"http://example.com"}]}`)
	defer os.Remove(cfg)
	al := writeTempFile(t, `[]`)
	defer os.Remove(al)

	addr := freeAddr(t)
	cmd := runMainCmd("-config", cfg, "-allowlist", al, "-addr", addr, "-watch")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	}()

	time.Sleep(200 * time.Millisecond)

	getReload := func() string {
		resp, err := httpClient.Get("http://" + addr + "/_at_internal/healthz")
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		defer resp.Body.Close()
		return resp.Header.Get("X-Last-Reload")
	}

	first := getReload()
	if first == "" {
		t.Fatal("missing initial reload header")
	}
	firstTime, err := time.Parse(time.RFC3339, first)
	if err != nil {
		t.Fatalf("invalid reload time: %v", err)
	}

	time.Sleep(time.Second)

	// write same contents with a newline to trigger a write event
	if err := os.WriteFile(cfg, []byte(`{"integrations":[{"name":"test","destination":"http://example.com"}]}`+"\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var second string
	start := time.Now()
	for time.Since(start) < 3*time.Second {
		time.Sleep(100 * time.Millisecond)
		second = getReload()
		if second != "" && second != first {
			break
		}
	}
	if second == "" {
		t.Fatal("config change did not trigger reload")
	}
	secondTime, err := time.Parse(time.RFC3339, second)
	if err != nil {
		t.Fatalf("invalid reload time: %v", err)
	}
	if !secondTime.After(firstTime) {
		t.Fatal("config change did not trigger reload")
	}

	if err := os.WriteFile(cfg, []byte("{"), 0o644); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}
	time.Sleep(800 * time.Millisecond)
	if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("process exited after failed watch reload: %v", err)
	}
}

func TestMainMetricsFlagMismatch(t *testing.T) {
	cfg := writeTempFile(t, `{"integrations":[{"name":"test","destination":"http://example.com"}]}`)
	defer os.Remove(cfg)
	al := writeTempFile(t, `[]`)
	defer os.Remove(al)

	addr := freeAddr(t)
	cases := [][]string{
		{"-metrics-user", "admin"},
		{"-metrics-pass", "secret"},
	}
	for i, c := range cases {
		args := append([]string{"-config", cfg, "-allowlist", al, "-addr", addr}, c...)
		cmd := runMainCmd(args...)
		err := cmd.Run()
		if err == nil {
			t.Fatalf("case %d: expected error for metrics flag mismatch", i)
		}
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() == 0 {
			t.Fatalf("case %d: unexpected exit status: %v", i, err)
		}
	}
}

func testListenerRoots(t *testing.T, serverCert string) *x509.CertPool {
	t.Helper()
	pemBytes, err := os.ReadFile(serverCert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		t.Fatal("unreadable server certificate")
	}
	return roots
}

func waitForListenerTLS(t *testing.T, addr string, roots *x509.CertPool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, &tls.Config{RootCAs: roots})
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("server readiness: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMainHTTP3Enabled(t *testing.T) {
	cfg := writeTempFile(t, `{"integrations":[{"name":"test","destination":"http://example.com"}]}`)
	defer os.Remove(cfg)
	al := writeTempFile(t, `[]`)
	defer os.Remove(al)
	cert, key := generateTLSFiles(t)

	addr := freeHTTP3Addr(t)
	cmd := runMainCmd("-config", cfg, "-allowlist", al, "-addr", addr, "-tls-cert", cert, "-tls-key", key, "-enable-http3")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	cleanupMainCmd(t, cmd)
	roots := testListenerRoots(t, cert)
	waitForListenerTLS(t, addr, roots)
	rt := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	defer rt.Close()
	client := &http.Client{Transport: rt, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + addr + "/_at_internal/healthz")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 3 {
		t.Fatalf("expected HTTP/3 200, got %s %d", resp.Proto, resp.StatusCode)
	}
}

func TestMainHTTP3ListenError(t *testing.T) {
	cfg := writeTempFile(t, `{"integrations":[{"name":"test","destination":"http://example.com"}]}`)
	defer os.Remove(cfg)
	al := writeTempFile(t, `[]`)
	defer os.Remove(al)
	cert, key := generateTLSFiles(t)

	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	addr := udp.LocalAddr().String()
	cmd := runMainCmd("-config", cfg, "-allowlist", al, "-addr", addr, "-tls-cert", cert, "-tls-key", key, "-enable-http3")
	err = cmd.Run()
	if err == nil {
		t.Fatal("expected process to exit when HTTP/3 listener cannot bind")
	}
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() == 0 {
		t.Fatalf("unexpected exit status: %v", err)
	}
}

func TestMainHTTP3NoTLS(t *testing.T) {
	cfg := writeTempFile(t, `{"integrations":[{"name":"test","destination":"http://example.com"}]}`)
	defer os.Remove(cfg)
	al := writeTempFile(t, `[]`)
	defer os.Remove(al)

	addr := freeHTTP3Addr(t)
	cmd := runMainCmd("-config", cfg, "-allowlist", al, "-addr", addr, "-enable-http3")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	waitForHTTP(t, cmd, addr)

	// HTTP/3 request should fail since TLS is not enabled
	rt := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer rt.Close()
	client := &http.Client{Transport: rt, Timeout: time.Second}
	if resp, err := client.Get("https://" + addr + "/_at_internal/healthz"); err == nil {
		resp.Body.Close()
		t.Fatal("expected http3 request to fail without TLS")
	}
}

func TestListenerTLSConfiguration(t *testing.T) {
	cert, key := generateTLSFiles(t)
	invalid := writeTempFile(t, "not a certificate")
	defer os.Remove(invalid)
	for _, args := range [][3]string{{"", "", cert}, {invalid, key, ""}, {cert, key, cert + ".missing"}, {cert, key, invalid}} {
		if _, err := listenerTLS(args[0], args[1], args[2]); err == nil {
			t.Fatalf("accepted invalid listener inputs %v", args)
		}
	}
	tlsConfig, err := listenerTLS(cert, key, "")
	if err != nil || tlsConfig.ClientAuth != tls.NoClientCert || len(tlsConfig.Certificates) != 1 {
		t.Fatalf("unexpected listener configuration: %v", err)
	}
}

func TestMainMTLS(t *testing.T) {
	serverCert, serverKey := generateTLSFiles(t)
	roots := testListenerRoots(t, serverCert)
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Local test authority"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	bundle := writeTempFile(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	defer os.Remove(bundle)
	clientCert := func(id string, serial int64) tls.Certificate {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		client := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: id},
			NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
		}
		signed, err := x509.CreateCertificate(rand.Reader, client, ca, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{signed}, PrivateKey: priv}
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			websocket.Handler(func(c *websocket.Conn) {
				defer c.Close()
				if err := websocket.Message.Send(c, "authorized"); err != nil {
					t.Error(err)
				}
			}).ServeHTTP(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	cfg := writeTempFile(t, fmt.Sprintf(`integrations:
- name: protected
  destination: %s
  incoming_auth:
    - type: mtls
      params:
        subjects: [alice, bob]
- name: public
  destination: %s
`, upstream.URL, upstream.URL))
	defer os.Remove(cfg)
	al := writeTempFile(t, `- integration: protected
  callers:
    - id: alice
      rules: [{path: /ok, methods: {GET: {}}}]
`)
	defer os.Remove(al)
	addr := freeHTTP3Addr(t)
	cmd := runMainCmd("-config", cfg, "-allowlist", al, "-addr", addr, "-tls-cert", serverCert, "-tls-key", serverKey, "-client-ca", bundle, "-enable-http3")
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Signal(os.Interrupt)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server exit: %v, %s", err, output.String())
			}
		case <-time.After(8 * time.Second):
			cmd.Process.Kill()
			<-done
			t.Error("timed out stopping server")
		}
	}()
	waitForListenerTLS(t, addr, roots)

	cases := []struct {
		name  string
		certs []tls.Certificate
		want  int
	}{
		{"no certificate", nil, http.StatusUnauthorized},
		{"authorized", []tls.Certificate{clientCert("alice", 2)}, http.StatusNoContent},
		{"not on allowlist", []tls.Certificate{clientCert("bob", 3)}, http.StatusForbidden},
		{"unrecognized subject", []tls.Certificate{clientCert("other", 4)}, http.StatusUnauthorized},
	}
	for _, major := range []int{1, 2, 3} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("HTTP%d/%s", major, tc.name), func(t *testing.T) {
				clientTLS := &tls.Config{ServerName: "127.0.0.1", RootCAs: roots, Certificates: tc.certs}
				client := &http.Client{Timeout: 5 * time.Second}
				if major == 3 {
					tr := &http3.Transport{TLSClientConfig: clientTLS}
					defer tr.Close()
					client.Transport = tr
				} else {
					tr := &http.Transport{TLSClientConfig: clientTLS, ForceAttemptHTTP2: major == 2}
					defer tr.CloseIdleConnections()
					client.Transport = tr
				}
				res, err := client.Get("https://" + addr + "/library-status")
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if res.StatusCode != http.StatusNotFound || res.ProtoMajor != major || res.Header.Get("X-AT-Error-Reason") != "integration not found" {
					t.Fatalf("unexpected global handler response: %s %d", res.Proto, res.StatusCode)
				}
				for route, want := range map[string]int{"protected": tc.want, "public": http.StatusNoContent} {
					req, err := http.NewRequest(http.MethodGet, "https://"+addr+"/ok", nil)
					if err != nil {
						t.Fatal(err)
					}
					req.Header.Set("X-AT-Int", route)
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					resp.Body.Close()
					if resp.ProtoMajor != major || resp.StatusCode != want {
						t.Fatalf("%s got %s status %d, want HTTP/%d status %d", route, resp.Proto, resp.StatusCode, major, want)
					}
				}
			})
		}
	}

	t.Run("untrusted client", func(t *testing.T) {
		rogue, err := tls.LoadX509KeyPair(serverCert, serverKey)
		if err != nil {
			t.Fatal(err)
		}
		tr := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:              roots,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &rogue, nil },
		}}
		defer tr.CloseIdleConnections()
		client := &http.Client{Timeout: 3 * time.Second, Transport: tr}
		if resp, err := client.Get("https://" + addr + "/_at_internal/healthz"); err == nil {
			resp.Body.Close()
			t.Fatal("untrusted client certificate passed the TLS handshake")
		}
	})

	t.Run("secure WebSocket", func(t *testing.T) {
		ws, err := websocket.NewConfig("wss://"+addr+"/ok", "https://client.example")
		if err != nil {
			t.Fatal(err)
		}
		ws.Header.Set("X-AT-Int", "protected")
		ws.TlsConfig = &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if c, err := ws.DialContext(ctx); err == nil {
			c.Close()
			t.Fatal("accepted a WebSocket without a certificate")
		}
		ws.TlsConfig = ws.TlsConfig.Clone()
		ws.TlsConfig.Certificates = cases[1].certs
		conn, err := ws.DialContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		var message string
		if err := websocket.Message.Receive(conn, &message); err != nil || message != "authorized" {
			t.Fatalf("message %q: %v", message, err)
		}
	})
}

func TestMainTCPListenError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg := writeTempFile(t, "integrations: []")
	defer os.Remove(cfg)
	cmd := runMainCmd("-config", cfg, "-addr", listener.Addr().String())
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "listen:") {
		t.Fatalf("expected TCP listener failure: %v, %s", err, out)
	}
}

func TestListenerLimits(t *testing.T) {
	oldRead, oldHeader, oldIdle := *readTimeout, *readHeaderTimeout, *idleTimeout
	t.Cleanup(func() { *readTimeout, *readHeaderTimeout, *idleTimeout = oldRead, oldHeader, oldIdle })
	*readTimeout = 0
	srv := newHTTPServer(":0")
	if srv.ReadHeaderTimeout != 10*time.Second || srv.IdleTimeout != 90*time.Second {
		t.Error("missing default limits")
	}
	*readHeaderTimeout = 4 * time.Second
	*idleTimeout = time.Minute
	srv = newHTTPServer(":0")
	if srv.ReadHeaderTimeout != 4*time.Second || srv.IdleTimeout != time.Minute {
		t.Error("ignored listener limits")
	}
	*readTimeout = 2 * time.Second
	srv = newHTTPServer(":0")
	if srv.ReadHeaderTimeout != 2*time.Second || srv.IdleTimeout != 2*time.Second {
		t.Error("overrode shorter read timeout")
	}
	for _, flag := range []string{"-read-header-timeout=0", "-idle-timeout=-1s"} {
		out, err := runMainCmd(flag, "-version").CombinedOutput()
		if err == nil || !strings.Contains(string(out), "must be positive") {
			t.Fatalf("invalid %s: %v %s", flag, err, out)
		}
	}
}

func TestInternalRouteIsolation(t *testing.T) {
	var calls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	i := &Integration{Name: "internal-check", Destination: backend.URL, InRateLimit: 100, OutRateLimit: 100}
	if err := AddIntegration(i); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(i.Name) })
	old, user, pass := *enableMetrics, *metricsUser, *metricsPass
	t.Cleanup(func() { *enableMetrics, *metricsUser, *metricsPass = old, user, pass })
	*metricsUser, *metricsPass = "internal", "password"
	handler := newHTTPServer("").Handler
	for _, tc := range []struct {
		method, path string
		enabled      bool
		want         int
	}{
		{"GET", "/_at_internal/metrics", false, 404},
		{"GET", "/_at_internal/metrics/", true, 404},
		{"GET", "/_at_internal%2fmetrics", false, 404},
		{"GET", "/_at_internal", true, 404},
		{"GET", "/_at_internal/missing", true, 404},
		{"GET", "/_at_internal/metrics", true, 401},
		{"HEAD", "/_at_internal/metrics", true, 401},
		{"POST", "/_at_internal/healthz", true, 405},
		{"POST", "/_at_internal/metrics", true, 405},
		{"HEAD", "/_at_internal/healthz", false, 200},
		{"GET", "/_at_internal_other", true, 204},
		{"GET", "/unrelated/../target", true, 400},
	} {
		*enableMetrics = tc.enabled
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, "http://gateway"+tc.path, nil)
		req.Header.Set("X-AT-Int", i.Name)
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s %s enabled=%t: got %d, want %d", tc.method, tc.path, tc.enabled, rec.Code, tc.want)
		}
		if tc.want == 405 && rec.Header().Get("Allow") != "GET, HEAD" {
			t.Error("missing allowed methods")
		}
		if tc.want != 204 && tc.want != 400 && rec.Header().Get("Cache-Control") != "no-store" {
			t.Error("cacheable internal response")
		}
	}
	if calls.Load() != 1 {
		t.Errorf("unexpected upstream requests: %d", calls.Load())
	}
}

func TestMetricsPasswordSource(t *testing.T) {
	t.Setenv("TEST_METRICS_SECRET", "secret")
	t.Setenv("TEST_METRICS_EMPTY", "")
	for _, tc := range []struct {
		user, pass, ref, want string
		valid                 bool
	}{
		{"", "", "", "", true},
		{"admin", "secret", "", "secret", true},
		{"admin", "", "env:TEST_METRICS_SECRET", "secret", true},
		{"admin", "", "env:TEST_METRICS_EMPTY", "", false},
		{"admin", "secret", "env:TEST_METRICS_SECRET", "", false},
		{"admin", "", "private:reference", "", false},
		{"admin:name", "secret", "", "", false},
		{"", "", "env:TEST_METRICS_SECRET", "", false},
	} {
		got, err := metricsPassword(tc.user, tc.pass, tc.ref)
		if got != tc.want || (err == nil) != tc.valid || err != nil && strings.Contains(err.Error(), "private") {
			t.Errorf("unexpected metrics source validation: %v", err)
		}
	}
}

func TestMainMetricsPasswordReference(t *testing.T) {
	cfg := writeTempFile(t, "integrations: []")
	defer os.Remove(cfg)
	addr := freeAddr(t)
	cmd := runMainCmd("-addr", addr, "-config", cfg, "-metrics-user", "scraper", "-metrics-pass-ref", "env:TEST_SCRAPE_PASSWORD")
	cmd.Env = append(cmd.Env, "TEST_SCRAPE_PASSWORD=from-env")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitForHTTP(t, cmd, addr)
	for _, tc := range []struct {
		path, pass string
		want       int
	}{
		{"/library-status", "", 404},
		{"/_at_internal/metrics", "", 401},
		{"/_at_internal/metrics", "wrong", 401},
		{"/_at_internal/metrics", "from-env", 200},
	} {
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.pass != "" {
			req.SetBasicAuth("scraper", tc.pass)
		}
		res, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != tc.want {
			t.Errorf("%s: got %d, want %d", tc.path, res.StatusCode, tc.want)
		}
	}
}
