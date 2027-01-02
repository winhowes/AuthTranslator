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
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/fsnotify/fsnotify"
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
	rl := testRedisLimiter(t, 1, time.Hour, "", "127.0.0.1:1", "", time.Second)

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

func TestAllowRedisErrorResponse(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Second, "", "127.0.0.1:1", "", time.Second)
	t.Cleanup(rl.Stop)
	srv, cli := net.Pipe()
	rl.conns <- cli
	go func() {
		br := bufio.NewReader(srv)
		readRedisRequest(br)
		srv.Write([]byte("-ERR fail\r\n"))
		srv.Close()
	}()
	if ok, _, err := rl.allowRedis("k"); err == nil || ok {
		t.Fatalf("expected error response, got ok=%v err=%v", ok, err)
	}
}

func TestAllowRedisSuccess(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Second, "", "127.0.0.1:1", "", time.Second)
	t.Cleanup(rl.Stop)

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

	ok, _, err := rl.allowRedis("k")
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
	rl := testRedisLimiter(t, 1, time.Second, "", "127.0.0.1:1", "", time.Second)
	t.Cleanup(rl.Stop)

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

	if ok, _, err := rl.allowRedis("k"); err == nil || ok {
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

	rl := testRedisLimiter(t, 1, time.Second, "", ln.Addr().String(), "", time.Second)
	rl.conns = nil
	t.Cleanup(rl.Stop)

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

	ok, _, err := rl.allowRedis("k")
	if err != nil {
		t.Fatalf("allowRedis returned error: %v", err)
	}
	if !ok {
		t.Fatal("expected allowRedis to return true")
	}
	<-done
}

func TestAllowRedisTokenBucketErrorClosesConnection(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Second, "token_bucket", "127.0.0.1:1", "", time.Second)
	t.Cleanup(rl.Stop)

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

	if ok, _, err := rl.allowRedis("k"); err == nil || ok {
		t.Fatalf("expected error response, got ok=%v err=%v", ok, err)
	}
	<-done
	if !rc.closed.Load() {
		t.Fatal("expected connection to be closed")
	}
}

func TestAllowRedisTokenBucket(t *testing.T) {
	rl := testRedisLimiter(t, 2, time.Second, "token_bucket", "127.0.0.1:1", "", time.Second)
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
	ok, _, err := rl.checkRedisBucket(cli, "k", "take")
	if err != nil {
		t.Fatalf("checkRedisBucket error: %v", err)
	}
	if !ok {
		t.Fatal("expected token bucket allow")
	}
	<-done
}

func TestAllowRedisTokenBucketReject(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Hour, "token_bucket", "127.0.0.1:1", "", time.Second)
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
		srv.Write([]byte(":-3600000\r\n"))
	}()
	ok, wait, err := rl.checkRedisBucket(cli, "k", "take")
	if err != nil {
		t.Fatalf("checkRedisBucket error: %v", err)
	}
	if ok || wait != time.Hour {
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
			rl := testRedisLimiter(t, 1, tc.window, "token_bucket", "127.0.0.1:1", "", time.Second)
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

			ok, _, err := rl.checkRedisBucket(cli, "k", "take")
			if err != nil {
				t.Fatalf("checkRedisBucket error: %v", err)
			}
			if !ok {
				t.Fatal("expected token bucket allow")
			}
			<-done
		})
	}
}

func TestAllowRedisLeakyBucketPoolFullClosesConnection(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Second, "leaky_bucket", "127.0.0.1:1", "", time.Second)
	rl.conns = make(chan net.Conn, 1)
	t.Cleanup(rl.Stop)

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

	ok, _, err := rl.allowRedis("k")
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
	rl := testRedisLimiter(t, 1, time.Hour, "leaky_bucket", "127.0.0.1:1", "", time.Second)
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
		srv.Write([]byte(":-3600000\r\n"))
	}()
	ok, wait, err := rl.checkRedisBucket(cli, "k", "take")
	if err != nil {
		t.Fatalf("checkRedisBucket error: %v", err)
	}
	if ok || wait != time.Hour {
		t.Fatal("expected leaky bucket reject")
	}
	<-done
}

func TestAllowRedisLeakyBucketAllow(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Hour, "leaky_bucket", "127.0.0.1:1", "", time.Second)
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
	ok, _, err := rl.checkRedisBucket(cli, "k", "take")
	if err != nil {
		t.Fatalf("checkRedisBucket error: %v", err)
	}
	if !ok {
		t.Fatal("expected leaky bucket allow")
	}
	<-done
}

func TestAllowRedisLeakyBucketErrorClosesConnection(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Second, "leaky_bucket", "127.0.0.1:1", "", time.Second)
	t.Cleanup(rl.Stop)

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

	if ok, _, err := rl.allowRedis("k"); err == nil || ok {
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
			rl := testRedisLimiter(t, 1, tc.window, "leaky_bucket", "127.0.0.1:1", "", time.Second)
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

			ok, _, err := rl.checkRedisBucket(cli, "k", "take")
			if err != nil {
				t.Fatalf("checkRedisBucket error: %v", err)
			}
			if !ok {
				t.Fatal("expected leaky bucket allow")
			}
			<-done
		})
	}
}

func TestRetryAfterRedisTLSUsesCAFile(t *testing.T) {
	cert, _ := generateTLSFiles(t)

	rl := testRedisLimiter(t, 1, time.Second, "", "rediss://127.0.0.1:1", cert, 10*time.Millisecond)
	t.Cleanup(rl.Stop)
	if _, err := rl.retryAfterRedis("k"); err == nil {
		t.Fatal("expected TLS dial error")
	}
}

func TestRetryAfterRedisErrorResponse(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Second, "", "127.0.0.1:1", "", time.Second)
	t.Cleanup(rl.Stop)
	srv, cli := net.Pipe()
	rl.conns <- cli
	done := make(chan struct{})
	go func() {
		defer func() { srv.Close(); close(done) }()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || len(args) != 5 || args[0] != redisFixedWait || args[2] != "k" {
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
	rl := testRedisLimiter(t, 1, time.Second, "", "127.0.0.1:1", "", time.Second)
	t.Cleanup(rl.Stop)
	srv, cli := net.Pipe()
	rl.conns <- cli
	done := make(chan struct{})
	go func() {
		defer func() { srv.Close(); close(done) }()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || len(args) != 5 || args[0] != redisFixedWait || args[2] != "k" {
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
	rl := testRedisLimiter(t, 1, time.Second, "", "127.0.0.1:1", "", time.Second)
	rl.conns = make(chan net.Conn, 1)
	t.Cleanup(rl.Stop)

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
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || len(args) != 5 || args[0] != redisFixedWait || args[2] != "k" {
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

func TestRetryAfterRedisClampsNegativeTTL(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Second, "", "127.0.0.1:1", "", time.Second)
	t.Cleanup(rl.Stop)

	srv, cli := net.Pipe()
	rl.conns <- cli
	done := make(chan struct{})
	go func() {
		defer func() { srv.Close(); close(done) }()
		br := bufio.NewReader(srv)
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || len(args) != 5 || args[0] != redisFixedWait || args[2] != "k" {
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

	rl := testRedisLimiter(t, 1, time.Second, "", ln.Addr().String(), "", time.Second)
	rl.conns = nil
	t.Cleanup(rl.Stop)

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(conn)
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || len(args) != 5 || args[0] != redisFixedWait || args[2] != "k" {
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
	rl := testRedisLimiter(t, 1, time.Second, "", "127.0.0.1:1", "", 10*time.Millisecond)
	t.Cleanup(rl.Stop)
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
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || len(args) != 5 || args[0] != redisFixedWait || args[2] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		c.Write([]byte(":42\r\n"))
	}()

	rl := testRedisLimiter(t, 1, time.Second, "", "redis://user:pw@"+ln.Addr().String(), "", time.Second)
	t.Cleanup(rl.Stop)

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
		if cmd, args := parseRedisCommand(t, br); cmd != "EVAL" || len(args) != 5 || args[0] != redisFixedWait || args[2] != "k" {
			t.Errorf("unexpected command %s %v", cmd, args)
			return
		}
		c.Write([]byte(":7\r\n"))
	}()

	rl := testRedisLimiter(t, 1, time.Second, "", "redis://:pw@"+ln.Addr().String(), "", time.Second)
	t.Cleanup(rl.Stop)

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

	rl := testRedisLimiter(t, 1, time.Second, "", "redis://user:pw@"+ln.Addr().String(), "", time.Second)
	t.Cleanup(rl.Stop)

	if _, err := rl.retryAfterRedis("k"); err == nil {
		t.Fatal("expected auth error")
	}
	<-done
}

func TestAllowRedisDialError(t *testing.T) {
	rl := testRedisLimiter(t, 1, time.Second, "", "127.0.0.1:1", "", 10*time.Millisecond)
	t.Cleanup(rl.Stop)
	if _, _, err := rl.allowRedis("k"); err == nil {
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

	rl := testRedisLimiter(t, 1, time.Second, "", "redis://user:pw@"+ln.Addr().String(), "", time.Second)
	t.Cleanup(rl.Stop)

	if _, _, err := rl.allowRedis("k"); err == nil {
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
	if os.Getenv("GO_TEST_CLOSED_WATCH") == "1" {
		newWatcher = func() (fileWatcher, error) {
			mw := &mockWatcher{events: make(chan fsnotify.Event), errors: make(chan error)}
			close(mw.events)
			return mw, nil
		}
	}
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
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "cfg*.yaml")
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
	return runMainCmdContext(context.Background(), args...)
}

func runMainCmdContext(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=TestMainHelper", "--"}, args...)...)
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
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(upstream.Close)
	dir := t.TempDir()
	cfg, al, dl := dir+"/config", dir+"/allow", dir+"/deny"
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	route := fmt.Sprintf(`{"integrations":[{"name":"test","destination":%q}]}`, upstream.URL)
	write(cfg, route)
	write(al, "[]")
	write(dl, "[]")
	logs, err := os.Create(dir + "/test.log")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logs.Close() })
	addr := freeAddr(t)
	cmd := runMainCmd("-config", cfg, "-allowlist", al, "-denylist", dl, "-addr", addr, "-watch")
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitForHTTP(t, cmd, addr)

	client := http.Client{Timeout: time.Second}
	check := func(want int) {
		t.Helper()
		got := 0
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
			req, err := http.NewRequest("GET", "http://"+addr+"/data", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "test"
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			got = resp.StatusCode
			if got == want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		data, _ := os.ReadFile(logs.Name())
		t.Fatalf("proxy returned %d, want %d\n%s", got, want, data)
	}
	check(http.StatusNoContent)
	// Revoke access as soon as the listener is ready. No startup sleep.
	write(al, `[{"integration":"test","callers":[]}]`)
	check(http.StatusForbidden)
	write(cfg, "{")
	for deadline := time.Now().Add(4 * time.Second); ; {
		data, err := os.ReadFile(logs.Name())
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("reload failed; keeping existing configuration")) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("missing reload failure: %s", data)
		}
		time.Sleep(20 * time.Millisecond)
	}
	check(http.StatusForbidden)
	// Fix the configuration and atomically publish the new policy.
	write(cfg, route)
	write(al+".next", "[]")
	if err := os.Rename(al+".next", al); err != nil {
		t.Fatal(err)
	}
	check(http.StatusNoContent)
}

func TestMainWatchFailure(t *testing.T) {
	dir := t.TempDir()
	cfg := dir + "/config"
	if err := os.WriteFile(cfg, []byte(`{"integrations":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		file, message string
		stop          bool
	}{{dir + "/missing/config", "configuration watch setup failed", false}, {cfg, "configuration watcher stopped unexpectedly", true}} {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		cmd := runMainCmdContext(ctx, "-config", tc.file, "-allowlist=", "-denylist=", "-watch", "-addr", "127.0.0.1:0")
		if tc.stop {
			cmd.Env = append(cmd.Env, "GO_TEST_CLOSED_WATCH=1")
		}
		out, err := cmd.CombinedOutput()
		cancel()
		if err == nil || !bytes.Contains(out, []byte(tc.message)) {
			t.Fatalf("expected %q, got %v: %s", tc.message, err, out)
		}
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
	upstream := startUpgradeServer(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			websocket.Handler(func(c *websocket.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if err := websocket.Message.Send(c, "authorized"); err != nil {
					t.Error(err)
				}
			}).ServeHTTP(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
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
	for _, flag := range []string{"-max_body_size=-1", "-secret-refresh=-1s", "-read-timeout=-1s", "-write-timeout=-1s"} {
		out, err := runMainCmd(flag, "-version").CombinedOutput()
		if err == nil || !strings.Contains(string(out), "must be nonnegative") {
			t.Fatalf("invalid %s: %v %s", flag, err, out)
		}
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

func TestMainInvalidRedisSettings(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		message string
	}{
		{[]string{"-redis-addr-ref", "env:INVALID_REDIS_SETTINGS"}, "rediss://"},
		{[]string{"-redis-addr", "redis://:private@host:6379", "-redis-addr-ref", "env:INVALID_REDIS_SETTINGS"}, "choose one"},
		{[]string{"-redis-timeout", "0"}, "-redis-timeout must be positive"},
	} {
		cmd := runMainCmd(append(tc.args, "-config", t.TempDir()+"/missing")...)
		cmd.Env = append(cmd.Env, "INVALID_REDIS_SETTINGS=redis://:private@cache.example:6379")
		if out, err := cmd.CombinedOutput(); err == nil || strings.Contains(string(out), "private") || !strings.Contains(string(out), tc.message) {
			t.Fatalf("expected redacted Redis startup error, got %v %s", err, out)
		}
	}
}

func TestMainRedisAddressReference(t *testing.T) {
	cache := miniredis.RunT(t)
	cache.RequireUserAuth("proxy", "test-password")
	var calls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(backend.Close)
	cfg := writeTempFile(t, fmt.Sprintf(`integrations:
  - name: cached
    destination: %s
    in_rate_limit: 1
`, backend.URL))
	defer os.Remove(cfg)
	addr := freeAddr(t)
	cmd := runMainCmd("-addr", addr, "-config", cfg, "-redis-addr-ref", "env:PROXY_TEST_REDIS")
	cmd.Env = append(cmd.Env, "PROXY_TEST_REDIS=redis://proxy:test-password@"+cache.Addr()+"/4")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitForHTTP(t, cmd, addr)
	client := &http.Client{Timeout: 3 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	for _, want := range []int{http.StatusNoContent, http.StatusTooManyRequests} {
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-AT-Int", "cached")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("got %d want %d", resp.StatusCode, want)
		}
	}
	if calls.Load() != 1 || len(cache.DB(4).Keys()) != 1 || len(cache.DB(0).Keys()) != 0 {
		t.Fatal("expected one upstream request and one counter in DB 4")
	}
}

func TestMainCheckConfiguration(t *testing.T) {
	run := func(config, allow, deny string, extra ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := runMainCmdContext(ctx, "-check", "-watch", "-addr", "not-a-listener", "-config", config, "-allowlist", allow, "-denylist", deny)
		cmd.Args = append(cmd.Args, extra...)
		cmd.Env = append(cmd.Env, "GO_TEST_CLOSED_WATCH=1")
		output, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			t.Fatalf("configuration check tried to serve: %v", ctx.Err())
		}
		return strings.Join(strings.Fields(string(output)), " "), err
	}
	config := writeTempFile(t, `integrations:
  - name: Public
    destination: https://local.example/private-path?key=private-query
    incoming_auth: [{type: passthrough}]
  - name: events
    destination: wss://events.example.com
    incoming_auth:
      - type: token
        params: {header: X-Token, secrets: [env:PRIVATE_REFERENCE]}
    outgoing_auth:
      - type: jwt
        params: {algorithm: HS256, subject_from_caller: true, secrets: [env:PRIVATE_SIGNING_KEY]}
  - name: blocked
    destination: http://localhost:8999
  - name: identified
    destination: https://example.com
    incoming_auth:
      - type: basic
        params: {secrets: [env:PRIVATE_BASIC]}
`)
	allow := writeTempFile(t, `- integration: blocked
  callers: []
- integration: events
  callers:
    - id: private-user
      rules:
        - path: /feed
          methods: {GET: {}}
- integration: identified
  callers:
    - id: private-user
      rules:
        - path: /feed
          methods: {GET: {}}
`)
	deny := writeTempFile(t, `- integration: public
  callers:
    - id: "*"
      rules:
        - path: /admin
          methods: {GET: {}}
`)
	out, err := run(config, allow, deny)
	if err != nil {
		t.Fatalf("check failed: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Configuration valid",
		"integrations=4",
		"blocked incoming=none outgoing=none allowlist=block-all",
		"events incoming=token outgoing=jwt allowlist=1 denylist=off",
		"public incoming=passthrough outgoing=none allowlist=off denylist=1",
		"public has no incoming authentication",
		"events cannot match named callers",
		"events outgoing_auth[0] (jwt) needs a caller ID",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(strings.ToLower(out), "private") || strings.Contains(out, "identified cannot") || strings.Contains(out, "reloading") || strings.Index(out, "blocked") > strings.Index(out, "events") {
		t.Fatalf("unexpected report: %s", out)
	}
	out, err = run("../examples/config.yaml", "../examples/allowlist.yaml", "../examples/denylist.yaml")
	if err != nil || !strings.Contains(out, "slack incoming=token outgoing=token") || strings.Contains(out, "warning") {
		t.Fatalf("unexpected sample report: %s, %v", out, err)
	}
	out, err = run("private-config", "private-allow", "private-deny",
		"-config-url", "file://"+config, "-allowlist-url", "file://"+allow, "-denylist-url", "file://"+deny,
		"-enable-http3", "-disable_x_at_int", "-x_at_int_host", "private-host",
		"-log-format", "private-format", "-log-level", "private-level")
	if err != nil || strings.Contains(out, "private") {
		t.Fatalf("expected advisory warnings without flag values: %v, %s", err, out)
	}
	for _, want := range []string{
		"-config-url overrides -config", "-allowlist-url overrides -allowlist", "-denylist-url overrides -denylist",
		"-watch has no local files", "SIGHUP", "-enable-http3 has no effect", "-disable_x_at_int overrides -x_at_int_host",
		"Unknown -log-format. Using text", "Unknown -log-level. Using INFO",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	cert, key := generateTLSFiles(t)
	out, err = run("../examples/config.yaml", "file://"+writeTempFile(t, "[]"), "",
		"-enable-http3", "-tls-cert", cert, "-tls-key", key, "-log-format", " JSON ", "-log-level", " warning ")
	if err != nil || strings.Contains(out, "warning") {
		t.Fatalf("unexpected settings warning: %v, %s", err, out)
	}
	out, err = run(config, "", "", "private-argument")
	if err == nil || !strings.Contains(out, "-config") || strings.Contains(out, "private-argument") {
		t.Fatalf("silent positional argument or sensitive diagnostic: %v, %q", err, out)
	}
	bad := writeTempFile(t, `integrations:
  - name: events
    destination: https://local.example/
    outgoing_auth:
      - type: token
        params: {header: Authorization, secrets: [bad:never-print-this]}
`)
	out, err = run(bad, "", "")
	if err == nil || !strings.Contains(out, "events") || !strings.Contains(out, "outgoing_auth[0]") || !strings.Contains(out, "env:NAME") || strings.Contains(out, "never-print-this") || strings.Contains(out, "Configuration valid") {
		t.Fatalf("missing safe guidance in %q, %v", out, err)
	}
}

func TestCheckAuthentication(t *testing.T) {
	token := AuthPluginConfig{Type: "token", Params: map[string]any{"secrets": []string{"env:PRIVATE"}}}
	named := AuthPluginConfig{Type: "token", Params: map[string]any{"secrets": []string{"env:PRIVATE"}, "caller_id": "private-caller"}}
	privateHeader := AuthPluginConfig{Type: "token", Params: map[string]any{"header": "X-PRIVATE", "secrets": []string{"env:PRIVATE"}}}
	verify := AuthPluginConfig{Type: "jwt", Params: map[string]any{"secrets": []string{"env:KEY"}, "algorithm": "HS256"}}
	introspect := AuthPluginConfig{Type: "oauth2", Params: map[string]any{"introspection_url": "https://private.example/introspect", "client_id": "private", "client_secret": "env:PRIVATE"}}
	google := AuthPluginConfig{Type: "google_oidc", Params: map[string]any{"audience": "private"}}
	sign := AuthPluginConfig{Type: "jwt", Params: map[string]any{"secrets": []string{"env:KEY"}, "subject_from_caller": true, "header": "X-Assertion"}}
	exchange := AuthPluginConfig{Type: "oauth2", Params: map[string]any{"token_url": "https://private.example/token", "grant_type": "token_exchange", "subject_token_from_caller": true}}
	pass := AuthPluginConfig{Type: "passthrough"}
	for _, tc := range []struct {
		desc     string
		in, out  []AuthPluginConfig
		warnings []string
	}{
		{"anonymous token", []AuthPluginConfig{token}, []AuthPluginConfig{sign, exchange}, []string{"outgoing_auth[0] (jwt) needs a caller ID", "outgoing_auth[1] (oauth2) needs a verified caller token"}},
		{"named token can sign", []AuthPluginConfig{named}, []AuthPluginConfig{sign, exchange}, []string{"outgoing_auth[1] (oauth2) needs a verified caller token"}},
		{"same default", []AuthPluginConfig{token, verify}, []AuthPluginConfig{exchange}, []string{"incoming_auth[1] (jwt) needs a header removed by incoming_auth[0] (token)"}},
		{"case insensitive", []AuthPluginConfig{privateHeader, {Type: "slack_signature", Params: map[string]any{"secrets": []string{"env:SIG"}, "ts_header": "x-private"}}}, nil, []string{"incoming_auth[1] (slack_signature) needs a header removed by incoming_auth[0] (token)"}},
		{"passthrough", []AuthPluginConfig{pass}, []AuthPluginConfig{pass}, []string{"has no incoming authentication"}},
		{"separate headers", []AuthPluginConfig{privateHeader, verify}, []AuthPluginConfig{exchange, sign}, nil},
		{"introspection", []AuthPluginConfig{introspect}, []AuthPluginConfig{exchange, sign}, nil},
		{"google", []AuthPluginConfig{google}, []AuthPluginConfig{exchange, sign}, nil},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			i := &Integration{Name: "api", Destination: "https://api.example.org", IncomingAuth: tc.in, OutgoingAuth: tc.out}
			if err := prepareIntegration(i); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(i.stop)
			var report strings.Builder
			i.checkAuthentication(&report)
			out := report.String()
			if strings.Contains(strings.ToLower(out), "private") || strings.Contains(out, "env:") || strings.Count(out, "warning") != len(tc.warnings) {
				t.Fatalf("unexpected warnings %q", out)
			}
			for _, w := range tc.warnings {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q from %q", w, out)
				}
			}
		})
	}
}

func TestCheckCredentialSelection(t *testing.T) {
	for _, tc := range []struct{ mode, header, want string }{
		{"sticky", "X-Client", "need a caller ID"},
		{"sticky_header", "x-at-affinity", "removes X-AT-Affinity"},
		{"invalid", "X-Client", "credential_selection must be"},
	} {
		refs := []string{"env:PRIVATE_A", "env:PRIVATE_B"}
		i := &Integration{Name: "checked", Destination: "https://example.org", CredentialSelection: tc.mode,
			IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{"secrets": refs, "header": tc.header}}},
			OutgoingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{"secrets": refs}}}}
		var report strings.Builder
		if err := prepareIntegration(i); err != nil {
			report.WriteString(err.Error())
		} else {
			t.Cleanup(i.stop)
			i.checkAuthentication(&report)
		}
		if text := report.String(); !strings.Contains(text, tc.want) || strings.Contains(text, "PRIVATE") {
			t.Fatal(text)
		}
	}
}

// Use separate proxy processes. A process-local mutex or access-token
// cache cannot provide coordination or make this test survive a restart.
func TestMainRefreshStore(t *testing.T) {
	for _, mode := range []string{"redis", "file"} {
		t.Run(mode, func(t *testing.T) {
			var issued, forwarded atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/refresh" {
					n := issued.Add(1)
					if r.PostFormValue("refresh_token") != fmt.Sprintf("refresh-%d", n-1) || r.PostFormValue("grant_type") != "refresh_token" {
						t.Errorf("replayed or skipped refresh token at exchange %d", n)
						http.Error(w, "invalid_grant", 400)
						return
					}
					fmt.Fprintf(w, `{"access_token":"for-%s","refresh_token":"refresh-%d","expires_in":3600}`, r.PostFormValue("scope"), n)
					return
				}
				forwarded.Add(1)
				if r.Header.Get("Authorization") != "Bearer for-"+strings.TrimPrefix(r.URL.Path, "/") {
					t.Error("sent the access token for another scope")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(server.Close)
			var flags []string
			var cache *miniredis.Miniredis
			if mode == "redis" {
				ca, key := generateTLSFiles(t)
				pair, err := tls.LoadX509KeyPair(ca, key)
				if err != nil {
					t.Fatal(err)
				}
				cache, err = miniredis.RunTLS(&tls.Config{Certificates: []tls.Certificate{pair}})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(cache.Close)
				cache.RequireUserAuth("proxy", "test-password")
				t.Setenv("PROXY_REFRESH_REDIS", "rediss://proxy:test-password@"+cache.Addr()+"/4")
				flags = []string{"-redis-addr-ref", "env:PROXY_REFRESH_REDIS", "-redis-ca", ca}
			} else {
				flags = []string{"-oauth-refresh-store", "file:" + t.TempDir()}
			}
			t.Setenv("PROXY_REFRESH_SEED", "refresh-0")
			start := func(t *testing.T, scope string) string {
				t.Helper()
				cfg := writeTempFile(t, fmt.Sprintf(`integrations:
  - name: service
    destination: %s
    outgoing_auth:
      - type: oauth2
        params:
          token_url: %s/refresh
          client_id: orders
          refresh_token: env:PROXY_REFRESH_SEED
          scope: %s
`, server.URL, server.URL, scope))
				addr := freeAddr(t)
				cmd := runMainCmd(append([]string{"-addr", addr, "-config", cfg}, flags...)...)
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				waitForHTTP(t, cmd, addr)
				return "http://" + addr + "/" + scope
			}
			request := func(t *testing.T, endpoint string) {
				client := http.Client{Timeout: 5 * time.Second}
				defer client.CloseIdleConnections()
				for range 2 {
					req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
					if err != nil {
						t.Error(err)
						return
					}
					req.Header.Set("X-AT-Int", "service")
					res, err := client.Do(req)
					if err != nil {
						t.Error(err)
						return
					}
					res.Body.Close()
					if res.StatusCode != 204 {
						t.Errorf("expected 204, got %d", res.StatusCode)
						return
					}
				}
			}
			t.Run("replicas", func(t *testing.T) {
				a, b, c := start(t, "read"), start(t, "write"), start(t, "read")
				var wg sync.WaitGroup
				for _, endpoint := range []string{a, b, c} {
					wg.Go(func() { request(t, endpoint) })
				}
				wg.Wait()
			})
			t.Run("restart", func(t *testing.T) { request(t, start(t, "read")) })
			want := int32(4)
			if cache != nil {
				want = 2 // one exchange per requested scope, including after restart
			}
			if issued.Load() != want || forwarded.Load() != 8 {
				t.Fatalf("expected %d exchanges and eight requests, got %d and %d", want, issued.Load(), forwarded.Load())
			}
			if cache != nil {
				// Only the access entries expire. A fresh process must advance
				// the original chain, even after both scoped tokens are gone.
				cache.FastForward(time.Hour)
				t.Run("expired", func(t *testing.T) { request(t, start(t, "read")) })
				if issued.Load() != 3 || forwarded.Load() != 10 {
					t.Fatal("failed to keep the rotated refresh token through access expiry")
				}
			}
		})
	}
}

func TestMainCheckRefreshStore(t *testing.T) {
	state := filepath.Join(t.TempDir(), "oauth-private-directory")
	cfg := writeTempFile(t, `integrations:
  - name: jobs
    destination: https://service.example
    outgoing_auth:
      - type: oauth2
        params: {token_url: https://example.org/token, refresh_token: "env:PRIVATE_REFRESH_SEED"}
`)
	for _, tc := range []struct {
		args         []string
		name, access string
	}{
		{nil, "memory", "memory"},
		{[]string{"-redis-addr", "127.0.0.1:1"}, "redis", "redis"},
		{[]string{"-redis-addr", "127.0.0.1:1", "-oauth-access-cache", "memory"}, "redis", "memory"},
		{[]string{"-redis-addr", "127.0.0.1:1", "-oauth-refresh-store", "memory"}, "memory", "memory"},
		{[]string{"-oauth-refresh-store", "file:" + state}, "file", "memory"},
	} {
		cmd := runMainCmd(append([]string{"-check", "-config", cfg}, tc.args...)...)
		body, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(body, []byte("oauth_refresh_store="+tc.name)) ||
			!bytes.Contains(body, []byte("oauth_access_cache="+tc.access)) || bytes.Contains(body, []byte("PRIVATE_REFRESH_SEED")) || bytes.Contains(body, []byte(state)) {
			t.Fatalf("check failed for %s: %s %v", tc.name, body, err)
		}
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal("-check created OAuth refresh storage", err)
	}
	for _, flag := range []string{"-oauth-refresh-store", "-oauth-access-cache"} {
		cmd := runMainCmd("-check", "-config", cfg, flag, "redis")
		if b, err := cmd.CombinedOutput(); err == nil || !bytes.Contains(b, []byte("requires -redis-addr")) {
			t.Fatalf("accepted missing Redis with %s: %s", flag, b)
		}
	}
}
