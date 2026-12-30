package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestRedisCmdInt(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	go func() {
		br := bufio.NewReader(srv)
		// read request
		if _, err := br.ReadBytes('\n'); err != nil {
			return
		}
		if _, err := br.ReadBytes('\n'); err != nil {
			return
		}
		srv.Write([]byte(":5\r\n"))
	}()

	n, err := redisCmdInt(cli, "INCR", "key")
	if err != nil {
		t.Fatalf("redisCmdInt error: %v", err)
	}
	if n != 5 {
		t.Fatalf("redisCmdInt returned %d, want 5", n)
	}
}

func TestRedisCmdIntError(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("-ERR fail\r\n"))
	}()

	_, err := redisCmdInt(cli, "INCR", "key")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestRedisCmdIntUnexpected(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("?what\r\n"))
	}()

	if _, err := redisCmdInt(cli, "PING"); err == nil {
		t.Fatal("expected error for unexpected prefix")
	}
}

func TestRedisCmdOK(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("+OK\r\n"))
	}()

	if err := redisCmd(cli, "PING"); err != nil {
		t.Fatalf("redisCmd error: %v", err)
	}
}

func TestRedisCmdError(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("-ERR nope\r\n"))
	}()

	if err := redisCmd(cli, "PING"); err == nil {
		t.Fatal("expected error")
	}
}

func TestRedisCmdUnexpected(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("?bad\r\n"))
	}()

	if err := redisCmd(cli, "PING"); err == nil {
		t.Fatal("expected error for unexpected prefix")
	}
}

type errConn struct{}

func (errConn) Read(b []byte) (int, error)       { return 0, io.EOF }
func (errConn) Write(b []byte) (int, error)      { return 0, fmt.Errorf("write fail") }
func (errConn) Close() error                     { return nil }
func (errConn) LocalAddr() net.Addr              { return nil }
func (errConn) RemoteAddr() net.Addr             { return nil }
func (errConn) SetDeadline(time.Time) error      { return nil }
func (errConn) SetReadDeadline(time.Time) error  { return nil }
func (errConn) SetWriteDeadline(time.Time) error { return nil }

func TestRedisCmdIntWriteError(t *testing.T) {
	if _, err := redisCmdInt(errConn{}, "PING"); err == nil {
		t.Fatal("expected write error")
	}
}

func TestRedisCmdWriteError(t *testing.T) {
	if err := redisCmd(errConn{}, "PING"); err == nil {
		t.Fatal("expected write error")
	}
}

func TestRedisCmdIntReadError(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Close()
	}()
	if _, err := redisCmdInt(cli, "INCR", "key"); err == nil {
		t.Fatal("expected read error")
	}
}

func TestRedisCmdIntLineReadError(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte(":"))
		srv.Close()
	}()
	if _, err := redisCmdInt(cli, "INCR", "key"); err == nil {
		t.Fatal("expected line read error")
	}
}

func TestRedisCmdReadError(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Close()
	}()
	if err := redisCmd(cli, "PING"); err == nil {
		t.Fatal("expected read error")
	}
}

func TestRedisCmdLineReadError(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("+"))
		srv.Close()
	}()
	if err := redisCmd(cli, "PING"); err == nil {
		t.Fatal("expected line read error")
	}
}

func TestRedisCmdStringOK(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("$3\r\nfoo\r\n"))
	}()

	val, err := redisCmdString(cli, "GET", "key")
	if err != nil {
		t.Fatalf("redisCmdString error: %v", err)
	}
	if val != "foo" {
		t.Fatalf("expected foo, got %q", val)
	}
}

func TestRedisCmdStringNil(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("$-1\r\n"))
	}()

	val, err := redisCmdString(cli, "GET", "key")
	if err != nil {
		t.Fatalf("redisCmdString error: %v", err)
	}
	if val != "" {
		t.Fatalf("expected empty string, got %q", val)
	}
}

func TestRedisCmdStringError(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("-ERR nope\r\n"))
	}()

	if _, err := redisCmdString(cli, "GET", "key"); err == nil {
		t.Fatal("expected error")
	}
}

func TestRedisCmdStringUnexpected(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("?bad\r\n"))
	}()

	if _, err := redisCmdString(cli, "GET", "key"); err == nil {
		t.Fatal("expected error for unexpected prefix")
	}
}

func TestRedisCmdStringWriteError(t *testing.T) {
	if _, err := redisCmdString(errConn{}, "PING"); err == nil {
		t.Fatal("expected write error")
	}
}

func TestRedisCmdStringReadError(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Close()
	}()
	if _, err := redisCmdString(cli, "GET", "key"); err == nil {
		t.Fatal("expected read error")
	}
}

func TestRedisCmdStringLineReadError(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("+"))
		srv.Close()
	}()
	if _, err := redisCmdString(cli, "GET", "key"); err == nil {
		t.Fatal("expected line read error")
	}
}

func TestRedisCmdStringInvalidBulkLength(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("$bad\r\n"))
		srv.Close()
	}()
	if _, err := redisCmdString(cli, "GET", "key"); err == nil {
		t.Fatal("expected invalid bulk length error")
	}
}

func TestRedisCmdStringBulkReadError(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("$5\r\nabc"))
		srv.Close()
	}()
	if _, err := redisCmdString(cli, "GET", "key"); err == nil {
		t.Fatal("expected bulk read error")
	}
}

func TestRedisCmdStringSimple(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte("+PONG\r\n"))
	}()

	val, err := redisCmdString(cli, "PING")
	if err != nil {
		t.Fatalf("redisCmdString error: %v", err)
	}
	if val != "PONG" {
		t.Fatalf("expected PONG, got %q", val)
	}
}

func TestRedisCmdStringInteger(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	go func() {
		br := bufio.NewReader(srv)
		br.ReadBytes('\n')
		br.ReadBytes('\n')
		srv.Write([]byte(":5\r\n"))
	}()

	val, err := redisCmdString(cli, "INCR", "k")
	if err != nil {
		t.Fatalf("redisCmdString error: %v", err)
	}
	if val != "5" {
		t.Fatalf("expected 5, got %q", val)
	}
}

func TestRedisRejectsMalformedReply(t *testing.T) {
	for _, reply := range []string{"\n", ":1\n", "$-3\r\n", "$2147483647\r\n", "$1\r\na!!"} {
		srv, cli := net.Pipe()
		go func() {
			defer srv.Close()
			_ = readRedisRequest(bufio.NewReader(srv))
			_, _ = srv.Write([]byte(reply))
		}()
		_, err := redisCmdString(cli, "GET", "k")
		cli.Close()
		if err == nil {
			t.Fatalf("accepted %q", reply)
		}
	}
}

type redisBenchConn struct{ net.Conn }

func (redisBenchConn) Write(b []byte) (int, error) { return len(b), nil }
func (redisBenchConn) Read(b []byte) (int, error)  { return copy(b, ":1\r\n"), nil }

// Measure RESP framing and reply parsing without network latency.
func BenchmarkRedisCommand(b *testing.B) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"Counter", []string{"INCR", "integration:caller"}},
		{"Script", []string{"EVAL", `local key=KEYS[1] local n=redis.call("INCR",key) if n==1 or redis.call("PTTL",key)==-1 then redis.call("PEXPIRE",key,ARGV[1]) end return n`, "1", "integration:caller", "10000"}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var conn net.Conn = redisBenchConn{}
			b.ReportAllocs()
			for b.Loop() {
				if n, err := redisCmdInt(conn, tc.args...); err != nil || n != 1 {
					b.Fatal("failed to parse Redis reply", err)
				}
			}
		})
	}
}

type shortRedisConn struct{ net.Conn }

func (shortRedisConn) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestRedisCmdShortWrite(t *testing.T) {
	if err := redisCmd(shortRedisConn{}, "PING"); err != io.ErrShortWrite {
		t.Fatal("ignored a short write", err)
	}
}

func TestRedisInvalidDatabase(t *testing.T) {
	old := *redisAddr
	defer func() { *redisAddr = old }()
	for _, addr := range []string{"redis:///3", "redis://localhost:6379/-1", "redis://localhost:6379/1/2", "redis://localhost:6379/3?db=4"} {
		*redisAddr = addr
		rl := NewRateLimiter(1, time.Second, "")
		if _, err := rl.redisConn(); err == nil || (err.Error() != "invalid Redis address" && err.Error() != "invalid Redis database") {
			t.Errorf("bad database in %s: %v", addr, err)
		}
		rl.Stop()
	}
}

func TestRedisSelectFailureClosesConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	old := *redisAddr
	*redisAddr = "redis://" + ln.Addr().String() + "/9"
	defer func() { *redisAddr = old }()
	rl := NewRateLimiter(1, time.Second, "")
	defer rl.Stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		cmd, args := parseRedisCommand(t, bufio.NewReader(c))
		if cmd != "SELECT" || len(args) != 1 || args[0] != "9" {
			t.Errorf("unexpected command %s %v", cmd, args)
		}
		_, _ = c.Write([]byte("-ERR invalid database\r\n"))
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("failed selection connection left open: %v", err)
		}
	}()
	if conn, err := rl.redisConn(); err == nil || conn != nil {
		t.Fatal("ignored SELECT failure")
	}
	<-done
}
