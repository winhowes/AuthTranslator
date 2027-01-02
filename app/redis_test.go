package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/internal/rotation"
)

func testRedisLimiter(t *testing.T, limit int, window time.Duration, strategy, addr, ca string, timeout time.Duration) *RateLimiter {
	t.Helper()
	cfg, err := configureRedis(addr, "", ca, timeout)
	if err != nil {
		t.Fatal(err)
	}
	return newRateLimiter(limit, window, strategy, cfg)
}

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
		{"FixedWindow", []string{"EVAL", redisFixedWindow, "1", strings.Repeat("d", 105), "60000", "100"}},
		{"TokenBucket", []string{"EVAL", redisBucket, "1", strings.Repeat("d", 105), "100", "60000000000", "token_bucket", "60000", "take"}},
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
	for _, addr := range []string{"redis:///3", "redis://localhost:6379/-1", "redis://localhost:6379/1/2", "redis://localhost:6379/3?db=4"} {
		if _, err := configureRedis(addr, "", "", time.Second); err == nil || (err.Error() != "invalid Redis address" && err.Error() != "invalid Redis database") {
			t.Errorf("bad database in %s: %v", addr, err)
		}
	}
}

func TestRedisSelectFailureClosesConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	rl := testRedisLimiter(t, 1, time.Second, "", "redis://"+ln.Addr().String()+"/9", "", time.Second)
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

func TestRedisConfigurationErrors(t *testing.T) {
	t.Setenv("TEST_REDIS_EMPTY", "")
	t.Setenv("TEST_REDIS_PRIVATE", "redis://:private@proxy.example:6379")
	invalidCA := writeTempFile(t, "not a certificate")
	defer os.Remove(invalidCA)
	for _, tc := range []struct{ addr, ref, ca string }{
		{"foo://localhost:6379", "", ""}, {"://bad", "", ""}, {"redis://", "", ""},
		{"127.0.0.1:1", "env:TEST_REDIS_PRIVATE", ""}, {"", "private:ref", ""}, {"", "env:TEST_REDIS_EMPTY", ""},
		{"", "env:TEST_REDIS_PRIVATE", ""}, {"", "", invalidCA}, {"host:6379", "", invalidCA},
		{"rediss://127.0.0.1:1", "", invalidCA}, {"rediss://localhost:1", "", invalidCA + ".private"},
		{"redis://private@127.0.0.1:6379", "", ""}, {"redis://private:@127.0.0.1:6379", "", ""},
		{"redis://:private@localhost.example:6379", "", ""}, {"redis://:private@example.org:6379", "", ""}, {"redis://:private@192.0.2.1:6379", "", ""},
		{"rediss://:private%zz@cache:6379", "", ""}, {"redis://cache:6379/0#", "", ""}, {"redis://cache:6379/?", "", ""},
		{"rediss://host:6379/%31", "", ""}, {"redis://host:6379//1", "", ""}, {"host:6379/1", "", ""},
		{"private@host:6379", "", ""}, {"host", "", ""}, {":6379", "", ""}, {"host:0", "", ""}, {"host:65536", "", ""},
		{"localhost:private", "", ""}, {"host:6379\n", "", ""}, {"redis://host:6379/?private", "", ""},
	} {
		cfg, err := configureRedis(tc.addr, tc.ref, tc.ca, time.Second)
		if err == nil || cfg != nil || strings.Contains(err.Error(), "private") {
			t.Errorf("expected redacted error for %+v, got %v", tc, err)
		}
	}
	for _, d := range []time.Duration{0, -time.Second} {
		if _, err := configureRedis("127.0.0.1:1", "", "", d); err == nil {
			t.Error("accepted unbounded Redis dial")
		}
	}
}

func TestRedisConfiguration(t *testing.T) {
	if cfg, err := configureRedis("", "", "", time.Second); err != nil || cfg != nil {
		t.Fatal("unexpected Redis backend")
	}
	t.Setenv("TEST_REDIS_URL", "rediss://alice:test%23word@cache.example.org:6380/3")
	cert, _ := generateTLSFiles(t)
	cfg, err := configureRedis("", "env:TEST_REDIS_URL", cert, 5*time.Second)
	if err != nil || cfg.addr != "cache.example.org:6380" || cfg.username != "alice" || cfg.password != "test#word" ||
		cfg.database != "3" || cfg.timeout != 5*time.Second || cfg.tls == nil || cfg.tls.ServerName != "cache.example.org" ||
		cfg.tls.RootCAs == nil || cfg.tls.InsecureSkipVerify {
		t.Fatal("failed to resolve verified Redis TLS settings", err)
	}
	for _, addr := range []string{"redis://redis:6379/", "redis://user:pw@LOCALHOST:6379", "redis://:pw@localhost.:6379", "[::1]:6379", "redis://:pw@[::1]:6379/0", "127.0.0.1:6379"} {
		if cfg, err := configureRedis(addr, "", "", time.Second); err != nil || cfg.tls != nil || cfg.database != "" {
			t.Errorf("invalid plaintext configuration %s, %v", addr, err)
		}
	}
}

func TestRedisRejectsMissingOK(t *testing.T) {
	for _, reply := range []string{"+QUEUED\r\n", ":1\r\n"} {
		srv, cli := net.Pipe()
		go func() {
			defer srv.Close()
			if readRedisRequest(bufio.NewReader(srv)) == nil {
				fmt.Fprint(srv, reply)
			}
		}()
		err := redisCmd(cli, "AUTH", "credential")
		cli.Close()
		if err == nil {
			t.Errorf("accepted acknowledgement %q", reply)
		}
	}
}

type decisionWire struct {
	net.Conn
	reply    string
	commands int
}

func (c *decisionWire) Read(b []byte) (int, error)  { return copy(b, c.reply), nil }
func (c *decisionWire) Write(b []byte) (int, error) { c.commands++; return len(b), nil }
func (*decisionWire) SetDeadline(time.Time) error   { return nil }
func (*decisionWire) Close() error                  { return nil }

func TestRedisDecisionBounds(t *testing.T) {
	for _, reply := range []string{":0\r\n", ":2\r\n", ":-9223372036856\r\n", ":-9223372036854775808\r\n", "+bad\r\n", "$-1\r\n"} {
		if ok, d, err := redisDecision(redisCmdInt(&decisionWire{reply: reply}, "EVAL")); err == nil || ok || d != 0 {
			t.Errorf("accepted invalid decision %q", reply)
		}
	}
	ok, d, err := redisDecision(redisCmdInt(&decisionWire{reply: ":-9223372036855\r\n"}, "EVAL"))
	if err != nil || ok || d != time.Duration(1<<63-1) {
		t.Fatalf("maximum duration overflowed: %v %v %v", ok, d, err)
	}
}

func TestRedisFrameBoundaries(t *testing.T) {
	for _, source := range []string{redisFixedWindow, redisBucket, strings.Repeat("abc\r\n", 1200)} {
		args := []string{"EVAL", source, "1", "key", "", "contains\r\nlines"}
		var storage redisBuffers
		out := appendRedisCommand(storage.frame[:0], args)
		reader := bufio.NewReader(bytes.NewReader(out))
		name, fields := parseRedisCommand(t, reader)
		if name != "EVAL" || !slices.Equal(fields, args[1:]) || reader.Buffered() != 0 {
			t.Fatal("invalid command frame")
		}
	}
}

func TestRedisScriptReplyIsolation(t *testing.T) {
	for i := range 64 {
		if _, err := redisCmdString(&decisionWire{reply: ":bad\n:100\r\n"}, "EVAL", redisBucket); err == nil {
			t.Fatal("malformed reply accepted")
		}
		if _, err := redisCmdString(shortRedisConn{}, "EVAL", redisBucket); err != io.ErrShortWrite {
			t.Fatal("lost short script write")
		}
		wire := &decisionWire{reply: fmt.Sprintf(":%d\r\n", i)}
		if value, err := redisCmdInt(wire, "EVAL", redisFixedWindow); err != nil || value != int64(i) || wire.commands != 1 {
			t.Fatalf("stale reply %d, %v", value, err)
		}
	}
}

type scriptWire struct {
	net.Conn
	requests bytes.Buffer
	replies  []string
}

func (c *scriptWire) Write(p []byte) (int, error) { return c.requests.Write(p) }
func (c *scriptWire) Read(p []byte) (int, error) {
	if len(c.replies) == 0 {
		return 0, io.EOF
	}
	reply := c.replies[0]
	c.replies = c.replies[1:]
	return copy(p, reply), nil
}

func TestRedisScriptCache(t *testing.T) {
	const source = "return 1"
	const id = "e0e1f9fabfc9d4800c877a703b823ac0578ff8db"
	for _, tc := range []struct {
		name, second string
		commands     []string
	}{
		{"hit", ":-25", []string{"EVAL", "EVALSHA", "EVALSHA"}},
		{"flush", "-NOSCRIPT No matching script. Please use EVAL.", []string{"EVAL", "EVALSHA", "EVAL", "EVALSHA"}},
		{"forbidden", "-NOPERM User proxy has no permissions to run the 'evalsha' command", []string{"EVAL", "EVALSHA", "EVAL", "EVAL"}},
		{"unsupported", "-ERR unknown command 'EVALSHA', with args beginning with: private", []string{"EVAL", "EVALSHA", "EVAL", "EVAL"}},
		{"no digest", ":-25", []string{"EVAL", "EVAL", "EVAL"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newRedisScript(source)
			if tc.name == "no digest" {
				s.id = ""
			}
			c := &scriptWire{replies: []string{":1\r\n", tc.second + "\r\n"}}
			if strings.HasPrefix(tc.second, "-") {
				c.replies = append(c.replies, ":-25\r\n")
			}
			c.replies = append(c.replies, ":1\r\n")
			for _, want := range []int64{1, -25, 1} {
				if got, err := s.run(c, "key", "arg"); err != nil || got != want {
					t.Fatalf("got %v, %v, want %d", got, err, want)
				}
			}
			br := bufio.NewReader(&c.requests)
			for _, want := range tc.commands {
				cmd, args := parseRedisCommand(t, br)
				script := source
				if want == "EVALSHA" {
					script = id
				}
				if cmd != want || !slices.Equal(args, []string{script, "1", "key", "arg"}) {
					t.Fatalf("got %s %q, want %s with script %q and original arguments", cmd, args, want, script)
				}
			}
			if _, err := br.ReadByte(); err != io.EOF {
				t.Error("unexpected extra command")
			}
		})
	}
}

func TestRedisScriptDoesNotReplayAmbiguousFailures(t *testing.T) {
	for _, reply := range []string{"", "-ERR private\r\n", "-ERR user_script: unknown command 'evalsha'\r\n", "-NOSCRIPTING\r\n", "-NOPERM key private\r\n", ":private\r\n", "-NOSCRIPT"} {
		s := newRedisScript(redisFixedWindow)
		c := &scriptWire{replies: []string{":1\r\n", reply}}
		if _, err := s.run(c, "key"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.run(c, "key"); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("%q: unhandled or unredacted failure %v", reply, err)
		}
		br := bufio.NewReader(&c.requests)
		for _, want := range []string{"EVAL", "EVALSHA"} {
			if cmd, _ := parseRedisCommand(t, br); cmd != want {
				t.Fatalf("got %s, want %s", cmd, want)
			}
		}
		if _, err := br.ReadByte(); err != io.EOF {
			t.Fatalf("%q: replayed decision", reply)
		}
	}
}

type redisDecisionBenchConn struct {
	decisionWire
	bytes int64
}

func (c *redisDecisionBenchConn) Write(p []byte) (int, error) {
	c.bytes += int64(len(p))
	return len(p), nil
}

// Include connection checkout, script selection and framing. Exclude network I/O.
func BenchmarkRedisDecision(b *testing.B) {
	for _, strategy := range []string{"fixed_window", "token_bucket"} {
		b.Run(strategy, func(b *testing.B) {
			cfg, err := configureRedis("127.0.0.1:6379", "", "", time.Second)
			if err != nil {
				b.Fatal(err)
			}
			rl := newRateLimiter(100, time.Minute, strategy, cfg)
			defer rl.Stop()
			c := &redisDecisionBenchConn{decisionWire: decisionWire{reply: ":1\r\n"}}
			rl.conns <- c
			key := rl.redisKey("integration:caller")
			b.ReportAllocs()
			for b.Loop() {
				if ok, _, err := rl.allowRedis(key); !ok || err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(c.bytes)/float64(b.N), "wireB/op")
		})
	}
}

func TestRedisRefreshRecords(t *testing.T) {
	srv := miniredis.RunT(t)
	srv.RequireUserAuth("proxy", "password")
	cfg, err := configureRedis("redis://proxy:password@"+srv.Addr()+"/3", "", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r := &redisOAuth{server: cfg}
	defer r.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	const key = "grant"
	if got, err := r.Read(ctx, key); err != nil || got != "" {
		t.Fatal("expected absent grant", err)
	}
	// Losing an idle connection between polls must not lose the grant.
	if err := r.conn.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := r.Read(ctx, key); err != nil || got != "" {
		t.Fatal("reconnect", err)
	}
	initial := srv.TotalConnectionCount()
	first := strings.Repeat("\r\n\x00\xff", 16384)
	for _, tc := range []struct {
		before, after string
		want          bool
	}{
		{"unknown", "refused", false}, {"", first, true}, {"", first, true}, {"", "stale", false}, {first, "next", true}, {first, "lost", false},
	} {
		ok, err := r.CompareAndSwap(ctx, key, tc.before, tc.after)
		if err != nil || ok != tc.want {
			t.Fatal("incorrect conditional update", ok, err)
		}
		if ok {
			got, err := r.Read(ctx, key)
			if err != nil || got != tc.after {
				t.Fatal("wrong record", err)
			}
		}
	}
	if srv.TotalConnectionCount() != initial {
		t.Fatal("opened connections for consecutive refresh commands")
	}
	if len(srv.Keys()) != 0 || !slices.Equal(srv.DB(3).Keys(), []string{refreshPrefix + key}) || srv.DB(3).TTL(refreshPrefix+key) != 0 {
		t.Fatal("grant in wrong database, namespace or TTL")
	}
	if err := srv.DB(3).Set(refreshPrefix+key, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read(ctx, key); err == nil {
		t.Fatal("empty record treated as a new grant")
	}
	if ok, err := r.CompareAndSwap(ctx, key, "", "new"); err != nil || ok {
		t.Fatal("overwrote empty record", err)
	}
	s, err := configureRefreshStore("redis", cfg)
	if err != nil {
		t.Fatal(err)
	}
	reserved, err := s.Reserve(t.Context(), "issuer", "client", "seed", func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	drainRefreshStore(ctx, s)
	if err := reserved.Finish(t.Context(), "next"); err != nil {
		t.Fatal(err)
	}
	drainRefreshStore(t.Context(), s)
	if _, err := r.Read(ctx, key); err == nil {
		t.Fatal("ignored canceled reader")
	}
	srv.Close()
	if _, err := r.Read(t.Context(), key); err == nil {
		t.Fatal("Redis outage treated as absent grant")
	}
}

func TestRedisRefreshReplyValidation(t *testing.T) {
	for _, tc := range []struct {
		kind      redisReplyKind
		responses []string
	}{
		{redisAccessRecord, []string{"+OK\r\n", "$0\r\n\r\n", "$-01\r\n", "$+1\r\nx\r\n", fmt.Sprintf("$%d\r\n", credentials.MaxAccessRecord+1)}},
		{redisRefreshRecord, []string{":0\r\n", "+OK\r\n", "$0\r\n\r\n", "$-01\r\n", "$-0\r\n\r\n", "$+0\r\n\r\n", "$1\r\na\r", fmt.Sprintf("$%d\r\n", rotation.MaxRecord+1)}},
		{redisSwapResult, []string{":-1\r\n", ":2\r\n", ":01\r\n", "+1\r\n", "$1\r\n1\r\n", "-ERR secret\r\n"}},
	} {
		for _, resp := range tc.responses {
			if value, err := readRedisReply(bufio.NewReader(strings.NewReader(resp)), tc.kind); err == nil || value != "" || strings.Contains(err.Error(), "secret") {
				t.Fatalf("accepted malformed response %q", resp)
			}
		}
	}
}

func TestRefreshStoreSelection(t *testing.T) {
	cfg := new(redisSettings)
	for _, tc := range []struct {
		option string
		redis  *redisSettings
		want   string
	}{
		{"auto", nil, "memory"}, {"auto", cfg, "redis"}, {"redis", cfg, "redis"}, {"memory", cfg, "memory"}, {"file:" + t.TempDir(), cfg, "file"},
		{"redis", nil, ""}, {"file:", nil, ""}, {"test-private", cfg, ""},
	} {
		s, err := configureRefreshStore(tc.option, tc.redis)
		if tc.want == "" {
			if err == nil || strings.Contains(err.Error(), "test-private") {
				t.Fatal("expected redacted startup error", err)
			}
		} else if err != nil || s.Name() != tc.want {
			t.Fatalf("option %s: %s %v", tc.option, s.Name(), err)
		}
	}
}

func TestRedisRefreshCancel(t *testing.T) {
	for _, pause := range []string{"AUTH", "GET"} {
		t.Run(pause, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			addr := ln.Addr().String()
			if pause == "AUTH" {
				addr = "redis://:secret@" + addr
			}
			cfg, err := configureRedis(addr, "", "", 10*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := (&redisOAuth{server: cfg}).Read(ctx, "key")
				done <- err
			}()
			conn, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(conn)
			var line string
			for range 3 {
				line, err = br.ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
			}
			if line != pause+"\r\n" {
				t.Fatal("wrong Redis command")
			}
			cancel()
			if _, err := io.Copy(io.Discard, br); err != nil {
				t.Fatal("command stayed open after cancellation", err)
			}
			if err := <-done; err == nil {
				t.Fatal("expected interrupted operation")
			}
		})
	}
}

func TestRedisAccessCache(t *testing.T) {
	srv := miniredis.RunT(t)
	cfg, err := configureRedis("redis://"+srv.Addr()+"/3", "", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configureAccessStore("file:/tmp", cfg); err == nil {
		t.Error("accepted invalid cache")
	}
	if store, err := configureAccessStore("memory", cfg); err != nil || store != nil {
		t.Error("ignored opt-out")
	}
	open, err := configureAccessStore("redis", cfg)
	if err != nil {
		t.Fatal(err)
	}
	session := open().(*redisOAuth)
	defer session.Close()
	ctx := t.Context()
	const id = "same"
	key := accessPrefix + id
	db := srv.DB(3)
	if err := db.Set(refreshPrefix+id, "durable"); err != nil {
		t.Fatal(err)
	}
	if raw, err := session.Lookup(ctx, id); err != nil || raw != "" {
		t.Fatal("read the refresh record", err)
	}
	if err := session.conn.Close(); err != nil {
		t.Fatal(err)
	}
	claim := strings.Repeat("\x00\xff\r\n", 7)
	token := strings.Repeat("x", 16384)
	version := func(raw string) string { return raw[:credentials.AccessVersionSize] }
	swap := func(prior, next string, want bool) {
		t.Helper()
		if ok, err := session.Replace(ctx, id, prior, next, time.Minute); err != nil || ok != want {
			t.Fatal("unexpected access CAS", ok, err)
		}
	}
	swap("stale", claim, false)
	swap("", claim, true)
	swap("", token, false)
	swap(version(claim), token, true)
	srv.FastForward(time.Second)
	swap(version(claim), token, true) // retry a lost acknowledgement
	swap(version(claim), "", false)   // delayed invalidation
	if raw, err := session.Lookup(ctx, id); err != nil || raw != token || db.TTL(key) != 59*time.Second {
		t.Fatal("unexpected record or extended lifetime", db.TTL(key), err)
	}
	swap(version(token), "", true)
	if db.Exists(key) {
		t.Fatal("did not remove rejected token")
	}
	swap("", claim, true)
	srv.FastForward(time.Minute)
	if raw, err := session.Lookup(ctx, id); err != nil || raw != "" {
		t.Fatal("abandoned claim survived expiry", err)
	}
	if raw, err := session.Read(ctx, id); err != nil || raw != "durable" || db.TTL(refreshPrefix+id) != 0 || len(srv.Keys()) != 0 {
		t.Fatal("disturbed rotation or used wrong database", err)
	}
	var output bytes.Buffer
	old := logger
	logger = slog.New(slog.NewTextHandler(&output, nil))
	t.Cleanup(func() { logger = old })
	srv.SetError("ERR private-data")
	if _, err := session.Lookup(ctx, "private-id"); err == nil {
		t.Fatal("ignored unavailable cache")
	}
	if ok, err := session.Replace(ctx, "private-id", "", "private-token", time.Minute); ok || err == nil {
		t.Fatal("ignored unavailable cache")
	}
	log := output.String()
	if !strings.Contains(log, "operation=read") || !strings.Contains(log, "operation=write") || strings.Contains(log, "private") {
		t.Fatal("missing or unsafe access-cache diagnostic")
	}
}
