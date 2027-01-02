package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// Resolve once at startup. Pool checkouts and dials never fetch secrets or
// read CA files, and a configuration error cannot become a local-only limit.
type redisSettings struct {
	addr, username, password, database string
	tls                                *tls.Config
	timeout                            time.Duration
	fixedWindow, fixedWait, bucket     *redisScript
}

var redisServer *redisSettings

func configureRedis(addr, ref, caFile string, timeout time.Duration) (*redisSettings, error) {
	if timeout <= 0 {
		return nil, errors.New("-redis-timeout must be positive")
	}
	if ref != "" {
		if addr != "" {
			return nil, errors.New("choose one of -redis-addr or -redis-addr-ref")
		}
		value, err := secrets.LoadFresh(context.Background(), ref)
		if err != nil || value == "" {
			return nil, errors.New("cannot load Redis address")
		}
		addr = value
	}
	if addr == "" {
		if caFile != "" {
			return nil, errors.New("-redis-ca requires a rediss:// address")
		}
		return nil, nil
	}
	cfg := &redisSettings{
		timeout:     timeout,
		fixedWindow: newRedisScript(redisFixedWindow),
		fixedWait:   newRedisScript(redisFixedWait),
		bucket:      newRedisScript(redisBucket),
	}
	// Never print an address, secret reference, CA path or URL parser error.
	invalid := errors.New("invalid Redis address")
	if strings.ContainsAny(addr, " \t\r\n?#\\") {
		return nil, invalid
	}
	if !strings.Contains(addr, "://") {
		if strings.ContainsAny(addr, "/@") {
			return nil, invalid
		}
		addr = "redis://" + addr
	}
	u, err := url.Parse(addr)
	if err != nil || u.Hostname() == "" || u.RawPath != "" || u.Scheme != "redis" && u.Scheme != "rediss" {
		return nil, invalid
	}
	host, port, err := net.SplitHostPort(u.Host)
	number, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || parseErr != nil || number == 0 || host == "" {
		return nil, invalid
	}
	cfg.addr = u.Host
	if u.Path != "" && u.Path != "/" {
		n, err := strconv.ParseUint(strings.TrimPrefix(u.Path, "/"), 10, 31)
		if err != nil {
			return nil, errors.New("invalid Redis database")
		}
		if n != 0 {
			cfg.database = strconv.FormatUint(n, 10)
		}
	}
	if u.User != nil {
		password, ok := u.User.Password()
		if !ok || password == "" {
			return nil, errors.New("missing Redis password")
		}
		if u.Scheme != "rediss" && !credentials.LoopbackHost(host) {
			return nil, errors.New("Redis credentials require rediss:// except on localhost or a loopback IP")
		}
		cfg.username, cfg.password = u.User.Username(), password
	}
	if u.Scheme == "rediss" {
		cfg.tls = &tls.Config{ServerName: host}
	}
	if caFile != "" {
		if cfg.tls == nil {
			return nil, errors.New("-redis-ca requires a rediss:// address")
		}
		data, err := os.ReadFile(caFile)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(data) {
			return nil, errors.New("cannot load Redis CA certificates")
		}
		cfg.tls.RootCAs = pool
	}
	return cfg, nil
}

// One deadline bounds dialing, authentication, SELECT and the command.
// Pooled rate-limit connections get a fresh deadline on every checkout.
func (cfg *redisSettings) connect(ctx context.Context, conn net.Conn) (net.Conn, error) {
	deadline := time.Now().Add(cfg.timeout)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	fresh := conn == nil
	if fresh {
		d := net.Dialer{Deadline: deadline}
		var err error
		if cfg.tls != nil {
			conn, err = (&tls.Dialer{NetDialer: &d, Config: cfg.tls}).DialContext(ctx, "tcp", cfg.addr)
		} else {
			if cfg.password != "" {
				d.Control = credentials.LoopbackOnly
			}
			conn, err = d.DialContext(ctx, "tcp", cfg.addr)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	if !fresh {
		return conn, nil
	}
	// Interrupt a blocked AUTH or SELECT if the caller leaves. The
	// limiter uses a background context and reuses its connections.
	if ctx.Done() != nil {
		defer context.AfterFunc(ctx, func() { conn.Close() })()
	}
	if cfg.password != "" {
		args := []string{"AUTH"}
		if cfg.username != "" {
			args = append(args, cfg.username)
		}
		if err := redisCmd(conn, append(args, cfg.password)...); err != nil {
			conn.Close()
			return nil, err
		}
	}
	// SELECT is connection state. Only initialize it on a new connection,
	// after AUTH and before the connection can enter the pool.
	if cfg.database != "" {
		if err := redisCmd(conn, "SELECT", cfg.database); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return conn, nil
}
