package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	http3 "github.com/quic-go/quic-go/http3"
	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	_ "github.com/winhowes/AuthTranslator/app/auth/plugins"
	_ "github.com/winhowes/AuthTranslator/app/integrations/plugins"
	_ "github.com/winhowes/AuthTranslator/app/metrics/plugins"
	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

// version is the application version. It can be overridden at build time using
// the -ldflags "-X main.version=<version>" option.
var version = "dev"

var disableXATInt = flag.Bool("disable_x_at_int", false, "ignore X-AT-Int header for routing")
var xAtIntHost = flag.String("x_at_int_host", "", "only respect X-AT-Int header when request Host matches this value")
var addr = flag.String("addr", ":8080", "listen address")
var allowlistFile = flag.String("allowlist", "allowlist.yaml", "path to allowlist configuration")
var configFile = flag.String("config", "config.yaml", "path to configuration file")
var allowlistURL = flag.String("allowlist-url", "", "URL to remote allowlist file")
var denylistFile = flag.String("denylist", "denylist.yaml", "path to denylist configuration")
var denylistURL = flag.String("denylist-url", "", "URL to remote denylist file")
var configURL = flag.String("config-url", "", "URL to remote configuration file")
var tlsCert = flag.String("tls-cert", "", "path to TLS certificate")
var clientCA = flag.String("client-ca", "", "PEM client CA bundle for incoming mTLS and certificate-bound tokens")
var tlsKey = flag.String("tls-key", "", "path to TLS key")
var logLevel = flag.String("log-level", "INFO", "log level: DEBUG, INFO, WARN, ERROR")
var logFormat = flag.String("log-format", "text", "log output format: text or json")
var redisAddr = flag.String("redis-addr", "", "Redis address for rate limits and OAuth tokens (host:port, redis:// or rediss:// URL)")
var refreshStoreFlag = flag.String("oauth-refresh-store", "auto", "refresh token storage: auto (Redis when configured, otherwise memory), redis, file:<directory> or memory")
var accessCacheFlag = flag.String("oauth-access-cache", "auto", "OAuth service access tokens: auto (configured Redis or memory), redis or memory")
var redisAddrRef = flag.String("redis-addr-ref", "", "secret reference for the Redis address, including any credentials")
var redisTimeout = flag.Duration("redis-timeout", 5*time.Second, "timeout for Redis connection setup and commands")
var redisCA = flag.String("redis-ca", "", "path to CA certificate for Redis TLS")
var maxBodySizeFlag = flag.Int64("max_body_size", authplugins.MaxBodySize, "maximum bytes buffered from request bodies (0 to disable)")
var secretRefresh = flag.Duration("secret-refresh", 0, "refresh interval for cached secrets (0 disables)")
var readHeaderTimeout = flag.Duration("read-header-timeout", 10*time.Second, "time to receive HTTP request headers")
var idleTimeout = flag.Duration("idle-timeout", 90*time.Second, "idle keep-alive timeout")
var readTimeout = flag.Duration("read-timeout", 0, "HTTP server read timeout")
var writeTimeout = flag.Duration("write-timeout", 0, "HTTP server write timeout")
var checkOnly = flag.Bool("check", false, "validate configuration and show route settings without starting a listener")
var showVersion = flag.Bool("version", false, "print version and exit")
var watch = flag.Bool("watch", false, "watch config, allowlist, and denylist files for changes")
var metricsUser = flag.String("metrics-user", "", "username for metrics endpoint")
var metricsPass = flag.String("metrics-pass", "", "password for metrics endpoint")
var metricsPassRef = flag.String("metrics-pass-ref", "", "secret reference for the metrics password")
var enableMetrics = flag.Bool("enable-metrics", true, "expose /_at_internal/metrics")
var enableHTTP3 = flag.Bool("enable-http3", false, "serve HTTP/3 in addition to HTTP/1 and HTTP/2")
var logger = slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

// httpClient is used for fetching remote configuration and allowlist files.
// It defaults to a 10 second timeout that can be overridden with -remote-fetch-timeout.
var remoteFetchTimeout = flag.Duration("remote-fetch-timeout", 10*time.Second, "timeout for fetching remote configuration, allowlist, and denylist files")

var httpClient = &http.Client{Timeout: 10 * time.Second}

// buildAllowlistForReload is used by reload to prepare caller allowlists. It is
// declared as a variable so tests can override it.
var buildAllowlistForReload = buildAllowlist

// buildDenylistForReload is used by reload to prepare integration denylists. It
// is declared as a variable so tests can override it.
var buildDenylistForReload = buildDenylist

func usage() {
	fmt.Fprintf(flag.CommandLine.Output(), "Usage: authtranslator [options]\n\n")
	fmt.Fprintf(flag.CommandLine.Output(), "Options:\n")
	flag.PrintDefaults()
}

func parseLevel(s string) (slog.Level, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "DEBUG":
		return slog.LevelDebug, true
	case "INFO":
		return slog.LevelInfo, true
	case "WARN", "WARNING":
		return slog.LevelWarn, true
	case "ERROR":
		return slog.LevelError, true
	default:
		return slog.LevelInfo, false
	}
}

func parseLogFormat(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "json":
		return "json", true
	case "text":
		return "text", true
	default:
		return "text", false
	}
}

func main() {
	flag.Usage = usage
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected positional argument. Use -config <path> for a configuration file or -check to validate it")
	}

	if *readHeaderTimeout <= 0 || *idleTimeout <= 0 {
		log.Fatal("-read-header-timeout and -idle-timeout must be positive")
	}
	if *remoteFetchTimeout <= 0 {
		log.Fatal("-remote-fetch-timeout must be positive")
	}
	if *maxBodySizeFlag < 0 || *secretRefresh < 0 || *readTimeout < 0 || *writeTimeout < 0 {
		log.Fatal("-max_body_size, -secret-refresh, -read-timeout and -write-timeout must be nonnegative")
	}
	applyRemoteFetchTimeout()

	authplugins.MaxBodySize = *maxBodySizeFlag
	secrets.CacheTTL = *secretRefresh

	if *showVersion {
		fmt.Println(version)
		return
	}

	level, _ := parseLevel(*logLevel)
	opts := &slog.HandlerOptions{Level: level}
	var handler slog.Handler
	if format, _ := parseLogFormat(*logFormat); format == "json" {
		handler = slog.NewJSONHandler(os.Stdout, opts)
	} else {
		handler = slog.NewTextHandler(os.Stdout, opts)
	}
	logger = slog.New(handler)
	authplugins.SetLogger(logger)

	password, err := metricsPassword(*metricsUser, *metricsPass, *metricsPassRef)
	if err != nil {
		log.Fatal(err)
	}
	*metricsPass = password

	redisServer, err = configureRedis(*redisAddr, *redisAddrRef, *redisCA, *redisTimeout)
	if err != nil {
		log.Fatal(err)
	}

	oauthRefreshStore, err = configureRefreshStore(*refreshStoreFlag, redisServer)
	if err != nil {
		log.Fatal(err)
	}

	oauthAccessStore, err = configureAccessStore(*accessCacheFlag, redisServer)
	if err != nil {
		log.Fatal(err)
	}

	tlsConfig, err := listenerTLS(*tlsCert, *tlsKey, *clientCA)
	if err != nil {
		log.Fatal(err)
	}

	if *checkOnly {
		if err := checkConfiguration(os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}

	// Be ready to handle a reload as soon as the listener becomes healthy.
	stop := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	signal.Notify(reloadSig, syscall.SIGHUP)

	watchSig := make(chan struct{}, 1)
	var cancelWatch context.CancelFunc
	var watchDone <-chan struct{}
	if *watch {
		if files := watchPaths(); len(files) > 0 {
			var watchCtx context.Context
			watchCtx, cancelWatch = context.WithCancel(context.Background())
			watchDone, err = watchFiles(watchCtx, files, watchSig)
			if err != nil {
				cancelWatch()
				log.Fatalf("configuration watch setup failed: %v", err)
			}
		}
	}

	if err := reload(); err != nil {
		log.Fatal(err)
	}

	srv := newHTTPServer(*addr)
	srv.TLSConfig = tlsConfig.Clone()
	var h3srv *http3.Server

	go func() {
		if err := serve(srv, tlsConfig != nil); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	if *enableHTTP3 && tlsConfig != nil {
		// ListenAndServeTLS constructs its own configuration, discarding
		// client verification. Serve the preloaded config and reject early data.
		h3srv = &http3.Server{Addr: *addr, Handler: srv.Handler, TLSConfig: tlsConfig,
			ReadHeaderTimeout: srv.ReadHeaderTimeout, IdleTimeout: srv.IdleTimeout, QUICConfig: &quic.Config{Allow0RTT: false}}
		go func() {
			if err := h3srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("listen http3: %v", err)
			}
		}()
	}

	for {
		select {
		case <-reloadSig:
		case <-watchSig:
		case <-watchDone:
			log.Fatal("configuration watcher stopped unexpectedly")
		case <-stop:
			goto shutdown
		}
		if err := reload(); err != nil {
			logger.Error("reload failed; keeping existing configuration", "error", err)
		} else {
			logger.Info("reloaded configuration")
		}
	}

shutdown:

	if cancelWatch != nil {
		cancelWatch()
		<-watchDone
	}

	logger.Info("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdownHTTPServer(ctx, srv)
	if h3srv != nil {
		closeHTTP3Server(h3srv)
	}

	drainCtx, stopDrain := context.WithTimeout(context.Background(), 15*time.Second)
	defer stopDrain()
	drainRefreshStore(drainCtx, oauthRefreshStore)
	for _, i := range ListIntegrations() {
		i.stop()
	}
}
