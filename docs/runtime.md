# Running AuthTranslator

## Check configuration before starting

Use `-check` with the same configuration and policy flags you intend to run. It prepares the proxy configuration and exits before listening for traffic or watching files.

```bash
go run ./app -check -config examples/config.yaml \
  -allowlist examples/allowlist.yaml -denylist examples/denylist.yaml
```

```text
Configuration valid  integrations=1
  slack  incoming=token  outgoing=token  allowlist=1  denylist=1
```

Each route lists authentication steps and policy caller counts. `off` means the policy has no entry for this route. `block-all` means the allowlist explicitly has no callers.

Errors exit nonzero. Warnings leave the exit status at zero. Check for

- Missing authentication, reused credential headers or missing caller details for a policy, JWT or OAuth exchange. Step indexes start at zero.
- Ignored settings, such as a URL overriding an explicit file, `-watch` with only URL sources, HTTP/3 without TLS, conflicting routing flags or fallback log settings.

The check reads configured sources and startup secrets, including TLS material, Redis address references and metrics credentials. It validates request-time secret references without fetching their values or contacting your API or OAuth endpoints. Test actual credentials and connectivity with a request after startup.

## Integration routing

Use the integration name as `Host`, optionally with a port, or set one `X-AT-Int` header. This header takes precedence when enabled. To limit overrides, set `-x_at_int_host` to the incoming host including any port. To ignore them, set `-disable_x_at_int`. [Wildcard destinations](config-yaml.md#destinations) require `X-AT-Destination`. CONNECT is unsupported.

A trusted gateway plugin may read an incoming identity header. Before checking policies the proxy removes `Forwarded`, `X-Real-IP` and `X-Forwarded-*`. The upstream receives `X-Forwarded-For` derived from the direct peer. Use a verified caller ID for access decisions.

The proxy removes hop-by-hop fields from upstream responses, early hints, upgrades and trailers, including fields named by visible `Connection` options. Keep private metadata out of replies. When an HTTP/1.1 response includes `close` among those options, [Go’s HTTP reader](https://go.dev/src/net/http/transfer.go) consumes the list before the proxy can identify custom field names.

## TLS listeners

Supply `-tls-cert` and `-tls-key` together. Enable HTTP/3 with `-enable-http3` on a TLS listener. HTTP/3 early data is disabled.

For [incoming mTLS](auth-plugins.md#inbound-mtls) or [certificate-bound tokens](oauth2.md#certificate-bound-tokens), set `-client-ca` to a trusted PEM bundle. The listener requests a certificate and verifies it when present. Routes using `mtls` require a verified certificate. This applies to HTTP/1.1, HTTP/2, HTTP/3 and WebSocket handshakes. Restart to rotate listener certificates, keys or trust roots.

## Hot reload

Send `SIGHUP` after replacing related files or enable `-watch` for local paths. Each reload validates all routes and policies together. A failed reload keeps the last working configuration, rate limits and secret cache. A successful reload clears cached secret values and preserves unchanged [rate limits](rate-limiting.md).

- **Files.** Use the [document formats and empty lists](configuration-overview.md) for intentional removals. Blank files, unknown fields, duplicate keys and null entries in configuration lists fail validation. Explicit sources and previously loaded policy files must remain readable. Use `-allowlist=` or `-denylist=` to skip local discovery.
- **Watching.** The watcher groups edits and atomic replacements. For Kubernetes projected volumes, mount the directory so `..data` updates are visible. Watch setup failure or unexpected watcher shutdown stops the process. Queue overflow triggers a reload.
- **Other sources.** Send `SIGHUP` for URL sources, including `file:///`, and referenced files such as `tls_ca` bundles. Remote HTTP sources require HTTPS outside loopback. Use a direct URL without credentials or fragments. Signed queries are supported. The proxy ignores cookies and logs only the origin.

## Resource tuning

- `-max_body_size` bounds request buffering for signatures, policies and rewrites. The default is 10 MiB. Requests that need no inspection can stream past this limit. A positive declared length must match the inspected bytes.
- Header and idle timeouts apply across HTTP versions. A shorter positive `-read-timeout` caps both. Header and idle timers do not impose a deadline on an active response stream or WebSocket.
- `SIGINT` and `SIGTERM` start shutdown. The HTTP server has five seconds to drain. Allow up to 15 additional seconds for in-flight OAuth exchanges to save their replacements. Plan for long-lived clients to reconnect.

## Service flags

| Flag | Description |
| ---- | ----------- |
| `-addr` | listen address (default `:8080`) |
| `-config` | path to the configuration file (`config.yaml` by default) |
| `-config-url` | URL for a remote configuration file |
| `-allowlist` | path to the allowlist file (`allowlist.yaml` by default) |
| `-allowlist-url` | URL for a remote allowlist file |
| `-denylist` | path to the denylist file (`denylist.yaml` by default) |
| `-denylist-url` | URL for a remote denylist file |
| `-remote-fetch-timeout` | HTTP timeout when fetching remote configuration, allowlist, or denylist files (default `10s`) |
| `-disable_x_at_int` | ignore the `X-AT-Int` header |
| `-x_at_int_host` | only respect `X-AT-Int` when this host is requested |
| `-tls-cert` and `-tls-key` | TLS certificate and key to serve HTTPS |
| `-client-ca` | PEM trust bundle for caller certificates. Requires the server certificate and key. |
| `-oauth-access-cache` | [OAuth service tokens](oauth2.md#access-token-caching). `auto` (default) shares matching grants through configured Redis or uses memory. Override with `redis` or `memory`. |
| `-oauth-refresh-store` | [Refresh token storage](oauth2.md#refresh-token-storage). `auto` (default) uses configured Redis or memory. Override with `redis`, `file:<directory>` or `memory`. |
| `-redis-addr` | Direct Redis address. Accepts `host:port` or a `redis://` or `rediss://` URL. Visible in process arguments. |
| `-redis-addr-ref` | Startup secret reference for the full Redis address, e.g. `env:REDIS_URL`. Mutually exclusive with `-redis-addr`. |
| `-redis-ca` | Custom CA file for `rediss://` connections. An empty value uses system roots. |
| `-redis-timeout` | positive timeout for Redis connection setup and commands (default `5s`) |
| `-max_body_size` | maximum bytes buffered from request bodies (`0` disables the limit) |
| `-secret-refresh` | cache lifetime for request-time secrets (`0` disables expiry) |
| `-read-header-timeout` | Positive request header timeout across HTTP versions (default `10s`) |
| `-idle-timeout` | Positive idle keep-alive timeout (default `90s`) |
| `-read-timeout` | HTTP server read timeout (default `0`, disabled) |
| `-write-timeout` | HTTP server write timeout (default `0`, disabled) |
| `-log-level` | log verbosity (`DEBUG`, `INFO`, `WARN`, `ERROR`) |
| `-log-format` | log output format (`text` or `json`) |
| `-version` | print the build version and exit |
| `-check` | [Validate settings and summarize each route](#check-configuration-before-starting) without starting the proxy. |
| `-watch` | automatically reload when config, allowlist, or denylist files change |
| `-enable-metrics` | expose the `/_at_internal/metrics` endpoint (default `true`) |
| `-enable-http3` | serve HTTP/3 in addition to HTTP/1 and HTTP/2 (requires `-tls-cert` and `-tls-key`) |
| `-metrics-user` | username required to access `/_at_internal/metrics` (requires one password source) |
| `-metrics-pass-ref` | secret reference loaded once at startup, e.g. `file:/run/secrets/metrics` or `env:SCRAPE_PASSWORD`. Requires `-metrics-user`. |
| `-metrics-pass` | direct password for `-metrics-user`. Mutually exclusive with `-metrics-pass-ref`. Visible in process arguments. |

See [development commands](../README.md#development) for tests, race detection and coverage.
