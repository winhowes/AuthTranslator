# Runtime & Operations

This guide explains how AuthTranslator behaves at runtime and lists the service flags used to tune its behaviour.

---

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

Each line shows the route’s authentication plugins in order and the number of caller entries for each policy. `off` means the policy has no entry for this integration. `block-all` means the allowlist explicitly has no callers. Warnings flag missing inbound authentication and named policies that cannot match because no plugin supplies a caller ID. Warnings keep the exit status at zero. Configuration errors exit nonzero and identify the failing step where possible. Plugin indexes start at zero.

The check reads configured sources and startup secrets, including TLS material, Redis address references and metrics credentials. It validates request-time secret references without fetching their values or contacting your API or OAuth endpoints. Test actual credentials and connectivity with a request after startup.

## Startup and shutdown

* **Validated startup** – the proxy fails fast when configuration errors are detected.
* **Clean shutdown** – processes `SIGINT` and `SIGTERM` gracefully so in‑flight requests complete.

---

## TLS listeners

Use `-tls-cert` and `-tls-key` together. For [client certificate authentication](auth-plugins.md#inbound-mtls), set `-client-ca` to a PEM bundle containing the trusted client authorities. Every TLS listener requests a client certificate. If one is supplied the handshake verifies it. Routes using `mtls` also reject requests without a verified certificate. This applies to HTTP/1.1, HTTP/2, HTTP/3 and WebSocket handshakes. The HTTP/3 listener disables TLS early data.

Restart the process to change the listener certificate, key or client CA bundle. Integration and policy reloads use the existing listener settings.

---

## Hot reload

Each reload validates the configuration and both policies before publishing any changes. It generates each capability once and validates the resulting rules together with the explicit rules. If any rule is invalid or conflicts with another, the previous snapshot stays active. Successful reloads keep [rate limits](rate-limiting.md) for unchanged budgets. If a file cannot be read or validated, startup fails. A running server keeps its last successful configuration, policies, rate limits and secret cache. Replace related files together before signalling the server.

- An implicit `allowlist.yaml` or `denylist.yaml` may be absent until it is first loaded. Explicit file paths and URLs are required even on first startup. Use `-allowlist=` or `-denylist=` to disable local discovery.
- Each file must contain one YAML document of at most 16 MiB. The proxy and both CLIs use [go-yaml v4](https://pkg.go.dev/go.yaml.in/yaml/v4) with v3-compatible defaults. They parse each file once and check the same document for structural errors and unknown fields. Blank files, duplicate keys, null entries in configuration lists and additional documents fail validation. To clear a policy use `[]`. To clear all routes use `integrations: []`.
- Each policy entry must name a configured integration. Use `callers: []` in an allowlist entry to block everyone for that integration. An integration without an allowlist entry has no allowlist restriction.

Send `SIGHUP` or run with `-watch` to reload configuration and policies without dropping connections. Invalid updates leave the last valid configuration active.

With `-watch`, the proxy registers local directories before the initial load. It groups event bursts into a single reload, including edits and atomic file replacements. If the operating system drops events due to queue overflow, the proxy reloads the files. Watch setup failures prevent startup. An unexpected watcher shutdown stops the process with an error.

For Kubernetes projected ConfigMaps and Secrets, mount the whole volume. The watcher recognizes updates to the `..data` symlink. Kubernetes does not update individual `subPath` mounts after the pod starts.

**Watched files** include local paths supplied through `-config`, `-allowlist` and `-denylist`. URL sources, including `file://`, and referenced files such as `tls_ca` bundles require a separate reload. Send `SIGHUP` after changing them.

Remote sources require HTTPS except on loopback. The client accepts direct responses only, ignores cookies, and rejects URL userinfo and fragments. Signed query parameters are supported. Logs include only the URL origin. Set `-remote-fetch-timeout` to a positive duration (default 10&nbsp;seconds). Use an absolute `file:///` path without a query or fragment for a file URL.

---

## Resource tuning

* **Redis support** – share [rate limits](rate-limiting.md#connecting-to-redis) with `-redis-addr` or `-redis-addr-ref`. Use `rediss://` for TLS. Remote credentials require TLS. Restart after changing the Redis secret or CA bundle.
* **Body size limit** – `-max_body_size` limits request buffering for signature checks, policy checks and rewrites (default 10 MiB). A declared size over the limit fails inspection before reading. A positive declared length must match the inspected bytes. For unknown sizes the proxy reads at most one extra byte to detect overflow. Routes that stream without inspecting the body do not impose this buffer limit.

Set `-max_body_size`, `-secret-refresh`, `-read-timeout` and `-write-timeout` to nonnegative values. Zero disables the corresponding limit or expiry. Negative values prevent startup.

---

## Service flags

AuthTranslator exposes several command‑line options:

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
| `-client-ca` | PEM trust bundle for inbound `mtls` authentication. Requires the server certificate and key. |
| `-redis-addr` | Direct Redis address. Accepts `host:port` or a `redis://` or `rediss://` URL. Visible in process arguments. |
| `-redis-addr-ref` | Startup secret reference for the full Redis address, e.g. `env:REDIS_URL`. Mutually exclusive with `-redis-addr`. |
| `-redis-ca` | Custom CA file for `rediss://` connections. An empty value uses system roots. |
| `-redis-timeout` | positive timeout for Redis connection setup and commands (default `5s`) |
| `-max_body_size` | maximum bytes buffered from request bodies; use `0` to disable |
| `-secret-refresh` | refresh interval for cached secrets; `0` disables expiry |
| `-read-header-timeout` | Positive request header timeout across HTTP versions (default `10s`) |
| `-idle-timeout` | Positive idle keep-alive timeout (default `90s`) |
| `-read-timeout` | HTTP server read timeout (default `0` - disabled) |
| `-write-timeout` | HTTP server write timeout (default `0` - disabled) |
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

---

## Integration routing

By default the proxy chooses an integration by matching the request's `Host`
header to the names declared in `config.yaml`.  When clients cannot change the
`Host` header, they may supply an `X-AT-Int` header instead.  Its value is treated
the same as a host name and looked up case-insensitively.

The header is ignored when the service starts with `-disable_x_at_int`.  Use
`-x_at_int_host` to allow overrides only when the incoming `Host` matches a
specific value.

When header-based routing is enabled for the host, send at most one `X-AT-Int` with a valid integration name. For wildcard destinations see the [origin and query requirements](config-yaml.md). The proxy rejects CONNECT requests.

A trusted gateway plugin may consume an inbound identity header during authentication. Before checking request policies the proxy discards `Forwarded`, `X-Real-IP` and `X-Forwarded-*`. The outbound request gets an `X-Forwarded-For` derived only from the direct peer. Do not use forwarded headers as authorization constraints.

The proxy removes standard hop-by-hop fields from responses, including early hints, upgrades and trailers. It also removes fields named in the upstream `Connection` options visible to the transport. Keep private metadata out of response headers and trailers. When an HTTP/1.1 response includes `close` among those options, [Go's HTTP reader](https://go.dev/src/net/http/transfer.go) consumes the entire list before the proxy can identify custom field names.

The header and idle timers apply to HTTP/1.1, HTTP/2 and HTTP/3. A shorter positive `-read-timeout` caps both. The timers do not set a deadline on an active response stream or an upgraded WebSocket.

---

## Running tests

Use the Makefile helpers before committing changes:

```bash
make precommit
make test
make tidy
make ci
make race
```

`make precommit` formats the code and vets the default build and all four example plugins. It also runs [golangci-lint v2](https://golangci-lint.run/docs/product/migration-guide/) when installed. The configuration enables `govet` with the `example` tag. Run `make vet` and `make lint` to repeat these checks without reformatting.
`make ci` runs the precommit checks, tidies modules and executes the tests with coverage.

GitHub Actions also runs `make race` on pull requests and pushes to `main`. It shuffles the suite, including example plugins, and checks for data races. The [Go race detector](https://go.dev/doc/articles/race_detector) requires cgo and a supported target. To reproduce a failure in `app`, copy the seed printed after `-test.shuffle` and run `go test -race -tags example -count=1 -shuffle=SEED ./app` with that value.
