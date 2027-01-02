# AuthTranslator

[![Go Report Card](https://goreportcard.com/badge/github.com/winhowes/AuthTranslator)](https://goreportcard.com/report/github.com/winhowes/AuthTranslator) [![Coverage](https://codecov.io/gh/winhowes/AuthTranslator/branch/main/graph/badge.svg)](https://codecov.io/gh/winhowes/AuthTranslator) [![Go Reference](https://pkg.go.dev/badge/github.com/winhowes/AuthTranslator.svg)](https://pkg.go.dev/github.com/winhowes/AuthTranslator)

AuthTranslator is an HTTP and WebSocket reverse proxy. A client presents its own credential. The proxy verifies it, checks which requests that caller may make, then authenticates to the upstream API. Clients don’t need the upstream API key.

## Try it locally

These instructions match this checkout. For a published build, use the docs at its [release tag](https://github.com/winhowes/AuthTranslator/tags).

With Go 1.26.12 or later and Make, run this from the repository root.

```sh
make demo
```

The demo loads the [Slack example](examples/config.yaml), sends four requests through a local proxy and verifies the outgoing authorization header at a local TLS server. No Slack account or real credentials are needed.

```text
200  Allowed. Replaced X-Auth with the upstream bearer token
401  Invalid caller token
403  Blocked channel
403  Unapproved username
```

For Docker, curl or a real integration, see [Getting started](docs/getting-started.md). For Linux archives with the CLI tools, see the [binary quickstart](conf/README.md).

## Choose an integration

| Goal | Start here |
| --- | --- |
| Connect to Slack, GitHub or another service | [Service presets](docs/integration-plugins.md) and [CLI](docs/cli.md) |
| Connect to your own HTTP or WebSocket API | [Custom API commands](docs/cli.md#custom-apis) |
| Sign a fresh JWT for each request | [Service token to JWT](examples/service-token.yaml) and [signing options](docs/auth-plugins.md#outbound-jwt) |
| Obtain or refresh an OAuth token | [Service grants](examples/oauth-grants.yaml), [OAuth guide](docs/oauth2.md) and [refresh token storage](docs/oauth2.md#refresh-token-storage) |
| Exchange a verified caller token | [Verify and exchange a JWT](docs/oauth2.md#delegate-a-verified-caller) or [introspect an access token](examples/delegated.yaml) |
| Authenticate WebSocket connections | [Signed handshake](examples/signed-websocket.yaml) or [browser session](docs/config-yaml.md#browser-sessions) |
| Keep the same upstream key for a stateful client | [Credential selection](docs/config-yaml.md#multiple-secrets) and [CLI example](docs/cli.md#stateful-apis) |
| Restrict API actions by caller | [Capabilities](docs/capabilities.md) and [request rules](docs/allowlist-yaml.md) |

## Configure and check

[`config.yaml`](docs/config-yaml.md) defines routes and credentials. The optional [allowlist](docs/allowlist-yaml.md) grants access and the [denylist](docs/denylist-yaml.md) blocks matching requests. A route with no allowlist entry has no allowlist restrictions.

```sh
go run ./app -check -config examples/config.yaml \
  -allowlist examples/allowlist.yaml -denylist examples/denylist.yaml
```

[`-check`](docs/runtime.md#check-configuration-before-starting) validates the files together and reports the authentication steps and policies for each route. It exits before opening a listener.

- **Configure** with the [field reference](docs/configuration-overview.md), [auth plugins](docs/auth-plugins.md), [secret backends](docs/secret-backends.md), [examples](examples/) and [JSON schemas](schemas/).
- **Operate** with [TLS and reloads](docs/runtime.md), [rate limits](docs/rate-limiting.md), [metrics and logs](docs/observability.md) and the [FAQ](docs/faq.md).
- **Run** with [Docker Compose](docs/docker-compose.md), [Helm](docs/helm.md) or [Terraform](terraform/).

## Development

The [Go module](go.mod) selects Go 1.27.5. Install [golangci-lint v2](https://golangci-lint.run/docs/welcome/install/local/) to include lint checks locally.

```sh
make test     # Unit and integration tests
make race     # Shuffled race tests including example plugins
make ci       # Formatting, vet, lint, module checks and 100% statement coverage
make docker   # Build a local Linux image tagged authtranslator:latest
```

See [Contributing](CONTRIBUTING.md) for development guidelines and [Security](SECURITY.md) for private reports.

[MIT license](LICENSE) © Winston Howes and contributors.
