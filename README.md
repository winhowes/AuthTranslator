[![Go Report Card](https://goreportcard.com/badge/github.com/winhowes/AuthTranslator)](https://goreportcard.com/report/github.com/winhowes/AuthTranslator) [![Coverage](https://codecov.io/gh/winhowes/AuthTranslator/branch/main/graph/badge.svg)](https://codecov.io/gh/winhowes/AuthTranslator) [![Go Reference](https://pkg.go.dev/badge/github.com/winhowes/AuthTranslator.svg)](https://pkg.go.dev/github.com/winhowes/AuthTranslator)


# AuthTranslator


> **AuthTranslator** is a lightweight, pluggable **reverse‑proxy** that swaps **short‑lived caller credentials** for the **long‑lived tokens** third‑party APIs expect – and it can do the opposite on the way back in.
> *“Stop sprinkling API keys around; translate auth at the edge instead.”*

---

## ✨ Key ideas

| Feature | Details |
|---------|---------|
| Centralized secret custody | Only the proxy stores integration secrets; developers never see them. |
| Plug-in everything | Auth types, secret back-ends, metrics, and integration templates are Go plug-ins. |
| Per-caller / per-integration rate-limits | Backed by Redis or in-memory. |
| Granular request authorization | Grant callers high-level **capabilities** (e.g. `post_as`) or fine-grained filters on path, query, headers, and body. |
| [OAuth 2.0](docs/oauth2.md) | Verify incoming tokens, request service tokens, rotate refresh tokens, sign assertions and exchange caller credentials. |
| [JWT signing](docs/auth-plugins.md#outbound-jwt) | Mint fresh HMAC, RSA, RSA-PSS, ECDSA or Ed25519 assertions. Use `token` for static JWTs. |
| [WebSockets](docs/config-yaml.md#websockets) | Apply authentication and caller policies to HTTP/1.1 upgrades, including dedicated `ws://` and `wss://` upstreams. |
| Hot-reload | `SIGHUP` or `-watch` picks up new configs without dropping connections. |

---

## Local quick start

Run the Slack example with a disposable caller credential and an empty upstream credential. This check never needs a Slack account.

```bash
CALLER_TOKEN=local-caller SLACK_TOKEN='' go run ./app \
  -addr 127.0.0.1:8080 \
  -config examples/config.yaml \
  -allowlist examples/allowlist.yaml \
  -denylist examples/denylist.yaml
```

From another terminal, check the sample deny rule. Expect `403 Forbidden` before any upstream request.

```bash
curl -i -H 'Host: slack' -H 'X-Auth: local-caller' \
  -H 'Content-Type: application/json' \
  --data '{"channel":"bad-channel","username":"AuthTranslator","text":"test"}' \
  http://127.0.0.1:8080/api/chat.postMessage
```

Run `go test -count=1 -run '^TestSlackExample$' ./app` for the successful path with a mock upstream. See [Getting started](docs/getting-started.md) for Docker and [Docker Compose](docs/docker-compose.md) for Redis. Use separate secrets for `CALLER_TOKEN` and `SLACK_TOKEN` when connecting to Slack.

---

## 🗺️ How it fits together

```mermaid
graph LR
  subgraph Your VPC
    Caller([Caller])
    AuthT[AuthTranslator]
  end
  Caller -->|short‑lived token| AuthT
  AuthT -->|long‑lived API key| Slack(Slack API)
```

1. **Auth plug‑in** validates + strips caller credential → forwards request allowing your services to use short lived credentials when sending requests to or receiving requests from 3rd parties.
2. The allowlist enforces either capability‑based rules or precise filters on path, method, query params, headers, and JSON‑body or form‑data keys.

---

## 📄 Configuration overview

AuthTranslator reads up to three YAML or JSON files.

| File             | Purpose                                                                                               |
| ---------------- | ----------------------------------------------------------------------------------------------------- |
| `config.yaml`    | Declares **integrations** – upstream URL, outgoing auth plug‑in, transport tweaks, rate‑limit window. |
| `allowlist.yaml` | Grants each **caller ID** specific HTTP paths/methods **or** named **capabilities**.                  |
| `denylist.yaml`  | Blocks requests per caller when **any** deny rule’s constraint subset matches a path/method.          |

Example snippets live under [`examples/`](examples/) and [`schemas/`](schemas/) contains the JSON Schemas.

### Packaged example

The `conf/` files use a separate example integration. Set `IN_CREDENTIALS` to a Basic credential of the form `sample:<password>`. Supply a different `OUT_TOKEN` for the upstream and replace the placeholder HTTPS destination. The shipped allowlist authorizes `sample` for `GET /search?q=example`. Use all three files together and protect the listener with TLS before sending real credentials.

### Secret back‑ends

Secrets can be pulled from several providers:

* **env:** `SLACK_TOKEN=…`
* **file:** path to an on‑disk file
* **k8s:** Kubernetes secrets
* **gcp:** Google Cloud KMS
* **aws:** legacy local encrypted values using `AWS_KMS_KEY`
* **azure:** Azure Key Vault
* **vault:** HashiCorp Vault

Need another store? Writing a plug‑in takes \~50 LoC – see [`app/secrets/plugins/env`](app/secrets/plugins/env).

---

## CLI helpers

Generate a Slack route and grant one service access to a channel.

```sh
go run ./cmd/integrations slack -caller-token env:CALLER_TOKEN -caller-id bot -token env:SLACK_TOKEN
go run ./cmd/allowlist add -integration slack -caller bot -capability post_channels -params 'channels=["C123"]'
go run ./app -check -config config.yaml -allowlist allowlist.yaml
```

See the [CLI guide](docs/cli.md) for custom headers, webhook signatures and rotation.

---

## 📊 Observability & ops

| Endpoint                | Purpose                                                                |
| ----------------------- | ---------------------------------------------------------------------- |
| `/_at_internal/healthz` | Liveness probe – returns **200 OK** when the proxy is running.         |
| `/_at_internal/metrics` | Prometheus metrics (request totals, status codes, latency, rate‑limit and auth failures). |
| Structured logs         | Use `-log-format json` for JSON, or keep the default text format. [Request logs](docs/observability.md) identify the integration, method and caller. Response logs include the status. |

Official container images include a Docker HEALTHCHECK that polls the health endpoint; the container reports **healthy** once it returns 200.
---

## 📚 Documentation map

* **Docs home** – [`/docs`](docs/) – deep dives, secret back‑ends, Terraform, plug‑in guides.
* **Examples** – [`/examples`](examples/) – minimal runnable configs.
* **Helm chart** – [Chart values and credentials](charts/authtranslator) and [installation](docs/helm.md).

---

## 🛠️ Development

```bash
make precommit  # fmt + vet + lint
make test       # run unit tests
make race       # shuffle tests and check for data races, including example plugins
make tidy       # update go.mod/go.sum
make ci         # check full coverage in the normal build and the example plugins
make docker     # build container
```

* The minimum is **Go 1.26.12**. The [toolchain directive](https://go.dev/doc/toolchain) in `go.mod` selects Go 1.27.5 for CI and release builds.
* `make vet` checks the default build and example plugins. `make lint` runs [golangci-lint v2](https://golangci-lint.run/docs/welcome/install/local/) when installed.

---

## 🤝 Contributing & security

Found a bug? Have an auth plug-in idea? Open an issue or PR – but please read [`CONTRIBUTING.md`](CONTRIBUTING.md) first.
Security issues? Email **[security@authtranslator.dev](mailto:security@authtranslator.dev)** – see [`SECURITY.md`](SECURITY.md).

---

## 📝 License

MIT © Winston Howes & contributors.
