# Getting started

The [Slack example](../examples/config.yaml) accepts a caller credential in `X-Auth`, strips that header and supplies a separate Slack bearer token to the upstream. A local check works without a Slack account.

## Run locally

Start at the repository root. Choose either Docker or Go 1.26.12 or later. The Go command prefers 1.27.5 and can [download it automatically](https://go.dev/doc/toolchain). Set `GOTOOLCHAIN=local` to use an installed, supported version offline. The following commands bind only to loopback and leave the Slack token empty.

### Docker

```bash
docker run --rm -p 127.0.0.1:8080:8080 \
  -e CALLER_TOKEN=local-caller -e SLACK_TOKEN= \
  -v "$PWD/examples:/conf:ro" \
  ghcr.io/winhowes/authtranslator:latest \
    -config /conf/config.yaml \
    -allowlist /conf/allowlist.yaml \
    -denylist /conf/denylist.yaml
```

### From source

```bash
CALLER_TOKEN=local-caller SLACK_TOKEN='' go run ./app \
  -addr 127.0.0.1:8080 \
  -config examples/config.yaml \
  -allowlist examples/allowlist.yaml \
  -denylist examples/denylist.yaml
```

## Check the policies

From a second terminal, check readiness and send one request to the blocked channel.

```bash
curl -i http://127.0.0.1:8080/_at_internal/healthz
curl -i -H 'Host: slack' -H 'X-Auth: local-caller' \
  -H 'Content-Type: application/json' \
  --data '{"channel":"bad-channel","username":"AuthTranslator","text":"test"}' \
  http://127.0.0.1:8080/api/chat.postMessage
```

Expect `200` for readiness and `403` for the [denied channel](../examples/denylist.yaml). Removing `X-Auth` produces `401`. The proxy handles all three requests locally. Clients that cannot set `Host` can send `X-AT-Int: slack` with the default [routing settings](runtime.md#integration-routing).

To check the authorized path, run this test from the repository root. It loads the same three YAML files, uses synthetic credentials and inspects the outgoing request without contacting Slack.

```bash
go test -count=1 -run '^TestSlackExample$' ./app
```

## Connect a real integration

- Replace `local-caller` with a private caller credential. Supply the proxy with an independent `SLACK_TOKEN` via a [secret backend](secret-backends.md). Give callers only their caller credential. If you previously shared a Slack token with callers, replace it.
- The sample `token` plugin leaves the caller anonymous. For one named service, [set `caller_id`](auth-plugins.md#inbound-token) and use the same ID in its policies. The sample [allowlist](../examples/allowlist.yaml) uses `id: "*"` and limits the `post_as` capability to `username: AuthTranslator`. Use an [identifying plugin](auth-plugins.md) for per-caller policies.
- Before enabling real posts, restrict the permitted channels, configure the required [Slack permissions](https://docs.slack.dev/reference/methods/chat.postMessage/) and protect the listener with TLS. Keep the demo credentials out of that configuration.
- Change files together and send `SIGHUP`, or use [file watching](runtime.md#hot-reload). Restart after changing process environment variables.

See [OAuth 2.0](oauth2.md), [JWT signing](auth-plugins.md#outbound-jwt), [WebSockets](config-yaml.md#websockets), [Docker Compose](docker-compose.md) and [Helm](helm.md) for additional examples.
