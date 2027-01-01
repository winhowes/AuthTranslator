# Getting started

## See a successful request

From the repository root, run `make demo` or the equivalent Go command.

```sh
go test -v -count=1 -run '^TestSlackExample$' ./app
```

The demo starts a proxy and a local TLS server, loads the [three Slack files](../examples/), and verifies the translated request and response. Only the approved post reaches the server. Both servers stop automatically.

Use Go 1.26.12 or newer. The [toolchain directive](https://go.dev/doc/toolchain) selects Go 1.27.5. Use `GOTOOLCHAIN=local` to run an installed supported version.

## Run a proxy

Pick one command. Both listen on loopback and leave the upstream credential empty so the sample can’t post to Slack.

### From source

```sh
CALLER_TOKEN=local-caller SLACK_TOKEN='' go run ./app \
  -addr 127.0.0.1:8080 \
  -config examples/config.yaml \
  -allowlist examples/allowlist.yaml \
  -denylist examples/denylist.yaml
```

### Docker

Run `make docker` to build this checkout. For Docker alone, substitute `ghcr.io/winhowes/authtranslator:latest` for the local tag to use the published release.

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  -e CALLER_TOKEN=local-caller -e SLACK_TOKEN= \
  -v "$PWD/examples:/conf:ro" authtranslator:latest \
  -config /conf/config.yaml \
  -allowlist /conf/allowlist.yaml \
  -denylist /conf/denylist.yaml
```

## Check the policies

From another terminal, check health (`200`) and try a denied channel (`403`).

```sh
curl -i http://127.0.0.1:8080/_at_internal/healthz
curl -i -H 'X-AT-Int: slack' -H 'X-Auth: local-caller' \
  -H 'Content-Type: application/json' \
  --data '{"channel":"bad-channel","username":"AuthTranslator","text":"test"}' \
  http://127.0.0.1:8080/api/chat.postMessage
```

Omit `X-Auth` to see `401`. With the default [routing settings](runtime.md#integration-routing), `Host: slack` also selects this route. Stop the proxy with Ctrl+C.

## Connect a real integration

1. [Generate a route](cli.md) or copy an [example](../examples/). Replace the demo values with separate caller and upstream [secret references](secret-backends.md). Give the caller only its own credential.
2. Grant the [actions and resources](capabilities.md) it needs. The sample wildcard grant allows posting as `AuthTranslator`. For Slack, narrow it to channel IDs and check the [API permissions](https://docs.slack.dev/reference/methods/chat.postMessage/).
3. [Check the files](runtime.md#check-configuration-before-starting) and use [TLS](runtime.md#tls-listeners) before sending real credentials. [Reload](runtime.md#hot-reload) after file changes. Restart after changing process environment variables.

Using a release archive? Its [`conf/`](../conf/) example expects `IN_CREDENTIALS` in the form `sample:<password>` and a separate `OUT_TOKEN`. Replace the placeholder destination and use the three packaged files together. The allowed request is `GET /search?q=example`.
