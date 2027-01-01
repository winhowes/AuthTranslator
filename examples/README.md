# Examples

This folder holds **runnable snippets** you can copy‑paste while reading the docs.

| File             | Purpose                                                                          |
| ---------------- | -------------------------------------------------------------------------------- |
| `config.yaml`    | Accepts `CALLER_TOKEN` and sends a separate `SLACK_TOKEN` to Slack. |
| `allowlist.yaml` | Grants callers authenticated by `CALLER_TOKEN` permission to post as `AuthTranslator`.              |
| `denylist.yaml`  | Blocks Slack posts to the sample `bad-channel`.                  |

## OAuth 2.0

[`oauth-grants.yaml`](oauth-grants.yaml) shows four service configurations with different grants and client authentication. [`delegated.yaml`](delegated.yaml) combines token introspection, per-caller exchange and a separately signed caller assertion. See the [OAuth guide](../docs/oauth2.md) for scopes, rotation, key requirements and deployment limits.

## JWT signing and WebSockets

[`service-token.yaml`](service-token.yaml) accepts a bearer token for a named service and issues a short-lived JWT with that service as the subject. Assign the `report-worker` caller its own [allowlist entry](../docs/allowlist-yaml.md).

[`signed-websocket.yaml`](signed-websocket.yaml) verifies an inbound RS256 token and signs a new Ed25519 assertion for a WSS upstream. Replace the endpoints, mount the two PEM keys and use a WebSocket client that can send a bearer header. See [JWT configuration](../docs/auth-plugins.md#outbound-jwt) for migration from static JWTs.

## Local check

Check the routing and policies together before starting the proxy. No Slack credentials are needed.

```bash
go run ./app -check -config examples/config.yaml \
  -allowlist examples/allowlist.yaml -denylist examples/denylist.yaml
```

To check another template, use its own policy files. For example, `go run ./app -check -config examples/delegated.yaml -allowlist= -denylist=` validates the OAuth configuration in isolation.

From the repository root, run `go test -count=1 -run '^TestSlackExample$' ./app`. The test loads all three Slack files, checks the caller and both policies, then verifies the outgoing header with a mock transport. It needs no Slack credentials.

See [Getting started](../docs/getting-started.md) for a running proxy and [Docker Compose](../docs/docker-compose.md) for Redis.
