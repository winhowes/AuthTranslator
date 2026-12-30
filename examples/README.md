# Examples

This folder holds **runnable snippets** you can copy‑paste while reading the docs.

| File             | Purpose                                                                          |
| ---------------- | -------------------------------------------------------------------------------- |
| `config.yaml`    | Defines one Slack integration (destination, outgoing auth, 1‑minute rate‑limit). |
| `allowlist.yaml` | Grants caller `demo-user` the `post_as` capability.              |
| `denylist.yaml`  | Blocks Slack posts to the sample `bad-channel`.                  |

## OAuth 2.0

[`oauth-grants.yaml`](oauth-grants.yaml) shows four service configurations with different grants and client authentication. [`delegated.yaml`](delegated.yaml) combines token introspection, per-caller exchange and a separately signed caller assertion. See the [OAuth guide](../docs/oauth2.md) for scopes, rotation, key requirements and deployment limits.

## JWT signing and WebSockets

[`signed-websocket.yaml`](signed-websocket.yaml) verifies an inbound RS256 token and signs a new Ed25519 assertion for a WSS upstream. Replace the endpoints, mount the two PEM keys and use a WebSocket client that can send a bearer header. See [JWT configuration](../docs/auth-plugins.md#outbound-jwt) for migration from static JWTs.

## Quick try‑out

```bash
# Run the proxy with the sample configs

go run ./app \
  -config    examples/config.yaml \
  -allowlist examples/allowlist.yaml \
  -denylist  examples/denylist.yaml

# Smoke‑test it’s alive
curl http://localhost:8080/_at_internal/healthz
curl http://localhost:8080/_at_internal/metrics
```

Need a full walkthrough? Head over to [**docs/getting-started.md**](../docs/getting-started.md).
