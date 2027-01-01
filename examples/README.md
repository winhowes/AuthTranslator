# Examples

Run `make demo` at the repository root for a local Slack request. The proxy and test upstream both run on loopback. See [Getting started](../docs/getting-started.md) for curl and Docker.

| Goal | Files |
| --- | --- |
| Translate `X-Auth` to a Slack bearer token | [Route](config.yaml), [allowed username](allowlist.yaml) and [blocked channel](denylist.yaml) |
| Sign a fresh JWT for a named service | [Service token to RS256](service-token.yaml) |
| Connect to WSS with a signed assertion | [RS256 verification and Ed25519 signing](signed-websocket.yaml) |
| Obtain upstream OAuth tokens | [Four service grants](oauth-grants.yaml) |
| Exchange a caller token and sign an extra assertion | [Delegated OAuth](delegated.yaml) |
| Share rate limits through Redis | [Compose file](docker-compose.yml) and [instructions](../docs/docker-compose.md) |

## Check an example

```sh
go run ./app -check -config examples/config.yaml \
  -allowlist examples/allowlist.yaml -denylist examples/denylist.yaml
```

For a standalone route, check it without the Slack policies.

```sh
go run ./app -check -config examples/service-token.yaml -allowlist= -denylist=
```

Before use, replace sample endpoints and secret references and set [caller permissions](../docs/allowlist-yaml.md). See [JWT signing](../docs/auth-plugins.md#outbound-jwt), [OAuth](../docs/oauth2.md) and [WebSockets](../docs/config-yaml.md#websockets) for key and provider settings.
