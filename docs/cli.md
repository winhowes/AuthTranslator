# Command-line helpers

Run these from the repository root or install the helpers with `go install ./cmd/integrations ./cmd/allowlist`.

Using the [packaged tools](../conf/README.md)? Replace `go run ./cmd/` with `./` and `go run ./app` with `./authtranslator`.

## Connect a caller to Slack

Start in a checkout without a local `config.yaml` or `allowlist.yaml`. These commands write [secret references](secret-backends.md). No credentials are needed to generate and check the files.

```sh
go run ./cmd/integrations slack \
  -caller-token env:CALLER_TOKEN -caller-id bot \
  -token env:SLACK_TOKEN
go run ./cmd/allowlist add -integration slack -caller bot \
  -capability post_channels -params 'channels=["C123","C456"]'
go run ./app -check -config config.yaml -allowlist allowlist.yaml
```

Replace the channel IDs before use. The bot sends `Authorization: Bearer <CALLER_TOKEN>` and `X-AT-Int: slack`. AuthTranslator checks access, removes the caller credential and sends the separate Slack token. See [Getting started](getting-started.md) to run the proxy.

## Custom APIs

Use `token`, `jwt` or `oauth2` for any HTTP or WebSocket destination. Choose one command per route.

```sh
go run ./cmd/integrations token -name events -destination wss://events.example.org/live \
  -caller-token env:EVENTS_CALLER -token env:EVENTS_KEY -header X-API-Key

go run ./cmd/integrations jwt -name reports -destination https://reports.example.org \
  -caller-token env:REPORTS_CALLER -caller-id worker -subject-from-caller \
  -signing-key file:/run/secrets/key.pem -algorithm RS256 -audience reports -ttl 2m

go run ./cmd/integrations oauth2 -name orders -destination https://orders.example.org/v1 \
  -caller-token env:ORDERS_CALLER -token-url https://id.example.org/token \
  -client-id orders -client-secret env:CLIENT_SECRET -scope orders.read
go run ./app -check
```

- **JWT** signs with a [key loaded at runtime](auth-plugins.md#outbound-jwt). Use `token` for a pre-issued token.
- **OAuth** supports [`-refresh-token env:REFRESH_TOKEN`](oauth2.md#refresh-token-storage), [`-exchange-caller`](oauth2.md#delegate-a-verified-caller) and [token endpoint TLS](oauth2.md#private-cas-and-mutual-tls) via `-tls-ca` or `-tls-cert` and `-tls-key`.
- Repeat `-audience` for multiple JWT or OAuth recipients. OAuth also accepts repeated `-resource` and `-scope` flags.

## Stateful APIs

For clients sharing a login, send the same `X-AT-Affinity` value on related requests and WebSocket handshakes.

```sh
go run ./cmd/integrations token -name jobs -destination https://jobs.example.org \
  -caller-token env:JOBS_CALLER -credential-selection sticky_header \
  -token env:JOBS_KEY_A -token env:JOBS_KEY_B
go run ./app -check
```

For separate verified caller IDs, use `-credential-selection sticky` without the header. A fixed `-caller-id` groups all users of that token. Repeat `-token`, `-signing-key`, `-api-key` or `-app-key` to supply the full [key list](config-yaml.md#multiple-secrets). Updates keep the mode unless you change it.

## Integration presets

```sh
go run ./cmd/integrations -help        # Available presets
go run ./cmd/integrations slack -help  # Options for a preset
go run ./cmd/integrations list         # Configured integrations
```

Put `-file PATH` **before** the command to select another file. The default is `config.yaml`. Use `-name` on any [preset](integration-plugins.md). Help groups caller and upstream options separately.

### Choose a caller credential

| Source | Options |
| --- | --- |
| Bearer token | `-caller-token env:CALLER_TOKEN` and optionally `-caller-id bot` for policies |
| Signed JWT | `-caller-jwt-key file:/keys/issuer.pem -caller-algorithm RS256` |
| [Rotating JWT keys](auth-plugins.md#rotating-provider-keys) | `-caller-jwks-url URL -caller-algorithm RS256` with issuer and recipient checks |
| [OAuth introspection](oauth2.md#verify-incoming-access-tokens) | `-caller-introspection-url URL -caller-client-id verifier -caller-client-secret env:CHECK_SECRET` |

For signed webhooks use `-signing-secret` on Slack or `-webhook-secret` on GitHub and GitHub Enterprise. Other presets allow upstream credentials alone, for example behind an authenticated gateway.

- **Header** defaults to `Authorization: Bearer`. Set `-caller-header X-Auth` for raw values. Override with `-caller-prefix 'Token '` or `-caller-prefix=`.
- **Key sets and introspection** support [private provider TLS](oauth2.md#private-cas-and-mutual-tls). Use `-caller-tls-ca` for a CA bundle and `-caller-tls-cert` with `-caller-tls-key` for mTLS.
- **Browsers** can use `-websocket-cookie NAME -websocket-origin URL` for [WebSocket sessions](config-yaml.md#browser-sessions).
- **JWT and introspection** share `-caller-issuer`, `-caller-audience` and [claim checks](oauth2.md#caller-and-scope-checks). Use `-caller-claim client_id` to identify a service. Repeat `-caller-require token_use=access` and `-caller-scope orders.read` for additional requirements. Set `-caller-scope-claim scp` to read another field.

### Rotate credentials

When just the stored value changes, use [reload or expiry](secret-backends.md#caching-and-rotation). To change a reference on an existing route, use `rotate`.

```sh
go run ./cmd/integrations rotate -name orders \
  -from env:CLIENT_SECRET -to env:CLIENT_SECRET_V2
go run ./app -check
```

`rotate` replaces every exact match in auth secret lists, OAuth credentials, assertions and provider TLS, outbound mTLS and `find_replace` on that route. Other settings, including claims, scopes and the destination’s `tls_ca`, stay in place. A missing route or reference leaves the file untouched. Provision the new value before [reloading](runtime.md#hot-reload).

### Update a preset

```sh
go run ./cmd/integrations update slack \
  -caller-token env:CALLER_TOKEN_V2 -token env:SLACK_TOKEN_V2
```

`update` creates a missing route or replaces its destination and outgoing options. Repeat custom options to keep them. It preserves rate limits, timeouts and pool settings, clears `tls_ca` on destination changes and rejects a different plugin chain.

Omitted caller checks stay in place. A new credential replaces its key source. When setting `-caller-jwks-url` or `-caller-introspection-url`, repeat any provider TLS and client credentials you need. Repeat `-caller-scope` or `-caller-require` for the full set when changing either list. Changing the header resets the prefix unless `-caller-prefix` is supplied. See [overlapping keys](config-yaml.md#multiple-secrets).

Use `go run ./cmd/integrations delete slack` to remove a route. Remove its policy entries too.

## Caller permissions

```sh
go run ./cmd/allowlist list slack
go run ./cmd/allowlist remove -integration slack -caller bot -capability post_channels
```

Omit the preset after `list` to see [all capabilities](capabilities.md). For a [named route](capabilities.md#named-routes), use `-integration slack-prod -capability slack.post_channels`. Put `-file PATH` before `add` or `remove` to edit a file other than `allowlist.yaml`.

Use `-caller-regex 'worker-[0-9]+'` with `add` or `remove` to edit a [caller group](allowlist-yaml.md#choose-the-caller). Supply the same pattern to remove it. `-caller` targets a literal ID or `'*'`. When revocation would expose a fallback grant, the CLI keeps an empty rule list.

`add` replaces **all grants for that integration, caller and capability**. Repeat `-params` for each resource to keep. A single invalid grant cancels the edit. `remove` revokes the whole set.

Use each key once in `-params`. Separate pairs with commas, as in `'username=bot,channels=["C123","C456"]'`. Arrays, objects, quoted strings, `true`, `false` and `null` use JSON syntax. Other values are strings. Use [literal resource IDs](capabilities.md#restricting-a-grant-to-named-resources).

## File handling

Use a regular, writable file in a trusted directory. Each helper reads one YAML or JSON document up to 16 MiB. Missing files can be created. For an empty setup use `integrations: []` or `[]` for the allowlist. Empty files, unknown fields and symlinks are rejected.

Run edits one at a time as the account that reads the file. On Unix each edit replaces it atomically with a private file (mode `0600`) owned by that user. A failed write leaves the old file intact. Comments and formatting may change.
