# Command-line helpers

Run these from the repository root. To install both helpers, run `go install ./cmd/integrations ./cmd/allowlist`.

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

## Integration presets

```sh
go run ./cmd/integrations -help        # Available presets
go run ./cmd/integrations slack -help  # Options for a preset
go run ./cmd/integrations list         # Configured integrations
```

Put `-file PATH` **before** the command to select another file. The default is `config.yaml`. Each [preset](integration-plugins.md) supports `-name` and these caller options.

| Option | Effect |
| --- | --- |
| `-caller-token env:CALLER_TOKEN` | Verify a bearer token before forwarding. |
| `-caller-id bot` | Assign a verified token to one named service. Use this ID in policies. |
| `-caller-header X-Auth` | Read a raw token from a specific header. |
| `-caller-prefix 'Token '` | Set the exact prefix. Use `-caller-prefix=` for a raw value. |

For signed webhooks, use `-signing-secret` on Slack or `-webhook-secret` on GitHub and GitHub Enterprise **instead of** `-caller-token`. Other presets allow outbound credentials alone, for example behind an authenticated gateway. [Check the configuration](runtime.md#check-configuration-before-starting) for routes with no incoming authentication.

### Rotate credentials

```sh
go run ./cmd/integrations update slack \
  -caller-token env:CALLER_TOKEN_V2 -token env:SLACK_TOKEN_V2
```

`update` creates a missing integration or refreshes the preset's destination and supplied credentials. A new `-caller-token` replaces the caller secret list and keeps the caller ID, header and prefix. Specifying a header resets its prefix unless you also supply `-caller-prefix`. Edit [YAML](config-yaml.md) for overlapping rotation keys or custom chains.

Existing rate limits, timeouts and pool settings survive updates. A destination change clears `tls_ca`. An outbound-only update keeps existing inbound checks. The helper refuses to replace a different chain of plugin types.

Use `go run ./cmd/integrations delete slack` to remove a route. Remove its policy entries too.

## Caller permissions

```sh
go run ./cmd/allowlist list
go run ./cmd/allowlist remove -integration slack -caller bot -capability post_channels
```

`list` prints [installed capabilities](capabilities.md) and their parameters. With a custom route name, qualify the action, for example `-integration slack-prod -capability slack.post_channels`. See [named routes](capabilities.md#named-routes). `add` creates or replaces a grant by integration, caller and capability. `remove` revokes the named grant. Both edit `allowlist.yaml` unless you put `-file PATH` before the command.

Use each key once in `-params`. Separate pairs with commas, as in `'username=bot,channels=["C123","C456"]'`. Arrays, objects, quoted strings, `true`, `false` and `null` use JSON syntax. Other values are strings. Use [literal resource IDs](capabilities.md#restricting-a-grant-to-named-resources).

## File handling

Use a regular, writable file in a trusted directory. Each helper reads one YAML or JSON document up to 16 MiB. Missing files can be created. For an empty setup use `integrations: []` or `[]` for the allowlist. Empty files, unknown fields and symlinks are rejected.

Run edits one at a time as the account that reads the file. On Unix each edit replaces it atomically with a private file (mode `0600`) owned by that user. A failed write leaves the old file intact. Comments and formatting may change.
