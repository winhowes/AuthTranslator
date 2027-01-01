# Integration presets

A preset generates a [configuration entry](config-yaml.md) with the service URL, rate limits and outgoing [authentication](auth-plugins.md). The [CLI guide](cli.md) covers caller options, rotation and file updates.

```sh
go run ./cmd/integrations slack \
  -caller-token env:CALLER_TOKEN -caller-header X-Auth \
  -token env:SLACK_TOKEN
```

For inbound Slack webhooks, replace the caller options with `-signing-secret env:SLACK_SIGNING`. For GitHub webhooks, use `-webhook-secret env:GITHUB_WEBHOOK`.

For a different destination, use [custom API commands](cli.md#custom-apis) to send a token, sign a JWT or request an OAuth access token. These routes have no rate limits by default.

## Built-in integrations

| Name | Upstream base URL | Default outgoing auth |
| ---- | ----------------- | -------------------- |
| `asana` | `https://app.asana.com/api/1.0` | `token` |
| `confluence` | `https://api.atlassian.com/ex/confluence/<cloud-id>` or a custom site | `token` |
| `datadog` | `https://api.datadoghq.com` | `token` |
| `ghe` | `https://<domain>/api/v3` | `token` |
| `github` | `https://api.github.com` | `token` |
| `gitlab` | `https://gitlab.com` | `token` |
| `jira` | `https://api.atlassian.com/ex/jira/<cloud-id>` or a custom site | `token` |
| `linear` | `https://api.linear.app` | `token` |
| `monday` | `https://api.monday.com` | `token` |
| `okta` | `https://<domain>` | `token` |
| `openai` | `https://api.openai.com` | `token` |
| `pagerduty` | `https://api.pagerduty.com` | `token` |
| `sendgrid` | `https://api.sendgrid.com` | `token` |
| `servicenow` | `https://<instance>.service-now.com` (configurable) | `token` |
| `slack` | `https://slack.com/` | `token` |
| `gdrive` | `https://www.googleapis.com/drive/v3` | `gcp_token` |
| `stripe` | `https://api.stripe.com` | `token` |
| `trufflehog` | `https://trufflehog.cloud` | `token` |
| `twilio` | `https://api.twilio.com` | `basic` |
| `workday` | `https://<domain>/api` (configurable) | `token` |
| `zendesk` | `https://<subdomain>.zendesk.com` (configurable) | `token` |

Use `go run ./cmd/integrations <preset> -help` for flags and [capabilities](capabilities.md) for grants.

### Selecting an organization

The `ghe`, `okta`, `servicenow`, `workday`, `zendesk`, `jira` and `confluence` presets accept a fixed hostname or HTTPS origin for `-domain`. A port and trailing slash are optional. HTTP, embedded credentials, wildcards, additional paths, queries and fragments cause the CLI to stop before writing. This keeps [bearer tokens on TLS](https://www.rfc-editor.org/rfc/rfc6750.html#section-5.3). For a custom reverse-proxy base path, edit the destination in YAML. Check existing configuration files separately. The CLI does not rewrite them on startup.

For [Jira Cloud](https://developer.atlassian.com/cloud/jira/platform/oauth-2-3lo-apps/) and [Confluence Cloud](https://developer.atlassian.com/cloud/confluence/oauth-2-3lo-apps/), supply the ID of the approved site from the OAuth accessible resources response. Use `-domain` only for a custom site. Older presets pointing at `api.atlassian.com` need the product and site prefix in the table above. Pass only the API path to the proxy.

```sh
go run ./cmd/integrations -file config.yaml jira -caller-token env:CALLER_TOKEN -cloud-id "$SITE_ID" -token env:JIRA_ACCESS_TOKEN
go run ./cmd/integrations -file config.yaml confluence -caller-token env:CALLER_TOKEN -cloud-id "$SITE_ID" -token env:CONFLUENCE_ACCESS_TOKEN
```

These presets attach an existing access token. To obtain and refresh credentials in the proxy, configure [OAuth](oauth2.md) as the outgoing plugin. Grant only the [permissions](allowlist-yaml.md) each caller needs.

### Updating existing presets

GitLab, Monday, Okta and TruffleHog now use the origin as the destination. Their capabilities already include the API path. To migrate an existing preset, remove the matching suffix (`/api/v4`, `/v2`, `/api/v1` or `/api`) from the destination and use the full API path in requests and policies. For example, send `/api/v1/users` to the [Okta](https://developer.okta.com/docs/api) integration. Leave custom reverse-proxy prefixes in place. Review the [CLI update behavior](cli.md) before refreshing an existing integration.

Monday and Linear require an [approved GraphQL document](capabilities.md#graphql-capabilities). For [Linear authentication](https://linear.app/developers/graphql), use `linear -token env:LINEAR_ACCESS_TOKEN` for an OAuth bearer token or `linear -api-key env:LINEAR_API_KEY` for a personal key. These flags take secret references.

## Add a preset

Start with a [built-in preset](../cmd/integrations/plugins/) or the [example builder](../cmd/integrations/plugins/example/). Register a builder in `init`, parse flags with `plugins.ParseFlags` and return a `plugins.Integration`. For a separate package, import it into the CLI so its registration runs.

Keep credentials as references. Use duration strings such as `"10s"`. For a private CA, set [`tls_ca`](config-yaml.md#upstream-tls) to the issuing CA bundle reference.
