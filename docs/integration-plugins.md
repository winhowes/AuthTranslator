# Integration Plugins

While **auth plugins** focus on translating credentials, an **integration plugin** bundles everything required to speak to a specific upstream service—URL, auth hints, default rate‑limits, and convenience CLI helpers.
Think of it as a *cookie‑cutter* that stamps out a ready‑to‑run block in your `config.yaml` so teams don’t reinvent the wheel for common SaaS APIs. If you want to fully customize the resulting YAML, hop over to the [config walkthrough](config-yaml.md) for a field-by-field tour.

> **Why separate the concerns?**
> *Auth plugin* → **how** to sign a request (Bearer, Basic, etc.).
> *Integration plugin* → **where** to send it, typical timeouts, headers, and which auth plugin to use.

---

## Built‑in integrations


| Name | Upstream base URL | Default outgoing auth |
| ---- | ----------------- | -------------------- |
| `asana` | `https://app.asana.com/api/1.0` | `token` |
| `confluence` | `https://api.atlassian.com` (configurable) | `token` |
| `datadog` | `https://api.datadoghq.com` | `token` |
| `ghe` | `https://<domain>/api/v3` | `token` |
| `github` | `https://api.github.com` | `token` |
| `gitlab` | `https://gitlab.com` | `token` |
| `jira` | `https://api.atlassian.com` (configurable) | `token` |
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
*(Full list lives under **[`cmd/integrations/plugins/`](../cmd/integrations/plugins/)**)*

See [**Built-in Capabilities**](capabilities.md) for the convenience permissions
each integration exposes.

### Updating existing presets

GitLab, Monday, Okta and TruffleHog now use the origin as the destination. Their capabilities already include the API path. To migrate an existing preset, remove the matching suffix (`/api/v4`, `/v2`, `/api/v1` or `/api`) from the destination and use the full API path in requests and policies. For example, send `/api/v1/users` to the [Okta](https://developer.okta.com/docs/api) integration. Leave custom reverse-proxy prefixes in place. Review the [CLI update behavior](cli.md) before refreshing an existing integration.

Monday and Linear require an [approved GraphQL document](capabilities.md#graphql-capabilities). For [Linear authentication](https://linear.app/developers/graphql), use `linear -token env:LINEAR_ACCESS_TOKEN` for an OAuth bearer token or `linear -api-key env:LINEAR_API_KEY` for a personal key. These flags take secret references.

## Creating an integration via the CLI

```bash
# Append a Slack integration to config.yaml
go run ./cmd/integrations -file config.yaml slack \
  -token env:SLACK_TOKEN -signing-secret env:SLACK_SIGNING
```

The CLI replaces `config.yaml` with a private file. See [file handling and updates](cli.md) before editing a shared configuration.

---

## Anatomy of an integration plugin

1. **Package location**: `cmd/integrations/plugins/<name>`.
2. **Registration** in `init()` with the CLI registry:

   ```go
   func init() { plugins.Register("slack", builder) }
   ```
3. **Parse CLI flags** in the builder (`--timeout`, etc.).
4. **Return** a `plugins.Integration` value that can be marshalled to YAML.

Minimal template:

```go
func builder(args []string) (plugins.Integration, error) {
    fs := flag.NewFlagSet("example", flag.ContinueOnError)
    name := fs.String("name", "example", "integration name")
    if err := fs.Parse(args); err != nil {
        return plugins.Integration{}, err
    }
    return plugins.Integration{
        Name:           *name,
        Destination:    "https://example.com",
        OutgoingAuth: []plugins.AuthPluginConfig{{
            Type:   "token",
            Params: map[string]any{"header": "X-Api-Key", "secrets": []string{"env:EXAMPLE_KEY"}},
        }},
        IdleConnTimeout: 10 * time.Second,
        InRateLimit:     100,
        OutRateLimit:    1000,
        RateLimitWindow: time.Minute,
    }, nil
}
```

---

## Referencing in `config.yaml`

Generated YAML lands under the key you choose:

```yaml
integrations:
  - name: slack
    << generated block >>
```

For a development service with a private CA, set [`tls_ca`](config-yaml.md#upstream-tls) to a reference to the issuing CA bundle. The server certificate must match the destination hostname.

---

## Best practices for authors

* **Set sane timeouts** SaaS APIs differ; codify them so callers don’t guess.
* **Keep zero secrets** Integration plugins should only reference secret URIs, never raw tokens.
