# Secret Back‑Ends

AuthTranslator never expects you to paste raw API keys into a YAML file. Instead, any plugin parameter that contains a credential can use a **secret URI**. At runtime the proxy resolves that URI via a pluggable back‑end and injects the value.

For full config examples, see the [Configuration Reference](configuration-overview.md).
For plugin-specific usage, refer to the [Auth Plugins](auth-plugins.md) guide.
```yaml
outgoing_auth:
  - type: token
    params:
      secrets:
        - gcp:projects/acme/locations/global/keyRings/auth/cryptoKeys/token:ciphertext
      header: Authorization
      prefix: "Bearer "
```

---

## Supported schemes

| Scheme           | Example URI                                                         | When to use it                                                |
| ---------------- | ------------------------------------------------------------------- | ------------------------------------------------------------- |
| `env`            | `env:SLACK_TOKEN`                                                   | Local dev & CI – the token sits in an env var.                |
| `file`           | `file:///etc/secrets/slack_token`                                   | Kubernetes **secret volume** or Docker bind‑mount. Append `:KEY` to read key/value files; omit it to load the entire file. |
| `k8s`            | `k8s:default/mysecret#token`         | In‑cluster secret via the Kubernetes API.                     |
| `gcp`            | `gcp:projects/acme/locations/global/keyRings/auth/cryptoKeys/token:ciphertext` | Running on GKE / Cloud Run; decrypt via **Cloud KMS**. |
| `aws`            | `aws:Ci0KU29tZUNpcGhlcnRleHQ=` | Legacy local AES‑GCM envelope values decrypted using `AWS_KMS_KEY`; this is not AWS KMS. |
| `azure`          | `azure:https://kv-name.vault.azure.net/secrets/secret-name`         | Azure Key Vault using service-principal client credentials.                       |
| `vault`          | `vault:secret/data/slack`                                       | Self‑hosted **HashiCorp Vault** cluster.                      |
| `keychain`       | `keychain:github-cli#octocat`                                   | macOS hosts with secrets in Keychain (`service#account`). |
| `secretservice`  | `secretservice:service=slack,user=bot`                          | Linux desktops/servers with D-Bus Secret Service (`secret-tool`). |
| `wincred`        | `wincred:github-cli#utf16le`                                    | Windows hosts using Credential Manager generic credentials. Use `#raw` (default), `#utf8`, or `#utf16le`. |
| `dangerousLiteral` | `dangerousLiteral:__PLACEHOLDER__`                              | Rare cases where you need a literal sentinel string. |

### Literal placeholders (`dangerousLiteral:`)

The `dangerousLiteral:` prefix stores a value *directly in the configuration file* instead of fetching it from an external back-end.

> ⚠️ **Warning**
>
> * Avoid using `dangerousLiteral:` for real secrets – the value is written in plain text and easily leaks if the config is checked into source control or shared.
> * Prefer one of the managed back-ends above whenever possible.

```yaml
outgoing_auth:
  - type: find_replace
    params:
      find_secret: dangerousLiteral:__PLACEHOLDER__
      replace_secret: file:secrets.env:GITHUB_TOKEN
      headers: [Authorization]
```

The `dangerousLiteral:` option can be useful when you need to match or replace sentinel strings during testing, or when migrating legacy configurations.

> **Not exhaustive** — you can add more with \~50 LoC (see below).

### Back-end environment variables

Some schemes rely on environment variables for authentication or decryption:

| Prefix | Environment Variables | Description | Example |
| ------ | -------------------- | ----------- | ------- |
| `env`  | Names referenced in the configuration (e.g. `env:IN_TOKEN`) | Secrets are read directly from those variables. | `env:IN_TOKEN` resolves to `$IN_TOKEN` |
| `file` | _none_ | Reads file contents from disk for `file:` secrets. Append `:KEY` to select entries from `KEY=value` files; omit it to load the whole file. | `file:/etc/secrets.env:SLACK_SECRET` |
| `k8s` | `KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT` | Provided by Kubernetes; used with the in-cluster service account. | `k8s:default/mysecret#token` |
| `aws` | `AWS_KMS_KEY` | Base64 encoded 32 byte local AES-GCM key for decrypting legacy `aws:` secrets. | `aws:Ci0KU29tZUNpcGhlcnRleHQ=` |
| `azure` | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | Credentials for fetching `azure:` secrets from Key Vault. | `azure:https://kv-name.vault.azure.net/secrets/token` |
| `gcp` | _none_ | Uses the GCP metadata service when resolving `gcp:` secrets. | `gcp:projects/p/locations/l/keyRings/r/cryptoKeys/k:cipher` |
| `vault` | `VAULT_ADDR`, `VAULT_TOKEN` | Fetches secrets from HashiCorp Vault via its HTTP API. | `vault:secret/data/api` reads from Vault |
| `keychain` | _none_ | Uses the macOS `security` CLI and current keychain access permissions. | `keychain:service#account` |
| `secretservice` | _none_ | Uses Linux `secret-tool` to query attributes like `service=...`. | `secretservice:service=slack,user=bot` |
| `wincred` | _none_ | Reads generic credentials by target name from Windows Credential Manager. | `wincred:github-cli#raw` |
| `dangerousLiteral` | _none_ | Value is stored directly in config; no external dependencies. | `dangerousLiteral:__PLACEHOLDER__` |

For `file:` URIs that use the `:KEY` suffix, AuthTranslator treats the file as a simple `KEY=value` list:

* Only the first `=` acts as the delimiter for each entry.
* Blank lines and lines starting with `#` are ignored, so you can document the file.
* Leading/trailing whitespace around the key or value is trimmed.

If you omit `:KEY`, the entire file contents are loaded (with surrounding whitespace trimmed). This mode is ideal for multi-line material such as PEM certificates.

```bash
export IN_TOKEN=secret-in            # env:IN_TOKEN
echo "out" > /tmp/out.token         # file:/tmp/out.token
export AWS_KMS_KEY=$(cat kms.b64)    # decrypts local aws:<base64-envelope> values
export AZURE_TENANT_ID=xxxxx
export AZURE_CLIENT_ID=yyyyy
export AZURE_CLIENT_SECRET=zzzzz
# gcp relies on metadata service
export VAULT_ADDR=https://vault.example.com
export VAULT_TOKEN=s.myroot
```

---

## URI grammar

```
<scheme> ":" <opaque>
```

* `scheme` – lower‑case letters, numbers, `+` and `-`.
* `opaque` – everything after the first colon; parsed by the back‑end.

The proxy treats the entire value as opaque until the chosen back‑end returns a byte slice.

---

## Network-backed secrets

Vault, Azure, Kubernetes and Google Cloud replies must use well-formed JSON with unique, case-sensitive field names. For example, a Vault field named `Value` cannot override `value`.

Network lookups honor request cancellation, reject redirects, and omit response bodies and credentials from provider errors. Metadata requests use direct connections in line with the [Azure](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service) and [Google Cloud](https://docs.cloud.google.com/compute/docs/troubleshooting/troubleshoot-metadata-server) guidance.

- Use a direct HTTPS `VAULT_ADDR` or loopback HTTP. A base path in the address is preserved.
- The Azure backend uses the [public Azure Key Vault endpoint](https://learn.microsoft.com/en-us/azure/key-vault/general/about-keys-secrets-certificates). Use `https://<vault>.vault.azure.net/secrets/<name>` with an optional version segment. The plugin supplies the [Key Vault API version](https://github.com/Azure/azure-sdk-for-go/blob/main/sdk/security/keyvault/azsecrets/client.go#L178-L216) (`2026-04-01`). Do not include userinfo, query parameters or fragments.
- Kubernetes reads use the mounted service-account token and CA. Rotating the CA replaces the connection pool. The client allows up to 2 MiB for the JSON representation of a [1 MiB Secret](https://kubernetes.io/docs/concepts/configuration/secret/). Other provider responses are limited to 1 MiB.

## Caching & refresh

| Behaviour  | Details                                                                                |
| ---------- | -------------------------------------------------------------------------------------- |
| Startup | Request credentials load on first use. Outbound mTLS reads the certificate and key when building the transport. |
| Concurrent requests | One fetch per reference runs at a time. A provider failure or timeout is shared by the waiting requests. The next request can retry. Each waiter can cancel independently. If the initiating request cancels a fetch, a live waiter can take over. |
| Hot reload | Successful reloads clear the request cache. An older fetch cannot overwrite a newer value. Replacement mTLS transports load fresh pairs without altering active connections. |
| TTL | `-secret-refresh` controls expiry. With `0`, entries stay cached until a successful reload. |

Different Key Vault secrets or Google Cloud KMS decryptions can share one provider token. Each secret is still read independently. The token refreshes before the provider's expiry. Without an expiry, an Azure token is shared only by callers waiting on the same request. Changing the Azure tenant, client ID or client secret starts a new token cache. A `401` retires the rejected token without retrying the read. A `403` can apply to one resource and leaves the token available for other reads. A successful reload clears both provider tokens and resolved values.

The legacy `aws:` backend reads `AWS_KMS_KEY` on every uncached load, including a fresh read during a reload. A missing or invalid key can be corrected without restarting the proxy. Previously resolved values follow the same TTL and reload rules as other secrets.

An empty secret cannot be used as a credential or signing key. The `find_replace` plugin allows an empty replacement to remove a placeholder.

---

## Writing a new back‑end

1. **New package** under `app/secrets/plugins/<name>`.
2. Implement:

   ```go
   func Fetch(ctx context.Context, uri *url.URL) ([]byte, error)
   ```
3. Register in `init()`:

   ```go
   secrets.Register("<scheme>", Fetch)
   ```
4. Unit‑test with a fake server or env vars.

Example skeleton:

```go
package foosecret

import (
    "context"
    "net/url"

    "github.com/winhowes/AuthTranslator/app/secrets"
)

func init() {
    secrets.Register("foo", fetch)
}

func fetch(ctx context.Context, uri *url.URL) ([]byte, error) {
    // uri.Opaque == "bar/baz#key"
    // …fetch and return the secret…
}
```

A working GCP implementation is in [`app/secrets/plugins/gcp`](../app/secrets/plugins/gcp).

---

## Best practices

* **Rotation** Reload or set `-secret-refresh` to pick up new values on use. For [overlapping credentials](config-yaml.md#multiple-secrets), configure equivalent permissions on each key.
* **Avoid multi‑line PEMs in env** Use `file:` or a cloud vault instead; most shells mangle newlines.
* **Handle literals carefully** If you rely on `dangerousLiteral:` placeholders, never commit real credentials and treat them as temporary scaffolding.
