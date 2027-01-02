# Secret references

Use a reference wherever a plugin expects a secret. The first colon separates a case-sensitive provider name from its lookup key.

```yaml
outgoing_auth:
  - type: token
    params:
      secrets: [env:REPORTS_API_TOKEN]
```

The proxy reads the value from its own environment. With the [default token settings](auth-plugins.md#outbound-token) it sends `Authorization: Bearer <value>`.

## Choose a source

| Example | What to configure |
| --- | --- |
| `env:REPORTS_API_TOKEN` | Set the named variable in the proxy process. |
| `file:/run/secrets/signing.pem` | Mount a readable file. The proxy trims surrounding whitespace and preserves internal newlines. |
| `file:/run/secrets/app.env:API_KEY` | Use the first matching `KEY=value` line. Keys and values are trimmed. Blank lines and `#` comments are skipped. Long values and embedded `=` signs are supported. |
| `k8s:default/reports#token` | Grant the mounted service account access to the named Secret. Uses its token and CA with `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT`. |
| `vault:secret/data/reports` | Set `VAULT_ADDR` and `VAULT_TOKEN`. Use HTTPS or loopback HTTP. Supply the path after `/v1/`. Store a string under `value` in KV v1 or v2. |
| `azure:https://acme.vault.azure.net/secrets/reports` | Set `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET`. Optionally append `/<version>`. The proxy sets the [API version](https://github.com/Azure/azure-sdk-for-go/blob/main/sdk/security/keyvault/azsecrets/client.go#L178-L216). |
| `gcp:projects/p/locations/global/keyRings/r/cryptoKeys/k:BASE64` | Replace `BASE64` with Cloud KMS ciphertext. Grant the metadata service identity permission to decrypt with this key. |
| `aws:BASE64` | Legacy **local** AES-256-GCM envelope. Encode the 12-byte nonce, ciphertext and 16-byte tag together in base64. Set `AWS_KMS_KEY` to a base64-encoded 32-byte key. No AWS KMS call is made. |
| `keychain:github-cli#octocat` | macOS Keychain via `security` with `service#account`. |
| `secretservice:service=reports,user=bot` | Linux Secret Service via `secret-tool` with comma-separated attributes. |
| `wincred:reports#utf16le` | Windows Credential Manager generic credential for the account running the proxy. Choose `#raw` (default), `#utf8` or `#utf16le`. |

Use `dangerousLiteral:` only for public text such as a placeholder. Anyone with the configuration can read its value. For [substitutions](auth-plugins.md#outbound-find_replace), an empty replacement deletes the match.

```yaml
outgoing_auth:
  - type: find_replace
    params:
      find_secret: dangerousLiteral:__API_KEY__
      replace_secret: file:/run/secrets/app.env:API_KEY
      headers: [X-Api-Key]
```

## Caching and rotation

- Request credentials load on first use. `-check` validates references without fetching these values. Empty credentials and signing keys fail at use.
- Set `-secret-refresh 5m` to read a value again on the first use after five minutes. The default `0` keeps values until a successful [reload](runtime.md). OAuth access tokens have [separate lifetimes](oauth2.md#caching-rotation-and-failures). [Refresh token rotation](oauth2.md#refresh-token-storage) leaves the source secret unchanged.
- Reload to replace outbound mTLS certificates, keys or upstream CA bundles. These load during configuration, including `-check`. Existing connections keep their original settings. To change a reference use [`rotate`](cli.md#rotate-credentials). For overlapping keys see [multiple secrets](config-yaml.md#multiple-secrets).
- Concurrent lookups share one fetch and its result. A waiting request can cancel independently. If the owner cancels, another live request can take over. A later request can retry a failed fetch. Reload discards old results, including outstanding reads.

## Network providers

Vault, Azure, Kubernetes and Google Cloud reject redirects and ambiguous JSON. Responses are limited to 1 MiB, or 2 MiB for a base64-encoded [Kubernetes Secret](https://kubernetes.io/docs/concepts/configuration/secret/). Metadata requests connect directly.

Separate Key Vault reads and Cloud KMS decryptions can reuse a provider token. A 401 retires that token without repeating the read. A 403 can be specific to one resource. Reload clears both resolved secrets and provider tokens. Changing Azure client credentials also starts a new token cache.

## Add a provider

Implement [`secrets.Plugin`](../app/secrets/registry.go), register with `secrets.Register` in `init` and add a blank import to [plugins.go](../app/secrets/plugins/plugins.go). Follow the [example](../app/secrets/plugins/example). Honor context cancellation and keep secrets out of errors.
