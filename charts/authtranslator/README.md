# AuthTranslator Helm Chart

This chart deploys [AuthTranslator](https://github.com/winhowes/AuthTranslator) as a Kubernetes Deployment with an accompanying Service.

## Values

| Key | Description | Default |
|-----|-------------|---------|
| `replicaCount` | Number of proxy replicas | `1` |
| `image.repository` | Container image repository | `ghcr.io/winhowes/authtranslator` |
| `image.tag` | Image tag | `latest` |
| `image.pullPolicy` | Image pull policy | `IfNotPresent` |
| `existingSecret` | Name of a dedicated Secret to mount read-only at `/run/authtranslator` | `""` |
| `redisAddressKey` | Key in `existingSecret` containing the complete Redis URL for `-redis-addr-ref` | `""` |
| `redisAddress` | Address without credentials for `-redis-addr`. Mutually exclusive with `redisAddressKey`. | `""` |
| `redisCA` | CA file for verifying Redis TLS passed to `-redis-ca` | `""` |
| `oauthAccessCache` | [Service token cache](../../docs/oauth2.md#access-token-caching). Choose `auto`, `redis` or `memory`. | `auto` |
| `oauthRefreshStore` | [Refresh token storage](../../docs/oauth2.md#refresh-token-storage). Choose `auto`, `redis`, `memory` or `file`. | `auto` |
| `oauthRefreshClaim` | Existing writable claim mounted at `/var/lib/authtranslator/oauth` for `file` storage | `""` |
| `secretRefresh` | Value passed to `-secret-refresh` | `""` |
| `watch` | Run with `-watch` so projected ConfigMap updates trigger reloads | `true` |
| `resources` | Pod resource requests/limits | see `values.yaml` |
| `imagePullSecrets` | List of image pull secrets | `[]` |
| `serviceAccountName` | Pod service account | `""` |
| `config` | Contents of `config.yaml` stored in a ConfigMap | sample configuration |
| `allowlist` | Contents of `allowlist.yaml` stored in a ConfigMap | sample allowlist |
| `denylist` | Contents of `denylist.yaml` stored in a ConfigMap | sample denylist |

The configuration, allowlist, and denylist values are written to a ConfigMap that is mounted into the container at `/conf/config.yaml`, `/conf/allowlist.yaml`, and `/conf/denylist.yaml`.

## Example credentials

The example authenticates `sample` with HTTP Basic. Supply an `existingSecret` with `in-credentials` containing `sample:<password>` and `out-token` containing a separate service token. Replace the placeholder upstream hostname and secure the incoming connection. The chart mounts all keys of the named Secret read-only. Avoid storing credentials in chart values.

For authenticated Redis, store a `rediss://` URL in a key of that Secret and set `redisAddressKey` to the key name. Restart the proxy after changing the Redis URL or its trust bundle.

## Local validation

```bash
helm lint --strict charts/authtranslator
helm template gateway charts/authtranslator --set existingSecret=proxy-secrets
```

See the [Helm guide](../../docs/helm.md) for sample values, installation and rotation.
