# AuthTranslator on Kubernetes

The [Helm chart](../charts/authtranslator/README.md) creates a Deployment (one replica by default), a ClusterIP Service and a ConfigMap with all three policy and routing files. The Service listens on port 80 and forwards to the container on 8080. For the release name `gateway` the default Service name is `gateway-authtranslator`.

## Check the chart locally

Run from the repository root. [Helm template](https://helm.sh/docs/helm/helm_template/) renders the resources locally without installing them.

```bash
helm lint --strict charts/authtranslator
helm template gateway charts/authtranslator --set existingSecret=proxy-secrets
```

## Configure credentials

Create a dedicated [Kubernetes Secret](https://kubernetes.io/docs/concepts/configuration/secret/) in the target namespace using your secret management process. Put only the name in the Helm values. The chart mounts the entire Secret read-only at `/run/authtranslator`. Keep secret values out of the ConfigMap, Helm values and command arguments.

The sample integration expects two keys.

| Secret key | Usage |
| --- | --- |
| `in-credentials` | The complete HTTP Basic credential `sample:<private-password>`. The username `sample` selects the named allowlist entry. |
| `out-token` | A separate token for the upstream `X-Auth` header. |

The sample allows `GET /search?q=example` and blocks `q=blocked`. Set the upstream to an HTTPS service that you control before sending real credentials. Without the Secret, health checks can succeed while authenticated requests fail. Secure the client connection and the path from ingress to the proxy before using Basic credentials. The Service itself speaks HTTP.

## Supply a configuration

For a new integration, use a values file such as the one below. Replace the example hostname and secret references. The named Secret must already exist for the Pod to start.

```yaml
existingSecret: proxy-secrets
config: |
  integrations:
    - name: search
      destination: https://search.example.org
      incoming_auth:
        - type: basic
          params:
            secrets: [file:/run/authtranslator/in-credentials]
      outgoing_auth:
        - type: token
          params:
            header: X-Auth
            secrets: [file:/run/authtranslator/out-token]
allowlist: |
  - integration: search
    callers:
      - id: sample
        rules:
          - path: /search
            methods:
              GET:
                query:
                  q: ["example"]
denylist: |
  []
```

Change the integration name in all applicable policies together. For a private CA, add a PEM bundle to the Secret and set `tls_ca: file:/run/authtranslator/service-ca.pem` on the integration. For other credentials, see [JWT signing](auth-plugins.md#outbound-jwt) and [OAuth 2.0](oauth2.md).

Use an image tag published to your registry that includes the configured features. Set `IMAGE_TAG` to that tag and review the rendered resources before installing or upgrading.

```bash
helm template gateway charts/authtranslator -f values.yaml \
  --set-string image.tag="$IMAGE_TAG"

helm upgrade --install gateway charts/authtranslator \
  --namespace authtranslator -f values.yaml \
  --set-string image.tag="$IMAGE_TAG"
```

## Redis and rotation

For authenticated Redis, put the complete `rediss://` URL in a key such as `redis-url` in the same Secret. Set `redisAddressKey: redis-url` and leave `redisAddress` empty. The chart uses `-redis-addr-ref file:/run/authtranslator/redis-url`. Set `redisCA` to a mounted CA path if required. For credential-free Redis on a trusted network, `redisAddress: redis://redis:6379/0` is also supported. See [Redis requirements](rate-limiting.md#connecting-to-redis).

Set `replicaCount` as needed. Configured Redis shares [OAuth service tokens by grant and scope](oauth2.md#access-token-caching) and [refresh rotation](oauth2.md#refresh-token-storage). Set `oauthAccessCache: memory` to keep access tokens local. Set both `oauthAccessCache` and `oauthRefreshStore` to `memory` to use Redis only for counters.

For restarts without Redis, set `oauthRefreshStore: file` and `oauthRefreshClaim` to an existing private claim writable by the container user. Use storage that supports file locks and atomic rename. Prefer Redis across nodes.

With `watch: true`, updates to the ConfigMap trigger reloads. Mounted Secret files have a separate lifecycle. Use `secretRefresh` for cached request credentials or send `SIGHUP` after new files are visible. Reload upstream TLS bundles explicitly. Restart to change Redis settings. For details, see [Runtime](runtime.md#hot-reload).

Chart 0.2 changes the default example from an anonymous token check to a Basic credential for `sample`. It requires HTTPS for the sample destination. Existing custom configs can continue using their own [secret backends](secret-backends.md). Move Redis credentials out of `redisAddress` before upgrading.

See the [complete value list](../charts/authtranslator/README.md) and [Terraform examples](../terraform/).
