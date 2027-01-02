# Troubleshooting

## Which component rejected my request?

Check `X-AT-Upstream-Error`. A value of `true` means the destination returned the response. For `false`, read `X-AT-Error-Reason` and check the proxy logs for the integration and plugin. See the [status guide](observability.md).

| Symptom | First check |
| --- | --- |
| 400, expected one `X-AT-Affinity` header | Send one stable session ID on every request to a [`sticky_header` route](config-yaml.md#multiple-secrets). |
| 404, integration not found | Match the integration name with `Host` or [`X-AT-Int`](runtime.md#integration-routing). |
| 401, authentication failed | Check the caller header, prefix and credential. All incoming checks must succeed. |
| 403, no allowlist match | Check the caller ID, method and path before adding the upstream base path. A named grant overrides the wildcard. |
| 403, caller cannot be delegated | Check that the [JWT subject](auth-plugins.md#outbound-jwt) or [OAuth exchange](oauth2.md) has a verified caller. A named static token can supply a subject but cannot be exchanged. |
| 429 | Check both [budgets](rate-limiting.md). A caller with quota left can still hit the shared integration limit. |
| 502, outgoing authentication failed | Check the proxy’s upstream credential, signing key or OAuth provider. Retrying the caller login will not resolve this error. |

Run [`-check`](runtime.md#check-configuration-before-starting) after editing files. It can flag missing authentication, conflicting headers and missing caller inputs without opening a listener.

## Where do caller credentials go?

Incoming plugins can remove the credentials they check. Unchecked headers can reach the destination, including `Authorization` on a passthrough route. An explicit OAuth exchange sends a verified token to the exchange endpoint. Delegated exchanges are uncached. Service tokens can be [shared through Redis](oauth2.md#access-token-caching).

Built-in access logs omit header values. To inspect a translation, use a local test upstream with synthetic credentials. [`make demo`](getting-started.md) exercises a working route.

## Why did a new secret or policy have no effect?

- Send `SIGHUP` or use [`-watch`](runtime.md#hot-reload) for local configuration and policy files. Check `X-Last-Reload` on `/_at_internal/healthz`. A failed reload keeps the previous configuration.
- For [request-time secrets](secret-backends.md), reload or set `-secret-refresh`. The watcher does not monitor the contents of referenced secret files. Restart for process environment changes and listener, Redis or metrics credentials.
- Existing [WebSockets](config-yaml.md#websockets) keep their original authorization. Reconnect to run the checks again.

## Can multiple replicas share limits and credentials?

Configured [Redis](rate-limiting.md#connecting-to-redis) shares rate limits, [service access tokens](oauth2.md#access-token-caching) for matching grants and scopes, and [refresh rotation](oauth2.md#refresh-token-storage). Without Redis, use `-oauth-refresh-store file:/var/lib/authtranslator/oauth` to keep replacements across restarts on one host.

## Can I use gRPC and WebSockets on the same route?

An HTTPS destination can serve HTTP/2 gRPC calls and [HTTP/1.1 WebSocket upgrades](config-yaml.md#websockets). Keep upgrade support enabled at your ingress. Use `wss://` for a WebSocket-only destination.

## Why do rejected WebSockets take seconds?

Some clients wait for the connection to close after a failed handshake. AuthTranslator closes its hop, but a gateway may keep the client connection open. Try an updated client. On a dedicated WebSocket location in NGINX, you can set [`keepalive_timeout`](https://nginx.org/en/docs/http/ngx_http_core_module.html#keepalive_timeout) to `0`.

## Where can I monitor the proxy?

Use `/_at_internal/healthz` for health and `/_at_internal/metrics` for [Prometheus metrics](observability.md). Configure metrics credentials or disable the endpoint with `-enable-metrics=false`.
