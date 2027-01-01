# Routing and credentials

Each integration connects one named route to an upstream. Here a worker calls `reports` with its own bearer token. The proxy verifies that token, identifies the caller as `worker` and replaces the header with the service token.

```yaml
integrations:
  - name: reports
    destination: https://reports.example.org/v1
    incoming_auth:
      - type: token
        params: {secrets: [env:REPORTS_CALLER], caller_id: worker}
    outgoing_auth:
      - type: token
        params: {secrets: [env:REPORTS_TOKEN]}
```

Select the integration with `Host: reports` or `X-AT-Int: reports`. Route names ignore case. Use [caller permissions](allowlist-yaml.md) to limit what the worker can do. See the [field reference](configuration-overview.md) for rate and transport settings.

## Destinations

- **Path.** A request for `/daily` on this route reaches `/v1/daily`. Rules check `/daily`. The proxy preserves path escapes and rejects dot segments, backslashes and control characters.
- **Query.** Fixed query parameters come first. Callers may add keys and repeat values but cannot supply a configured key, even with different escaping. Order, bare keys and percent escapes survive forwarding.
- **Validation.** Encode literal semicolons as `%3B`. Invalid escapes and raw semicolons are rejected. Go’s default 10,000-field limit applies to the combined query, including empty fields. The proxy respects `GODEBUG=urlmaxqueryparams=...` when set at startup.
- **Wildcards.** For `https://*.example.org` send one `X-AT-Destination: https://team.example.org`. Match the configured scheme. Omit the port to inherit it or specify the same numeric port. With no configured port, HTTP and WS accept 80, HTTPS and WSS accept 443. The header accepts an origin with an optional trailing slash. Paths, query strings, credentials and fragments are rejected.

Use ASCII hostnames or Punycode. A wildcard requires a fixed registrable domain after the last `*`. Only use it when you control **every matching host**. Any of them can receive the outgoing credential.

## Upstream TLS

HTTPS and WSS verify the destination hostname and server certificate. HTTP and WS are unencrypted. For a private CA, supply a [reference](secret-backends.md) to a PEM bundle.

```yaml
integrations:
  - name: private-reports
    destination: https://reports.internal.example.org
    tls_ca: file:/etc/authtranslator/reports-ca.pem
    incoming_auth:
      - type: token
        params: {secrets: [env:REPORTS_CALLER]}
```

The bundle replaces system roots for this integration, including gRPC and WebSocket connections. Configure [outgoing mTLS](auth-plugins.md#inbound-mtls) client credentials separately. Listener trust and OAuth provider trust are independent.

`HTTPS_PROXY` and `NO_PROXY` apply per destination. If the proxy itself uses TLS, AuthTranslator checks it with system roots and sends the client certificate only inside the tunnel to the destination.

Reload after rotating the bundle. An unreadable source or a bundle without a readable certificate stops the reload. A valid but untrusted chain fails at handshake time. Replace any legacy `tls_insecure_skip_verify` setting with a trusted CA.

## Multiple secrets

Use `secrets: [env:CURRENT, env:NEXT]` for interchangeable credentials with the same permissions. Incoming `token` and `jwt` checks accept either key. Keep old verification keys until previously issued tokens expire.

Outgoing `token`, `basic`, `jwt`, `hmac_signature` and `url_path` start at a random entry. The proxy skips unavailable, empty or malformed values and tries each reference at most once. It signs and sends only after selecting a usable credential. An upstream rejection never triggers a retry with another key. [OAuth grants](oauth2.md) use separate references.

## Request headers and trailers

[Incoming plugins](auth-plugins.md) can strip verified credentials. The proxy removes routing headers and [client forwarding claims](runtime.md#integration-routing). It omits request trailers, which arrive after authentication and policy checks. Response trailers, including gRPC status, pass through except for proxy-owned and hop-by-hop fields.

## WebSockets

Use HTTP or HTTPS for mixed traffic. Use WS or WSS to require a WebSocket handshake. Configure [listener TLS](runtime.md#tls-listeners) separately from upstream TLS.

Behind [NGINX](https://nginx.org/en/docs/http/websocket.html) or another gateway, forward both `Upgrade` and `Connection` for WebSockets. Mixed routes ignore a lone `Connection: upgrade` on ordinary HTTP requests.

```yaml
integrations:
  - name: events
    destination: wss://events.example.org/v1
    incoming_auth:
      - type: token
        params: {header: X-Client, secrets: [env:EVENTS_CALLER]}
    outgoing_auth:
      - type: token
        params: {secrets: [env:EVENTS_SERVICE]}
```

Connect over HTTP/1.1 with `Host: events` or `X-AT-Int: events`. Send the caller token in `X-Client`. For browsers, see [session cookies](#browser-sessions).

- The opening GET runs authentication, rate limits, both policies and outgoing auth. Set [`protocol: websocket`](allowlist-yaml.md#match-a-request) on a GET rule to match only upgrades. HTTP/2 and HTTP/3 extended CONNECT are unsupported.
- The proxy checks the [handshake](https://www.rfc-editor.org/rfc/rfc6455#section-4), including the challenge, any origin and offered subprotocols. A server can select one offered subprotocol or omit it.
- Clients may offer multiple alternatives for an [extension](https://www.rfc-editor.org/rfc/rfc6455#section-9.1). The server may select each offered extension once. The proxy preserves selection order. Endpoints negotiate extension parameters.
- Malformed upgrades return 400. A missing upgrade on a WebSocket-only route or an unsupported WebSocket version returns 426. Invalid upstream handshakes return 502, including unsolicited extensions or `Content-Length` or `Transfer-Encoding` on a 101 response.

If the runtime disables the SHA-1 challenge [required by WebSockets](https://www.rfc-editor.org/rfc/rfc6455#section-4.2.2), upgrades return 501 before upstream authentication. Ordinary HTTP remains available on mixed routes.

If the upgrade fails, open a new connection to retry. After a successful 101, frames flow in both directions without inspection or reauthentication. Reconnect to apply changed policies. See a [signed WebSocket example](../examples/signed-websocket.yaml).

### Browser sessions

[Browser WebSockets](https://websockets.spec.whatwg.org/#the-websocket-interface) send cookies but cannot set custom headers. Use the public hostname as the route name. This example verifies a JWT from `__Host-events` and sends a service token upstream.

```sh
go run ./cmd/integrations token -name events.example.org -destination wss://backend.example.org \
  -caller-jwt-key file:/keys/issuer.pem -caller-algorithm RS256 \
  -caller-issuer https://identity.example.org -caller-audience events \
  -websocket-cookie __Host-events -websocket-origin https://app.example.org \
  -token env:EVENTS_SERVICE
```

Your app sets the cookie on `events.example.org` with `Secure; HttpOnly; Path=/` and a suitable `SameSite` policy. The trusted page opens `new WebSocket("wss://events.example.org/live")`. Use a dedicated host and restrict paths with [WebSocket rules](allowlist-yaml.md#match-a-request).

In YAML, set `websocket_cookie` and `websocket_origins` (a list of exact page origins) in incoming `jwt`, `oauth2`, `google_oidc` or `token` parameters. Repeat `-websocket-origin` for multiple sites.

- The cookie works only on upgrades from a [trusted origin](https://www.rfc-editor.org/rfc/rfc6455#section-10.2). Missing or duplicate credentials fail. The usual credential header takes precedence, even if invalid.
- The named cookie is removed before forwarding, including on HTTP requests. Other cookies and upstream `Set-Cookie` headers pass through. Use a trusted upstream.
