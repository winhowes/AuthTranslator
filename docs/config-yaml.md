# `config.yaml` at a glance

Each **integration** block tells AuthTranslator where to send traffic and how to translate credentials on the way in _and_ out.

```yaml
integrations:
  - name: slack
    destination: https://slack.com
    incoming_auth:
      - type: token
        params:
          header: X-Auth
          secrets:
            - vault:/old/token
            - vault:/new/token
    outgoing_auth:
      - type: token
        params:
          header: Authorization
          prefix: "Bearer "
          secrets:
            - env:APP_TOKEN_1
            - env:APP_TOKEN_2
    idle_conn_timeout: 10s
    in_rate_limit:  100
    out_rate_limit: 800
    rate_limit_window: 1m
```

The integration name (`slack` above) is referenced by the allowlist. Incoming plugins run sequentially and **each** must authorise the request; plugins that implement the identifier interface can set the caller ID and those that implement the stripper interface remove the original credential before proxying. Outgoing plugins modify each request before forwarding it to the `destination` URL. Names are lowercased automatically and may include letters, numbers, dashes, underscores, and dots.

Wildcard destinations such as `https://*.example.com` require a fixed domain after the last wildcard. The suffix must contain a registrable domain. Use only domains where you control **every** matching host. For each request supply exactly one `X-AT-Destination` origin, for example `https://team.example.com`. Use the configured scheme and port, or omit the port to inherit it. The header cannot contain a path beyond `/`, user info, query parameters or a fragment. Use ASCII hostnames or Punycode.

The configured destination determines the base path and any fixed query parameters. Caller parameters may add new keys, including repeated values. Supplying a key already present in the destination is rejected, including alternate encodings of that key. Dot segments and backslashes are rejected in proxy targets. For paths containing an escaped slash, an allow rule must match both before and after splitting the decoded slash. A deny rule blocks either interpretation. The original escaping is preserved upstream.

The proxy preserves query order, bare keys, and percent escapes, including on signed requests. Use `%3B` for literal semicolons. Invalid escapes and unescaped semicolons fail validation. Go's default 10,000-field limit applies to the combined query, counting empty fields. If `GODEBUG=urlmaxqueryparams=...` is set at startup, the proxy uses the Go parser's configured limit instead.

## Upstream TLS

HTTPS and WSS verify the server certificate and destination hostname. They use system roots by default. For a service with a private certificate authority, set `tls_ca` to a [secret reference](secret-backends.md) containing a PEM trust bundle.

```yaml
integrations:
  - name: events
    destination: wss://events.internal.example.com
    tls_ca: file:/etc/authtranslator/events-ca.pem
```

The bundle replaces the system roots for this integration only. Include every CA the service needs. The same roots apply to HTTP/2, gRPC and WebSocket connections to this upstream. With outgoing `mtls`, configure the client certificate and key separately. The listener's `-client-ca` and OAuth provider trust are independent.

Reload the configuration after rotating a bundle. A missing source or a bundle with no readable certificate aborts the reload. A valid bundle that does not trust the server causes the next TLS handshake to fail. Existing WebSocket connections stay open.

**Migration.** Remove `tls_insecure_skip_verify`, even when set to `false`. The option is no longer accepted. Use `tls_ca` for a private CA and an HTTPS or WSS destination for sensitive traffic. Plain HTTP and WS provide no TLS protection.

## Multiple secrets

Use `secrets` for interchangeable credentials with the same permissions. Inbound `token` and `jwt` checks can accept the old and new keys together. Outbound `token`, `basic`, `jwt`, `hmac_signature` and `url_path` start at a random entry. If a secret can’t be loaded or is empty, the proxy tries the remaining entries once. It never retries a request with another credential after sending it.

A loaded credential must still pass the plugin's format and key checks. For [OAuth](oauth2.md) configure each client secret, refresh token or assertion separately.

## Request headers and trailers

Request trailers are omitted from the upstream request because they arrive after header authentication and policy checks. Response trailers, including gRPC status, are preserved except for [proxy-owned error fields](observability.md). A `Connection` field naming a routing, origin, WebSocket negotiation or body framing header is rejected with 400.

## WebSockets

Use `ws://` or `wss://` for an integration that accepts only WebSocket handshakes. HTTP and HTTPS destinations also accept upgrades alongside ordinary requests. Use `wss://` for encrypted upstream traffic and configure TLS on the listener or ingress separately. Destinations require a hostname and cannot include user info or fragments.

```yaml
integrations:
  - name: events
    destination: wss://events.example.com/v1
    incoming_auth:
      - type: token
        params:
          header: X-Client
          secrets: [env:EVENTS_CALLER]
    outgoing_auth:
      - type: token
        params:
          header: Authorization
          prefix: "Bearer "
          secrets: [env:EVENTS_SERVICE]
```

Connect to the proxy with HTTP/1.1 and use the integration name as the host or set `X-AT-Int: events`. For a wildcard host, supply the same scheme in `X-AT-Destination` as in the configuration. The proxy joins the configured base path and query with the requested path and query.

Incoming auth, rate limits, deny and allow rules, and outgoing auth apply to the opening GET. The proxy checks the [WebSocket opening handshake](https://www.rfc-editor.org/rfc/rfc6455.html#section-4), including a single origin if supplied, valid distinct subprotocol tokens and the response challenge. The upstream can select one offered subprotocol or omit the selection.

The proxy validates [extension syntax](https://www.rfc-editor.org/rfc/rfc6455.html#section-9.1) across all header lines. Clients can offer alternatives for the same extension. The upstream may select each offered extension once. The proxy combines valid selections into [one ordered response field](https://www.rfc-editor.org/rfc/rfc6455.html#section-11.3.2). It removes connection-specific fields from upgrades and early hints while preserving end-to-end headers such as `Set-Cookie` and `Link`. The endpoints negotiate extension-specific parameters, including compression settings. A malformed extension offer returns 400. The proxy rejects non-WebSocket upgrades and incomplete handshakes. An invalid upstream handshake returns 502. This includes unsolicited extensions and any `Content-Length` or `Transfer-Encoding` on a 101 response.

A successful 101 switches to a bidirectional stream. The proxy preserves the origin and subprotocol negotiation and does not inspect individual frames or reauthenticate open connections. For browser clients, enforce allowed origins with a GET header constraint and choose a credential the client can present. Browsers cannot set arbitrary WebSocket request headers. HTTP/2 and HTTP/3 extended CONNECT are unsupported.
