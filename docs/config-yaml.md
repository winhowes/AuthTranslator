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

The configured destination determines the base path and any fixed query parameters. Caller parameters may add new keys. Supplying a key already present in the destination is rejected. Dot segments and backslashes are rejected in proxy targets. For paths containing an escaped slash, an allow rule must match both before and after splitting the decoded slash. A deny rule blocks either interpretation. The original escaping is preserved upstream.

## Multiple secrets

Plugins such as `token` and `jwt` accept a list of `secrets`. Incoming plugins try the configured keys and can tolerate an unavailable entry. Outgoing static token and JWT plugins pick a secret at random on each request. [OAuth 2.0](oauth2.md) uses separate secret references for client authentication, refresh tokens and delegated grants.

This allows for seamless rotation during credential changes and can help distribute load when upstream services rate-limit by token.

## Request headers and trailers

Request trailers are omitted from the upstream request because they arrive after header authentication and policy checks. Response trailers, including gRPC status, are preserved. A `Connection` field naming a routing, origin, WebSocket negotiation or body framing header is rejected with 400.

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

The proxy validates [extension syntax](https://www.rfc-editor.org/rfc/rfc6455.html#section-9.1) across all header lines. Clients can offer alternatives for the same extension. The upstream may select each offered extension once. The endpoints negotiate extension-specific parameters, including compression settings. A malformed extension offer returns 400. The proxy rejects non-WebSocket upgrades and incomplete handshakes. An invalid upstream handshake returns 502. This includes unsolicited extensions and any `Content-Length` or `Transfer-Encoding` on a 101 response.

A successful 101 switches to a bidirectional stream. The proxy preserves the origin and subprotocol negotiation and does not inspect individual frames or reauthenticate open connections. For browser clients, enforce allowed origins with a GET header constraint and choose a credential the client can present. Browsers cannot set arbitrary WebSocket request headers. HTTP/2 and HTTP/3 extended CONNECT are unsupported.
