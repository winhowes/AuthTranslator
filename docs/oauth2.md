# OAuth 2.0

Choose `type: oauth2` for [service access](../examples/oauth-grants.yaml) or [caller delegation](../examples/delegated.yaml). Your application handles sign-in, consent and authorization-code callbacks.

Use HTTPS for provider endpoints. For local HTTP tests, use `localhost` or a loopback IP. Local HTTP requests bypass environment proxies. Both directions default to `Authorization: Bearer <token>`. For raw credentials set `header` and `prefix: ""`.

## Verify incoming access tokens

```yaml
incoming_auth:
  - type: oauth2
    params:
      introspection_url: https://identity.example.com/introspect
      client_id: orders-proxy
      client_secret: env:INTROSPECTION_SECRET
      issuer: https://identity.example.com
      audience: orders-proxy
      required_scopes: [orders.read]
      caller_claim: sub
```

For the [CLI](cli.md#choose-a-caller-credential), use `-caller-introspection-url` and `-caller-client-id`. Supply `-caller-client-secret` for Basic authentication or use `-caller-client-auth` with [provider TLS](#private-cas-and-mutual-tls) options `-caller-tls-ca`, `-caller-tls-cert` and `-caller-tls-key`.

The proxy [introspects](https://www.rfc-editor.org/rfc/rfc7662) once per request or WebSocket handshake, then removes the credential header. Established tunnels keep their original authorization.

- The provider must return `active: true` and a string caller ID for policy and rate limits.
- Set `issuer` and `audience` to check both values. Supplied `exp`, `nbf`, `iat` and bearer token type must be valid.
- An inactive token, failed introspection or unmet token requirement returns 401. Policy denial returns 403 before any exchange.

### Caller and scope checks

For incoming `oauth2` and [`jwt`](auth-plugins.md#inbound-jwt), add checks under `params`. Choose a stable, issuer-controlled ID suitable for logs and policies.

| Field | Effect |
| --- | --- |
| `caller_claim: client_id` | Require the named claim as the caller ID. The default `sub` is optional for JWT unless selected explicitly. |
| `required_claims: {token_use: access}` | Require every named claim to match its string value exactly. |
| `required_scopes: [orders.read, orders.list]` | Require every scope. Read `scope` as a space-separated string or an array of names. |
| `scope_claim: scp` | Read only this claim, for example [Entra](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference) or [Okta](https://developer.okta.com/docs/api/openapi/okta-oauth/guides/overview/) `scp`. |

### Certificate-bound tokens

For incoming `oauth2` or `jwt`, configure [listener TLS](runtime.md#tls-listeners) with `-client-ca`. AuthTranslator matches the issuer's [`cnf.x5t#S256`](https://www.rfc-editor.org/rfc/rfc8705#section-3) to the caller's verified leaf certificate. Forwarded headers cannot supply this proof. The token still identifies the caller.

Ordinary tokens without `cnf` also work by default. Set `require_certificate_binding: true` under `params` to accept only bound tokens. Malformed or unsupported proofs, including DPoP, fail authentication.

## Obtain an upstream token

```yaml
outgoing_auth:
  - type: oauth2
    params:
      token_url: https://identity.example.com/token
      grant_type: client_credentials
      client_id: reports-reader
      client_auth: basic
      client_secret: env:REPORTS_CLIENT_SECRET
      scopes: [reports.read, reports.list]
      audience: reports-api
```

| `grant_type` | Use | Required inputs |
| --- | --- | --- |
| `client_credentials` | Authenticate a service. This is the default. | `client_id` and a secret, signed assertion or client certificate. |
| `refresh_token` | Use an [existing grant](#refresh-token-storage). Inferred if `refresh_token` is set without `grant_type`. | A `refresh_token` secret reference and any client authentication required by the issuer. |
| `jwt_bearer` | Present a signed [JWT bearer grant](https://www.rfc-editor.org/rfc/rfc7523). | `assertion` with `issuer`, `subject` and signing `secrets`. |
| `token_exchange` | Exchange credentials using [OAuth token exchange](https://www.rfc-editor.org/rfc/rfc8693). | Exactly one of `subject_token` (secret reference) or `subject_token_from_caller: true`. |

JWT bearer and exchange also accept full grant URNs. Use a space-separated `scope` string or a `scopes` list. Extra spaces around or between names in `scope` are ignored. Each list item must be one scope.

Use `audience` for logical names and [`resource`](https://www.rfc-editor.org/rfc/rfc8707.html#section-2) for absolute URIs without fragments. Each accepts a string or a list of repeated form fields.

```yaml
audience: [orders-api, reports-api]
resource: ["https://orders.example.com/?tenant=42", "urn:example:reports"]
```

Use `extra_params` for non-secret provider options. They cannot override credentials or grant fields. `extra_params.resource` works only when `resource` is unset.

### Delegate a verified caller

Verify a JWT access token with the issuer’s [rotating keys](auth-plugins.md#rotating-provider-keys) and exchange it for an orders token.

```sh
go run ./cmd/integrations oauth2 -name orders -destination https://orders.example.org \
  -caller-jwks-url https://identity.example.com/.well-known/jwks.json -caller-algorithm RS256 \
  -caller-issuer https://identity.example.com -caller-audience orders-proxy \
  -exchange-caller -token-url https://identity.example.com/token \
  -client-id orders-proxy -client-auth basic -client-secret env:EXCHANGE_SECRET \
  -audience orders-api -scope orders.read
```

For opaque access tokens, replace `-caller-jwks-url` and `-caller-algorithm` with `-caller-introspection-url https://identity.example.com/introspect -caller-client-id verifier -caller-client-secret env:CHECK_SECRET`.

`-exchange-caller` sets `grant_type: token_exchange` and `subject_token_from_caller: true`. The default subject type is an OAuth access token. Use `-subject-token-type` for another type URI. See [the YAML example](../examples/delegated.yaml) for introspection and a separate signed assertion.

1. Authenticate the workload first, if needed. Verify the user's bearer token last with `oauth2`, `jwt` or `google_oidc`.
2. Trust the exchange endpoint with the original token. The last verified token's ID must match the policy caller (the selected `caller_claim` or Google `sub`). A missing or different identity returns 403 before exchange. Caller-specific tokens are never shared or cached.
3. If required, supply a [delegating actor](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.1) via `actor_token: env:WORKLOAD_TOKEN`. This works with either subject source. Client authentication is separate.

`subject_token_type`, `actor_token_type` and `requested_token_type` use absolute URIs and default to `urn:ietf:params:oauth:token-type:access_token`. For a JWT output, request `urn:ietf:params:oauth:token-type:jwt`. The response needs `token_type: Bearer` and a matching [`issued_token_type`](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.2.1). Refresh tokens cannot be requested as bearer credentials.

## Client authentication

Use [secret references](secret-backends.md) for `client_secret` and signing keys. These methods apply to both endpoints.

| `client_auth` | Details |
| --- | --- |
| `basic` | Form-encoded client ID and secret in HTTP Basic. Default for introspection. |
| `body` | ID and secret in form fields. Default for outbound grants. |
| `none` | Optional client ID with no secret. Only for providers that allow an unauthenticated grant. Unavailable for introspection and client credentials. |
| `tls_client_auth`, `self_signed_tls_client_auth` | Set `client_id`, `tls_cert` and `tls_key`. Omit `client_secret`. A certificate pair without a secret defaults to `tls_client_auth`. |
| `private_key_jwt` | Set `client_id` and `client_assertion` with an asymmetric `algorithm` and private key `secrets`. |
| `client_secret_jwt` | Set `client_id` and `client_secret`. Defaults to HS256. Set `client_assertion.algorithm` to HS384 or HS512 if required by the issuer. The minimum secret sizes are 32, 48 and 64 bytes respectively. |

`assertion` supplies a grant. `client_assertion` authenticates the client and uses `client_id` for both issuer and subject. Each accepts [JWT options](auth-plugins.md#outbound-jwt), defaults its audience to the endpoint URL and gets a fresh token ID.

### Private CAs and mutual TLS

Set these [secret references](secret-backends.md) separately on each provider step. For OAuth use the issuer’s [mTLS endpoint](https://www.rfc-editor.org/rfc/rfc8705.html#section-5) if available. For [JWT key retrieval](auth-plugins.md#rotating-provider-keys), use only the `tls_*` fields.

```yaml
client_id: reports-reader
client_auth: tls_client_auth
tls_cert: file:/run/secrets/client.pem
tls_key: file:/run/secrets/client.key
tls_ca: file:/run/secrets/issuer-ca.pem
```

`tls_ca` replaces system roots for this provider only. Omit it for a public CA. You can use it without a client certificate. TLS settings require HTTPS and load at startup, `-check` and reload. An [HTTPS proxy](config-yaml.md#upstream-tls) uses system roots and receives no provider client certificate.

For certificate-bound access tokens, configure the same certificate separately on the [upstream mTLS step](auth-plugins.md#inbound-mtls).

## Caching, rotation and failures

- **Provider calls** time out after five seconds and reject redirects. Responses must be one UTF-8 JSON object up to 1 MiB with unique, case-sensitive names and valid Unicode. An outbound grant failure returns 502.
- **Refresh grants** finish after submission even if the caller disconnects. A [replacement](https://www.rfc-editor.org/rfc/rfc6749#section-6) supersedes the previous refresh token even if the new access token fails validation. If the issuer omits the replacement, the current refresh token stays in use.

### Access token caching

**Set `-redis-addr-ref env:REDIS_URL` on every replica to share service tokens.** On a local miss, one replica obtains a token and the others reuse it. Warm requests skip Redis. Caller-delegated exchanges always bypass both caches.

- **Scopes** match as [case-sensitive sets](https://www.rfc-editor.org/rfc/rfc6749#section-3.3). `scope: "write read"` and `scopes: [read, write]` share. `read`, `Read` and the issuer default each get their own entry.
- **Grant details** must also match, including the endpoint, client credentials, assertion settings, subject, actor, audience, resources and extra parameters. Changing a credential selects a new entry on the next local miss.
- **Lifetime** starts at the issuer request. [`expires_in`](https://www.rfc-editor.org/rfc/rfc6749#section-5.1) defaults to 60 seconds. Refresh happens on demand in the last 10% of the lifetime, capped at one minute. A failed early refresh can use a still-valid local token.
- **Upstream 401** retires the matching local and shared entry without replaying the request. Other replicas keep their local copy until refresh or their own 401.

`-oauth-access-cache auto` uses configured Redis or local memory. Use `redis` to require an address or `memory` to opt out. Refresh grants with memory-only rotation stay local. Run `-check` to see `oauth_access_cache` for each cacheable step.

Redis holds encrypted, expiring entries under `authtranslator:v1:oauth:access:*`. Allow `GET`, `SET` with `PX` and `EVAL`, plus `SELECT` for a nonzero database. If Redis fails, the proxy logs `OAuth access cache unavailable` and can still obtain tokens subject to the refresh storage rules below.

## Refresh token storage

Keep the original `refresh_token` [secret reference](secret-backends.md) in your [integration](../examples/oauth-grants.yaml). Choose storage once when starting the proxy. Run `-check` with the same flags to see `oauth_refresh_store` for each refresh step.

| `-oauth-refresh-store` | When to use it |
| --- | --- |
| `auto` (default) | Uses Redis if `-redis-addr` or `-redis-addr-ref` is set. Otherwise keeps replacements in memory. |
| `redis` | Share one grant across replicas and restarts. Requires a [Redis address](rate-limiting.md#connecting-to-redis), for example `-redis-addr-ref env:REDIS_URL`. |
| `file:/var/lib/authtranslator/oauth` | Survive restarts without Redis. Mount a private, writable, persistent directory. Processes on one host can share it with file locking and atomic rename. |
| `memory` | Keep refresh and access tokens for this grant in the process. Matching references share rotation across overlapping reloads. Use a separate grant per process and plan for restarts. |

**Use the same store, token URL, client ID and original secret value on every replica.** Keep that secret available. AuthTranslator derives an encryption key from it, serializes refreshes across scopes and saves replacements without modifying your secret manager.

**For Redis**, grant `GET`, `SET` and `EVAL` on `authtranslator:v1:oauth:*` plus `SELECT` for a nonzero database. Use one writable primary, [persistence](https://redis.io/docs/latest/operate/oss_and_stack/management/persistence/) and no eviction of refresh records. Only the refresh records have no TTL. Remove retired records only after all users of the grant have stopped.

**If refresh fails**

- During a store outage, valid cached access tokens still work. The proxy retries storage writes without repeating the issuer request.
- A crash mid-exchange, lost reply or gateway 502/504 can leave the outcome unknown. Replicas wait up to 15 seconds for an active refresh. If it cannot finish, [reauthorize](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14) and configure the fresh token on every replica.
- Start with a fresh token if you lose state or switch stores after the source token was spent. Never restore a stale snapshot of a live grant.
