# Authentication plugins

Choose how callers prove their identity with `incoming_auth` and how the proxy authenticates upstream with `outgoing_auth`. Put the snippets below inside an [integration](config-yaml.md).

| Goal | Start here |
| --- | --- |
| Swap a caller token for an API key | [Token and Basic auth](#inbound-token) |
| Verify a signed token or sign one per request | [Inbound JWT](#inbound-jwt) · [Outbound JWT](#outbound-jwt) · [WebSocket example](../examples/signed-websocket.yaml) |
| Verify, refresh or exchange OAuth tokens | [Introspection](oauth2.md#verify-incoming-access-tokens) · [Grants](oauth2.md#obtain-an-upstream-token) · [Delegation](oauth2.md#delegate-a-verified-caller) |
| Authenticate a browser WebSocket | [Session cookies and trusted origins](config-yaml.md#browser-sessions) |
| Authenticate a workload | [mTLS](#inbound-mtls) · [Envoy](#inbound-envoy_xfcc) · [Cloud identity](#cloud-identity) |
| Verify a webhook or adapt a legacy API | [Signatures](#webhook-signatures) · [URL credentials](#url_path) · [Substitutions](#outbound-find_replace) |

All incoming checks must pass. Each runs in order and can remove its credential before the next check. The last verified caller ID selects the policy and rate limit. Without an ID, the proxy uses wildcard policy and the peer address for rate limiting. `passthrough` skips authentication in its direction.

Outgoing steps run after rate limits and policy checks, once per HTTP request or WebSocket handshake. See [credential selection](config-yaml.md#multiple-secrets) for key pools. Give each header one writer. Routing, framing, forwarding, WebSocket negotiation and internal fields are reserved. Use lowercase option names. Two spellings of one option fail validation. Names inside `claims` and `extra_params` are case-sensitive.

## Inbound `token`

```yaml
incoming_auth:
  - type: token
    params:
      secrets: [env:REPORTS_CALLER_TOKEN]
      caller_id: report-worker
```

Set `caller_id` to give the service a stable name for policy, limits and [JWT signing](../examples/service-token.yaml). All [secret references](secret-backends.md) in the list identify the same service. Omit `caller_id` to verify the token without assigning an identity. Static tokens and Basic credentials cannot serve as OAuth exchange subjects.

## Outbound `token`

```yaml
outgoing_auth:
  - type: token
    params:
      secrets: [env:REPORTS_API_KEY]
      header: X-Api-Key
```

Both `token` directions default to `Authorization: Bearer <token>`. Setting `header` explicitly sends the raw token, even for `Authorization`, unless you set `prefix` too. Use `token` for a pre-issued JWT.

For `basic`, store `username:password` in each secret. The username identifies the caller. Passwords may contain colons. The default is `Authorization: Basic <base64>`. Use TLS.

Incoming header credentials require one value. [Basic and Bearer](https://www.rfc-editor.org/rfc/rfc9110#section-11.1) accept mixed-case schemes and one or more spaces. Custom prefixes and credential bytes must match exactly. On a local 401 the failed check advertises [Basic](https://www.rfc-editor.org/rfc/rfc7617#section-2) or [Bearer](https://www.rfc-editor.org/rfc/rfc6750#section-3) in `WWW-Authenticate` for standard `Authorization` credentials. Each integration has its own realm. Custom headers and raw keys trigger no password prompt.

## Inbound `jwt`

```yaml
incoming_auth:
  - type: jwt
    params:
      algorithm: RS256
      secrets: [file:/run/secrets/caller-public.pem]
      issuer: https://identity.example.com
      audience: events-proxy
      require_exp: true
      leeway: 10s
```

- Pin `algorithm` and supply an HMAC secret or PEM public key in `secrets`. Set `issuer` and `audience` to check both values.
- The verified `sub` identifies the caller when present. For service IDs, scopes or exact claims, see [caller checks](oauth2.md#caller-and-scope-checks).
- Set `require_exp: false` to allow a missing `exp`. Supplied `exp`, `nbf` and `iat` are checked with zero leeway by default.
- JWT and Google ID token [headers](https://www.rfc-editor.org/rfc/rfc7515#section-4) and [claims](https://www.rfc-editor.org/rfc/rfc7519#section-4) require unique, case-sensitive names and valid Unicode. Unencoded payloads and unknown critical extensions fail verification. Tokens cannot supply a verification URL.
- [Certificate-bound tokens](oauth2.md#certificate-bound-tokens) require a matching TLS client certificate. Set `require_certificate_binding: true` to require that proof for every JWT.

### Rotating provider keys

For automatic rotation, replace `secrets` with `jwks_url: https://identity.example.com/.well-known/jwks.json`. Set the provider’s [public key set](https://www.rfc-editor.org/rfc/rfc7517#section-5) URL, asymmetric `algorithm`, `issuer` and `audience`. See the [CLI example](oauth2.md#delegate-a-verified-caller).

- For a private endpoint, set [provider TLS](oauth2.md#private-cas-and-mutual-tls) in this step. These credentials apply only to key retrieval.
- For tokens issued [without `aud`](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-access-token.html), keep `issuer`, omit `audience` and pin `required_claims: {client_id: my-app, token_use: access}`. This mode rejects tokens with `aud`. Require API-specific scopes too.
- Each verifier fetches on first use over HTTPS or loopback HTTP. Redirects are rejected. A token without `kid` needs exactly one eligible key.
- Publish a new `kid` for each rotation. An unknown ID can trigger one early refresh every 30 seconds. A successful refresh replaces the set, including when empty.
- Cached keys follow the provider’s freshness headers, defaulting to one hour and capped at 24 hours. Expired keys are never reused.

## Outbound `jwt`

```yaml
outgoing_auth:
  - type: jwt
    params:
      algorithm: EdDSA
      secrets: [file:/run/secrets/events-private.pem]
      key_id: events-1
      issuer: events-proxy
      subject_from_caller: true
      audience: [events-api, audit-api]
      ttl: 2m
      claims:
        scope: events.read
```

Every request gets a fresh signature, `iat`, `exp` and random `jti`. Use `subject_from_caller: true` to set `sub` from a verified ID or set a fixed `subject`. No other caller claims are copied. Use a signing key in `secrets`. A pre-issued JWT is unsuitable as a key.

| Option | Behavior |
| --- | --- |
| `algorithm` | Defaults to HS256 for signing. Verification requires an explicit algorithm. |
| `key_id` | Optional `kid`. Use one key per ID if the recipient looks up a single key. |
| `issuer`, `audience` | Optional `iss` and `aud`. Outbound audiences accept a string or list. |
| `ttl` | Positive whole seconds, default `5m`. |
| `claims` | Static JSON values. Reserved names are `iss`, `sub`, `aud`, `iat`, `exp`, `nbf` and `jti`. Quote large IDs if the recipient uses floating point. |

| Algorithm | Signing key |
| --- | --- |
| HS256, HS384, HS512 | At least 32, 48 or 64 random bytes respectively. The exact secret value is used as the shared key. |
| RS256, RS384, RS512 | PEM RSA private key of at least 2048 bits for PKCS#1 v1.5. |
| PS256, PS384, PS512 | PEM RSA private key of at least 2048 bits for PSS. |
| ES256, ES384, ES512 | PEM EC private key on P-256, P-384 or P-521 respectively. |
| EdDSA | PEM Ed25519 private key in PKCS#8 format. |

JWT in either direction defaults to `Authorization` with `prefix: "Bearer "`. Set `prefix: ""` for a raw value. During [rotation](config-yaml.md#multiple-secrets), trust every active key and keep old verification keys until issued tokens expire.

## Inbound `mtls`

Enable the [TLS listener](runtime.md#tls-listeners) with `-tls-cert`, `-tls-key` and `-client-ca`. The plugin checks chain validity on each request and uses the verified leaf's common name by default. Set `identity: uri` for exactly one URI SAN. Omit `subjects` to accept any valid identity of the selected kind.

```yaml
incoming_auth:
  - type: mtls
    params:
      identity: uri
      subjects: ["spiffe://example.org/services/reporting"]
```

For outbound `mtls` use HTTPS or WSS, verify the server and provide `cert` and `key` as secret references. Reload to install a new pair. Only this plugin sets `X-TLS-Client-CN` from the configured certificate's common name. The upstream should verify the TLS certificate.

## Inbound `envoy_xfcc`

Use only behind a trusted gateway that replaces client-supplied [XFCC](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/headers#x-forwarded-client-cert). After exact `ignored_uris` are skipped, exactly one URI across all certificates and header lines must match `allowed_uris` or `allowed_uri_prefixes`.

```yaml
incoming_auth:
  - type: envoy_xfcc
    params:
      ignored_uris: [spiffe://cluster.local/ns/gateway/sa/envoy]
      allowed_uri_prefixes: [spiffe://cluster.local/ns/team/]
```

The default `header` is `X-Forwarded-Client-Cert`. Use either text with repeated `URI=` fields or JSON with `uri` strings or arrays. Prefixes end with `/` so `team/` excludes `team2/`.

For both mTLS and Envoy, use absolute URIs with a host and no user info, query, fragment, escapes or relative segments. [SPIFFE IDs](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md) require a lowercase trust domain without a port and nonempty path segments using letters, digits, dots, underscores or dashes.

## Cloud identity

| Plugin | Direction and parameters |
| --- | --- |
| `google_oidc` | Inbound verifies a [Google ID token](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token) and uses `sub` as the ID. Outbound obtains an ID token from metadata. Both require `audience`. |
| `gcp_token` | Outbound [access token](https://cloud.google.com/compute/docs/access/authenticate-workloads) for the default service account. |
| `azure_managed_identity` | Outbound access token for `resource`. Use `client_id` to select a managed identity. |

All default to `Authorization` with `prefix: "Bearer "`. Google verification checks RS256, issuer, audience, expiry, subject and any `iat` or `nbf`. Google integrations share the [provider key cache](#rotating-provider-keys) and require a `kid`.

Azure tries `IDENTITY_ENDPOINT` with `IDENTITY_HEADER`, then `MSI_ENDPOINT` with `MSI_SECRET`, then VM metadata. Use HTTPS, loopback or link-local HTTP. The plugin selects the appropriate [current](https://learn.microsoft.com/en-us/azure/app-service/overview-managed-identity) or [legacy](https://github.com/Azure/go-autorest/blob/main/autorest/adal/token.go#L825-L843) client ID parameter.

Metadata clients require expiring credentials. Each plugin shares refreshes during the last 10% of the lifetime, capped at one minute. A still-valid token can cover a failed early refresh. A 401 retires the rejected token without replaying the request.

## Webhook signatures

Give each endpoint its own `secrets`. Restrict method, route and body size. Signatures cover the original bytes. Make handlers safe for repeated deliveries.

| Plugin | Verification |
| --- | --- |
| `github_signature` | [GitHub](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries) HMAC-SHA256 over the raw body. Defaults to `X-Hub-Signature-256` with prefix `sha256=`. |
| `hmac_signature` | Inbound and outbound hexadecimal HMAC over the raw body. Defaults to `header: X-Signature`, no prefix and `algo: sha256`. Also supports `sha512` and legacy `sha1`. |
| `slack_signature` | [Slack](https://docs.slack.dev/authentication/verifying-requests-from-slack/) HMAC-SHA256 over the version, timestamp and raw body. Requires one timestamp. Defaults to `version: v0`, `sig_header: X-Slack-Signature`, `ts_header: X-Slack-Request-Timestamp` and `tolerance: 300` seconds in either direction. |
| `twilio_signature` | [Twilio](https://www.twilio.com/docs/usage/api-security-reference-guide/webhook) Base64 signature over the external URL with query and sorted form parameters. Defaults to `X-Twilio-Signature` and `algo: sha1` for Auth Tokens. Pin `algo: sha256` for a webhook configured with a SHA-256 shared key. |

```yaml
incoming_auth:
  - type: twilio_signature
    params:
      secrets: [env:TWILIO_WEBHOOK_KEY]
      algo: sha256
      public_origin: https://hooks.example.org
```

In [Go’s FIPS-only mode](https://go.dev/doc/security/fips140), `-check` rejects SHA-1 webhooks. HMAC keys shorter than 14 bytes fail at request time. Use a strong random key and the algorithm your provider specifies.

Set `public_origin` when a gateway changes Twilio's external scheme or host. It must be HTTPS. Otherwise the proxy uses listener TLS and Host. Keep the escaped path and query intact. Use unique URL-encoded form names or, for raw bodies, one signed `bodySHA256` query parameter with the hex SHA-256 digest.

## `url_path`

With `secrets`, the incoming plugin checks and removes the last path segment before policy checks. The outgoing plugin appends one segment. Both preserve other escapes and query parameters. Avoid separators, controls, invalid UTF-8, `.` and `..`. External logs may capture URL credentials.

## Outbound `find_replace`

```yaml
outgoing_auth:
  - type: find_replace
    params:
      find_secret: env:FIND
      replace_secret: env:REPLACE
      headers: [X-Api-Key]
```

Select at least one target. A nonempty search value is required. An empty replacement deletes matches. Run body changes before an outgoing HMAC signature.

| Target | What changes |
| --- | --- |
| `headers: [X-Api-Key]` | Values of named, single-valued headers. Routing, framing, forwarding and WebSocket negotiation headers are reserved. |
| `query: [api_key]` | Decoded values of the named parameters. Replaced values are URL-encoded and unrelated pairs retain their original spelling and order. |
| `path: true` | Matching text inside individual path segments. A replacement cannot create an empty segment, a relative path or a separator. |
| `body: true` | Literal bytes in an identity or [gzip body](allowlist-yaml.md#body-constraints). Both decoded and wire sizes must fit `-max_body_size` before and after replacement. Leave off for streaming requests. |

Unchanged bodies retain the original bytes and digests. A changed gzip body is recompressed before any outgoing signature. Use only fields the upstream keeps private. Body replacement does no JSON or form escaping. Insertions into URLs and headers share a 1 MiB limit before escaping.

## Writing your own plugin

1. Start with the [example](../app/auth/plugins/example). Implement `IncomingAuthPlugin` or `OutgoingAuthPlugin` from the [registry](../app/auth/registry.go).
2. Register in `init` with `RegisterIncoming` or `RegisterOutgoing`. Add a blank import in [plugins.go](../app/auth/plugins/plugins.go) and run `go test ./app/...`.
3. Describe inputs and mutations with `FieldReader` or `FieldWriter` on parsed parameters for `-check`. Strip verified credentials with `AuthStripper`.
4. Implement `CallerAuthenticator` to verify and return a required ID together, or `Identifier` for an optional ID after authentication. Use stable, non-secret IDs visible to logs and metrics. Empty values, `*`, surrounding whitespace and control characters are invalid. Call [`SetVerifiedToken`](../app/auth/bearer.go) only for a verified bearer credential bound to that caller.

Use [`GetBody`](../app/auth/body.go) for a read-only snapshot and `SetBody` to replace it before signing. Replacement closes the previous stream, updates length and removes stale digest fields.

For errors, use [`-check`](runtime.md#check-configuration-before-starting) and the logged integration and plugin names. Provider errors are withheld because they can contain credentials.
