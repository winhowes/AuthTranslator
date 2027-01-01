# Auth Plugins

AuthTranslator’s behaviour is extended by **plugins** – small Go packages that validate the *incoming* caller credential or inject the *outgoing* credential expected by an upstream service.

* **Incoming plugins** run in order. Each must authenticate the request. The proxy returns 401 on failure. The last plugin that identifies a caller supplies the ID for rate limits and policy checks. A plugin can strip its credential before the next plugin runs.
* **Policy checks** run after authentication and rate limiting. A denylist match or failed allowlist check returns 403.
* **Outgoing plugins** run in order after these checks. They modify the upstream request. An authentication failure returns 401 without sending it.

Use the documented lowercase option names in `params`. The built-in auth plugins also accept a single mixed-case spelling. Defining both `prefix` and `Prefix` in the same options object is ambiguous and fails validation. An explicitly empty prefix stays empty. Names inside JWT `claims` and OAuth `extra_params` remain case-sensitive.

Configure one outgoing writer per header. For example, a signed JWT and a service token need distinct output headers. Names are compared case-insensitively after applying defaults. The proxy rejects routing, framing, forwarding, WebSocket negotiation and internal headers as credential targets. A `find_replace` entry must run before any HMAC plugin that signs the body it changes. A conflicting chain fails to load, leaving the previous configuration active on reload.

The proxy removes client-supplied `X-TLS-Client-CN` before policy checks and forwarding. Only outgoing `mtls` sets this header from its configured certificate when the common name is present. Upstreams should verify the certificate on the TLS connection.

> **Tip** Any plugin can be swapped at runtime – just edit `config.yaml` and send `SIGHUP` (or run with `-watch`).

> Need help sourcing credentials for a plugin? See the [Secret Back‑Ends](secret-backends.md) reference.

---

## Built‑in plugins

| Direction | Plugin             | Notes |
|-----------|-------------------|---------------------------------------------------------------|
| Inbound   | `basic`            | HTTP Basic authentication. Caller ID is the username. |
| Inbound   | `github_signature` | Validates GitHub webhook signatures using a shared secret. |
| Inbound   | `google_oidc`      | Validates Google ID tokens. |
| Inbound   | `hmac_signature`   | Generic HMAC validation using a shared secret. |
| Inbound   | `jwt`              | Verifies JWTs with provided keys. |
| Inbound   | [`oauth2`](oauth2.md#verify-incoming-access-tokens) | Introspects bearer tokens and checks issuer, audience, time, scopes and caller identity. |
| Inbound   | `mtls`             | Requires a trusted client certificate. |
| Inbound   | `envoy_xfcc`       | Validates caller SPIFFE URI from Envoy `X-Forwarded-Client-Cert`. |
| Inbound   | `slack_signature`  | Validates Slack request signatures. |
| Inbound   | `twilio_signature`  | Validates Twilio webhook signatures. |
| Inbound   | `token`            | Checks a token and optionally assigns a fixed caller ID. |
| Inbound   | `url_path`         | Checks a token embedded in the request path. |
| Inbound   | `passthrough`      | Accepts every request with no authentication. |
| Outbound  | `basic`            | Adds HTTP Basic credentials to the upstream request. |
| Outbound  | `google_oidc`      | Attaches a Google identity token from the metadata service. |
| Outbound  | `gcp_token`        | Uses a metadata service access token. |
| Outbound  | `azure_managed_identity` | Retrieves an Azure access token from the Instance Metadata Service. |
| Outbound  | `hmac_signature`   | Computes an HMAC for the request. |
| Outbound  | `jwt`              | Signs a fresh JWT for each request or WebSocket handshake. |
| Outbound  | [`oauth2`](oauth2.md#obtain-an-upstream-token) | Obtains and refreshes service tokens or exchanges a verified caller credential. |
| Outbound  | `mtls`             | Sends a client certificate and exposes the CN via header. |
| Outbound  | `token`            | Adds a token header on outgoing requests. |
| Outbound  | `passthrough`      | Does nothing; useful when upstream handles auth. |
| Outbound  | `url_path`         | Appends a secret segment to the request path. |
| Outbound  | `find_replace`     | Replaces placeholders only in selected request fields. |
---

## Detailed examples

### Inbound and outbound `oauth2`

Use [OAuth 2.0](oauth2.md) to verify incoming tokens using introspection, acquire credentials with a client secret or signed assertion, rotate refresh tokens, or delegate a verified caller. Start with [service grants](../examples/oauth-grants.yaml) or the [delegated orders API](../examples/delegated.yaml).

### Inbound `mtls`

Start the server with `-tls-cert`, `-tls-key` and `-client-ca`. The [TLS listener](runtime.md#tls-listeners) verifies certificates, and the plugin selects a caller from the verified leaf. The default `identity: common_name` uses the subject common name. Set `identity: uri` to require exactly one absolute URI subject alternative name with a host, no credentials, no query and no fragment. The proxy checks the validity period of the full verified certificate chain on every HTTP request, including each WebSocket opening handshake. Established tunnels continue until closed.

Both mTLS and Envoy use the same URI rules. [SPIFFE IDs](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md) require a lowercase trust domain without a port. Optional path segments can contain letters, digits, dots, underscores and dashes. Empty segments, relative segments (`.` or `..`) and percent escapes are invalid. Use canonical absolute URIs for other schemes, without escapes or relative path segments.

```yaml
incoming_auth:
  - type: mtls
    params:
      identity: uri
      subjects: ["spiffe://example.org/services/reporting"]
```

Use `subjects` to restrict which identities can authenticate. If omitted, any verified client with a valid identity of the selected kind can authenticate. A missing or ambiguous identity fails authentication. Use the selected value as the allowlist caller ID. For outbound `mtls`, configure one client certificate and key and use an HTTPS or WSS destination with server verification enabled.

### Inbound and outbound `basic`

Store each credential as `username:password` in a secret. The inbound plugin accepts one credential field, matches the standard Basic scheme case-insensitively and returns the verified username as the caller ID. Colons in the password are preserved. A custom `header` and `prefix` can be configured. Basic credentials cannot be used as OAuth exchange tokens. Use TLS to protect the credential in transit.

### Metadata credentials

Outbound `gcp_token`, `google_oidc` and `azure_managed_identity` integrations fetch credentials directly from platform metadata services. Use `gcp_token` for a [Google access token](https://cloud.google.com/compute/docs/access/authenticate-workloads) using the default service account. Set `audience` for a Google ID token, or a `resource` and optional `client_id` for Azure. All three default to the `Authorization` header and `Bearer ` prefix. A custom `header` with `prefix: ""` sends just the token.

Each configured plugin shares one in-flight refresh among its callers, including WebSocket handshakes. Reloading the configuration starts a new cache. A rejected credential is retired on a 401 without repeating the request. Short-lived tokens refresh during the last 10% of their remaining lifetime, capped at one minute. An early refresh failure can use a still-valid token until its original expiry.

The metadata clients reject redirects, responses over 1 MiB and invalid or expired credentials. Google metadata must return an ID token with a usable expiry. Azure accepts numeric and quoted Unix timestamps and App Service date strings for `expires_on`, or a positive `expires_in` in seconds. Google access tokens require a positive `expires_in`. Azure tokens without an expiry are rejected. If both Azure expiry fields are supplied the earlier bound applies. Azure identity endpoints must use HTTPS, loopback or link-local HTTP.

The Azure plugin checks `IDENTITY_ENDPOINT` with `IDENTITY_HEADER` first, then `MSI_ENDPOINT` with `MSI_SECRET`, then VM metadata. Existing routing parameters are preserved. An explicit `client_id` selects the identity, overriding any endpoint identity selector. The plugin uses [`client_id` on current endpoints](https://learn.microsoft.com/en-us/azure/app-service/overview-managed-identity) and [`clientid` for the 2017 App Service API](https://github.com/Azure/go-autorest/blob/main/autorest/adal/token.go#L825-L843).

Metadata token and signing key responses use case-sensitive JSON names. Ambiguous duplicate names and invalid Unicode are rejected. Azure and Google access token replies can omit `token_type`. A supplied type must be `Bearer`, matched without regard to case.

### Inbound `google_oidc`

Set `audience` to the client ID or service URL that should receive this [Google ID token](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token). AuthTranslator checks the RS256 signature against Google's signing keys, the Google issuer, the configured audience, and a required expiry and subject. It checks `iat` and `nbf` when present. The caller ID comes from the verified `sub`. Empty, wildcard, whitespace-padded or control-character identities are rejected across Google, JWT and OAuth verification.

AuthTranslator shares signing keys across Google integrations. It uses the [provider’s cache directives](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token), accounts for response age and limits reuse to 24 hours. Without an explicit lifetime it uses one hour. It does not retain responses marked `no-cache` or `no-store`.

An [unfamiliar signing key ID](https://openid.net/specs/openid-connect-core-1_0.html#RotateSigKeys) can trigger an early refresh of the Google key set. Concurrent requests share one fetch. Further unknown IDs cannot trigger another early refresh for 30 seconds. A newly added key may take that long to be recognized. Known keys remain usable until expiry during a failed refresh. The proxy never extends an expired key set.

### Inbound `jwt`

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

The proxy verifies the signature, configured issuer and audience, and any `exp`, `nbf` and `iat` times. Both JWT and Google ID tokens must contain a [claims object](https://www.rfc-editor.org/rfc/rfc7519.html#section-4) with well-formed Unicode and unique, case-sensitive names in each object. JWT, Google OIDC and OAuth introspection accept numeric Unix timestamps in years 0001 through 9999. Fractional seconds are allowed. Only a verified `sub` can become a caller ID. The incoming credential is removed before forwarding. Expiration is required by default. Set `require_exp: false` only for a trusted issuer that omits `exp`. An invalid or expired `exp` is always rejected. Clock leeway defaults to zero.

**Migration for inbound JWTs.** Set `algorithm` explicitly on every verifier. For HMAC, use the same secret and minimum size as the signer. For asymmetric signatures, use the matching PEM public key. RSA keys must be at least 2048 bits. See [JWT algorithm verification](https://www.rfc-editor.org/rfc/rfc8725#section-3.1) and [JWA key requirements](https://www.rfc-editor.org/rfc/rfc7518#section-3). You can configure multiple verification keys during rotation. No key is fetched from a URL in a token.

### Outbound `jwt`

**Migration from static JWTs.** For outbound `type: jwt`, `params.secrets` now contains references to signing keys. To keep sending a pre-issued JWT, change the plugin type to `token` and set `header: Authorization` and `prefix: "Bearer "`. Use a new private key or shared secret when switching to signing. Never reuse a previously sent token as a key. HS256 signing rejects compact JWTs even when prefixed with a mixed-case Bearer scheme.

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

Each request gets a new signed JWT with an issued-at time (`iat`), expiration (`exp`) and random identifier (`jti`). A WebSocket gets one token on the opening GET. Use [the signed WebSocket example](../examples/signed-websocket.yaml) to combine these plugins.

| Parameter | Behavior |
| --- | --- |
| `algorithm` | HS256 by default. Pin the same algorithm in the verifier. |
| `secrets` | A nonempty list of [secret references](secret-backends.md). A random entry signs each token. All configured keys must be trusted by the recipient. |
| `key_id` | Optional `kid` header. Use one key per ID if the recipient selects a single key by ID. |
| `issuer`, `subject`, `audience` | Optional `iss`, `sub`, and `aud`. Outbound audiences accept one string or a list. |
| `subject_from_caller` | Uses the authenticated caller ID. Fails if no caller was identified. Mutually exclusive with `subject`. |
| `ttl` | Positive duration in whole seconds, default `5m`. |
| `claims` | Additional static JSON claims. The names `iss`, `sub`, `aud`, `iat`, `exp`, `nbf` and `jti` are reserved. |

JWTs and OAuth assertions preserve integer claims, including nested signed and unsigned 64-bit IDs. If a recipient reads JSON numbers as floating point, quote large identifiers in YAML to send them as strings instead.

Both JWT directions default to `header: Authorization` and `prefix: "Bearer "`. Set `prefix: ""` explicitly for a raw token in a custom header. No inbound claims other than an explicitly requested caller identity are copied.

| Algorithm | Signing key |
| --- | --- |
| HS256, HS384, HS512 | At least 32, 48 or 64 random bytes respectively. The exact secret value is used as the shared key. |
| RS256, RS384, RS512 | PEM RSA private key of at least 2048 bits for PKCS#1 v1.5. |
| PS256, PS384, PS512 | PEM RSA private key of at least 2048 bits for PSS. |
| ES256, ES384, ES512 | PEM EC private key on P-256, P-384 or P-521 respectively. |
| EdDSA | PEM Ed25519 private key in PKCS#8 format. |

The signer encodes fixed claims and the protected header once per configuration. It resolves the signing key through the secret cache on each request, reuses parsed keys and signs a fresh token with a new token ID and timestamps. A caller-specific subject is included only when configured. Set `-secret-refresh` or reload the configuration to pick up new key material. Keep old verification keys until previously issued tokens expire.

### Inbound `token`

For a service that already sends a bearer token, configure only its secret reference. Use `caller_id` to bind a stable identity to the service. The [service token example](../examples/service-token.yaml) verifies a caller and signs a new JWT for the upstream.

```yaml
incoming_auth:
  - type: token
    params:
      secrets: [env:REPORTS_CALLER_TOKEN]
      caller_id: report-worker
```

All entries in `secrets` authenticate the same service, which lets you overlap keys during rotation. The proxy sets the ID only after a successful comparison. The ID applies to policies, rate limits and `subject_from_caller`. Omitting `caller_id` leaves the token anonymous. Use an identity-bearing credential such as a [JWT](#inbound-jwt) to distinguish individual users. Static tokens are never supplied as OAuth exchange subjects by `subject_token_from_caller`.

Both token directions use `Authorization` with `Bearer ` when `header` and `prefix` are omitted. With an explicit `header`, the default prefix is empty, including for `Authorization`. Set `prefix: ""` for a raw credential or provide the exact prefix needed by your API. Incoming [Basic and Bearer schemes](https://www.rfc-editor.org/rfc/rfc9110#section-11.1) ignore case and accept [one or more separating spaces](https://www.rfc-editor.org/rfc/rfc6750#section-2.1). Token bytes and custom prefixes remain case-sensitive.

### Outbound `token`

```yaml
outgoing_auth:
  - type: token
    params:
      secrets:
        - env:API_TOKEN
      header: X-Api-Key
```

Adds the configured token to the `X-Api-Key` header on each request. Empty or malformed values fail the request. The inbound `token` plugin requires exactly one matching, nonempty header.

### Webhook signatures

Configure a separate secret for each webhook endpoint. All four inbound plugins require exactly one signature header and preserve the original body for the upstream. Use a request size limit and restrict the route and HTTP method separately. A valid signature alone does not establish a unique delivery. Make downstream handlers safe for retries.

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

Set `public_origin` when TLS termination or a gateway changes the scheme or host. Use only an HTTPS origin. AuthTranslator appends the request's escaped path and original query, so the gateway must preserve both. Without this setting it uses the listener's TLS state and the Host header. Forwarded headers never determine the signed URL.

Twilio form fields must be URL-encoded with unique names. For JSON or another raw body, send exactly one `bodySHA256` query parameter containing the SHA-256 digest of the original body in hex. The signature must cover the entire query. Malformed forms and unsigned bodies fail authentication.

### Inbound `envoy_xfcc`

```yaml
incoming_auth:
  - type: envoy_xfcc
    params:
      allowed_uris:
        - spiffe://cluster.local/ns/team/sa/caller
      ignored_uris:
        - spiffe://cluster.local/ns/gateway/sa/envoy
      allowed_uri_prefixes:
        - spiffe://cluster.local/ns/team/
      header: X-Forwarded-Client-Cert # optional
```

Reads [Envoy's XFCC header](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/headers#x-forwarded-client-cert) in either text or JSON. The proxy checks every URI subject alternative name across certificate entries and header lines. It skips only exact matches in `ignored_uris`. Exactly one URI must remain and match `allowed_uris` or `allowed_uri_prefixes`.

Text entries can repeat `URI=` and JSON entries can supply an array of strings in `uri`. In JSON, a missing or empty URI array contributes no identity. A single object and a single string URI also work. Use one format across all header lines. Each line must be complete, with balanced quotes and well-formed Unicode.

Use this only when your edge Envoy/Gateway is trusted to sanitize and set the
XFCC header. Each entry in `allowed_uri_prefixes` must be a complete identity URI followed by a slash. For example, `spiffe://cluster.local/ns/team/` includes `spiffe://cluster.local/ns/team/sa/api` and excludes `spiffe://cluster.local/ns/team2/sa/api`. Use `allowed_uris` to match a single identity. Failed authentication logs include the configured header name and number of values. Certificate data and rejected identities are omitted.

### Inbound and outbound `url_path`

Use `secrets` for a credential that occupies one complete path segment. Incoming authentication verifies and removes the last segment before policy checks. Outgoing authentication appends a new segment. Both preserve escaping in the rest of the path and leave the query untouched. Credentials containing a slash, backslash, control character or invalid UTF-8 are rejected, as are `.` and `..`. Prefer a header credential when the service supports one. URL credentials may be visible in access logs outside this proxy.

### Outbound `find_replace`

```yaml
outgoing_auth:
  - type: find_replace
    params:
      find_secret: env:FIND
      replace_secret: env:REPLACE
      headers: [X-Api-Key]
```

Choose at least one target. Existing configurations must add the appropriate fields when upgrading.

| Target | What changes |
| --- | --- |
| `headers: [X-Api-Key]` | Values of named, single-valued headers. Routing, framing, forwarding and WebSocket negotiation headers are reserved. |
| `query: [api_key]` | Decoded values of the named parameters. Replaced values are URL-encoded and unrelated pairs retain their original spelling and order. |
| `path: true` | Matching text inside individual path segments. A replacement cannot create an empty segment, a relative path or a separator. |
| `body: true` | Literal bytes in the uncompressed body (no `Content-Encoding` or `identity`), subject to `-max_body_size` before and after replacement. Leave this off for streaming requests. |

The search value must be nonempty. An empty replacement deletes matching text. The scheme, authority, header names and query keys stay unchanged. The proxy limits replacement bytes inserted into URL and header fields to 1 MiB in total, before escaping.

Use only routes and fields whose values the upstream keeps private. Body replacement operates on bytes and does not escape JSON or form data. Put body substitutions before outgoing body signatures.

### Outbound `azure_managed_identity`

```yaml
outgoing_auth:
  - type: azure_managed_identity
    params:
      resource: api://my-api-app-id
      client_id: 00000000-0000-0000-0000-000000000000 # optional
      header: X-Api-Token                             # optional (default: Authorization)
      prefix: "Bearer "                               # optional (default: "Bearer ")
```

Obtains an access token from the Azure Instance Metadata Service for the specified `resource`, caches it, and attaches it to the
configured header on each outgoing request.

---

## Writing your own plugin

1. **Create a new package** under `app/auth/plugins/<name>`.
2. Implement either the **IncomingAuthPlugin** or **OutgoingAuthPlugin** interface from
   [`app/auth/registry.go`](../app/auth/registry.go):

   ```go
type IncomingAuthPlugin interface {
    Name() string
    ParseParams(map[string]interface{}) (interface{}, error)
    Authenticate(ctx context.Context, r *http.Request, params interface{}) bool
    RequiredParams() []string
    OptionalParams() []string
}

// Plugins can optionally implement AuthStripper to remove credentials from the
// request once verified.

type AuthStripper interface {
    StripAuth(r *http.Request, params interface{})
}

type OutgoingAuthPlugin interface {
       Name() string
       ParseParams(map[string]interface{}) (interface{}, error)
       AddAuth(ctx context.Context, r *http.Request, params interface{}) error
       RequiredParams() []string
       OptionalParams() []string
   }
   ```

   Incoming plugins may implement `Identifier` to expose a caller ID. Parsed outgoing parameters can implement `authplugins.FieldWriter` to declare output fields for configuration validation. List the actual header names after applying defaults. Set `ChangesBody` for a body rewrite or `SignsBody` for a signature over the body.

   ```go
   func (p *outParams) OutgoingFields() authplugins.OutgoingFields {
       return authplugins.OutgoingFields{Headers: []string{p.Header}}
   }
   ```
3. Register the plugin in `init()`:

   ```go
   authplugins.RegisterIncoming(&MyPlugin{}) // or RegisterOutgoing
   ```
4. Add a blank import in `app/auth/plugins/plugins.go` to link the plugin into the binary. Run `go test ./app/...`.

A minimal example lives in [`app/auth/plugins/example`](../app/auth/plugins/example).

---

### Caller identifiers

Incoming plugins that can authenticate without a caller ID may implement `authplugins.Identifier`. The proxy calls `Identify` only after successful authentication.

```go
type Identifier interface {
    Identify(r *http.Request, params interface{}) (string, bool)
}
```

Plugins that require a verified caller can implement `authplugins.CallerAuthenticator` to authenticate and return the ID in one step.

```go
type CallerAuthenticator interface {
    AuthenticateCaller(ctx context.Context, r *http.Request, params any) (string, bool)
}
```

When this method exists it handles the entire check. It must verify the credential and return a stable, non-secret ID with `true` on success. A false result or invalid ID fails authentication. The proxy strips credentials after obtaining the ID. When several plugins identify the caller, the last verified ID determines policy and rate limiting.

| Credential type | Suggested ID | Why                      |
| --------------- | ------------ | ------------------------ |
| OAuth 2.0 | `caller_claim`, default `sub` | Required active, verified identity |
| JWT             | `sub` claim  | Unique per user/service  |
| mTLS            | Common name or URI SAN | Verified client identity |
| Basic           | username     | Simple & obvious         |

The proxy uses caller IDs for policy lookups and rate limiting. Logs and custom metrics plugins can also see these values. Avoid using tokens, secrets or per-request delivery IDs. When no plugin supplies an ID, the proxy uses the wildcard for policy selection and the peer address for rate limiting.

### Troubleshooting

For a failed outgoing authentication check, look for the integration and plugin names in the log. The proxy omits provider errors because they may contain sensitive data. Check the named plugin's configuration and confirm that its required secret references are accessible to the service account.
