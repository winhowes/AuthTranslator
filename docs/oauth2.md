# OAuth 2.0

Use `type: oauth2` to check a caller's access token, obtain a service token, or exchange a verified credential for one scoped to an upstream API. The proxy is a server-side OAuth client and resource server. Interactive sign-in, consent and authorization-code callbacks stay with your application.

Start with [service grants](../examples/oauth-grants.yaml) or [caller delegation](../examples/delegated.yaml). Replace the sample endpoints, client IDs, issuer, audience and secret references. Restrict callers and routes before enabling an integration with a service credential.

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

The proxy posts the bearer token and `token_type_hint=access_token` to an authenticated [introspection endpoint](https://www.rfc-editor.org/rfc/rfc7662). A response must have `active: true` and a nonempty string identity. Token and introspection responses must each contain one UTF-8 JSON object. Names are case-sensitive and must be unique within each object. Malformed Unicode escapes fail validation so the proxy never rewrites an identity. Use `caller_claim: client_id` if the issuer returns a service ID instead of a subject. When supplied, the token type must be bearer and `exp`, `nbf` and `iat` must be valid.

Set `issuer` and `audience` to the values issued for this proxy. When configured, each must be present and match. All configured `required_scopes` must be present as individual entries in the space-delimited `scope` response. The selected ID drives rate limiting and caller policies. The original header is stripped.

Introspection occurs once per request, including each WebSocket handshake. No positive result is reused across requests. A provider failure or an inactive token returns 401. Policy denials return 403 before any outbound exchange. An established WebSocket is authorized for its lifetime.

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
| `client_credentials` | Authenticate a service. This is the default. | `client_id` and `client_secret` or a private key client assertion. |
| `refresh_token` | Use an existing grant. Inferred if `refresh_token` is set without `grant_type`. | A `refresh_token` secret reference and any client authentication required by the issuer. |
| `jwt_bearer` | Present a signed [JWT bearer grant](https://www.rfc-editor.org/rfc/rfc7523). | `assertion` with `issuer`, `subject` and signing `secrets`. |
| `token_exchange` | Exchange credentials using [OAuth token exchange](https://www.rfc-editor.org/rfc/rfc8693). | Exactly one of `subject_token` (secret reference) or `subject_token_from_caller: true`. |

The full grant URNs work for JWT bearer and token exchange. Use `scope` as a space-separated string or `scopes` as a list.

For outbound token requests, set `audience` to a logical name and [`resource`](https://www.rfc-editor.org/rfc/rfc8707.html#section-2) to an absolute URI without a fragment. Either field is optional and accepts a string or a list. Each list item becomes a separate form field. Request only targets the token needs.

```yaml
audience: [orders-api, reports-api]
resource: ["https://orders.example.com/?tenant=42", "urn:example:reports"]
```

Use `extra_params` for non-secret provider options. A provider-specific `extra_params.resource` still works if `resource` is unset. These options cannot override grant parameters or credentials.

### Delegate a verified caller

```yaml
outgoing_auth:
  - type: oauth2
    params:
      token_url: https://identity.example.com/token
      grant_type: token_exchange
      client_id: orders-proxy
      client_auth: basic
      client_secret: env:EXCHANGE_SECRET
      subject_token_from_caller: true
      subject_token_type: urn:ietf:params:oauth:token-type:access_token
      requested_token_type: urn:ietf:params:oauth:token-type:access_token
      audience: orders-api
      scopes: [orders.read]
```

With `subject_token_from_caller: true`, the proxy exchanges only the last bearer token verified by `oauth2`, `jwt` or `google_oidc`. Its verified caller ID must exactly match the caller used for policy and rate limits. A missing or different ID fails with 401 before the token reaches the exchange endpoint. For introspection the ID is the configured `caller_claim`. For JWT and Google ID tokens it is `sub`.

When combining workload authentication and user tokens, put the workload check first and the bearer verifier last to apply the user's policy. Use consistent caller IDs across identity providers. Only enable delegation to a provider trusted to receive the incoming credential. Set `subject_token_type` to the issuer's required URN for other inputs such as ID tokens. It defaults to the access-token URN. Caller-specific exchanges never share or cache access tokens.

If the exchange service requires a [delegating actor](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.1), set `actor_token` to a [secret reference](secret-backends.md) such as `env:WORKLOAD_TOKEN`. This works with either subject source. The proxy sends the actor credential to the exchange service alongside the subject and authenticates the client separately. The actor type defaults to `urn:ietf:params:oauth:token-type:access_token`. Set `actor_token_type` to another absolute URI for other representations.

The exchange endpoint must return `token_type: Bearer` and an `issued_token_type` that matches the expected representation, as described in [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.2.1). By default AuthTranslator expects `urn:ietf:params:oauth:token-type:access_token`. Configure `requested_token_type` to request another bearer-compatible representation such as `urn:ietf:params:oauth:token-type:jwt`. All token type settings must be absolute URIs. The proxy rejects a refresh token as the requested output type.

## Client authentication

Use these options for either endpoint. `client_secret` and all signing `secrets` are [references](secret-backends.md). A grant assertion and client assertion are separate signed tokens with different purposes.

| `client_auth` | Details |
| --- | --- |
| `basic` | Form-encoded client ID and secret in HTTP Basic. Default for introspection. |
| `body` | ID and secret in form fields. Default for outbound grants. |
| `none` | Optional client ID with no secret. Only for providers that allow an unauthenticated grant. Unavailable for introspection and client credentials. |
| `private_key_jwt` | Set `client_id` and `client_assertion` with an asymmetric `algorithm` and private key `secrets`. |
| `client_secret_jwt` | Set `client_id` and `client_secret`. Defaults to HS256. Set `client_assertion.algorithm` to HS384 or HS512 if required by the issuer. The minimum secret sizes are 32, 48 and 64 bytes respectively. |

`assertion` and `client_assertion` accept [JWT signing options](auth-plugins.md#outbound-jwt), including `algorithm`, `key_id`, `ttl`, `audience` and static `claims`. The default assertion audience is the endpoint URL. Client assertions always use the client ID as both issuer and subject. Each assertion has a fresh token ID.

## Caching, rotation and failures

- Token and introspection URLs require HTTPS. Plain HTTP is accepted only on loopback for local development. Requests have a five-second default timeout, reject redirects and limit provider response bodies to 1 MiB. Provider errors omit response bodies and secrets.
- The proxy expects a bearer access token. Both directions default to `Authorization` with `prefix: "Bearer "`. A custom `header` with `prefix: ""` sends or reads a raw token.
- Service tokens are cached per configured plugin. A single caller refreshes while others wait or cancel. A provider timeout ends the shared attempt. Concurrent waiters do not each repeat the timed-out grant. Refresh starts on demand during the last 10% of the lifetime, capped at one minute before expiry. Missing `expires_in` defaults to 60 seconds. Invalid or expired lifetimes fail. When an access token fails validation or expires in transit, the proxy keeps any replacement refresh token from the successful grant for the next attempt.
- If an early refresh fails, a still-valid cached token can be used until expiry. An upstream 401 retires the matching token. The next request obtains a new one. The proxy never retries the original request automatically.
- A caller can cancel while waiting to refresh. Once the proxy submits a [rotating refresh grant](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14), it gives the issuer up to five seconds to return the replacement even if the caller disconnects. A canceled caller receives no credential. If the issuer retires the grant and its response never arrives, provision a fresh source token.
- A returned refresh token replaces the preceding one **in memory**. Matching endpoint, client ID and refresh-token reference share the rotation state across overlapping reloads. Changing the source secret starts a new rotation. The proxy does not write rotated secrets back to storage or synchronize them across processes. For single-use refresh tokens, plan for restarts and use a separate grant per replica or a shared token service.
