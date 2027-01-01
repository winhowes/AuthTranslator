# Grant caller permissions

Use `allowlist.yaml` to decide which requests may reach each integration. For example, allow `worker` to read one report format and submit jobs for a specific team.

```yaml
- integration: reports
  callers:
    - id: worker
      rules:
        - path: /daily
          methods:
            GET:
              query: {format: [csv]}
        - path: /jobs
          methods:
            POST:
              headers: {X-Trace-ID: []}
              body: {team: finance}
```

With the [reports route](config-yaml.md), `GET /daily?format=csv` is allowed. Adding `&page=2` still works. Adding `&format=json` fails because the specified field has an extra value.

## Choose the caller

| Configuration | Effect |
| --- | --- |
| No entry for this integration | No allowlist restriction. Incoming authentication and [deny rules](denylist-yaml.md) still apply. |
| `callers: []` | Block everyone on this integration. |
| Exact `id` | Use only this caller’s grants. IDs are case-sensitive. |
| `id: "*"` or omitted ID | Fallback for callers without an exact entry, including anonymous requests. |
| Named caller with `rules: []` and no capabilities | Block this caller even if the wildcard grants access. |

Use each integration and caller once. A top-level `[]` clears all allowlist restrictions. See [identity sources](auth-plugins.md) for how plugins supply the caller ID.

## Grant an action

A [capability](capabilities.md) expands into rules at load time. Use `go run ./cmd/allowlist list` to see installed actions and parameters. For a [renamed route](capabilities.md#named-routes), qualify the action with its service name.

```yaml
- integration: slack-prod
  callers:
    - id: bot
      capabilities:
        - name: slack.post_channels
          params: {channels: [C123, C456]}
```

Capabilities and explicit rules grant access independently. **Any matching grant is enough.** Adding a narrow rule cannot limit a broader grant. The `dangerously_allow_full_access` capability grants broad access, subject to authentication and deny rules.

## Match a request

All constraints on one method must match. For alternatives, repeat the path and method with different constraints. Duplicate constraints on the same normalized path and method are invalid. Each method may appear only once per rule after trimming and uppercasing.

| Field | Matching behavior |
| --- | --- |
| `path` | Match the whole incoming path before the destination base path is added. `*` matches one segment and `**` matches zero or more. With an encoded slash, the same rule must match both path interpretations. |
| `methods` | Method names ignore case. `GET: {}` needs no other checks. |
| `protocol` | On a shared path, use `GET: {protocol: http}` for ordinary requests or `GET: {protocol: websocket}` for upgrades. Omit it to match both. |
| `headers` | Names ignore case. `Host` includes any port. Authentication plugins may already have removed credential headers. |
| `query`, `headers` and form fields | Each named field must have exactly the listed values in any order, including repetitions. `[]` checks presence. Other fields are ignored. |
| JSON `body` | Match a subset of an object recursively. Each configured array element must appear in the request, in any order. Additional members are allowed. |

A failed check returns 403 with `X-AT-Error-Reason` set to `no allowlist match` or `request constraints not met`. Check the [response markers](observability.md) to distinguish a proxy denial from an upstream response.

## Body constraints

A nonempty `body` requires one `Content-Type`. Use `application/json`, an `application/*+json` type or `application/x-www-form-urlencoded`. The only supported explicit charset is UTF-8. For forms, use strings or lists of strings.

- Send one JSON object with unique member names and valid Unicode. Use `body: {key: null}` to require JSON null. Quote YAML keys such as `"null"` or `"~"` and quote text IDs. Date and timestamp literals retain their text.
- Numbers use exact decimal comparisons. `1.0` matches `1`, while `1.00000000000000001` is distinct. Use JSON number syntax with at most 256 characters and exponents from −1024 to 1024. The request limit is 100,000 values and 128 nested levels.
- Omit `Content-Encoding` or use `identity`, `gzip` or [`x-gzip`](https://www.rfc-editor.org/rfc/rfc9110#section-8.4.1.3). Send one complete gzip member with a valid checksum and no trailing data. The [body limit](runtime.md#service-flags) applies to both compressed and decoded bytes.
- The proxy inspects a decoded copy once. Signatures and forwarding use the original bytes unless a plugin explicitly rewrites them. A rule without a body predicate needs no decoding.
