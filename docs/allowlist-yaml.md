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
              query: {format: csv}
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
| `id_regex` | Without an exact entry, a named caller can use grants from any matching [pattern](#regular-expressions). |
| `id: "*"` or neither selector | Fallback when no exact ID or pattern matches. This includes anonymous requests. |
| Exact `id` with `rules: []` and no capabilities | Block this caller even if a pattern or wildcard grants access. |

Choose either `id` or `id_regex`. Use each integration and selector once. A top-level `[]` clears all allowlist restrictions. See [identity sources](auth-plugins.md) for how plugins supply the caller ID.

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
| `query`, `headers` and form fields | Use a string for one exact value or a list for several. Order is ignored and repetitions count. `[]` checks presence. Other fields are ignored. |
| JSON `body` | Match a subset of an object recursively. Each configured array element must appear in the request, in any order. Additional members are allowed. |

A failed check returns 403 with `X-AT-Error-Reason` set to `no allowlist match` or `request constraints not met`. Check the [response markers](observability.md) to distinguish a proxy denial from an upstream response.

## Regular expressions

Both lists support [Go regular expressions](https://pkg.go.dev/regexp/syntax) in explicit `_regex` fields. Each pattern matches the **whole value**. Use `(?i)` for case-insensitive matching or `.*text.*` to find a substring. Single quotes keep backslashes intact in YAML.

```yaml
- integration: reports
  callers:
    - id_regex: 'worker-[0-9]+'
      rules:
        - path_regex: '/v[12]/jobs/\d+'
          methods:
            POST:
              headers_regex: {X-Region: 'us|eu'}
              query_regex: {format: 'csv|json'}
              body_regex: {jobs: [{name: 'build-\d+', active: true}]}
```

- Choose `path` or `path_regex`. The regex sees the decoded path, including the leading and any trailing slash, without the query. For an encoded slash the proxy also checks a version retaining `%2F`. The same allow rule must match both. A deny rule can match either.
- Field names are literal. You can combine exact and regex checks. Every named field is required. For repeated headers, query parameters or form values, **all** values must match an allow pattern and **any** match triggers a deny predicate.
- In `body_regex`, strings are patterns. Numbers, booleans and `null` match exactly. The example requires one job with both a matching name and `active: true`. For forms, use one pattern per field.

Patterns compile on load. An invalid pattern fails `-check` and leaves the active configuration in place on reload.

## Body constraints

A nonempty `body` or `body_regex` requires one `Content-Type`. Use `application/json`, an `application/*+json` type or `application/x-www-form-urlencoded`. An explicit charset may be `utf-8` or [`utf8`](https://encoding.spec.whatwg.org/#names-and-labels). For forms, use strings or lists of strings.

- Send one JSON object with unique member names and valid Unicode. Use `body: {key: null}` to require JSON null. Quote YAML keys such as `"null"` or `"~"` and quote text IDs. Date and timestamp literals retain their text.
- Numbers use exact decimal comparisons. `1.0` matches `1`, while `1.00000000000000001` is distinct. Use JSON number syntax with at most 256 characters and exponents from −1024 to 1024. The request limit is 100,000 values and 128 nested levels.
- Omit `Content-Encoding` or use `identity`, `gzip` or [`x-gzip`](https://www.rfc-editor.org/rfc/rfc9110#section-8.4.1.3). Send one complete gzip member with a valid checksum and no trailing data. The [body limit](runtime.md#service-flags) applies to both compressed and decoded bytes.
- The proxy inspects a decoded copy once. Signatures and forwarding use the original bytes unless a plugin explicitly rewrites them. A rule without a body predicate needs no decoding.
