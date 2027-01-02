# Block requests

Use `denylist.yaml` for exceptions that must override [allowlist grants](allowlist-yaml.md). A match returns 403 with `X-AT-Error-Reason: denylist matched`. If nothing matches, the allowlist still applies.

```yaml
- integration: reports
  callers:
    - id: "*"
      rules:
        - path: /jobs
          methods:
            POST:
              query_regex: {mode: 'admin|override'}
    - id: worker
      rules:
        - path: /archive/**
          methods: {DELETE: {}}
```

This blocks `admin` and `override` job submissions for **every caller**, including `worker`. It also blocks `worker` from deleting archives.

## How blocks match

- Any matching `id`, `id_regex` or wildcard can block a request, even if the caller has an exact allowlist entry. Use each integration and selector once.
- Use the same [path, method and field constraints](allowlist-yaml.md#match-a-request) and [regular expressions](allowlist-yaml.md#regular-expressions) as an allow rule. For encoded slashes, either path interpretation can trigger a block.
- Every configured field must match. One matching value satisfies a regex field. Additional values cannot undo a block. Both `?mode=admin` and `?mode=read&mode=admin` match the example.
- Checks run in order by path, method, protocol, headers, query, then body. Use `GET: {protocol: websocket}` to block only upgrades. A request is blocked if the proxy reaches a query or body check it cannot evaluate. This includes malformed input, unsupported encodings and oversized bodies.
- For forms, use strings or lists of strings. A JSON-only predicate such as a nested object matches a form field by presence. Other constraints must still match.

Use `rules: []` for no blocks on a caller and a top-level `[]` to clear the denylist. See [validation and reloads](configuration-overview.md#validation-and-reloads) for file handling.
