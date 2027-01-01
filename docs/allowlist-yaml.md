# `allowlist.yaml` – Caller Permissions

The **allowlist** answers a single question:

> *Given this caller ID and integration, is the request allowed?*

It lives in `allowlist.yaml` and is hot‑reloaded just like `config.yaml`.
While the proxy starts without this file, doing so lets any authenticated caller access every integration. In production we **strongly recommend** defining an allowlist, even if it initially grants a single wildcard caller.
Unknown top‑level keys cause a validation error. A listed integration must include `callers`. Use `callers: []` to deny every caller for that integration. An individual caller with `rules: []` and no capabilities is denied even when a wildcard entry grants access. A top-level `[]` clears the whole allowlist. Within one rule, method names must remain unique after trimming whitespace and converting to uppercase. Put alternative constraints for the same method in separate rules.

```yaml
- integration: <integration-name>
  callers:
    - id: <callerID>
      [capabilities: [{ name: <capability> }] | rules: [ ... ]]
```

---

## 1  Caller ID keys

* **Exact ID** `user-123`, `service-A`, `spiffe://tenant/worker`. A [static service token](auth-plugins.md#inbound-token) can supply the same `caller_id` across key rotations.
* **Wildcard** `"*"` – used when there is no entry for the caller, including requests without an ID. If a named entry exists, only that entry can grant access.

If the caller has no matching rule, the proxy returns **403 Forbidden**. `X-AT-Error-Reason` reports `no allowlist match` or `request constraints not met`. Rule paths and expected values stay out of the response.

---

## 2  Two authorization styles

| Style              | When to use                                                    | YAML field                          |
| ------------------ | -------------------------------------------------------------- | ----------------------------------- |
| **Capabilities**   | You want a friendly, reusable label ("post public Slack msg"). | `capabilities:` *(list of objects)* |
| **Granular rules** | You need fine‑grained filters (path, query, header, body).     | `rules:` *(list of Rule objects)*   |

You can mix both—capabilities first, fall back to granular.

### Capabilities

Capabilities serve two goals:

1. **Developer ergonomics** – a single label replaces dozens of path/method/body rules.
2. **Auditability** – security reviewers can grep for the label instead of combing through lengthy rule lists. If a suitable capability exists, **prefer it over hand‑rolled granular rules**.

Capabilities are defined **next to each integration plugin**. They expand into one or more granular rules that match that integration’s API surface.
Look for a `capabilities.go` file under `app/integrations/plugins/<integration>/` to see the code powering each capability.

```yaml
- integration: slack
  callers:
    - id: bot-123
      capabilities:
        - name: post_as
          params:
            username: AuthTranslator
```
Each capability item contains a `name` and optional `params` map. For [custom route names](capabilities.md#named-routes), use a qualified name such as `slack.post_as`.

> **Discovering capabilities** Run the CLI helper (see [Command-Line Helpers](cli.md)):
>
> ```bash
> go run ./cmd/allowlist list
> ```
>
> (Use `--help` for plugin-specific flags.)
>
> For a reference of built-in capabilities, see [capabilities.md](capabilities.md).
> For guidelines on adding new ones, see [integration-plugins.md](integration-plugins.md).

For convenience there is also a special capability `dangerously_allow_full_access` which grants unrestricted access to an integration. Use it sparingly.

### Granular Rule

```yaml
rules:
  - path:   /api/chat.postMessage          # path pattern, anchored
    methods:
      GET: {}                              # allow GET with no extra filters
      POST:                                # map key is the HTTP verb
        query:                             # list of key=value pairs (ANDed)
          channel: [C12345678]
        headers:                           # header=value list; empty list checks only presence
          X-Custom-Trace: [abc123]
        body:                              # optional JSON or form filters
          text: "Hello world"              # matched recursively
          # body format is detected via Content-Type; other types do not satisfy this rule
```

Values are matched literally. Regular expressions are unsupported.

Each key under `methods:` represents an HTTP method. Mapping a method to `{}`
means the request is allowed for that verb as soon as the path matches. Add
`query`, `headers`, or `body` constraints inside a method block to further limit
which requests are permitted.

Every field you specify must match. You may omit unrelated fields from the rule.

| Request part | Matching logic |
| ------------ | -------------- |
| Path | The whole pattern must match. `*` matches one segment and `**` matches zero or more. |
| Method | Case-insensitive. Each method has its own constraints. |
| Query, headers and form fields | For each named field, the request must contain exactly the specified values, including repeated occurrences, in any order. An explicit empty list (`[]`) checks only presence. Null lists or null entries are invalid, including for fields named `body` or `params`. Header names are case-insensitive. `Host` refers to the inbound authority, including any port. |
| JSON object | Each configured member must match recursively. Use `body: {key: null}` to require a JSON null value. The `body` block itself must be an object. Arrays use unordered subset matching. Duplicate object member names are rejected, including inside arrays. Numbers compare by decimal value and quoted IDs remain strings. |

For example, `query: {scope: [read]}` permits `?scope=read&limit=2` and rejects `?scope=read&scope=write`. To permit two alternatives, write separate rules. A malformed query fails a query constraint.

For body checks, send exactly one `Content-Type` with `application/json`, `application/*+json` or `application/x-www-form-urlencoded`. The only supported explicit charset is UTF-8. JSON must contain one object with well-formed Unicode in all keys and values. Paired Unicode escapes and literal replacement characters are supported. Processing is limited to 128 nested levels, 100,000 JSON values and 256 characters per number with a decimal exponent between −1024 and 1024. Write numbers in JSON notation in either policy file. The proxy compares their exact decimal values and the allowlist CLI preserves them during edits. For example, `1.0` matches `1`, and `1.00000000000000001` does not. Quote identifiers in both the request and the policy to compare them as strings.

Inside a body predicate, date and timestamp literals match the original text and object keys match JSON field names at any depth. Quote literal keys like `"null"` or `"~"` so YAML can distinguish them from a missing key. JSON null values are supported in objects and arrays. Non-finite numbers such as `.nan` cannot match a JSON number and fail validation.

**Compressed bodies.** Leave `Content-Encoding` unset or use `identity`, `gzip` or [`x-gzip`](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.4.1.3). The proxy inspects a decoded copy once per request. Body signatures and forwarding use the original bytes. The `-max_body_size` setting applies to both wire and decoded sizes.

For a body constraint, send one complete gzip member with no trailing data. Decoders can disagree about where a multi-member message ends. Bad checksums, stacked or unknown encodings and oversized bodies fail the constraint check. Rules without a body predicate do not require decoding.

For example, this rule

```yaml
  body:
    obj:
      inner:
        more_inner: x
      arr: [2, 1]
```

matches a request body
`{"obj": {"inner": {"more_inner": "x", "extra_more_inner": "y"}, "arr": [1, 2, 3], "extra": true}}`.

A request passes if **any** rule (or capability‑expanded rule) matches.

---

## 3  Tips & conventions

* **One capability ≈ one business use‑case** (e.g. `post_as`).
* Prefer **uppercase** HTTP methods (`GET`, `POST`) for consistency.
* To check a rule, send permitted and denied test requests with synthetic data. Inspect the [response markers and metrics](observability.md).
