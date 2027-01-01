# `denylist.yaml` – Request Blockers

The **denylist** answers another narrow question:

> *Given this caller ID and integration, must the request be rejected—even if the allowlist would pass it?*

It lives beside `config.yaml` and `allowlist.yaml`, is hot‑reloaded, and is entirely optional. In day‑to‑day operation you should
prefer shaping access through the [allowlist](allowlist-yaml.md); the denylist is best reserved for defensive blocks (for
example, temporarily disabling tool calls in the OpenAI Responses API or blocking a channel in Slack that should never be posted to). When using both files, the request must pass both checks.

---

## 1  File layout

Each entry targets a single integration and enumerates the callers or wildcard blocks that apply to it.

```yaml
- integration: <integration-name>
  callers:
    - id: <caller-id-or-"*">
      rules:
        - path: /api/resource
          methods:
            POST:
              headers:
                X-Env: [prod]
              query:
                region: [us-east-1]
```

* `integration` – required. Must match the integration name defined in `config.yaml` (case-insensitive internally).
* `callers` – required list. Each caller item may omit `id`, which is treated as the wildcard `"*"` entry.
* `rules` – required list per caller. Every rule needs a `path` and at least one HTTP verb under `methods`.

Duplicate caller IDs and identical rules fail validation. To express alternatives for one path and method, use separate rules with different constraints under the same caller.

---

## 2  Caller matching

Caller IDs follow the same rules as the allowlist:

* **Exact ID** – a literal string such as `service-A` or `user-123`.
* **Wildcard** – supply `"*"` or leave `id` blank to create a fallback block that applies when no exact match exists.

During evaluation the proxy first checks rules for the authenticated caller. If none match, it then checks the wildcard rules (if
present).

---

## 3  Matching semantics

Use the [same request constraints as the allowlist](allowlist-yaml.md). The proxy matches the whole path and method first, then checks headers, query parameters and body fields in that order.

* Every configured field and value must be present. Extra values never cancel a block. For example, a rule for `scope: [write]` blocks both `?scope=write` and `?scope=read&scope=write`.
* If the proxy reaches a query or body constraint and cannot evaluate it, the request is blocked. This includes malformed queries or forms, ambiguous content types, unsupported encodings, corrupt gzip data, unreadable or oversized bodies, and invalid JSON.
* For URL-encoded forms, configure string values. When a field uses a JSON-only predicate such as a nested object, the corresponding form field counts as a match if present. Other constraints in the rule must still match.

---

## 4  Working alongside the allowlist

The proxy checks deny rules first. A block returns **403 Forbidden** and `X-AT-Error-Reason: denylist matched`. If no deny rule blocks the request, any configured allowlist must still grant access.

---

## 5  Reloading & tooling

The `-denylist` flag points to the local file (default `denylist.yaml`), and `-denylist-url` allows loading from a remote source.
Run the proxy with `-watch` or send `SIGHUP` to reload configuration, allowlist, and denylist files without downtime.

For schema validation, run:

```bash
yq eval -o=json denylist.yaml | jsonschema -i - schemas/denylist.schema.json
```
