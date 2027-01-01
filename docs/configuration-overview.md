# Configuration reference

Start with the [CLI](cli.md) or copy an [example](../examples/). Run the checker against the files you plan to use.

```sh
go run ./app -check -config examples/config.yaml \
  -allowlist examples/allowlist.yaml -denylist examples/denylist.yaml
```

| File | Purpose | Empty configuration |
| --- | --- | --- |
| [config.yaml](config-yaml.md) | Required. Define routes, credentials and limits. | `integrations: []` removes all routes. |
| [allowlist.yaml](allowlist-yaml.md) | Grant access by caller, action or request shape. | `[]` removes all allowlist restrictions. |
| [denylist.yaml](denylist-yaml.md) | Block matching requests before checking grants. | `[]` removes all deny rules. |

An integration without an allowlist entry has no allowlist restrictions. **To block everyone on a route**, keep its entry and set `callers: []`. A missing default policy file is optional until first loaded. Explicit paths must exist.

## Integration fields

Each item under `integrations` defines one route. Names ignore case. Caller IDs are case-sensitive.

| Field | Default | Meaning |
| --- | --- | --- |
| `name` | Required | Unique route name using ASCII letters, digits, `-`, `_` and `.` |
| `destination` | Required | HTTP, HTTPS, WS or WSS URL with optional [base path, fixed query or host wildcard](config-yaml.md#destinations) |
| `incoming_auth` | `[]` | All configured checks must pass. An empty list accepts requests without authentication. |
| `outgoing_auth` | `[]` | Ordered credential, signing and request transformations |
| `credential_selection` | `random` | [Choose an upstream credential](config-yaml.md#multiple-secrets) per request, caller or session |
| `in_rate_limit` | `0` | Requests per caller or direct peer IP |
| `out_rate_limit` | `0` | Requests shared across the integration |
| `rate_limit_window` | `1m` | Positive window or full bucket refill time |
| `rate_limit_strategy` | `fixed_window` | Also supports [`token_bucket` and `leaky_bucket`](rate-limiting.md#strategies) |

Each authentication step names a `type`. Supply `params` when the plugin needs settings. Store [secret references](secret-backends.md) in credential fields. See the [plugin guide](auth-plugins.md) for defaults and required options.

## Upstream transport

These settings apply per integration. Use durations such as `500ms` or `30s`. Set a timeout to `0s` to disable it. Omit a pool size or use zero to keep its default.

| Field | Default | Meaning |
| --- | --- | --- |
| `tls_ca` | System roots | [PEM trust bundle](config-yaml.md#upstream-tls) for HTTPS or WSS |
| `tls_handshake_timeout` | `10s` | Time to complete TLS negotiation |
| `response_header_timeout` | `0s` | Time to receive response headers after sending the request |
| `idle_conn_timeout` | `90s` | How long to retain an idle connection |
| `max_idle_conns` | `100` | Total idle connections per transport |
| `max_idle_conns_per_host` | `2` | Idle connections to one host |
| `disable_keep_alives` | `false` | Disable connection reuse |

## Validation and reloads

Use one YAML or JSON document per file, up to 16 MiB. [JSON schemas](../schemas/) help editors check structure. [`-check`](runtime.md#check-configuration-before-starting) also validates plugins and resolves policy references. It leaves request-time secrets and upstream connections for the first request.

Use [`-watch` or SIGHUP](runtime.md#hot-reload) to reload. If any file fails validation, the active routes and policies stay in place.
