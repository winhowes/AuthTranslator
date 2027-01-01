# Rate‑Limiting

AuthTranslator defaults to a fixed window. Each integration has an inbound limit per caller and an outbound limit shared across all callers. Both limits apply to WebSocket handshakes. They do not count individual frames.

## How it works

1. After authentication, the proxy uses the caller ID or falls back to the client IP. The inbound key is `<integration>:<callerID>`.
2. A request that passes the inbound limit counts against the integration's outbound limit. The proxy checks both limits before evaluating policy or obtaining upstream credentials.
3. If either limit is exhausted, the proxy returns 429. A zero or negative limit disables that check.

In-memory limits advance on each request. One cleanup timer runs while a limiter holds local counters. Idle integrations and healthy Redis-backed limits have no background cleanup work. Redis fallback starts local cleanup only when needed. Reloading an unchanged limit keeps its window and counters.

## Config fields

```yaml
integrations:
  - name: slack
    in_rate_limit:  100
    out_rate_limit: 800
    rate_limit_window: 1m
```

| Field               | Type     | Default | Notes |
| ------------------- | -------- | ------- | ------------------------------------------- |
| `in_rate_limit`     | int      | `0`     | Max inbound requests per caller within the window. |
| `out_rate_limit`    | int      | `0`     | Max requests across the integration within the window. |
| `rate_limit_window` | duration | `1m`    | Window length or time to refill or drain a full bucket. |
| `rate_limit_strategy` | string | `fixed_window` | Algorithm to apply (`fixed_window`, `token_bucket`, or `leaky_bucket`). |

### Strategies

- `fixed_window` resets local counters on a common boundary for each limiter. Redis starts each key's window on its first request. The increment and expiry are applied in one [Redis script](https://redis.io/docs/latest/commands/incr/#pattern-rate-limiter-2). Later increments preserve the original deadline. A counter left without a deadline gets an expiry on its next use.
- `token_bucket` allows a burst up to the limit and refills at a constant rate.
- `leaky_bucket` adds one unit per accepted request and drains at a constant rate. Requests that would exceed capacity are rejected immediately.

A successful reload preserves each active budget when the integration name, strategy, limit and window are unchanged. An inbound limit change leaves the outbound budget intact, and vice versa. In-flight requests share these counters with the new configuration. A changed strategy or window uses separate counters.

Idle buckets are removed after a full window of inactivity during periodic cleanup. Short windows use elapsed time for decisions even between cleanup ticks. For either bucket strategy, `Retry-After` reflects the next available request.

## Choosing a backend

| Backend  | Pros                            | Cons                                      | When to pick it                 |
| -------- | ------------------------------- | ----------------------------------------- | ------------------------------- |
| `memory` | No network I/O   | Not shared across pods, resets on restart | Local dev, single‑pod demo.     |
| `redis`  | Shared across replicas | Requires a Redis connection      | Production / multiple replicas. |

### Connecting to Redis

Choose one address source. Use `-redis-addr cache:6379` for a host and port, or `-redis-addr-ref env:REDIS_URL` to read the full URL from a [secret reference](secret-backends.md). A mounted file works too, for example `-redis-addr-ref file:/run/secrets/redis-url`. Avoid putting credentials directly in command arguments.

Set the URL to a value such as `rediss://proxy:password@cache.example.org:6379/3`. Percent-encode reserved characters in the username or password. Supply a numeric port. Omit the username for password-only authentication. [Redis authentication](https://redis.io/docs/latest/operate/oss_and_stack/management/security/) sends credentials in cleartext without TLS, so credentials require `rediss://` except on literal loopback addresses such as `127.0.0.1` and `[::1]`. Plain `redis://` without credentials is intended for trusted networks. Use `-redis-ca` with `rediss://` to supply a custom CA bundle.

The server resolves the reference and checks the address, timeout and CA bundle at startup. Restart to change them. The default database is 0. Nonzero databases require `SELECT` and a server that supports logical databases. The proxy selects the database once per connection after authentication.

Set `-redis-timeout` to a positive duration, default five seconds. One deadline bounds dialing, TLS, authentication, database selection and the command. A pooled connection gets a new deadline for each operation. Connections open on demand. A runtime Redis failure falls back to in-memory limits per instance and logs a generic error.

**Redis keys and upgrades.** Use the key pattern `authtranslator:v1:*` for access control. Each key includes the strategy, capacity, window in nanoseconds and the SHA-256 digest of the logical key. Inbound limits use `<integration>:<callerID>` or the peer IP in place of the caller ID. Outbound limits use the integration name alone. Digests keep raw identifiers out of keys. Treat them as stable, potentially identifiable data. Use separate databases for independent installations.

Earlier versions use unprefixed keys. This upgrade begins a fresh window and leaves old keys to expire. Coordinate the rollout when strict shared limits matter. Replicas running different key formats or rate settings use independent budgets. Restoring an earlier configuration can resume an unexpired Redis window for those settings.

**Redis permissions.** All strategies use `EVAL`. Fixed window decisions require `INCR`, `PTTL` and `PEXPIRE`. A separate read-only `RetryAfter` query also needs `GET`. The HTTP proxy gets the delay directly from the decision. Bucket strategies require `GET`, `SET` with `PX` and [`TIME`](https://redis.io/docs/latest/commands/time/). Grant `TIME` before upgrading bucket users. A denied Redis command causes the same per-instance fallback as a connection failure. Test the Redis account in staging and check logs for fallback messages.

Replicas calculate refill and drain times from the Redis server clock. Use [script effects replication](https://redis.io/docs/latest/develop/programmability/eval-intro/), the default since Redis 5 and the only mode since Redis 7. A request consumes one script call per active limiter. The script returns the wait along with a rejection, so `Retry-After` uses the same decision. A rejected bucket request leaves its balance and expiry untouched.

---

## Sizing formula

```
requests = ceiling( peak_rps × window_seconds )
```

Example: If a caller peaks at 12 RPS and you choose a 60 s window → `12 × 60 = 720` → round up to 800.

For bursty traffic, choose a bucket capacity that accommodates the expected burst.

---

## Back‑pressure headers

When a request is throttled the proxy sets a `Retry‑After` header with the number of seconds until the caller may try again.

---

## Logs & metrics

* **Structured log** when a request is throttled:

  ```json
  {"level":"WARN","msg":"integration exceeded rate limit","integration":"slack"}
  ```
* Prometheus: `authtranslator_rate_limit_events_total{integration="slack"}`

Grafana sample dashboard lives in [`docs/ops/grafana-rate-limits.json`](ops/grafana-rate-limits.json).
