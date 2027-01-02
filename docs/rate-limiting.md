# Rate limits

Set two budgets per integration. For example, allow up to 100 requests per caller and 800 across the service each minute.

```yaml
integrations:
  - name: reports
    destination: https://reports.example.org
    incoming_auth:
      - type: jwt
        params: {algorithm: RS256, secrets: [file:/run/secrets/issuer.pem], audience: reports}
    in_rate_limit: 100
    out_rate_limit: 800
    rate_limit_window: 1m
```

1. After incoming authentication, `in_rate_limit` applies to the caller ID. Without an ID, the proxy uses the direct peer IP. Callers behind one gateway can share that address.
2. Each accepted request counts against `out_rate_limit` before policy checks and outgoing authentication. WebSockets count once at the opening handshake.
3. An exhausted budget returns 429. Check `X-AT-Error-Reason` for `caller rate limited` or `integration rate limited`. `Retry-After` gives the delay in whole seconds when available.

Both limits default to zero. A nonpositive value disables that check. The window defaults to `1m`. Reloads preserve unchanged budgets. Changing only the inbound limit keeps the outbound budget.

## Strategies

Choose `rate_limit_strategy` for both budgets. To sustain 12 requests per second over a 60-second window, start with 720 and adjust for bursts.

| Strategy | Behavior |
| --- | --- |
| `fixed_window` (default) | In memory, keys reset on a common boundary per limiter. Redis starts a window on each key’s first request. |
| `token_bucket` | Start full, consume one token per request and refill evenly over a window. |
| `leaky_bucket` | Add one unit per request and drain evenly. Reject excess requests immediately. |

Memory limits are local to a process and reset on restart. Idle buckets are cleaned up after a full window of inactivity. Decisions use elapsed time between cleanup ticks.

## Connecting to Redis

Use Redis to share limits across replicas. Choose one address source.

- Set `-redis-addr cache:6379` for an unauthenticated server on a trusted network.
- For credentials, use `-redis-addr-ref env:REDIS_URL` or `-redis-addr-ref file:/run/secrets/redis-url`. Keep the actual URL out of command arguments.

A TLS URL looks like `rediss://proxy:password@cache.example.org:6379/3`. Supply a numeric port. Percent-encode reserved characters. Omit the username for password-only authentication. Use `-redis-ca` for a private CA.

[Redis credentials](https://redis.io/docs/latest/operate/oss_and_stack/management/security/) require TLS except on `localhost` or a loopback IP. The proxy checks each resolved address before connecting without TLS.

The proxy checks settings at startup and opens connections on demand. Restart to change the address, credentials or CA. Each operation has one deadline (`-redis-timeout`, default `5s`) covering setup and the command. **A runtime failure falls back to local limits** and logs `redis limiter failed, falling back to memory`. Check for this message on every replica.

The same Redis server also [caches OAuth service tokens](oauth2.md#access-token-caching) and [stores refresh grants](oauth2.md#refresh-token-storage) by default. Refresh grants require persistent storage. To keep Redis for counters alone, set `-oauth-access-cache memory -oauth-refresh-store memory`.

### Permissions and keys

Grant access to `authtranslator:v1:*` and `EVAL`. Allow `EVALSHA` to reduce traffic. AuthTranslator handles cache misses and works with `EVAL` alone.

Fixed windows need `INCR`, `PTTL` and `PEXPIRE`. A separate `RetryAfter` lookup also needs `GET`. Buckets need `GET`, `SET` with `PX` and [`TIME`](https://redis.io/docs/latest/commands/time/) on a server with [script effects replication](https://redis.io/docs/latest/develop/programmability/eval-intro/). A nonzero database requires `SELECT`.

Keys include strategy, capacity, window and a digest of the integration or integration/caller pair. Use separate databases for independent installations. Different settings or older unprefixed keys create separate budgets. Restoring settings can resume an unexpired window.

Track `authtranslator_rate_limit_events_total` by integration. See [Prometheus queries](observability.md) and the [Grafana dashboard](ops/grafana-rate-limits.json).
