# Health, metrics and logs

Both endpoints accept `GET` and `HEAD` on the proxy listener. Unknown or disabled paths under `/_at_internal` return a local 404.

| Path | Purpose |
| --- | --- |
| `/_at_internal/healthz` | Returns 200 and `X-Last-Reload`. Checks the proxy process only. |
| `/_at_internal/metrics` | Prometheus text output, enabled by default. Disable with `-enable-metrics=false`. |

## Identify a failed request

Check `X-AT-Upstream-Error`. The proxy sets `true` for an upstream response outside 2xx, except a valid WebSocket upgrade. Local proxy errors use `false`, `Cache-Control: no-store` and a short `X-AT-Error-Reason`. Their bodies omit caller and route details. The proxy removes conflicting upstream values, including in early hints and trailers.

| Local status | First check |
| --- | --- |
| 400 | Route, wildcard origin, URL, upgrade headers or input to an outgoing plugin |
| 401 | Caller credential and introspection service |
| 403 | Deny and allow rules, or the caller identity needed for delegation |
| 404 | Integration name, or availability of an internal endpoint |
| 413 or 415 | Size or encoding of a body required by an outgoing plugin |
| 426 | WebSocket handshake and version |
| 429 | Caller and integration limits and `Retry-After` |
| 501 | Runtime cannot verify the [WebSocket challenge](config-yaml.md#websockets) |
| 502 | Upstream credential, connectivity or invalid upgrade response |

For a quick configuration check run [`-check`](runtime.md#check-configuration-before-starting). See [troubleshooting](faq.md) for specific error reasons.

## Scrape with Prometheus

For a local proxy on port 8080, add this job to [`prometheus.yml`](https://prometheus.io/docs/prometheus/latest/configuration/configuration/). Scrape each replica separately so counts and rates reflect every instance.

```yaml
scrape_configs:
  - job_name: authtranslator
    metrics_path: /_at_internal/metrics
    static_configs:
      - targets: ["127.0.0.1:8080"]
```

Restrict remote access. For HTTP Basic over TLS, start the proxy with the [TLS flags](runtime.md#tls-listeners) and `-metrics-user scraper -metrics-pass-ref file:/run/secrets/metrics`. Set `scheme: https` and `basic_auth.username` and `basic_auth.password_file` on the Prometheus job. Restart the proxy after rotation. A literal `-metrics-pass` is visible in process arguments.

## Built-in metrics

Every family has an `integration` label. Unmatched routes use `unknown`. Values reset on restart. Each histogram exports cumulative `_bucket` counts with an `le` upper bound, `_count` and `_sum` in seconds.

| Metric | Measures |
| --- | --- |
| `authtranslator_requests_total` | Requests including local rejections |
| `authtranslator_upstream_responses_total` | Upstream replies by `code` |
| `authtranslator_internal_responses_total` | Local errors by `code` and `reason` |
| `authtranslator_auth_failures_total` | Incoming and outgoing authentication failures |
| `authtranslator_rate_limit_events_total` | Local rate-limit rejections |
| `authtranslator_pre_proxy_duration_seconds` | Request handling before forwarding or replying locally |
| `authtranslator_upstream_roundtrip_duration_seconds` | Handoff to upstream response headers |
| `authtranslator_response_processing_duration_seconds` | Processing upstream headers and response hooks |
| `authtranslator_end_to_end_duration_seconds` | Until the handler returns, including body streaming or the lifetime of a WebSocket |

Use these PromQL queries in Prometheus or Grafana. The upstream error ratio excludes local rejections.

| Question | Query |
| --- | --- |
| Requests per second by route | `sum by (integration) (rate(authtranslator_requests_total{job="authtranslator"}[5m]))` |
| Fraction of upstream responses with 5xx | `sum(rate(authtranslator_upstream_responses_total{job="authtranslator",code=~"5.."}[5m])) / sum(rate(authtranslator_upstream_responses_total{job="authtranslator"}[5m]))` |
| Local failures by reason | `sum by (integration, reason) (rate(authtranslator_internal_responses_total{job="authtranslator"}[5m]))` |
| 95th percentile upstream latency | `histogram_quantile(0.95, sum by (le, integration) (rate(authtranslator_upstream_roundtrip_duration_seconds_bucket{job="authtranslator"}[5m])))` |
| Targets failing scrapes | `up{job="authtranslator"} == 0` |

## Logs

The default is structured text at `INFO`. Use `-log-format json` and filter on `integration`. Request logs include `method` and `caller_id`. Response logs include `status`.

Built-in access logs omit paths, queries and header values, including at `DEBUG`. Caller IDs and peer addresses can appear. Keep credentials out of IDs and review [custom metrics plugins](metrics-plugins.md), gateway and upstream logs separately.
