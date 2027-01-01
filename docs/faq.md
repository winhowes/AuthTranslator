# Frequently Asked Questions

A collection of questions that pop up in issues, Slack, and code‑reviews. If yours isn’t answered here, open an issue or discussion!

---

### 1 What *is* AuthTranslator in one sentence?

A lightweight reverse‑proxy that swaps the caller’s short‑lived credential for the long‑lived credential required by an upstream API—so application code never needs to store 3rd‑party secrets.

---

### 2 Does AuthTranslator ever store the caller’s credential?

No. Incoming plugins validate or inspect the token, derive a **caller ID**, then discard the credential before the request leaves the proxy.

---

### 3 What’s the difference between `config.yaml`, `allowlist.yaml`, and `denylist.yaml`?

`config.yaml` defines **integrations** (destination URL, outgoing auth plug‑in, rate‑limit window). `allowlist.yaml` maps **caller IDs** to the specific paths/methods—or higher‑level *capabilities*—they may access. `denylist.yaml` specifies request patterns that should always be rejected (even if the allowlist would otherwise permit them).

---

### 4 How do I hot‑reload config changes?

Either:

```bash
kill -s SIGHUP <pid>
```

—or—start the proxy with `-watch` so it automatically reloads when the config, allowlist, or denylist files change.

---

### 5 Can I run more than one replica behind a load balancer?

Yes. Point the replicas at the same [Redis database](rate-limiting.md) using `-redis-addr` or `-redis-addr-ref` to share rate limits. Credential caches are local to each process. For [rotating OAuth refresh tokens](oauth2.md#caching-rotation-and-failures), use a separate grant per replica or a shared token service and plan for restarts.

---

### 6 How do I disable rate‑limiting entirely?

Set `in_rate_limit: 0` and `out_rate_limit: 0` (or omit the fields entirely). Rate limits are disabled by default.

---

### 7 Which secret back‑ends are built‑in?

* `env:` (environment variable)
* `file:` (volume‑mounted file)
* `gcp:` (Cloud KMS)
* `aws:` (legacy local encrypted values using `AWS_KMS_KEY`)
* `azure:` (Azure Key Vault)
* `vault:` (HashiCorp Vault)

You can add more with \~50 LoC—see [Secret Back‑Ends](secret-backends.md).

---

### 8 What happens if a secret fetch fails on startup?

The proxy logs the error and exits with a non‑zero status so orchestration (systemd, Kubernetes) can restart or alert.

---

### 9 How do I rotate a secret?

Update the value in your vault/provider **and** trigger a hot reload (SIGHUP or `-watch`). The proxy re‑resolves all secret URIs on reload.

---

### 10 Does AuthTranslator support gRPC or WebSockets?

Yes. Use HTTP/2 for gRPC. For WebSockets, use an HTTP/1.1 upgrade on an HTTP(S) integration or configure a dedicated [WebSocket destination](config-yaml.md#websockets). HTTP/2 and HTTP/3 extended CONNECT are unsupported.

---

### 11 Why am I seeing 429s even though I set `requests` high?

Remember limits are **per caller ID** *and* **per integration**. If your load‑test tool randomises caller IDs, each ID uses the limit configured in `config.yaml`. Consolidate IDs or raise the limit as needed.

---

### 12 Where are the health and metrics endpoints?

* Liveness: `/_at_internal/healthz`
* Prometheus metrics: `/_at_internal/metrics`

The health endpoint is always enabled. Metrics are exposed by default but you can
disable them with `-enable-metrics=false`. For HTTP Basic authentication, use
`-metrics-user` with one of `-metrics-pass-ref` or `-metrics-pass`.
The proxy refuses to start with incomplete credentials. For a deeper dive into the available
metrics and log format see [Observability](observability.md).

---

### 13 Is there a UI or dashboard?

Not built‑in. Most users expose Prometheus metrics to Grafana.

---

### 14 How do I log request/response headers for debugging?

The [built-in logs](observability.md) omit request and response header values at every log level. To check credential translation, use a local test upstream with synthetic credentials.
