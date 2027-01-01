# Metrics plugins

A plugin runs inside the proxy and can see credentials. Treat requests and responses as read-only. Avoid sensitive labels and bound the number of distinct label values.

## Add a plugin

1. Implement [`metrics.Plugin`](../app/metrics/registry.go) in `app/metrics/plugins/<name>`. Provide `WriteProm` and only the event hooks you use.
2. Register it in `init` with `metrics.Register(&MyPlugin{})` and add a blank import to [plugins.go](../app/metrics/plugins/plugins.go).
3. For tests or temporary registrations, keep the returned unregister function. In a test use `t.Cleanup(metrics.Register(plugin))`. Already running callbacks keep their original plugin list.

| Hook | When it runs |
| --- | --- |
| `OnRequest` (optional) | After credentials are added, before forwarding. The URL shows the proxy-facing route. |
| `OnResponse` (optional) | When the upstream responds, before streaming. Receives the verified caller and outbound request. |
| `WriteProm` | On a [metrics scrape](observability.md#scrape-with-prometheus). Emit `# HELP` and `# TYPE` for each family. Release locks before writing to a client. |

## Inspect a body

`authplugins.GetBody(r)` buffers the request and restores it for forwarding. Use it only when buffering fits the integration. `metrics.GetResponseBody(resp)` shares a read-only snapshot across hooks.

- Missing bodies, upgrades, unknown lengths, event streams and gRPC streams return `nil, nil` without reading.
- Skip `metrics.ErrResponseTooLarge`. The 1 MiB observation limit leaves the full response available for streaming.
- After a read failure, the downstream reader receives the consumed prefix and the error.

The [example](../app/metrics/plugins/example/plugin.go) counts `usage.total_tokens` on complete JSON replies for the `openai` integration. It keeps up to 256 caller labels and combines additional or long IDs. Test it with `go test -tags example ./app/metrics/plugins/example`. To include it, guard the import with the same build tag and build with `-tags example`.
