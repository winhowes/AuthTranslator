# Metrics Plugins

Use metrics plugins to observe proxied requests and responses. Treat both as read-only. A plugin runs in the proxy process and may see credentials. Avoid logging request or response contents, private labels or tokens.

Use `authplugins.GetBody(r)` to inspect a request and `metrics.GetResponseBody(resp)` for an upstream response. The response helper shares one read-only snapshot across hooks and leaves the downstream body available to the client.

* A missing body, a WebSocket upgrade, an unknown length, an event stream or a gRPC stream returns `nil, nil` without reading any bytes.
* The response inspection limit is 1 MiB. Treat `metrics.ErrResponseTooLarge` as a skipped observation. The proxy can still stream the entire response.
* A read failure returns an error to the hook. The downstream reader receives the consumed prefix and the read error.
* Keep the scrape path independent of the request path. Take a snapshot under the lock and release it before writing to a client.

---

## Interface

```go
// app/metrics/registry.go
type Plugin interface {
    OnRequest(integration string, r *http.Request)
    OnResponse(integration, caller string, r *http.Request, resp *http.Response)
    WriteProm(w http.ResponseWriter)
}
```

`OnRequest` fires just before the proxy forwards a request upstream and
`OnResponse` runs once the upstream reply is received. `WriteProm` lets a plugin
append custom Prometheus metrics. For custom families, emit the matching
Prometheus metadata lines such as `# TYPE ... counter` so functions like
`rate()` are recognized correctly. The integration name is passed so you can
apply per-service logic.

---

## Writing your own plugin

1. Create `app/metrics/plugins/<name>`.
2. Implement the interface above.
3. Register it in `init()` with `metrics.Register(&MyPlugin{})`. For a temporary hook, keep the function returned by `Register` and call it to remove that registration. In a test use `t.Cleanup(metrics.Register(plugin))`.
4. Add a blank import for your package in
   `app/metrics/plugins/plugins.go` (or any other file) so the `init()`
   function runs. Optional plugins can guard the import with a build tag
   to keep it out of normal builds.
5. Build or run the proxy – registered plugins load automatically.

A minimal reference implementation lives in
[`app/metrics/plugins/example`](../app/metrics/plugins/example).

---

## Example – counting OpenAI tokens

The [example plugin](../app/metrics/plugins/example/plugin.go) reads `usage.total_tokens` from complete JSON responses. It keeps up to 256 caller labels in memory, plus one aggregate for additional or unusually long identities. It skips malformed, negative and zero counts. It takes a snapshot before writing metrics.

The example is a separate package. Run `go test -tags example ./app/metrics/plugins/example` to exercise it. To include it in a custom build, import the package as described above and build with `-tags example`. Review caller label privacy before using it in a shared environment.

`metrics.WriteProm` includes the output of registered hooks in `/_at_internal/metrics`. Counters live in memory and reset on restart. Tests can call `metrics.Reset()` to unregister plugins and invoke their optional `ResetMetrics()` methods.
