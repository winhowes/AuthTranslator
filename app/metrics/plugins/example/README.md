# Example Metrics Plugin

This directory contains a minimal metrics plugin showing how to track token
usage from the OpenAI API. It is excluded from normal builds with a
`//go:build example` tag so it can serve purely as a reference.

Run `go test -tags example ./app/metrics/plugins/example` to test it in isolation. A custom binary must also import this package to register it. See [Metrics plugins](../../../../docs/metrics-plugins.md).

The `WriteProm` hook emits the per-caller `authtranslator_tokens_total` counter. The example limits label growth and aggregates additional identities. `metrics.GetResponseBody` skips streams and oversized replies, so the counter covers only inspectable responses.
