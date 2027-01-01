# Run locally with Docker Compose

The [example Compose file](../examples/docker-compose.yml) runs AuthTranslator with Redis. It publishes the proxy on `127.0.0.1:8080` and keeps the Redis port internal. The proxy watches the example directory mounted read-only at `/conf`.

## Start and verify

Use Docker with Compose v2 or later. From the repository root, run the following commands in one shell. These values are disposable. The blocked request stays local.

```bash
(
  export CALLER_TOKEN=local-caller SLACK_TOKEN=unused-upstream
  docker compose -f examples/docker-compose.yml config --quiet &&
  docker compose -f examples/docker-compose.yml up -d &&
  docker compose -f examples/docker-compose.yml ps
)
```

Once the proxy is ready, expect `200` for health and `403` for the denied channel.

```bash
curl -i http://127.0.0.1:8080/_at_internal/healthz
curl -i -H 'Host: slack' -H 'X-Auth: local-caller' \
  -H 'Content-Type: application/json' \
  --data '{"channel":"bad-channel","username":"AuthTranslator","text":"test"}' \
  http://127.0.0.1:8080/api/chat.postMessage
```

Use the same temporary environment to inspect startup and reload errors or stop the stack. Redis data stays in the named volume.

```bash
(
  export CALLER_TOKEN=local-caller SLACK_TOKEN=unused-upstream
  docker compose -f examples/docker-compose.yml logs authtranslator
  docker compose -f examples/docker-compose.yml down
)
```

## Configuration

- Compose [requires both variables](https://docs.docker.com/reference/compose-file/interpolation/). Only the proxy needs the upstream credential. Use two different private values before connecting a real integration and keep secrets outside the mounted directory. Use [`config --quiet`](https://docs.docker.com/reference/cli/docker/compose/config/) to validate without printing resolved credentials.
- Edit `examples/config.yaml`, `examples/allowlist.yaml` and `examples/denylist.yaml` to change local policy. The [directory mount](https://docs.docker.com/reference/compose-file/services/#volumes) lets `-watch` detect file replacements. Recreate the container to pick up environment changes.
- To use in-memory limits, remove the `redis` service, its volume, the `depends_on` entry and the `-redis-addr` argument. See [rate limiting](rate-limiting.md) for shared counters.
- For production setup, see the [credential and policy checklist](getting-started.md#connect-a-real-integration).
