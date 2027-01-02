# Run locally with Docker Compose

The [example Compose file](../examples/docker-compose.yml) runs AuthTranslator with Redis. It publishes the proxy on `127.0.0.1:8080` and keeps the Redis port internal. The proxy watches the example directory mounted read-only at `/conf`.

## Start and verify

Run from the repository root with Go, Make, Docker and Compose v2 or later. Use a local `dev` tag because [Compose pulls `latest`](https://docs.docker.com/reference/compose-file/container-spec/#pull_policy) even when a local image exists.

```bash
(
  export CALLER_TOKEN=local-caller SLACK_TOKEN=unused-upstream
  export AUTHTRANSLATOR_IMAGE=localhost/authtranslator:dev
  make docker IMAGE="$AUTHTRANSLATOR_IMAGE" &&
  docker compose -f examples/docker-compose.yml config --quiet &&
  docker compose -f examples/docker-compose.yml up -d &&
  docker compose -f examples/docker-compose.yml ps
)
```

For the published image, omit the image export and build step. Check that your [release](https://github.com/winhowes/AuthTranslator/tags) supports the options you need.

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

## Redis version and startup

The example pins [Redis 8.12.2](https://github.com/redis/redis/releases/tag/8.12.2) by multi-platform Alpine image digest. Compose waits for a successful local `PING` before starting the proxy, so the first requests can use shared counters. Redis stays on the Compose network. If it goes down later, [rate limits](rate-limiting.md#connecting-to-redis) fall back to memory per proxy.

If you add [OAuth refresh grants](oauth2.md#refresh-token-storage), configure Redis persistence for the `redis-data` volume. Keep that volume across restarts. A new volume has no record of spent grants.

For an existing Redis 7 volume, take a backup before upgrading. Set `REDIS_IMAGE` to your previous image to stay on that version, or use `docker compose -p authtranslator8` for a separate project and fresh volume. Keep using the same project name when stopping the stack. An override must provide `redis-cli` and `grep` for the health check.

## Configuration

- Compose [requires both variables](https://docs.docker.com/reference/compose-file/interpolation/). Only the proxy needs the upstream credential. Use two different private values before connecting a real integration and keep secrets outside the mounted directory. Use [`config --quiet`](https://docs.docker.com/reference/cli/docker/compose/config/) to validate without printing resolved credentials.
- Edit `examples/config.yaml`, `examples/allowlist.yaml` and `examples/denylist.yaml` to change local policy. The [directory mount](https://docs.docker.com/reference/compose-file/container-spec/#volumes) lets `-watch` detect file replacements. Recreate the container to pick up environment changes.
- To use in-memory limits, remove the `redis` service, its volume, the `depends_on` entry and the `-redis-addr` argument. See [rate limiting](rate-limiting.md) for shared counters.
- For production setup, see the [credential and policy checklist](getting-started.md#connect-a-real-integration).
