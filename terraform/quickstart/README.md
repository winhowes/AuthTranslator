# Run locally with Docker

Install Docker and Terraform, then run these commands from this directory.

```sh
terraform init
terraform apply
curl -fsS http://127.0.0.1:8080/_at_internal/healthz
```

The included [configuration](conf/) starts the proxy with no routes or secrets. The container reads the directory at `/conf` and watches it for changes. Set `config_dir` to a directory on the Docker host with `config.yaml`, `allowlist.yaml` and `denylist.yaml`. The container user needs read access. See the [configuration guide](../../docs/runtime.md) for file formats and reload behavior.

Use `container_image` to choose a different image. Set `config_dir = ""` to keep a self-configured image’s own command and files. By default the host publishes port 8080 on loopback. Set `bind_ip` to another interface address for access from other machines.

See [local validation](../README.md#validate-locally) to test the plans without a Docker daemon.
