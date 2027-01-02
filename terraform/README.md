# Terraform examples

These are standalone root configurations. Each directory includes a provider lock file. Run `terraform init` in the example you choose. When upgrading an existing installation, review the provider migration guides and `terraform plan` before applying changes.

| Example | Provider | Container startup |
| --- | --- | --- |
| [Local Docker](quickstart/) | kreuzwerker/docker 4 | Mounts local configuration read-only and passes flags to the image entrypoint. |
| [Amazon ECS](aws/) | hashicorp/aws 6 | Passes flags to the image entrypoint. |
| [Azure Container Instances](azure/) | hashicorp/azurerm 5 | Overrides the entrypoint with `./authtranslator` and its flags. |
| [Cloud Run](gcp/) | hashicorp/google 8 | Passes flags to the image entrypoint. |

## Cloud container prerequisites

The release image starts `./authtranslator` in `/app` and contains no site policy or credentials. The cloud examples require an image or runtime mounts that supply the three YAML files. For a first health check, use the [empty configuration](quickstart/conf/) with the following Dockerfile from the repository root.

```dockerfile
FROM ghcr.io/winhowes/authtranslator:latest
COPY terraform/quickstart/conf/ /app/
```

Push your image to a registry the platform can read. For actual routes, use your own configuration with [secret references](../docs/secret-backends.md) and provide the referenced runtime environment, identities or mounts separately. Keep secret values out of images, Terraform state and command arguments. For example, configure the platform to inject `REDIS_URL` and set `redis_address_ref = "env:REDIS_URL"`. Use `rediss://` for remote credentials. Configured Redis also shares [service access tokens by grant and scope](../docs/oauth2.md#access-token-caching) and [refresh rotation](../docs/oauth2.md#refresh-token-storage) by default.

The proxy listens on HTTP port 8080 by default. Use private networking or TLS with appropriate access controls, including for [metrics](../docs/runtime.md). Health checks use `GET /_at_internal/healthz`.

## Validate locally

Use Terraform 1.7 or newer for the [mock provider tests](https://developer.hashicorp.com/terraform/language/tests/mocking). From the example directory, run the following commands. They download the locked provider and check plans without provisioning resources or requiring a cloud account.

```sh
terraform fmt -check -recursive
terraform init -backend=false -lockfile=readonly
terraform validate
terraform test
```
