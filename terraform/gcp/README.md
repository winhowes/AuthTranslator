# Google Cloud Run Deployment

Terraform in this folder deploys AuthTranslator to Cloud Run.

Read the [container prerequisites and test instructions](../README.md) before applying this example.

## Variables

Required:

- `gcp_project`
- `gcp_region`
- `container_image`

Optional:

- `redis_address` – address without credentials for shared rate limits, [OAuth access tokens](../../docs/oauth2.md#access-token-caching) and [refresh rotation](../../docs/oauth2.md#refresh-token-storage)
- `redis_address_ref` – [secret reference](../../docs/secret-backends.md) for a Redis URL, such as `env:REDIS_URL`. Takes precedence over `redis_address`.
- `redis_ca` – CA file for verifying Redis TLS
- `config_path` – path to the configuration file inside the container
- `allowlist_path` – path to the allowlist file inside the container
- `denylist_path` – path to the denylist file inside the container

## Example

Run from this folder:

```bash
terraform init
terraform apply \
  -var gcp_project=my-project \
  -var gcp_region=us-central1 \
  -var container_image=gcr.io/my-project/authtranslator:latest
```
