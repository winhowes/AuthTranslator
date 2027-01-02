# Azure Container Instances Deployment

This Terraform configuration runs AuthTranslator on Azure Container Instances.

Read the [container prerequisites and test instructions](../README.md) before applying this example.

This example publishes HTTP port 8080 directly. For real credentials, move the container behind a TLS endpoint and restrict direct access, or configure TLS in AuthTranslator.

## Variables

Required:

- `subscription_id`
- `resource_group_name`
- `azure_region`
- `dns_name_label`
- `container_image`

Optional:

- `enable_metrics` – expose the metrics route. It defaults to `false` because the example has a public IP. Secure access before enabling it.
- `redis_address` – address without credentials for shared rate limits, [OAuth access tokens](../../docs/oauth2.md#access-token-caching) and [refresh rotation](../../docs/oauth2.md#refresh-token-storage)
- `redis_address_ref` – [secret reference](../../docs/secret-backends.md) for a Redis URL, such as `env:REDIS_URL`. Takes precedence over `redis_address`.
- `redis_ca` – CA file for verifying Redis TLS
- `config_path` – path to the configuration file inside the container
- `allowlist_path` – path to the allowlist file inside the container
- `denylist_path` – path to the denylist file inside the container

## Example

Run the following in this directory:

```bash
terraform init
terraform apply \
  -var subscription_id=00000000-0000-0000-0000-000000000000 \
  -var resource_group_name=my-rg \
  -var azure_region=eastus \
  -var dns_name_label=authtranslator \
  -var container_image=myregistry.azurecr.io/authtranslator:latest
```
