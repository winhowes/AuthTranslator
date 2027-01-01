# AuthTranslator for Linux

Extract the archive into an empty directory. Run these commands there. You can check routes offline without Go or credentials.

## Check the sample

```sh
./authtranslator -check -config conf/config.yaml \
  -allowlist conf/allowlist.yaml -denylist conf/denylist.yaml
```

The sample allows `GET /search?q=example` for `sample`. To run it, replace the placeholder destination, set `IN_CREDENTIALS` to `sample:<password>` and set `OUT_TOKEN` to the upstream token. Replace `-check` with `-addr 127.0.0.1:8080`.

## Create a Slack route

```sh
./integrations slack -caller-token env:CALLER_TOKEN -caller-id bot -token env:SLACK_TOKEN
./allowlist add -integration slack -caller bot \
  -capability post_channels -params 'channels=["C123"]'
./authtranslator -check
```

This writes `config.yaml` and `allowlist.yaml` beside the binaries. Replace `C123` with a real channel ID and set separate `CALLER_TOKEN` and `SLACK_TOKEN` values. Start with `./authtranslator -addr 127.0.0.1:8080`. The bot sends `X-AT-Int: slack` and `Authorization: Bearer <CALLER_TOKEN>`.

Run `./integrations -help` for presets or `./integrations oauth2 -help` for a custom API. See the [CLI guide](https://github.com/winhowes/AuthTranslator/blob/main/docs/cli.md) and [TLS settings](https://github.com/winhowes/AuthTranslator/blob/main/docs/runtime.md#tls-listeners) before exposing the proxy.
