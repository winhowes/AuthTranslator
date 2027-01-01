# Command‑Line Helpers

AuthTranslator ships with two small helper binaries under **`cmd/`**:

| Binary         | Purpose                                       | Typical usage                                     |
| -------------- | --------------------------------------------- | ------------------------------------------------- |
| `integrations` | Modify or inspect *config.yaml*. | `go run ./cmd/integrations -file config.yaml slack -token env:SLACK_TOKEN -signing-secret env:SLACK_SIGNING` |
| `allowlist`    | Modify or inspect *allowlist.yaml*.           | `go run ./cmd/allowlist add -integration slack -caller bot -capability post_as -params username=AuthTranslator` |
These helpers complement the [Configuration Reference](configuration-overview.md) and [Allowlist Configuration](allowlist-yaml.md) docs.

Put `-file` **before** the command. Both helpers reject unexpected positional arguments. Use a regular file in a trusted directory. A missing file can be created by an add or update. To start with an empty document, use `integrations: []` for integrations or `[]` for the allowlist.

The helpers accept one YAML document up to 16 MiB. They reject malformed or empty files, unknown fields, symlinks and read-only targets. On Unix, each edit replaces the file in one rename after writing and closing a private temporary file in the same directory. A failed write leaves the previous file intact. The replacement belongs to the editing user with mode `0600`. Run the helper as the account that reads the file, including when using `-watch`. Serialize edits to avoid overwriting another writer's changes. YAML comments and formatting may change.

---

After editing files, [validate the result](runtime.md#check-configuration-before-starting) with the proxy itself. This also checks generated capabilities against the configured integration names.

```bash
go run ./app -check -config config.yaml -allowlist allowlist.yaml
```

## 1  Installing (optional)

You can run directly with `go run`, but for faster iteration:

```bash
go install ./cmd/integrations ./cmd/allowlist
```

Make sure `$GOBIN` is on your `PATH`.

---

## 2  `integrations` helper

```text
integrations [-file config.yaml] <command> [flags]
```

### Common commands

| Command    | Purpose                                                             |
| ---------- | ------------------------------------------------------------------- |
| `list`     | Print the names of integrations defined in `config.yaml`.     |
| `update`   | Create an integration or refresh its destination and authentication with a plugin builder.   |
| `delete`   | Remove an integration by name.   |
| `<plugin>` | Generate a new integration using that plugin's flags and append it to the file.   |

```bash
# Add a Slack integration from env vars
go run ./cmd/integrations -file config.yaml slack \
  -token env:SLACK_TOKEN -signing-secret env:SLACK_SIGNING

# Refresh the Slack credentials
go run ./cmd/integrations -file config.yaml update slack \
  -token env:SLACK_TOKEN_V2 -signing-secret env:SLACK_SIGNING_V2

# Delete an integration
go run ./cmd/integrations -file config.yaml delete slack
```

#### Flags

| Flag       | Default                              | Meaning                    |
| ---------- | ------------------------------------ | -------------------------- |
| `-file`   | `config.yaml` | Path to the configuration file. |

`update` preserves rate limits, timeouts and connection pool settings. The CLI preserves the `tls_ca` trust bundle for the same destination and clears it when switching destinations. Each authentication chain supplied by the builder gets new parameters. A builder with only outbound credentials keeps the existing inbound checks. The command refuses to replace a different chain of plugin types. Edit custom chains directly.

## 3  `allowlist` helper

```text
allowlist [-file allowlist.yaml] <command> [flags]
```

The allowlist CLI rejects unreadable or malformed inputs and exits with a nonzero status without rewriting the file. Use `[]` for an intentionally empty policy.

Removing a capability preserves direct rules and unrelated callers. When the last caller is removed the CLI writes `callers: []`, which denies everyone for that integration. When a named caller would inherit wildcard permissions, the CLI writes `rules: []` for that caller to keep access revoked.

### Common commands

| Command  | Purpose                                              |
| -------- | ---------------------------------------------------- |
| `list`   | Show capabilities provided by integration plugins.   |
| `add`    | Append a capability entry to `allowlist.yaml`.       |
| `remove` | Delete an entry from `allowlist.yaml`.               |

```bash
# Show available capabilities
go run ./cmd/allowlist list

# Grant a caller permission
go run ./cmd/allowlist add -integration slack \
  -caller bot-123 -capability post_as -params username=AuthTranslator

# Revoke that permission
go run ./cmd/allowlist remove -integration slack \
  -caller bot-123 -capability post_as
```

#### Flags

| Flag            | Default          | Meaning                             |
| --------------- | ---------------- | ----------------------------------- |
| `-file`        | `allowlist.yaml` | Path to YAML file for `add`/`remove`. |
| `-caller`      | –                | Caller ID for `add`/`remove`.       |
| `-integration` | –                | Integration name for `add`/`remove`. |
| `-capability`  | –                | Capability name for `add`/`remove`. |
| `-params`      | ""               | Extra `key=value` pairs for `add` (optional). |

`allowlist list` prints the capability names registered by each integration plug-in
and the parameter keys they expect. It does **not** read `allowlist.yaml`; the
command is purely a discovery tool to help you decide which capability name and
parameter keys to pass to `add`.

Pass each key once in `-params`, using commas between pairs. For example, `post_channels_as` accepts `username=bot,channels=["C123","C456"]`. Duplicate keys are rejected. Values starting with `[`, `{` or `"` are parsed as JSON. The literals `true`, `false` and `null` have their JSON meanings. Other values are strings.

Use [literal resource identifiers](capabilities.md#restricting-a-grant-to-named-resources) for repository, project and channel grants.

```bash
go run ./cmd/allowlist add -integration slack -caller bot \
  -capability post_channels -params 'channels=["C123","C456"]'
```

---

## 4  Using helpers in CI

To check that a rendered integration file exists and parses before running the proxy, use the following step.

```yaml
- name: Check integration configuration
  run: |
    test -s config.yaml
    go run ./cmd/integrations -file config.yaml list
```

The command checks the document structure and integration names. Start the proxy in a test environment to validate plugin settings, load policy files and confirm that required secrets are available. `allowlist list` prints installed capabilities without loading a policy file.
