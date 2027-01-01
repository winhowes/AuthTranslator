# Built-in Capabilities

A capability expands into HTTP allow rules for a specific action. Run `go run ./cmd/allowlist list` to see all actions or `go run ./cmd/allowlist list github` for one preset.

## Named routes

Use `post_channels` on the default `slack` route. For a custom route such as `slack-prod`, qualify the action with the preset name in the CLI or [allowlist](allowlist-yaml.md).

```sh
go run ./cmd/allowlist add -integration slack-prod -caller bot \
  -capability slack.post_channels -params 'channels=["C123"]'
```

Only `slack-prod` receives the grant. Check that its upstream uses the API paths expected by the preset. AuthTranslator looks up exact names first and never guesses a preset from the route or destination. Global actions use their unqualified names.

## Reference

| Integration | Capability | Parameters |
|-------------|-----------|------------|
| * | dangerously_allow_full_access | – |
| asana | add_comment | – |
| asana | create_task | – |
| asana | update_status | – |
| confluence | add_comment | – |
| confluence | create_page | – |
| confluence | update_page | – |
| datadog | post_event | – |
| datadog | submit_metrics | – |
| ghe | comment | repo |
| ghe | create_issue | repo |
| ghe | update_issue | repo |
| github | comment | repo |
| github | create_issue | repo |
| github | update_issue | repo |
| gitlab | comment | project |
| gitlab | create_issue | project |
| gitlab | update_issue | project |
| jira | add_comment | – |
| jira | create_task | – |
| jira | update_status | – |
| linear | add_comment | query, operationName |
| linear | create_task | query, operationName |
| linear | update_status | query, operationName |
| monday | add_comment | query, operationName |
| monday | create_item | query, operationName |
| monday | update_status | query, operationName |
| okta | create_user | – |
| okta | deactivate_user | – |
| okta | update_user | – |
| openai | chat_completion | model (optional) |
| openai | create_embedding | model (optional) |
| openai | create_response | model (optional) |
| openai | list_models | – |
| openai | responses_websocket | – |
| pagerduty | trigger_incident | – |
| pagerduty | resolve_incident | – |
| sendgrid | manage_contacts | – |
| sendgrid | send_email | from, replyTo |
| sendgrid | update_template | – |
| servicenow | open_ticket | – |
| servicenow | query_status | – |
| servicenow | update_ticket | – |
| slack | post_channels_as | username, channels |
| slack | post_channels | channels |
| slack | post_as | username |
| stripe | create_charge | – |
| stripe | create_customer | – |
| stripe | refund_charge | – |
| trufflehog | get_results | – |
| trufflehog | list_scans | – |
| trufflehog | start_scan | – |
| twilio | make_call | – |
| twilio | query_message | – |
| twilio | send_sms | – |
| zendesk | open_ticket | – |
| zendesk | query_status | – |
| zendesk | update_ticket | – |

For SendGrid `send_email`, `from` maps to `from.email` and `replyTo`, when provided, maps to `reply_to.email`. Omit `replyTo` or pass `null` to leave `reply_to` unconstrained.
Capabilities not listed above may be added by custom plugins. Use the CLI to discover them in your build.

## Restricting a grant to named resources

To allow issue creation in two repositories, pass both in one [edit](cli.md#caller-permissions). Rerun with just one `-params` to keep only that repository.

```sh
go run ./cmd/allowlist add -integration github -caller bot \
  -capability create_issue -params repo=team/api -params repo=team/web
```

| Capability group | Accepted scope | Example for `-params` |
| --- | --- | --- |
| [GitHub](https://docs.github.com/en/rest/issues/issues) and GitHub Enterprise issues | One literal owner and repository. Each part accepts ASCII letters, digits, `_`, `-` and `.`. Empty parts, `.`, `..` and wildcards are invalid. | `repo=team/service` |
| [GitLab issues](https://docs.gitlab.com/api/issues/) | A positive numeric project ID in decimal without leading zeros. Use the ID in requests too, so the project is one segment before and after decoding. | `project=42` |
| [Slack](https://docs.slack.dev/reference/methods/chat.postMessage/) channel grants | A nonempty list of distinct channel IDs or names. Each entry must be a string without whitespace, control characters or wildcards. | `channels=["C123","C456"]` |

Use a [granular rule](allowlist-yaml.md) to grant access to a reviewed path pattern. Explicit rules and capabilities are independent ways to grant access.

## OpenAI

Grant [Responses over HTTP](https://developers.openai.com/api/reference/resources/responses/methods/create) with `create_response`. For Responses, Chat Completions and embeddings, `model` requires an exact body match against one ID or a list. Replace the sample IDs below. Omit `model` for unrestricted models and unbuffered input.

```sh
go run ./cmd/integrations openai -caller-token env:CALLER_TOKEN \
  -caller-id worker -token env:OPENAI_API_KEY
go run ./cmd/allowlist add -integration openai -caller worker \
  -capability create_response -params 'model=["model-a","model-b"]'
```

For [WebSocket mode](https://developers.openai.com/api/reference/resources/responses/methods/connect), grant `responses_websocket` separately. It authorizes the opening GET only. The proxy cannot restrict models or actions inside frames.

Point the Python SDK at the proxy’s `/v1` base URL and use the caller token as `api_key`. For header routing, pass `default_headers={"X-AT-Int": "openai"}` for HTTP and `extra_headers={"X-AT-Int": "openai"}` to `client.responses.connect()`.

## Atlassian capabilities

Jira rules match one version component, for example `/rest/api/3/issue`. The `update_status` capability now permits [transition requests](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/#api-rest-api-3-issue-issueidorkey-transitions-post) at `POST /rest/api/3/issue/{key}/transitions`. Use a separate rule for general issue edits. Confluence `add_comment` now uses [footer comments](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-comment/#api-footer-comments-post) at `POST /wiki/api/v2/footer-comments`.

These grants allow the whole operation. Jira can accept additional fields in a transition and Confluence determines the comment target from the body. For narrower access, replace the capability with an explicit [allowlist rule](allowlist-yaml.md) and restrict the upstream account's permissions. Follow the [tenant selection guide](integration-plugins.md#selecting-an-organization) when configuring the destination.

## GraphQL capabilities

[Monday](https://developer.monday.com/api-reference/docs/getting-started) uses `POST /v2` and [Linear](https://linear.app/developers/graphql) uses `POST /graphql`. Add `params.query` to each capability before upgrading. An [operation name](https://http-spec.graphql.org/draft/#sec-Request-Parameters) selects an operation within a document. A caller can reuse the same name in a different document, so the proxy checks both fields.

For example, this [Monday item mutation](https://developer.monday.com/api-reference/reference/items) fixes the board and lets the caller supply the item name. Replace the sample board ID before use.

```yaml
- integration: monday
  callers:
    - id: tracker
      capabilities:
        - name: create_item
          params:
            operationName: AddTask
            query: 'mutation AddTask($name: String!) { create_item(board_id: 1234567890, item_name: $name) { id } }'
```

Send `Content-Type: application/json` and a single JSON object with the exact document string, including whitespace.

```json
{
  "operationName": "AddTask",
  "query": "mutation AddTask($name: String!) { create_item(board_id: 1234567890, item_name: $name) { id } }",
  "variables": {"name": "Review access policy"}
}
```

- The request must include `operationName`. In the policy, it defaults to the capability name.
- Only `query`, `operationName` and optional `variables` (an object or `null`) are accepted. URL parameters, batches, form bodies and extensions are rejected.
- Review the approved document against the provider schema. The proxy compares strings and leaves GraphQL execution to the provider. Use fixed values for restricted resources. Callers control all variables, and any other matching allow rule can grant access independently.
