# Harness Integration

The Harness integration collects the **audit trail** of a Harness account: sign-ins, pipelines, connectors, secrets, roles and settings, from the [Audit API](https://developer.harness.io/api-reference/platform-apis/audit-trails/audit).

## What you can do with it

- Alert when somebody reads or changes a secret or a connector.
- Audit role assignments and new API keys.
- Link an incident to the pipeline change made just before.

## Data streams

- **`audit`**: Audit trail events of the Harness account.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Create a service account with a role that can view the audit trail, then an API key and a token for it.
2. Copy the identifier of the account (**Account Settings > Overview**).
3. Fill in both. For another cluster, use its URL, such as `https://app3.harness.io`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Harness** and select it.
3. Click **Add Harness**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit trail events of the Harness account.

{{event "audit"}}

{{fields "audit"}}
