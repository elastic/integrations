# Mistral AI Integration

The Mistral AI integration collects the **audit logs** of a Mistral AI organization: API keys, members, workspaces, agents, datasets and settings, from the [Admin API](https://docs.mistral.ai/api/endpoint/beta/admin/audit-logs). Mistral AI marks this API as beta.

## What you can do with it

- Audit new API keys and their owners.
- Follow member and workspace changes.
- Detect mass deletion of datasets, agents or libraries.

## Data streams

- **`audit`**: Audit logs of the organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Sign in to the Mistral AI admin console as an organization administrator.
2. Create an **admin API key**.
3. Fill in the key.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Mistral AI** and select it.
3. Click **Add Mistral AI**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Audit logs of the organization.

{{event "audit"}}

{{fields "audit"}}
