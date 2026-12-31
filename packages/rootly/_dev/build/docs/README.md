# Rootly Integration

The Rootly integration collects the **audit log** of a Rootly incident management account: API keys, roles, members, secrets, webhooks and changes to incidents settings, from the [Rootly API](https://docs.rootly.com/api-reference/audits/list-audits).

## What you can do with it

- Alert when somebody creates an API key or an outgoing webhook.
- Audit changes to roles, members and secrets.
- See from which address a setting was changed.

## Data streams

- **`audit`**: Audit log of a Rootly incident management account: API keys, roles, members, secrets, webhooks and changes to incidents settings.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. As an owner or administrator, open **Organization Settings > API Keys** in Rootly and create a **global** key.
2. Paste the key in the field below.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Rootly** and select it.
3. Click **Add Rootly**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a Rootly incident management account: API keys, roles, members, secrets, webhooks and changes to incidents settings.

{{event "audit"}}

{{fields "audit"}}
