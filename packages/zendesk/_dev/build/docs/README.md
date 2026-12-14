# Zendesk Integration

The Zendesk integration collects the account audit log (settings changes, role changes, sign-ins, exports, app installs)
from the [Zendesk Audit Logs API](https://developer.zendesk.com/api-reference/ticketing/account-configuration/audit_logs/).
The audit log requires a Zendesk Suite Enterprise plan (or Support Enterprise).

## What you can do with it

- Track admin and role changes on your Zendesk account.
- Alert on bulk data exports and unusual sign-in locations of agents.
- Keep a searchable, long-term audit trail beyond Zendesk's retention.

## Data streams

- **`audit`**: Collects the Zendesk account audit log.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Zendesk Admin Center go to **Apps and integrations > APIs > Zendesk API**.
2. Enable **Token access** and click **Add API token**; copy the token.
3. Use the email of an admin and the token in the integration settings.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Zendesk** and select it.
3. Click **Add Zendesk**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Collects the Zendesk account audit log.

{{event "audit"}}

{{fields "audit"}}
