# Statsig Integration

The Statsig integration collects the **audit log** of a Statsig organization: feature gates, experiments, API keys, members, roles, single sign-on and exports, from the [Statsig API](https://docs.statsig.com/api-reference/audit-logs/list-audit-logs).

## What you can do with it

- Alert on new API keys and on single sign-on turned off.
- See who changed a feature gate in production.
- Audit new members and role changes.

## Data streams

- **`audit`**: Audit log of a Statsig organization: feature gates, experiments, API keys, members, roles, single sign-on and exports.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Statsig console, open **Settings > Keys & Environments** and create a **Console API key** with read-only access.
2. Paste the key in the field below.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Statsig** and select it.
3. Click **Add Statsig**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- Statsig does not give an IP address.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a Statsig organization: feature gates, experiments, API keys, members, roles, single sign-on and exports.

{{event "audit"}}

{{fields "audit"}}
