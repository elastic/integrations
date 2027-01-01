# Nutanix Prism Central Integration

The Nutanix Prism Central integration collects alerts and audit events of every registered cluster from the
[Prism Central v4 Monitoring API](https://developers.nutanix.com/api-reference?namespace=monitoring&version=v4.0). Audits show who
changed VMs, networks, roles and policies; alerts show capacity, availability and security problems.

## What you can do with it

- Monitor Prism Central alerts across all registered clusters.
- Audit VM, network, role and policy changes per user.
- Correlate infrastructure alerts with application incidents.

## Data streams

- **`alert`**: Alerts raised by Prism Central and the registered clusters.
- **`audit`**: Audit trail of user and system operations.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Requires Prism Central pc.2024.3 or later (v4 APIs and API key authentication).

## Setup

1. In Prism Central open **Admin Center > IAM > Service Accounts** and create a service account.
2. Assign it a role with read access to alerts and audits (for example **Prism Viewer**).
3. Generate an **API key** for the service account and copy it.
4. Prism Central often uses a self-signed certificate: add your CA under **SSL Configuration**.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Nutanix Prism Central** and select it.
3. Click **Add Nutanix Prism Central**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Alerts

Alerts raised by Prism Central and the registered clusters.

{{event "alert"}}

{{fields "alert"}}

### Audits

Audit trail of user and system operations.

{{event "audit"}}

{{fields "audit"}}
