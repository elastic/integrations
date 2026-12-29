# Weights & Biases Integration

The Weights & Biases integration collects the **audit logs** of a Weights & Biases organization: sign-ins, API keys, users, teams, webhook integrations, and access to projects, artifacts, runs and reports, from the [audit log API](https://docs.wandb.ai/platform/hosting/monitoring-usage/audit-logging).

## What you can do with it

- Detect one account that reads many model artifacts in a short time.
- Alert on new API keys, service accounts and webhook integrations.
- Find who deleted runs, projects or artifacts, and from which address.

## Data streams

- **`audit`**: Audit log entries of the organization or instance.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

The audit logs need an Enterprise plan on Multi-tenant Cloud. Dedicated Cloud and Self-Managed must support the `endDate`, `limit` and `cursor` parameters of the audit log API.

## Setup

1. Use the account of an organization administrator (Multi-tenant Cloud) or of an instance administrator (Dedicated Cloud and Self-Managed).
2. Create an API key for this account in **User Settings**.
3. If the account belongs to several organizations of the Multi-tenant Cloud, set **Default API organization** in **User Settings**.
4. Set the URL, and turn **Multi-tenant Cloud** off for Dedicated Cloud and Self-Managed.

The audit logs contain personal data, such as email addresses and IP addresses.

Multi-tenant Cloud only filters by day: each collection reads the entries of the current UTC day again and keeps the new ones. If your organization has many entries, use a longer **Interval**, such as `1h`.

The entries have no identifier. Two entries with exactly the same content and the same second are stored once.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Weights & Biases** and select it.
3. Click **Add Weights & Biases**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- **403**: the account is not an administrator of the organization or instance.
- **user is associated with multiple organizations**: set **Default API organization** in the **User Settings** of Weights & Biases.
- **404**: check **Multi-tenant Cloud** and the URL.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Audit log entries of the organization or instance.

{{event "audit"}}

{{fields "audit"}}
