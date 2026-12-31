# Airtable Integration

The Airtable integration collects the **audit log** of an Airtable enterprise account: bases, collaborators, sharing links, users, tokens and settings, from the [Audit Log Events API](https://airtable.com/developers/web/api/audit-log-events).

## What you can do with it

- Find who opened a base to people outside the company.
- Alert when somebody becomes an enterprise administrator.
- Audit changes to the sharing and export restrictions.

## Data streams

- **`audit`**: Audit log events of the Airtable enterprise account.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit log needs Airtable on the **Enterprise Scale** plan.

1. As an enterprise administrator, create a **personal access token** with the scope `enterprise.auditLogs:read`.
2. Copy the identifier of the enterprise account. It starts with `ent`.
3. Fill in both.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Airtable** and select it.
3. Click **Add Airtable**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Airtable keeps the audit log for 180 days.
- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit log events of the Airtable enterprise account.

{{event "audit"}}

{{fields "audit"}}
