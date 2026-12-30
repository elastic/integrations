# Make Integration

The Make integration collects the **audit logs** of a Make organization: keys, connections, scenarios, users and settings, from the [Audit Logs API](https://developers.make.com/api-documentation/api-reference/audit-logs).

## What you can do with it

- Audit new keys and connections, which open the other applications of the company.
- Find who changed or deleted a scenario.
- Correlate a change with an incident in a connected application.

## Data streams

- **`audit`**: Audit logs of the Make organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit logs need Make on the **Enterprise** plan.

1. As an administrator or the owner, open your profile, then **API access**, and create a token with the scope `audit-logs:read`.
2. Fill in the token, the URL of your zone, such as `https://eu1.make.com` or `https://us1.make.com`, and the identifier of the organization.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Make** and select it.
3. Click **Add Make**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit logs of the Make organization.

{{event "audit"}}

{{fields "audit"}}
