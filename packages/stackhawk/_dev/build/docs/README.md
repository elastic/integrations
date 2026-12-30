# StackHawk Integration

The StackHawk integration collects the **audit logs** of a StackHawk organization: scans, applications, members and settings, from the [Audit API](https://docs.stackhawk.com/api/organizations/list-audit-activity/). It shows who scanned which application, and who changed the organization.

## What you can do with it

- See which application was scanned, when and by whom.
- Audit the people who join or leave the organization.
- Keep the audit logs with your other application security data.

## Data streams

- **`audit`**: Audit logs of the StackHawk organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit logs need StackHawk on the **Enterprise** plan.

1. As an owner or an administrator, open **Settings > API Keys** and create a key.
2. Copy the identifier of the organization from **Settings**.
3. Fill in both.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **StackHawk** and select it.
3. Click **Add StackHawk**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit logs of the StackHawk organization.

{{event "audit"}}

{{fields "audit"}}
