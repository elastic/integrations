# monday.com Integration

The monday.com integration collects the **audit logs** of a monday.com account: sign-ins, exports, boards and security settings, from the [platform API](https://developer.monday.com/api-reference/reference/audit-logs).

## What you can do with it

- Follow the sign-ins, with their address.
- Find who exported or deleted a board.
- Keep the audit logs beyond the retention of your plan.

## Data streams

- **`audit`**: Audit logs of the monday.com account.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit logs need monday.com on the **Enterprise** plan.

1. As an account administrator, open **Developers > My access tokens** and copy the API token.
2. Fill in the token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **monday.com** and select it.
3. Click **Add monday.com**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit logs of the monday.com account.

{{event "audit"}}

{{fields "audit"}}
