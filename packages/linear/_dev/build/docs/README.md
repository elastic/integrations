# Linear Integration

The Linear integration collects the **audit log** of a Linear workspace: sign-ins, members, roles, keys and settings, with the address and the country of the actor, from the [GraphQL API](https://linear.app/docs/audit-log).

## What you can do with it

- Detect one person who signs in from several countries.
- Audit changes to members, roles and settings.
- Keep the audit log beyond the 90 days of Linear.

## Data streams

- **`audit`**: Audit log entries of the Linear workspace.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit log needs a Linear workspace on the **Enterprise** plan.

1. As a workspace owner, open **Settings > Security & access** and create a personal API key.
2. Fill in the key.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Linear** and select it.
3. Click **Add Linear**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Linear keeps the audit log for 90 days.
- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit log entries of the Linear workspace.

{{event "audit"}}

{{fields "audit"}}
