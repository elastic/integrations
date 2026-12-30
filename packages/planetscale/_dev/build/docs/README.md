# PlanetScale Integration

The PlanetScale integration collects the **audit log** of a PlanetScale organization: databases, branches, passwords, members and settings, from the [PlanetScale API](https://planetscale.com/docs/api/reference/list_audit_logs).

## What you can do with it

- See who deleted a database branch, and from which address.
- Alert on new passwords and service tokens.
- Audit changes to the members of the organization.

## Data streams

- **`audit`**: Audit log events of the PlanetScale organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. As an organization administrator, open **Settings > Service tokens** and create a service token.
2. Give it the access `read_audit_logs`.
3. Fill in the token and the short name of the organization.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **PlanetScale** and select it.
3. Click **Add PlanetScale**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit log events of the PlanetScale organization.

{{event "audit"}}

{{fields "audit"}}
