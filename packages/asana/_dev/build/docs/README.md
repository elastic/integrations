# Asana Integration

The Asana integration collects the **audit log** of an Asana organization: sign-ins, roles, applications, exports, deletions and settings, from the [Audit Log API](https://developers.asana.com/docs/audit-log-api).

## What you can do with it

- Detect many failed sign-ins for one person.
- Alert when somebody exports the whole organization.
- Audit changes to administrator roles, applications and two-factor authentication.

## Data streams

- **`audit`**: Audit log events of the Asana organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit log API needs an Asana plan with this API, such as Enterprise+.

1. As a super administrator, open **Admin console > Apps > Service accounts**.
2. Create a service account that can read the audit log, and copy its token.
3. Fill in the token and the identifier (GID) of the organization.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Asana** and select it.
3. Click **Add Asana**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Asana keeps the audit log events for 90 days.
- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit log events of the Asana organization.

{{event "audit"}}

{{fields "audit"}}
