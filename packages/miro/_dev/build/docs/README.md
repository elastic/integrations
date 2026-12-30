# Miro Integration

The Miro integration collects the **audit logs** of a Miro organization: sign-ins, boards, sharing, members, applications and settings, from the [Audit Logs API](https://developers.miro.com/reference/enterprise-get-audit-logs).

## What you can do with it

- Detect many failed sign-ins for one person.
- Find who opened a board to people outside the company.
- Audit new members, applications and changes to the settings.

## Data streams

- **`audit`**: Audit log events of the Miro organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit logs need the Miro **Enterprise** plan.

1. As a company administrator, create an application in your Miro developer team with the scope `auditlogs:read`.
2. Install the application in the organization and copy the access token. Do not turn on the option that makes the token expire.
3. Fill in the token. Miro keeps the audit logs of this API for 90 days, so the initial interval cannot be longer.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Miro** and select it.
3. Click **Add Miro**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit log events of the Miro organization.

{{event "audit"}}

{{fields "audit"}}
