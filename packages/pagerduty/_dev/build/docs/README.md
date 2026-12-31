# PagerDuty Integration

The PagerDuty integration collects the **audit records** of a PagerDuty account: changes to users, teams, schedules, escalation policies and services, from the [Audit Records API](https://developer.pagerduty.com/docs/audit-records-api).

## What you can do with it

- Alert when somebody deletes a service, a schedule or an escalation policy.
- See who gave the administrator role, with the old and the new values.
- Audit the changes made with an API key.

## Data streams

- **`audit`**: Audit records of the PagerDuty account.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit records need a PagerDuty plan with the audit trail.

1. As an administrator or the account owner, open **Integrations > API Access Keys**.
2. Create a read-only key.
3. Fill in the key. For an account in the EU service region, use `https://api.eu.pagerduty.com`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **PagerDuty** and select it.
3. Click **Add PagerDuty**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit records of the PagerDuty account.

{{event "audit"}}

{{fields "audit"}}
