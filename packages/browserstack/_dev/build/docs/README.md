# BrowserStack Integration

The BrowserStack integration collects the **audit log** of a BrowserStack organization: sign-ins, members, roles, teams, access keys, single sign-on and settings, from the [BrowserStack API](https://www.browserstack.com/docs/enterprise/api-reference/audit-logs/manage). The API filters by day: the program reads the whole current day again on each interval, and keeps only the new events.

## What you can do with it

- Detect password guessing against BrowserStack.
- Alert when single sign-on is turned off or access keys are reset.
- Audit new members, roles and teams.

## Data streams

- **`audit`**: Audit log of a BrowserStack organization: sign-ins, members, roles, teams, access keys, single sign-on and settings.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

Audit logs need a BrowserStack **Enterprise** plan with this option.

1. Sign in with a user who can read the audit logs, and open **Account & Profile > Authentication & Security**.
2. Copy the user name and the access key.
3. Fill in both.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **BrowserStack** and select it.
3. Click **Add BrowserStack**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a BrowserStack organization: sign-ins, members, roles, teams, access keys, single sign-on and settings.

{{event "audit"}}

{{fields "audit"}}
