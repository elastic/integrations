# ClickUp Integration

The ClickUp integration collects the **audit log** of a ClickUp workspace: sign-ins, passwords, two-factor and single sign-on settings, roles, members and exports, from the [ClickUp API](https://developer.clickup.com/reference/queryauditlog). It reads the logs of the **auth-and-security** group, not the activity on tasks.

## What you can do with it

- Detect password guessing against ClickUp accounts.
- Alert when two-factor or single sign-on settings change.
- Audit role changes, new members and workspace exports.

## Data streams

- **`audit`**: Audit log of a ClickUp workspace: sign-ins, passwords, two-factor and single sign-on settings, roles, members and exports.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

Audit logs need the ClickUp **Enterprise** plan.

1. As the workspace owner, open **Settings > Apps** and generate a personal API token.
2. Copy the identifier of the workspace: it is the first number in the address of ClickUp.
3. Fill in both.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **ClickUp** and select it.
3. Click **Add ClickUp**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- ClickUp keeps the audit logs for 60 days and does not give an IP address.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a ClickUp workspace: sign-ins, passwords, two-factor and single sign-on settings, roles, members and exports.

{{event "audit"}}

{{fields "audit"}}
