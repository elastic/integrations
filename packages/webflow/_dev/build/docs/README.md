# Webflow Integration

The Webflow integration collects the **audit logs** of a Webflow workspace: sign-ins, members, roles, invitations and settings, from the [Workspace Audit Logs API](https://developers.webflow.com/data/reference/enterprise/workspace-audit-logs/get).

## What you can do with it

- See the sign-ins to the workspace, with their address and method.
- Alert when somebody gets a stronger role.
- Audit invitations and removed members.

## Data streams

- **`audit`**: Audit logs of the Webflow workspace.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit logs need a Webflow workspace on the **Enterprise** plan.

1. Open **Workspace settings > Integrations > Workspace API access**.
2. Create a token with the scope `workspace_activity:read`.
3. Fill in the token and the identifier or the short name of the workspace.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Webflow** and select it.
3. Click **Add Webflow**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit logs of the Webflow workspace.

{{event "audit"}}

{{fields "audit"}}
