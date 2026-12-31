# Render Integration

The Render integration collects the **audit log** of a Render workspace: sign-ins, members, services, databases, environment variables and shell sessions, from the [Render API](https://api-docs.render.com/reference/list-owner-audit-logs).

## What you can do with it

- Alert when somebody opens a shell in a production service.
- See who read or changed the environment variables of a service.
- Audit changes to members, roles and two-factor enforcement.

## Data streams

- **`audit`**: Audit log of a Render workspace: sign-ins, members, services, databases, environment variables and shell sessions.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

Audit logs need a Render workspace on the **Pro** plan or higher.

1. As a workspace administrator, open **Account Settings > API Keys** and create a key.
2. Copy the identifier of the workspace (`tea-...`) from its settings.
3. Fill in both.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Render** and select it.
3. Click **Add Render**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a Render workspace: sign-ins, members, services, databases, environment variables and shell sessions.

{{event "audit"}}

{{fields "audit"}}
