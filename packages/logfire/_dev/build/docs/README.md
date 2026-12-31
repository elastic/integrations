# Pydantic Logfire Integration

The Pydantic Logfire integration collects the **audit log** of a Pydantic Logfire organization: sign-ins, tokens, projects, invitations and secrets viewed, from the [Pydantic Logfire API](https://pydantic.dev/docs/logfire/deploy/audit-logs-api/). It does not collect the traces and logs of your applications.

## What you can do with it

- Detect failed sign-ins.
- See who created or viewed a token.
- Audit deleted projects and invitations.

## Data streams

- **`audit`**: Audit log of a Pydantic Logfire organization: sign-ins, tokens, projects, invitations and secrets viewed.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

Audit logs need the Logfire **Enterprise** plan.

1. In the settings of the organization, create an **API key** with the scope `organization:auditlog`.
2. Paste it in the field below, and choose the URL of your region.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Pydantic Logfire** and select it.
3. Click **Add Pydantic Logfire**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a Pydantic Logfire organization: sign-ins, tokens, projects, invitations and secrets viewed.

{{event "audit"}}

{{fields "audit"}}
