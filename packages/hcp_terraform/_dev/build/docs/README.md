# HCP Terraform Integration

The HCP Terraform integration collects the **audit trail** of an HCP Terraform (Terraform Cloud) organization: runs, workspaces, teams, variables, tokens, policies and single sign-on, from the [Audit Trails API](https://developer.hashicorp.com/terraform/cloud-docs/api-docs/audit-trails).

## What you can do with it

- Alert when somebody overrides a policy check.
- Audit new tokens and changes to the single sign-on.
- Link a change in the infrastructure to the person who applied the run.

## Data streams

- **`audit`**: Audit trail events of the HCP Terraform organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit trail needs an HCP Terraform organization on a paid edition that includes it.

1. As an organization owner, open **Settings > API tokens**.
2. Create an **audit trail token** or an organization token.
3. Fill in the token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **HCP Terraform** and select it.
3. Click **Add HCP Terraform**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- HCP Terraform keeps the audit trail for 14 days. An initial interval longer than 336h brings nothing more.
- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit trail events of the HCP Terraform organization.

{{event "audit"}}

{{fields "audit"}}
