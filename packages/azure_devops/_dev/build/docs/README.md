# Azure DevOps Integration

The Azure DevOps integration collects the organization audit log (repositories, pipelines, permissions, policies,
personal access tokens, extensions...) from the [Audit Log API](https://learn.microsoft.com/rest/api/azure/devops/audit/audit-log/query).
It helps detect supply-chain risks such as weakened branch policies, new service connections or long-lived tokens.

## What you can do with it

- Detect new personal access tokens, service connections and permission changes.
- Alert when branch policies or pipeline protections are weakened.
- Investigate supply-chain activity per user, project and IP address.

## Data streams

- **`audit`**: Azure DevOps organization audit events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Make sure auditing is enabled: **Organization settings > Policies > Log Audit Events**.
2. Create a personal access token (or use a service principal PAT) with the **Audit Log: Read** scope.
3. Set the URL to `https://auditservice.dev.azure.com/<organization>` and paste the token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Azure DevOps** and select it.
3. Click **Add Azure DevOps**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Azure DevOps organization audit events.

{{event "audit"}}

{{fields "audit"}}
