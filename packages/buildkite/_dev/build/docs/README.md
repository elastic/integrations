# Buildkite Integration

The Buildkite integration collects the organization **audit log** from the
[Buildkite audit events API](https://buildkite.com/docs/apis/rest-api/organizations/audit-events): member and team changes,
pipeline and cluster changes, API token and SSO settings, agent token creation. CI/CD systems hold deployment credentials, so
their configuration changes are a common target in supply-chain attacks. This integration addresses
[elastic/integrations#18165](https://github.com/elastic/integrations/issues/18165).

## What you can do with it

- Detect new admins, team changes and new API tokens in the CI/CD organization.
- Audit pipeline and cluster changes that could alter deployments.
- Investigate supply-chain activity per user and IP address.

## Data streams

- **`audit`**: Organization audit log events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Buildkite Pipelines on the Enterprise plan (the audit log is an Enterprise feature).

## Setup

1. In Buildkite, as an organization administrator, open **Personal Settings > API Access Tokens** and create a token with the `read_audit_events` scope for your organization.
2. Copy your organization slug from the URL `https://buildkite.com/<slug>`.
3. The API returns events newest first; the integration keeps a time cursor and only reads pages until it reaches events it already collected.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Buildkite** and select it.
3. Click **Add Buildkite**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit events

Organization audit log events.

{{event "audit"}}

{{fields "audit"}}
