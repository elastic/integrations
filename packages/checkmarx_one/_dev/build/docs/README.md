# Checkmarx One Integration

The Checkmarx One integration collects the platform **audit log** through the
[Audit Events REST API](https://docs.checkmarx.com/en/34965-588162-version-3-56---march-22,-2026.html) (`GET /api/audit-events`), which
replaced the legacy Audit Trail API in 2026. It covers sign-ins, API key and role changes, project and policy changes and the triage of
SAST, SCA and API security results (for example a finding marked *Not exploitable*). Triage changes are how real vulnerabilities get
silenced, so they belong in the SIEM with the person and the IP that made them.

## What you can do with it

- Audit who marked findings as not exploitable.
- Track API key and role changes.
- Investigate platform sign-ins per user and IP.

## Data streams

- **`audit`**: Checkmarx One audit events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Checkmarx One open **Identity and Access Management > API Keys** and generate an API key for a user with `view-audit-trail`.
2. Note your tenant name and the AST and IAM URLs of your region.
3. The API key is exchanged for a short-lived access token by the integration; it is stored as a secret.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Checkmarx One** and select it.
3. Click **Add Checkmarx One**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit events

Checkmarx One audit events.

{{event "audit"}}

{{fields "audit"}}
