# GitGuardian Integration

The GitGuardian integration collects the workspace **audit log** (token creation, role changes, incident triage,
integration changes) and **secret incidents** (hard-coded credentials found in code, with detector, severity and validity) from the
[GitGuardian API](https://api.gitguardian.com/docs). Leaked secrets that are still valid are one of the most common initial access
vectors; having them next to cloud and identity logs lets you check whether a leaked key was actually used.

## What you can do with it

- Alert on valid secrets leaked in code.
- Check whether a leaked key was then used in cloud or identity logs.
- Audit token creation and role changes in GitGuardian.

## Data streams

- **`audit`**: Workspace audit log events.
- **`incident`**: Secret incidents (leaked credentials) with detector, severity and validity.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In GitGuardian go to **API > Service accounts** (or **Personal access tokens**).
2. Create a token with the scopes `audit_logs:read` and `incidents:read`.
3. Use the API URL of your region (US, EU) or your self-hosted instance.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **GitGuardian** and select it.
3. Click **Add GitGuardian**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Workspace audit log events.

{{event "audit"}}

{{fields "audit"}}

### Secret incidents

Secret incidents (leaked credentials) with detector, severity and validity.

{{event "incident"}}

{{fields "incident"}}
