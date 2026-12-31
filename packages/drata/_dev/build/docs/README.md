# Drata Integration

The Drata integration collects the **audit log** of a Drata compliance account: roles, API keys, connections, policies, auditors, evidence and support access, from the [Drata API](https://developers.drata.com/).

## What you can do with it

- Alert when somebody creates an API key or gives an administrator role.
- See when Drata support or an auditor gets access.
- Follow connections and policies removed from the compliance program.

## Data streams

- **`audit`**: Audit log of a Drata compliance account: roles, API keys, connections, policies, auditors, evidence and support access.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. As an administrator, open **Settings > API Keys** in Drata and create a key.
2. Give it only the permission to read **Events**, and choose an expiry date.
3. Paste the key, and choose the URL of your region.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Drata** and select it.
3. Click **Add Drata**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- Drata does not give an IP address.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a Drata compliance account: roles, API keys, connections, policies, auditors, evidence and support access.

{{event "audit"}}

{{fields "audit"}}
