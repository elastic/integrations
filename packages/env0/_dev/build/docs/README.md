# env0 Integration

The env0 integration collects the **audit log** of an env zero (formerly env0) organization: sign-ins, users, API keys, credentials, policies and deployments of infrastructure, from the [env zero API](https://docs.env0.com/reference/audit-logs).

## What you can do with it

- Alert when a production environment is destroyed.
- Audit new API keys, credentials and policy changes.
- See access refused by the list of allowed IP addresses.

## Data streams

- **`audit`**: Audit log of an env zero (formerly env0) organization: sign-ins, users, API keys, credentials, policies and deployments of infrastructure.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. As an organization administrator, open **Organization Settings > API Keys** and create a key.
2. Copy its identifier and its secret, and the identifier of the organization.
3. Fill in the three fields.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **env0** and select it.
3. Click **Add env0**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of an env zero (formerly env0) organization: sign-ins, users, API keys, credentials, policies and deployments of infrastructure.

{{event "audit"}}

{{fields "audit"}}
