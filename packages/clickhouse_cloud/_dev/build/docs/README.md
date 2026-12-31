# ClickHouse Cloud Integration

The ClickHouse Cloud integration collects the **audit log** of a ClickHouse Cloud organization: sign-ins, API keys, members, roles, single sign-on, IP access lists and services, from the [ClickHouse Cloud API](https://clickhouse.com/docs/products/cloud/api-reference/organization/list-of-organization-activities). It reads the audit log of the console, not the queries that run on the databases.

## What you can do with it

- Detect password guessing against the console.
- Alert when an IP access list or the single sign-on connection changes.
- See who deleted a service or created an API key.

## Data streams

- **`audit`**: Audit log of a ClickHouse Cloud organization: sign-ins, API keys, members, roles, single sign-on, IP access lists and services.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the ClickHouse Cloud console, open **API Keys** and create a key whose role can view the activities of the organization.
2. Copy its identifier and its secret, and the identifier of the organization from the organization details.
3. Fill in the three fields.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **ClickHouse Cloud** and select it.
3. Click **Add ClickHouse Cloud**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a ClickHouse Cloud organization: sign-ins, API keys, members, roles, single sign-on, IP access lists and services.

{{event "audit"}}

{{fields "audit"}}
