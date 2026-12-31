# New Relic Integration

The New Relic integration collects the **audit log** of a New Relic organization: sign-ins, users, alert conditions, synthetic monitors and secure credentials, from the [New Relic API](https://docs.newrelic.com/docs/accounts/accounts/account-maintenance/query-account-audit-logs-nrauditevent/). It does not collect metrics, logs or traces from New Relic.

## What you can do with it

- See who viewed a secure credential of a synthetic monitor.
- Alert when somebody deletes a monitor or changes an alert condition.
- Audit sign-ins and changes to users.

## Data streams

- **`audit`**: Audit log of a New Relic organization: sign-ins, users, alert conditions, synthetic monitors and secure credentials.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In New Relic, open **API keys** and create a key of type **User**.
2. Copy the identifier of the **parent account** of the organization: New Relic writes the sign-ins, user and permission events there only.
3. Fill in both.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **New Relic** and select it.
3. Click **Add New Relic**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- New Relic answers with HTTP 200 when it refuses a query. The integration then reports the text of the error.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a New Relic organization: sign-ins, users, alert conditions, synthetic monitors and secure credentials.

{{event "audit"}}

{{fields "audit"}}
