# CodeRabbit Integration

The CodeRabbit integration collects the **audit log** of a CodeRabbit organization: API keys, roles, repositories, review settings, seats and subscription, from the [CodeRabbit API](https://docs.coderabbit.ai/api/reference/audit-logs-list).

## What you can do with it

- Alert on new API keys.
- Audit changes to roles and to the settings of the code review.
- See who added or removed a repository.

## Data streams

- **`audit`**: Audit log of a CodeRabbit organization: API keys, roles, repositories, review settings, seats and subscription.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

Audit logs need the CodeRabbit **Enterprise** plan.

1. As an administrator, create an API key in the settings of the organization.
2. Fill in the key, and the URL of your region.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **CodeRabbit** and select it.
3. Click **Add CodeRabbit**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a CodeRabbit organization: API keys, roles, repositories, review settings, seats and subscription.

{{event "audit"}}

{{fields "audit"}}
