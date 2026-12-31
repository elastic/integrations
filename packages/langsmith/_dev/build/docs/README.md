# LangSmith Integration

The LangSmith integration collects the **audit log** of a LangSmith organization: API keys, members, roles, single sign-on, secrets, exports and deletions, from the [LangSmith API](https://docs.langchain.com/langsmith/audit-logs). It does not collect the traces of your applications. The events use the OCSF format, API Activity class.

## What you can do with it

- Alert on new API keys, service keys and access tokens.
- Audit changes to single sign-on, roles and access policies.
- See who exported or deleted datasets and traces.

## Data streams

- **`audit`**: Audit log of a LangSmith organization: API keys, members, roles, single sign-on, secrets, exports and deletions.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

Audit logs need the LangSmith **Enterprise** plan.

1. As an organization administrator, open **Settings > API Keys** and create a service key whose role has the permission `organization:audit-logs:read`.
2. Copy the identifier of the organization from its settings.
3. Fill in both.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **LangSmith** and select it.
3. Click **Add LangSmith**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a LangSmith organization: API keys, members, roles, single sign-on, secrets, exports and deletions.

{{event "audit"}}

{{fields "audit"}}
