# Cloudsmith Integration

The Cloudsmith integration collects the **audit logs** of a Cloudsmith organization: repositories, packages, entitlements, teams, members and settings, from the [Audit Log API](https://docs.cloudsmith.com/api/audit/log/namespace/list).

## What you can do with it

- See who created or deleted a repository.
- Alert on new entitlement tokens, which give access to private packages.
- Audit changes to teams, members and service accounts.

## Data streams

- **`audit`**: Audit logs of the Cloudsmith organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. As an owner or a manager of the organization, open your account settings and copy your API key, or create a service account with its own key.
2. Fill in the key and the short name of the organization.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Cloudsmith** and select it.
3. Click **Add Cloudsmith**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit logs of the Cloudsmith organization.

{{event "audit"}}

{{fields "audit"}}
