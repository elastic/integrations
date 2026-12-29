# Postman Integration

The Postman integration collects the **audit logs** of a Postman team: sign-ins, members, groups, roles, API keys, single sign-on, SCIM, billing and team settings, from the [Postman API](https://learning.postman.com/api-docs/api-reference/audit-logs/).

## What you can do with it

- Alert on new API keys, disabled multi-factor authentication and role changes in the Postman team.
- Investigate sign-ins to Postman by user, method and address.
- Follow members and groups that are added, removed or synchronized by SCIM.

## Data streams

- **`audit`**: Audit logs of the Postman team.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

The audit logs are available on Postman Enterprise plans. Postman keeps them for up to 180 days, depending on the plan.

## Setup

1. Sign in to Postman with an account that can read the [audit logs](https://learning.postman.com/docs/administration/managing-your-team/audit-logs/) of the team.
2. Open **Settings > API keys** and generate a key. The key has the same rights as its owner.
3. Use `https://api.postman.com`, or the EU address if your team data is hosted in the EU.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Postman** and select it.
3. Click **Add Postman**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- `401`: the key is missing, wrong or expired. `403`: the plan or the region of the team does not give access to the audit logs.
- `429`: the Postman API accepts 300 requests per minute for each user, and each plan has a monthly limit. Use a longer interval.
- The API filters by day and not by time. Each run reads the events again from the day before the last collected event, and keeps only the new ones.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit logs

Audit logs of the Postman team.

{{event "audit"}}

{{fields "audit"}}
