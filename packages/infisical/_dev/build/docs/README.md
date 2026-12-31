# Infisical Integration

The Infisical integration collects the **audit log** of an Infisical organization: sign-ins, access to secrets, identities, members, tokens and single sign-on settings, from the [Infisical API](https://infisical.com/docs/api-reference/endpoints/audit-logs/export-audit-log).

## What you can do with it

- See who read a production secret, from which address.
- Alert on failed sign-ins of machine identities.
- Audit changes to identities, members and single sign-on.

## Data streams

- **`audit`**: Audit log of an Infisical organization: sign-ins, access to secrets, identities, members, tokens and single sign-on settings.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

Audit logs need a paid plan of Infisical Cloud, or a license on your own server.

1. In **Organization Settings > Access Control > Machine Identities**, create an identity whose role can read **Audit Logs**.
2. Add **Token Auth** to it and create an access token. Choose its lifetime: by default it expires after 30 days.
3. Fill in the URL and the token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Infisical** and select it.
3. Click **Add Infisical**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If the collection stops after about 30 days, the access token has expired: create a new one with a longer lifetime.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of an Infisical organization: sign-ins, access to secrets, identities, members, tokens and single sign-on settings.

{{event "audit"}}

{{fields "audit"}}
