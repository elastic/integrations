# Fastly Integration

The Fastly integration collects the **audit log** of a Fastly account: sign-ins, users, tokens, services and versions, from the [Events API](https://www.fastly.com/documentation/reference/api/account/events/). It does not collect the traffic logs of the services, which Fastly sends through its real-time log streaming.

## What you can do with it

- Link an incident to the version of a service activated just before.
- Audit new API tokens and changes to two-factor authentication.
- Detect failed sign-ins to the account.

## Data streams

- **`audit`**: Audit log events of the Fastly account.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. As a **superuser** of the Fastly account, open **Account > API tokens**.
2. Create a token with the scope `global:read`.
3. Fill in the token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Fastly** and select it.
3. Click **Add Fastly**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Fastly keeps the audit log for one year.
- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit log events of the Fastly account.

{{event "audit"}}

{{fields "audit"}}
