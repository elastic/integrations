# OneSignal Integration

The OneSignal integration collects the **audit logs** of a OneSignal organization: messages, segments, members, keys and settings, from the [Audit Logs API](https://documentation.onesignal.com/reference/list-audit-logs).

## What you can do with it

- Detect a stolen account that sends many messages.
- Audit who invited a member or changed a key.
- See who changed a segment before a message was sent.

## Data streams

- **`audit`**: Audit logs of the OneSignal organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit logs need OneSignal on the **Enterprise** plan.

1. Open the page of the organization and copy its identifier.
2. Create an **organization API key**.
3. Fill in both.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **OneSignal** and select it.
3. Click **Add OneSignal**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- OneSignal gives at most 90 days of audit logs. An initial interval longer than 2160h is refused.
- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit logs of the OneSignal organization.

{{event "audit"}}

{{fields "audit"}}
