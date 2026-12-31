# Lever Integration

The Lever integration collects the **audit log** of a Lever recruiting account: sign-ins, users, roles, API keys, exports of candidate data and authentication settings, from the [Lever API](https://hire.lever.co/developer/documentation#audit-events).

## What you can do with it

- Alert on new API keys that can read candidate data.
- See who exported candidates or other personal data.
- Audit role changes and failed sign-ins.

## Data streams

- **`audit`**: Audit log of a Lever recruiting account: sign-ins, users, roles, API keys, exports of candidate data and authentication settings.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit log API is a paid option of Lever.

1. As a super administrator, open **Settings > Integrations and API > API Credentials** and create a key.
2. Give it the permission to read audit events, and no other.
3. Paste the key in the field below.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Lever** and select it.
3. Click **Add Lever**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- Lever does not give an IP address.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a Lever recruiting account: sign-ins, users, roles, API keys, exports of candidate data and authentication settings.

{{event "audit"}}

{{fields "audit"}}
