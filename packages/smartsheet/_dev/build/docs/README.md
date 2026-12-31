# Smartsheet Integration

The Smartsheet integration collects the **events** of a Smartsheet plan: sheets, sharing, exports, users, tokens and settings, from the [Event Reporting API](https://developers.smartsheet.com/api/smartsheet/openapi/events).

## What you can do with it

- Find one person who exports many sheets.
- Alert on new API access tokens.
- Audit who shared or deleted a sheet.

## Data streams

- **`audit`**: Events of the Smartsheet plan.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The events need a Smartsheet plan with **Event Reporting**.

1. As a system administrator, open **Personal settings > API access** and create a token.
2. Fill in the token. For another region, use its URL, such as `https://api.smartsheet.eu`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Smartsheet** and select it.
3. Click **Add Smartsheet**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Smartsheet rounds the start date to the hour, so some events are read again. Their fingerprint keeps one document for each event.
- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Events of the Smartsheet plan.

{{event "audit"}}

{{fields "audit"}}
