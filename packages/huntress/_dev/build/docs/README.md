# Huntress Integration

The Huntress integration collects the **incident reports** of a Huntress account: severity, status, indicators and remediations of each incident found by the Huntress SOC, from the [Huntress API](https://api.huntress.io/docs). A report that changes gives a new document.

## What you can do with it

- Bring the incidents found by the Huntress SOC next to your other alerts.
- Follow the state of a report until it is closed.
- Search the other activity of a host that has an incident.

## Data streams

- **`audit`**: Incident reports of the Huntress account, one document each time a report changes.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. As an administrator of the Huntress account, open **API Credentials** in the menu and create a key.
2. Copy the API key and the API secret key. The secret is shown once.
3. Fill in both.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Huntress** and select it.
3. Click **Add Huntress**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Huntress accepts 60 requests per minute. The integration reads the whole list of reports at each run: use an interval of 5 minutes or more.
- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Incident reports of the Huntress account, one document each time a report changes.

{{event "audit"}}

{{fields "audit"}}
