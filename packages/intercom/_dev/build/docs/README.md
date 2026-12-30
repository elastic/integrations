# Intercom Integration

The Intercom integration collects the **teammate activity logs** of an Intercom workspace: sign-ins, teammates, permissions, exports, applications and settings, from the [Activity Logs API](https://developers.intercom.com/docs/references/rest-api/api.intercom.io/admins/searchactivitylogs). It does not collect conversations or contacts.

## What you can do with it

- Alert when somebody exports customer data.
- Detect sign-ins of a teammate from an unusual address.
- Audit changes to teammates, permissions and security settings.

## Data streams

- **`audit`**: Teammate activity logs of the Intercom workspace.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Intercom [Developer Hub](https://app.intercom.com/a/apps/_/developer-hub), create an application for your workspace with the permission to read admins.
2. Copy its access token from **Authentication**.
3. Fill in the token. For a workspace hosted in Europe or Australia, use `https://api.eu.intercom.io` or `https://api.au.intercom.io`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Intercom** and select it.
3. Click **Add Intercom**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Teammate activity logs of the Intercom workspace.

{{event "audit"}}

{{fields "audit"}}
