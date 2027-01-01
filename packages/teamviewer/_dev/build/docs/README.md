# TeamViewer Integration

The TeamViewer integration collects company audit events (sessions, policy and user changes) and remote connection
reports from the [TeamViewer Web API](https://webapi.teamviewer.com/api/v1/docs/index). Remote access tools are a common
target and persistence path, so these events help detect unexpected sessions, policy weakening and account changes.

## What you can do with it

- Spot remote sessions to sensitive servers outside business hours.
- Detect policy weakening (file transfer, remote input) and new user accounts.
- Measure who connects to which device, and for how long.

## Data streams

- **`audit`**: Company audit events (sessions, policies, user and group management).
- **`connection`**: Remote connection reports (who connected to which device, when and for how long).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Sign in to the TeamViewer Management Console as a company administrator.
2. Go to **Edit profile > Apps** and click **Create script token**.
3. Grant **Event logging: allow reading event logs** and **Connection reporting: view connection entries of all users**.
4. Copy the token into the integration settings. Event logging requires a TeamViewer Tensor (or Corporate) licence.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **TeamViewer** and select it.
3. Click **Add TeamViewer**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit events

Company audit events (sessions, policies, user and group management).

{{event "audit"}}

{{fields "audit"}}

### Connection reports

Remote connection reports (who connected to which device, when and for how long).

{{event "connection"}}

{{fields "connection"}}
