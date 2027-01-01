# NinjaOne Integration

The NinjaOne integration collects the activity feed of the [NinjaOne Public API v2](https://app.ninjarmm.com/apidocs-v2/):
triggered conditions, remote access and remote shell sessions, scripts and automations run on devices, patching actions and
technician logins. RMM tools are a favourite target of intrusion operators; having their activity next to endpoint and identity
data lets you spot remote sessions or scripts that nobody asked for.

## What you can do with it

- Spot remote sessions, scripts and actions run through the RMM.
- Alert on triggered conditions next to security telemetry.
- Audit technician logins and activity per device.

## Data streams

- **`activity`**: NinjaOne activities: conditions, actions, system events and technician activity.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In NinjaOne go to **Administration > Apps > API > Client App IDs** and click **Add**.
2. Choose **API Services (machine-to-machine)**, allowed scope **Monitoring**, grant type **Client Credentials**.
3. Copy the **Client ID** and **Client Secret** and set the API URL of your region.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **NinjaOne** and select it.
3. Click **Add NinjaOne**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Activities

NinjaOne activities: conditions, actions, system events and technician activity.

{{event "activity"}}

{{fields "activity"}}
