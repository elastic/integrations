# Lacework FortiCNAPP Integration

The Lacework FortiCNAPP integration collects **alerts** from the [Lacework API v2](https://docs.fortinet.com/document/forticnapp/latest/api-reference/932048)
(`GET /api/v2/Alerts`): anomalies and policy violations across cloud accounts, workloads, containers and identities, with their
severity, status and the entities involved. One feed covers every Lacework surface, so the SOC can triage cloud detections next to
endpoint, identity and network events in Elastic Security.

## What you can do with it

- Triage cloud, workload and container detections in Elastic Security.
- Correlate cloud alerts with identity and endpoint activity.
- Track open and closed alerts by severity over time.

## Data streams

- **`alert`**: Lacework alerts with severity, status and entities.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Lacework FortiCNAPP (formerly Lacework) API v2.

## Setup

1. In the Lacework console go to **Settings > Configuration > API keys** and create an API key (a service user with read access is enough).
2. Download the key and copy the **keyId** and **secret**.
3. The integration exchanges them for a temporary bearer token (`POST /api/v2/access/tokens`) and renews it automatically.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Lacework FortiCNAPP** and select it.
3. Click **Add Lacework FortiCNAPP**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Alerts

Lacework alerts with severity, status and entities.

{{event "alert"}}

{{fields "alert"}}
