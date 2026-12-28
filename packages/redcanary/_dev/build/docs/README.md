# Red Canary Integration for Elastic

## Overview

The Red Canary integration collects:

1. **Endpoint telemetry** from the [Canary Exporter](https://docs.redcanary.com/docs/export-data-from-red-canary) (standardized EDR events via AWS S3/SQS).
2. **Confirmed detections** from the Red Canary REST API (`GET /openapi/v3/detections`), polled on a schedule into a dedicated data stream.

### Compatibility

- Red Canary Canary Exporter (standardized format) for the `edr` data stream
- Red Canary OpenAPI v3 (`/openapi/v3/detections`) for the `detection` data stream
- Supported EDR platforms for Canary Exporter: CrowdStrike Falcon, SentinelOne, Microsoft Defender for Endpoint, Palo Alto Cortex XDR, Broadcom Carbon Black, Trend Micro Vision One, Jamf Protect, Red Canary Linux EDR

### How it works

**EDR telemetry (`edr`)**

1. Canary Exporter writes standardized telemetry to a customer-managed S3 bucket.
2. S3 event notifications are sent to an SQS queue (recommended).
3. Elastic Agent reads from SQS (or polls S3) using the `aws-s3` input.

**Detections (`detection`)**

1. Elastic Agent polls `https://<subdomain>.my.redcanary.co/openapi/v3/detections` using the CEL input.
2. Authentication uses the `X-Api-Key` header with a portal-generated API token.
3. Results are paginated via `links.next` and tracked with a `since` cursor based on `confirmed_at`.
4. Default poll interval is **5 minutes**.

For confirmed detections, the integration derives the Elasticsearch document ID from the configured portal host and the detection ID. Different portals can use the same detection ID. Within a single backing index, the first copy is kept; later copies with the same ID do not update it. A replay after rollover can create another document.

## What data does this integration collect?

### `edr` — Canary Exporter telemetry

Standardized endpoint telemetry event types such as `process_start`, `process_end`, `network_connection`, file events, registry events, and related endpoint activity.

### `detection` — Confirmed detections (REST API)

Analyst-confirmed detections from Red Canary MDR, including headline, severity, classification, affected host/user, acknowledgment, and remediation status.

| Data stream | Source | Index pattern |
|-------------|--------|---------------|
| `edr` | Canary Exporter via S3/SQS | `logs-redcanary.edr-*` |
| `detection` | REST API `/openapi/v3/detections` | `logs-redcanary.detection-*` |

### Supported use cases

- Threat hunting across endpoint telemetry
- SIEM correlation of confirmed MDR detections with other Elastic Security data
- Incident investigation using detection severity, host, and user context

## What do I need to use this integration?

### For EDR telemetry

1. Red Canary account with Canary Exporter enabled
2. AWS S3 (+ recommended SQS) and credentials for the agent
3. Canary Exporter configured for the standardized stream format

### For detections (REST API)

1. Red Canary portal subdomain (for example `https://example.my.redcanary.co`)
2. API authentication token from Profile → Generate API Authentication Token
3. A user role on that token that can read detections

## How do I deploy this integration?

This integration supports both Elastic Managed and Agent-based installations. Elastic Managed collection is available for the `detection` (REST API) data stream only; the `edr` (AWS S3/SQS) data stream requires Agent-based installation.

### Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

### Onboard / configure — detections

1. In Fleet, add the **Red Canary** integration.
2. Enable **Collect Red Canary detections via REST API**.
3. Set **URL** to your portal base URL (no `/openapi/v3` path), for example `https://example.my.redcanary.co`.
4. Paste the API key.
5. Keep **Interval** at `5m` unless you need a different poll rate.
6. Optionally, enable **Collect endpoint sensor IDs** under advanced options. The API key must have permission to read endpoints.
7. Save and apply to an agent policy.

When enabled, each new detection with a valid affected endpoint ID adds a request to `GET /openapi/v3/endpoints/{id}`. These requests share the detection polling rate limit and can increase collection time during backfills. Use `redcanary.detection.sensor_id` to correlate the detection with endpoint telemetry from the sensor vendor.

The field `redcanary.detection.sensor_lookup_status` records the result of each lookup. A successful match returns `found`. A missing endpoint or sensor returns `not_found`. If the request fails, the integration still publishes the detection with status `error`.

Repeat with a second integration policy (different URL + API key) for additional tenants.

### Onboard / configure — EDR telemetry

1. Enable Canary Exporter and generate exporter credentials in the Red Canary portal.
2. Deploy Canary Exporter to write to your S3 bucket.
3. Configure the aws-s3 input with SQS queue URL (recommended) or S3 bucket ARN.
4. Provide AWS credentials or a role ARN as appropriate.

## Troubleshooting

- **No detection documents:** Confirm the API key role can read detections, and test `GET /openapi/v3/detections` with the `X-Api-Key` header manually. The integration stops following `links.next` as soon as a page is empty and follows at most **Max Pages Per Interval** pages per poll.
- **HTTP 403:** Token missing, wrong tenant URL, or insufficient role permissions. Each Red Canary subdomain (`*.my.redcanary.co`) needs a key issued for **that** portal.
- **HTTP 429:** Increase **Interval** or lower **Max Pages Per Interval**. The input already rate-limits near Red Canary's published API limits; a smaller **Batch Size** means more requests per poll, not fewer.
- Enable **Request Tracer** on the detection stream only for short debugging windows.

## Field reference

### EDR telemetry (`edr`)

{{fields "edr"}}
### Confirmed detections (`detection`)

{{fields "detection"}}
## Reference

- [Red Canary REST API](https://docs.redcanary.com/docs/red-canary-rest-api)
- [Export data from Red Canary (Canary Exporter)](https://docs.redcanary.com/docs/export-data-from-red-canary)
