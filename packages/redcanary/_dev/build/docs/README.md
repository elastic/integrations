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

### Agent-based deployment

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md).

### Onboard / configure — detections

1. In Fleet, add the **Red Canary** integration.
2. Enable **Collect Red Canary detections via REST API**.
3. Set **URL** to your portal base URL (no `/openapi/v3` path), for example `https://example.my.redcanary.co`.
4. Paste the API key.
5. Keep **Interval** at `5m` unless you need a different poll rate.
6. Save and apply to an agent policy.

Repeat with a second integration policy (different URL + API key) for additional tenants.

### Onboard / configure — EDR telemetry

1. Enable Canary Exporter and generate exporter credentials in the Red Canary portal.
2. Deploy Canary Exporter to write to your S3 bucket.
3. Configure the aws-s3 input with SQS queue URL (recommended) or S3 bucket ARN.
4. Provide AWS credentials or a role ARN as appropriate.

{{if eq .agentless_enabled true}}

## Elastic Managed (agentless)

This integration supports Elastic Managed / agentless deployment for the REST API (`detection`) input. AWS S3/SQS collection remains agent-based.

{{end}}

## Troubleshooting

- **No detection documents:** Confirm the API key role can read detections; test `GET /openapi/v3/detections` with `X-Api-Key` manually. Also compare a request **without** `since` vs **with** `since` — if `data` is always `[]` but `links.next` keeps advancing, pause the input, clear the stream cursor, and redeploy this package (empty pages no longer keep paging).
- **HTTP 403:** Token missing, wrong tenant URL, or insufficient role permissions. Each Red Canary subdomain (`*.my.redcanary.co`) needs a key issued for **that** portal.
- **HTTP 429:** Reduce poll frequency or `batch_size`; the input rate-limits near Red Canary's published API limits.
- Enable **Request Tracer** on the detection stream only for short debugging windows.

## Reference

- [Red Canary REST API](https://docs.redcanary.com/docs/red-canary-rest-api)
- [Export data from Red Canary (Canary Exporter)](https://docs.redcanary.com/docs/export-data-from-red-canary)
