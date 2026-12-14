# Vanta Integration

The Vanta integration collects the current state of Vanta compliance tests (controls monitoring) and the
vulnerabilities Vanta aggregates from connected scanners, through the [Vanta API](https://developer.vanta.com/). Each interval
takes a full snapshot (`event.kind: state`), so dashboards and rules can track failing tests and overdue vulnerabilities.

## What you can do with it

- Follow failing compliance tests and their owners over time.
- Prioritise vulnerabilities that are overdue against their remediation SLA.
- Combine compliance posture with live security telemetry in one place.

## Data streams

- **`test`**: Snapshot of every Vanta test with its status, owner and remediation state.
- **`vulnerability`**: Snapshot of open vulnerabilities aggregated by Vanta.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Vanta go to **Settings > Developer console** and create an application of type **Manage Vanta**.
2. Click **Generate client secret** and copy the **Client ID** and **Client secret**.
3. The integration requests the `vanta-api.all:read` scope only.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Vanta** and select it.
3. Click **Add Vanta**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Tests

Snapshot of every Vanta test with its status, owner and remediation state.

{{event "test"}}

{{fields "test"}}

### Vulnerabilities

Snapshot of open vulnerabilities aggregated by Vanta.

{{event "vulnerability"}}

{{fields "vulnerability"}}
