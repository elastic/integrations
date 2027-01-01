# Illumio Core Integration

The Illumio Core integration receives **audit events** that the Policy Compute Engine (PCE) forwards over syslog in
JSON: administrator sign-ins and failures, security policy and rule changes (with the before/after values), and VEN agent events
such as firewall tampering. Micro-segmentation policy is a security control; changes and tampering need to be audited next to the
rest of the infrastructure. Traffic flow summaries are not covered in this version.

## What you can do with it

- Audit changes to segmentation rules and policies, with before and after values.
- Alert on VEN firewall tampering on protected workloads.
- Detect failed sign-ins to the PCE console.

## Data streams

- **`audit`**: PCE audit events (JSON).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Illumio Core PCE 21.5 and later with syslog forwarding in JSON (RFC 5424).

## Setup

1. In the PCE web console go to **Settings > Event Settings** and select the **JSON** format.
2. Under **Syslog Destinations**, add the address of your Elastic Agent and the port of this integration (default 9027), UDP or TCP (TCP or TLS recommended).
3. Select **Audit Events** for this destination.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Illumio Core** and select it.
3. Click **Add Illumio Core**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit events

PCE audit events (JSON).

{{event "audit"}}

{{fields "audit"}}
