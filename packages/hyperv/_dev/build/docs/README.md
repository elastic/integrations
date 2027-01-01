# Microsoft Hyper-V Integration

The Microsoft Hyper-V integration collects the Hyper-V Virtual Machine Management Service (VMMS) and Worker admin event
channels from Hyper-V hosts: VM start, stop and shutdown, unexpected resets and device or configuration failures. The generic
Windows integration does not parse these channels (see elastic/integrations#16336).

## What you can do with it

- Track virtual machine starts, stops and shutdowns per host.
- Detect unexpected guest resets and device or power-on failures.
- Correlate VM lifecycle events with application incidents.

## Data streams

- **`vmms`**: Virtual Machine Management Service admin events (VM lifecycle, configuration).
- **`worker`**: Worker process admin events (guest resets, device and power-on failures).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

Install Elastic Agent on each Hyper-V host (or on a Windows Event Collector receiving these channels) and add the integration.
The channels collected are `Microsoft-Windows-Hyper-V-VMMS-Admin` and `Microsoft-Windows-Hyper-V-Worker-Admin`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Microsoft Hyper-V** and select it.
3. Click **Add Microsoft Hyper-V**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### VMMS events

Virtual Machine Management Service admin events (VM lifecycle, configuration).

{{event "vmms"}}

{{fields "vmms"}}

### Worker events

Worker process admin events (guest resets, device and power-on failures).

{{event "worker"}}

{{fields "worker"}}
