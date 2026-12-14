# Ivanti Device and Application Control Integration

The Ivanti Device and Application Control integration collects the events that the Device and Application Control client
[writes to the Windows event log](https://help.ivanti.com/ht/help/en_US/IDAC/vNow/log-explorer/device-control-windows-events.htm) on each
endpoint: denied and audited read/write access to USB and removable devices (with the device, the file, the user and the process),
Application Control execution blocks, shadowed files, quota and keylogger alerts, device attach and detach. Data exfiltration to USB media
and execution of unapproved tools can then be investigated together with the rest of the endpoint telemetry.

## What you can do with it

- Detect data copied to USB media and denied device access per user.
- Find blocked executions of unapproved tools on endpoints.
- Investigate exfiltration with the file, device, user and process involved.

## Data streams

- **`event`**: Device and Application Control client events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Ivanti Device and Application Control (formerly Lumension / HEAT Endpoint Management and Security Suite) clients on Windows.

## Setup

Install Elastic Agent on the Windows endpoints (or on a Windows Event Collector receiving their Application log).
The client writes its events to the **Application** log; change the channel if you forward them elsewhere. Events of other applications
that share the same event IDs are dropped by the pipeline.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Ivanti Device and Application Control** and select it.
3. Click **Add Ivanti Device and Application Control**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Events

Device and Application Control client events.

{{event "event"}}

{{fields "event"}}
