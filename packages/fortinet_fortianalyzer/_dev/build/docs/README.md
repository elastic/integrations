# Fortinet FortiAnalyzer Integration

The Fortinet FortiAnalyzer integration receives the logs that FortiAnalyzer **forwards** over syslog
([Log forwarding](https://docs.fortinet.com/document/fortianalyzer/7.4.3/administration-guide/621804/log-forwarding)). FortiAnalyzer
centralises the logs of many Fortinet products; forwarding them once from FortiAnalyzer avoids configuring every FortiGate, FortiMail
or FortiWeb separately. The package parses the Fortinet key=value format of any product, identifies the product from the device ID,
and maps the common fields (addresses, ports, users, actions, URLs, malware, attacks) to ECS. Product-specific fields are kept under
`fortinet_fortianalyzer.log.*`. This follows option (1) discussed in elastic/integrations#10160.

If you only forward FortiGate logs directly from the firewalls, keep using the Fortinet FortiGate integration.

## What you can do with it

- Receive FortiGate, FortiMail, FortiWeb and FortiProxy logs once, from FortiAnalyzer.
- Hunt across firewall, web filter, antivirus and WAF events with common ECS fields.
- Alert on admin login failures and malware or attack detections from any Fortinet device.

## Data streams

- **`log`**: All logs forwarded by FortiAnalyzer.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

FortiAnalyzer 7.x log forwarding in **Syslog** mode (not CEF). The forwarded FortiAnalyzer syslog header (`<pri>timestamp host`) is optional.

## Setup

1. In FortiAnalyzer go to **System Settings > Advanced > Log Forwarding** and click **Create New**.
2. Set **Remote Server Type** to **Syslog**, the address of your Elastic Agent and the port configured in this integration (default 9022).
3. Choose the devices and log types to forward, and enable **Reliable connection** to use TCP.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Fortinet FortiAnalyzer** and select it.
3. Click **Add Fortinet FortiAnalyzer**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Logs

All logs forwarded by FortiAnalyzer.

{{event "log"}}

{{fields "log"}}
