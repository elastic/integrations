# Ubiquiti UniFi Integration

The Ubiquiti UniFi integration receives two kinds of syslog messages from UniFi gateways and the UniFi Network application:

- **UniFi Network SIEM events in CEF** (UniFi Network 9.x *SIEM Integration*): administrator access, threat detection and
  blocking (IDS/IPS), client connections, device and configuration events, with the `UNIFI*` custom extensions.
- **Gateway firewall logs** (`[WAN_LOCAL-D-…] IN=… OUT=… SRC=… DST=…`): rule matches with interfaces, addresses, ports and the
  accept/drop/reject action decoded from the rule name.

UniFi users have long been told to send these logs to the generic CEF or syslog inputs, where the `UNIFI*` keys and the firewall format are
not parsed (see elastic/integrations#14564 and discuss.elastic.co threads); this package ships the parsing and the ECS mapping.

## What you can do with it

- Parse UniFi IDS/IPS threats and admin access in ECS.
- Analyse gateway firewall rule matches (drop, reject, accept).
- Follow Wi-Fi client connections per network and access point.

## Data streams

- **`log`**: UniFi CEF events and gateway firewall logs.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

UniFi Network 9.x (CEF SIEM integration) and UniFi gateways (UDM, UDM Pro, UXG, UCG) with firewall rule logging enabled.

## Setup

1. In UniFi Network go to **Settings > CyberSecure > Traffic Logging** (or **Settings > System > Integrations**, depending on the version).
2. Enable **SIEM Server** (or **Activity Logging (Syslog)**), enter the address of your Elastic Agent and the port of this integration (default 9025).
3. Select the categories to send (Security, Admin, Clients, Devices...). To receive firewall rule matches, enable logging on the rules you need.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Ubiquiti UniFi** and select it.
3. Click **Add Ubiquiti UniFi**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Logs

UniFi CEF events and gateway firewall logs.

{{event "log"}}

{{fields "log"}}
