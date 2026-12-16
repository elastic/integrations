{{- generatedHeader }}
# Quad Miners Network Blackbox Integration for Elastic

## Overview

The Quad Miners Network Blackbox integration for Elastic collects logs from Quad Miners Network Blackbox (NBB), a network detection and response (NDR) appliance that records full network traffic and detects threats in it. NBB sends its detection, session, DNS metadata, audit, and health logs as CEF over syslog. This integration receives those logs with Elastic Agent, maps them to the Elastic Common Schema (ECS), and ships dashboards for security analysts.

### Compatibility

This integration was tested with NBB version 5.5 sending CEF over syslog.

It requires Kibana 8.13.0 or later (including 9.x) and works with a Basic license.

### How it works

NBB forwards logs to a syslog destination. Elastic Agent listens on a UDP (default) or TCP port and receives the logs. The integration's ingest pipeline parses the CEF header and extensions, converts NBB timestamps, adds geo and ASN information for public IP addresses, and maps the fields to ECS.

If you set the NBB Console URL, each packet rule event also gets a link (`event.reference`) that opens the packet detail view of the event in the NBB web console. The link opens in a browser that is already logged in to NBB; it carries no credentials.

## What data does this integration collect?

The integration collects the following NBB log types into the `logs-quadminers_network_blackbox.log-*` data stream. The log type is stored in `quadminers_network_blackbox.log.type` and `event.action`.

* `signature_rule`: Signature (IDS) rule detections.
* `packet_rule`: Packet rule detections, such as policy violations and non-standard protocol use.
* `scenario_rule`: Scenario (correlation) rule detections.
* `session`: Network session records.
* `meta`: Application metadata, such as DNS queries.
* `audit_log`: User activity in the NBB web console.
* `system_cpu`, `system_memory`, `system_disk`, `system_traffic`: Appliance health and traffic statistics.

### Supported use cases

* Monitor NBB threat detections in Elastic alongside your other security data.
* Investigate a detection and open the original packets in NBB with one click from the Packet Detail dashboard.
* Find DNS tunneling and other suspicious DNS activity from NBB DNS metadata.
* Audit who viewed packets or changed settings in the NBB console.
* Watch the health of NBB appliances (CPU, memory, disk, traffic).

## What do I need to use this integration?

* Elastic Stack 8.13.0 or later, self-managed or Elastic Cloud.
* Elastic Agent installed on a host that NBB can reach over the network.
* Administrator access to the NBB web console to configure syslog forwarding.

## How do I deploy this integration?

### Agent-based deployment

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html). You can install only one Elastic Agent per host.

Elastic Agent is required to stream data from the syslog receiver and ship the data to Elastic, where the events will then be processed via the integration's ingest pipelines.

### Set up steps in Quad Miners Network Blackbox

1. Log in to the NBB web console as an administrator.
2. Add a syslog destination:
   - Destination address: the IP address of the host running Elastic Agent.
   - Port: the port configured in the integration (default `9514`).
   - Protocol: UDP (default) or TCP, matching the integration input you enable.
   - Format: CEF.
3. Select the log types to forward. To fill all dashboards, forward detection logs (signature, packet, and scenario rules), session, meta, audit, and system logs.
4. Enable the destination.

Make sure that firewalls between NBB and the Elastic Agent host allow the chosen port.

### Set up steps in Kibana

1. In Kibana, go to **Management > Integrations**.
2. Search for **Quad Miners Network Blackbox** and select it.
3. Click **Add Quad Miners Network Blackbox**.
4. Configure the integration:
   - **NBB Console URL** (optional): Base URL of the NBB web console, for example `https://nbb.example.com`. Used to build the packet detail link in `event.reference`. Leave empty to disable the link.
   - **Collect NBB logs via UDP** (enabled by default): Set **Listen Address** (default `0.0.0.0`) and **Listen Port** (default `9514`).
   - **Collect NBB logs via TCP** (disabled by default): Enable it instead of UDP if NBB sends syslog over TCP. Set the listen address and port.
   - **Preserve original event**: Keep a raw copy of each log in `event.original`.
5. Select the agent policy of the Elastic Agent that will receive the logs, and save the integration.

### Validation

1. Make NBB send logs. Health logs (`system_cpu`, `system_memory`, `system_disk`) are sent periodically, so they arrive first. Detection logs arrive when NBB detects matching traffic.
2. In Kibana, go to **Discover** and filter on `data_stream.dataset : "quadminers_network_blackbox.log"`.
3. Open the **[Logs Quad Miners Network Blackbox] Overview** dashboard. The other dashboards (Security Event Analysis, Threats Analysis, DNS Meta Analysis, Packet Detail) are linked from its top.
4. If you set the NBB Console URL, open the **Packet Detail** dashboard and click a link in the table to open the packet detail view in NBB. Links are added to `packet_rule` events.

## Troubleshooting

- No data is being collected: Check that the NBB syslog destination points to the Elastic Agent host and port, that the protocol (UDP or TCP) matches the enabled input, and that no firewall blocks the port.
- Only health logs arrive: Check that the other log types are selected for forwarding in the NBB syslog destination. Detection logs arrive only when NBB detects matching traffic.
- The DNS Meta Analysis dashboard is empty: Check that NBB is configured to forward `meta` logs.
- The packet detail link is missing: Set the NBB Console URL in the integration settings. The link is added only to `packet_rule` events received after the change, and only to IPv4 events.
- The packet detail link is shown as plain text in Discover: The Packet Detail dashboard shows the link as clickable. To make it clickable in Discover with the `logs-*` data view, set the format of the `event.reference` field to URL.
- Events have the `nbb_fragment` tag: A log was cut before the end, usually because it was larger than the maximum message size. Increase **Max Message Size** in the advanced input settings, or use TCP.

## Performance and scaling

NBB sends one syslog message per event. Detection and session volume depends on the monitored traffic. For high volumes, use TCP or run more than one Elastic Agent behind a load balancer.

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### Inputs used

{{ inputDocs }}

### Data streams

#### log

The `log` data stream provides events from Quad Miners Network Blackbox of the following types: signature, packet, and scenario rule detections, sessions, DNS metadata, audit logs, and appliance health logs.

##### log fields

{{ fields "log" }}

##### log sample event

{{ event "log" }}

{{ ilm }}

{{ transform }}
