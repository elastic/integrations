{{- generatedHeader }}
# Log Event Extended Format (LEEF) Integration for Elastic

## Overview

The Log Event Extended Format (LEEF) integration collects events in IBM's LEEF format from any product that can emit it, and maps them to the Elastic Common Schema (ECS). LEEF is common for security products that forward events to a SIEM, such as firewalls, proxies, intrusion detection systems and endpoint agents.

### Compatibility

The integration parses LEEF 1.0 and LEEF 2.0 as described in the IBM LEEF guide. It doesn't depend on a specific vendor or product.

### How it works

Elastic Agent receives LEEF events over syslog (TCP, with optional TLS, or UDP) or reads them from log files. An ingest pipeline in Elasticsearch then:

- removes an optional syslog header (RFC 3164 or RFC 5424) and keeps its host name, application name, process ID and time stamp
- parses the LEEF header into the vendor, product, product version and event ID
- splits the event attributes using the delimiter that the record declares
- maps the predefined LEEF attributes to ECS fields and keeps all other attributes in `leef.attributes`

## What data does this integration collect?

The integration collects LEEF events into the `log` data stream (`logs-leef.log-*`).

The header fields and predefined attributes are mapped as follows:

| LEEF | ECS field |
|------|-----------|
| Vendor, Product, Version | `observer.vendor`, `observer.product`, `observer.version` |
| EventID | `event.code` |
| `devTime` (with `devTimeFormat`, `calLanguage`, `calCountryOrRegion`) | `@timestamp` |
| `src`, `dst` | `source.address`/`source.ip`, `destination.address`/`destination.ip` |
| `srcPort`, `dstPort` | `source.port`, `destination.port` |
| `srcPostNAT`, `dstPostNAT`, `srcPostNATPort`, `dstPostNATPort` | `source.nat.ip`, `destination.nat.ip`, `source.nat.port`, `destination.nat.port` |
| `srcMAC`, `dstMAC` | `source.mac`, `destination.mac` |
| `srcBytes`, `dstBytes` | `source.bytes`, `destination.bytes` |
| `srcPackets`, `dstPackets`, `totalPackets` | `source.packets`, `destination.packets`, `network.packets` |
| `proto` | `network.transport` (name) or `network.iana_number` (number) |
| `sev` | `event.severity` |
| `usrName` | `user.name` |
| `url` | `url.original` |

All other attributes, including vendor-specific ones and `cat`, are stored with their original names in the `leef.attributes` field, which has the `flattened` type.

### Supported use cases

Use this integration to bring events from products that only offer LEEF output into Elastic Security and Observability, for example when replacing an IBM QRadar deployment. The ECS mapping makes the source, destination, network and user information available to detection rules, dashboards and Discover without a product-specific integration.

When a dedicated Elastic integration exists for a product, prefer it: it maps the product's vendor-specific attributes and event categories in more detail.

## What do I need to use this integration?

- Elastic Agent installed on a host that the LEEF sources can reach over the network, or that can read the files with LEEF events.
- A product that sends events in LEEF 1.0 or 2.0, one event per line or syslog message.

## How do I deploy this integration?

### Agent-based deployment

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

Elastic Agent is required to receive syslog data over TCP or UDP and to read files. It ships the events to Elasticsearch, where the ingest pipeline parses them.

### Set up steps in the LEEF source

Configure the product to send LEEF events over syslog to the host and port of the Elastic Agent (TCP or UDP port `9514` by default), or to write them to files that the Elastic Agent can read.

- Use TCP when possible. Over TCP, the integration expects octet-counted framing (RFC 6587) by default; for line-delimited messages, set `framing: delimiter` in **Custom TCP Options**.
- Configure TLS on the TCP input with the **SSL Configuration** option to encrypt the events in transit.

### Set up steps in Kibana

1. In Kibana, go to **Management > Integrations**.
2. Search for **LEEF** and select the integration.
3. Click **Add Log Event Extended Format (LEEF)**.
4. Enable the inputs you need (TCP, UDP or files) and configure the listen address and port, or the file paths.
5. Set **Timezone Offset** to the time zone of the sources if their time stamps don't contain a time zone.
6. Save the integration and add it to an Elastic Agent policy.

### Validation

1. Send a test event to the Elastic Agent, for example with `logger`:

   ```sh
   logger --tcp --octet-count --server <agent host> --port 9514 'LEEF:2.0|ExampleCorp|ExampleProduct|1.0|test|^|src=192.0.2.1^dst=198.51.100.1^usrName=alice'
   ```

2. In Kibana, open **Discover**, select the `logs-*` data view and filter on `data_stream.dataset : "leef.log"`.
3. Check that the event has `observer.vendor`, `source.ip`, `destination.ip` and `user.name` set.

## Troubleshooting

For help with Elastic ingest tools, check [Common problems](https://www.elastic.co/docs/troubleshoot/ingest/fleet/common-problems).

- **Events have `event.kind: pipeline_error`**: the message doesn't contain a LEEF record (`LEEF:<version>|`), or a LEEF 2.0 header declares a delimiter that is neither a single character nor a valid hex value. Check `error.message` and `event.original`.
- **Attributes end up in the wrong field**: the source probably uses a delimiter other than the one declared in the header. LEEF 1.0 requires tabs; when a LEEF 1.0 event contains no tab, the pipeline splits on spaces.
- **Wrong `@timestamp`**: if `devTime` is missing, the syslog time stamp is used; if both are missing, the time the event was received. Set **Timezone Offset** for sources that send local time without a time zone. A `devTime` value that can't be parsed with `devTimeFormat` is kept in `leef.attributes` and reported in `error.message`.
- **Unparsed syslog header**: if the text before the LEEF record isn't a recognized syslog header, it is stored in `leef.syslog_header`.

## Performance and scaling

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

Over UDP, raise `read_buffer` in **Custom UDP Options** for high event rates to avoid dropped packets. For large events, raise `max_message_size` on both inputs.

## Reference

### Inputs used

{{ inputDocs }}

### Vendor documentation links

- [IBM QRadar: Log Event Extended Format (LEEF) guide](https://www.ibm.com/docs/en/dsm?topic=leef-overview)

### Data streams

#### log

The `log` data stream contains LEEF 1.0 and 2.0 events.

##### log fields

{{ fields "log" }}

##### log sample event

{{ event "log" }}
