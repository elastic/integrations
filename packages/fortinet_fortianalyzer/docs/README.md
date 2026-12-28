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

An example event for `log` looks as following:

```json
{
    "@timestamp": "2026-12-01T09:00:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "fortinet_fortianalyzer.log",
        "namespace": "default",
        "type": "logs"
    },
    "destination": {
        "bytes": 5400,
        "ip": "203.0.113.5",
        "port": 443
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "snapshot": false,
        "version": "9.1.0"
    },
    "event": {
        "action": "accept",
        "category": [
            "network"
        ],
        "code": "0000000013",
        "dataset": "fortinet_fortianalyzer.log",
        "kind": "event",
        "module": "fortinet_fortianalyzer",
        "type": [
            "connection",
            "allowed"
        ]
    },
    "fortinet_fortianalyzer": {
        "log": {
            "action": "accept",
            "date": "2026-12-01",
            "duration": "12",
            "eventtime": "1796119200123456789",
            "level": "notice",
            "proto": "6",
            "subtype": "forward",
            "time": "10:00:00",
            "timestamp_local": "2026-12-01 10:00:00+0100",
            "type": "traffic",
            "tz": "+0100",
            "vd": "root"
        }
    },
    "input": {
        "type": "udp"
    },
    "log": {
        "syslog": {
            "priority": 189
        }
    },
    "network": {
        "protocol": "HTTPS",
        "transport": "tcp"
    },
    "observer": {
        "egress": {
            "interface": {
                "name": "wan1"
            }
        },
        "ingress": {
            "interface": {
                "name": "port1"
            }
        },
        "name": "FGT-HQ",
        "product": "FortiGate",
        "serial_number": "FG100FTK19000001",
        "type": "firewall",
        "vendor": "Fortinet"
    },
    "related": {
        "hosts": [
            "FGT-HQ"
        ],
        "ip": [
            "10.1.1.10",
            "203.0.113.5"
        ],
        "user": [
            "jdoe"
        ]
    },
    "rule": {
        "id": "12",
        "name": "LAN-to-WAN"
    },
    "source": {
        "bytes": 1200,
        "ip": "10.1.1.10",
        "port": 51234
    },
    "tags": [
        "forwarded",
        "fortinet_fortianalyzer-log"
    ],
    "user": {
        "name": "jdoe"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| fortinet_fortianalyzer.log.action | Action as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.catdesc | Catdesc as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.date | Date as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.dtype | Dtype as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.duration | Duration as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.eventtime | Eventtime as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.eventtype | Eventtype as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.forwarder | Host name of the FortiAnalyzer that forwarded the log, when present. | keyword |
| fortinet_fortianalyzer.log.http_host | Http host as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.level | Level as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.logdesc | Logdesc as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.main_type | Main type as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.method | Method as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.msg_id | Msg id as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.policy | Policy as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.pri | Pri as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.proto | Proto as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.session_id | Session id as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.severity_level | Severity level as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.sn | Sn as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.status | Status as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.sub_type | Sub type as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.subtype | Fortinet log subtype. | keyword |
| fortinet_fortianalyzer.log.time | Time as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.timestamp_local | Timestamp local as reported by FortiAnalyzer. | date |
| fortinet_fortianalyzer.log.timezone | Timezone as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.type | Fortinet log type (traffic, utm, event, attack...). | keyword |
| fortinet_fortianalyzer.log.tz | Tz as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.ui | Ui as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.vd | Vd as reported by FortiAnalyzer. | keyword |
| fortinet_fortianalyzer.log.virus | Virus as reported by FortiAnalyzer. | keyword |
| input.type | Type of filebeat input. | keyword |
| log.source.address | Source address from which the log event was read / sent from. | keyword |

