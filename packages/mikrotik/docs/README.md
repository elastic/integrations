# MikroTik RouterOS Integration

The MikroTik RouterOS integration receives RouterOS remote syslog and parses firewall rule matches (with `log=yes`),
logins and login failures (Winbox, SSH, web, API), DHCP leases and configuration changes into ECS. Today MikroTik's own guide
asks Elastic users to paste grok patterns into a custom pipeline; this package ships the parsing and field mappings.

## What you can do with it

- Search firewall rule matches by source, destination, port and interface.
- Detect login failures on Winbox, SSH and the web interface.
- Track DHCP leases and configuration changes on your routers.

## Data streams

- **`log`**: All RouterOS log topics sent over syslog.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

RouterOS 6.x and 7.x with BSD syslog remote logging (`bsd-syslog=yes`) or the default RouterOS remote format.

## Setup

On the router (replace the address with your Elastic Agent):

```
/system logging action add name=elastic target=remote remote=10.0.0.2 remote-port=9514 bsd-syslog=yes syslog-facility=local0
/system logging add action=elastic topics=info
/system logging add action=elastic topics=warning
/system logging add action=elastic topics=error
/system logging add action=elastic topics=critical
/system logging add action=elastic topics=firewall
```

Enable `log=yes` (and optionally `log-prefix`) on the firewall rules you want to see.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **MikroTik RouterOS** and select it.
3. Click **Add MikroTik RouterOS**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Logs

All RouterOS log topics sent over syslog.

An example event for `log` looks as following:

```json
{
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "mikrotik.log",
        "namespace": "default",
        "type": "logs"
    },
    "destination": {
        "ip": "192.0.2.1",
        "port": 22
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
        "action": "firewall-match",
        "category": [
            "network"
        ],
        "dataset": "mikrotik.log",
        "kind": "event",
        "module": "mikrotik",
        "type": [
            "connection"
        ]
    },
    "host": {
        "hostname": "MikroTik"
    },
    "input": {
        "type": "udp"
    },
    "log": {
        "syslog": {
            "priority": 134
        }
    },
    "message": "input: in:ether1 out:(unknown 0), connection-state:new src-mac 00:11:22:33:44:55, proto TCP (SYN), 203.0.113.5:51234->192.0.2.1:22, len 60",
    "mikrotik": {
        "log": {
            "firewall": {
                "chain": "input",
                "connection_state": "new",
                "protocol_details": "SYN"
            },
            "syslog_timestamp": "Dec  1 10:00:00",
            "topic_list": [
                "firewall",
                "info"
            ],
            "topics": "firewall,info"
        }
    },
    "network": {
        "bytes": 60,
        "transport": "tcp"
    },
    "observer": {
        "egress": {
            "interface": {
                "name": "(unknown 0)"
            }
        },
        "hostname": "MikroTik",
        "ingress": {
            "interface": {
                "name": "ether1"
            }
        },
        "product": "RouterOS",
        "type": "router",
        "vendor": "MikroTik"
    },
    "related": {
        "hosts": [
            "MikroTik"
        ],
        "ip": [
            "203.0.113.5",
            "192.0.2.1"
        ]
    },
    "source": {
        "ip": "203.0.113.5",
        "mac": "00-11-22-33-44-55",
        "port": 51234
    },
    "tags": [
        "forwarded",
        "mikrotik-log"
    ]
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.source.address | Source address from which the log event was read / sent from. | keyword |
| mikrotik.log.dhcp.server | Server as reported by MikroTik RouterOS. | keyword |
| mikrotik.log.firewall.chain | Chain as reported by MikroTik RouterOS. | keyword |
| mikrotik.log.firewall.connection_state | Connection state as reported by MikroTik RouterOS. | keyword |
| mikrotik.log.firewall.prefix | Prefix as reported by MikroTik RouterOS. | keyword |
| mikrotik.log.firewall.protocol_details | Protocol details as reported by MikroTik RouterOS. | keyword |
| mikrotik.log.service | Service as reported by MikroTik RouterOS. | keyword |
| mikrotik.log.syslog_timestamp | Syslog timestamp as reported by MikroTik RouterOS. | keyword |
| mikrotik.log.topic_list | Topic list as reported by MikroTik RouterOS. | keyword |
| mikrotik.log.topics | Topics as reported by MikroTik RouterOS. | keyword |

