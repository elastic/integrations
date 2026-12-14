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

An example event for `log` looks as following:

```json
{
    "@timestamp": "1900-12-01T10:00:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "unifi.log",
        "namespace": "default",
        "type": "logs"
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
        "category": [
            "iam"
        ],
        "code": "544",
        "dataset": "unifi.log",
        "kind": "event",
        "module": "unifi",
        "severity": 1,
        "type": [
            "access"
        ]
    },
    "input": {
        "type": "udp"
    },
    "log": {
        "syslog": {
            "priority": 14
        }
    },
    "message": "Jane Doe accessed UniFi Network using the web. Source IP: 192.0.2.10",
    "observer": {
        "name": "UDM-Pro",
        "product": "UniFi Network",
        "vendor": "Ubiquiti",
        "version": "9.0.114"
    },
    "related": {
        "hosts": [
            "UDM-Pro"
        ],
        "ip": [
            "192.0.2.10"
        ],
        "user": [
            "Jane Doe"
        ]
    },
    "source": {
        "ip": "192.0.2.10"
    },
    "tags": [
        "forwarded",
        "unifi-log"
    ],
    "unifi": {
        "log": {
            "cef_version": "0",
            "extensions": {
                "UNIFIaccessMethod": "web",
                "UNIFIadmin": "Jane Doe",
                "UNIFIcategory": "System",
                "UNIFIhost": "UDM-Pro",
                "UNIFIsubCategory": "Admin",
                "msg": "Jane Doe accessed UniFi Network using the web. Source IP: 192.0.2.10",
                "src": "192.0.2.10"
            },
            "severity": "1",
            "syslog_timestamp": "Dec  1 10:00:00"
        }
    },
    "user": {
        "name": "Jane Doe"
    }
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
| unifi.log.cef_version | Cef version as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIaccessMethod | UNIFIaccessMethod as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIadmin | UNIFIadmin as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIcategory | UNIFIcategory as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIclientAlias | UNIFIclientAlias as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIclientIp | UNIFIclientIp as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIclientMac | UNIFIclientMac as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIdeviceName | UNIFIdeviceName as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIhost | UNIFIhost as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIipsSignature | UNIFIipsSignature as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIipsSignatureId | UNIFIipsSignatureId as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIrisk | UNIFIrisk as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIsubCategory | UNIFIsubCategory as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIwifiBand | UNIFIwifiBand as reported by UniFi Network. | keyword |
| unifi.log.extensions.UNIFIwifiName | UNIFIwifiName as reported by UniFi Network. | keyword |
| unifi.log.extensions.act | Act as reported by UniFi Network. | keyword |
| unifi.log.extensions.dpt | Dpt as reported by UniFi Network. | keyword |
| unifi.log.extensions.dst | Dst as reported by UniFi Network. | keyword |
| unifi.log.extensions.msg | Msg as reported by UniFi Network. | keyword |
| unifi.log.extensions.proto | Proto as reported by UniFi Network. | keyword |
| unifi.log.extensions.spt | Spt as reported by UniFi Network. | keyword |
| unifi.log.extensions.src | Src as reported by UniFi Network. | keyword |
| unifi.log.firewall.action_code | Action code from the rule name (A = accept, D = drop, R = reject). | keyword |
| unifi.log.firewall.chain | Chain as reported by UniFi Network. | keyword |
| unifi.log.firewall.mac | Mac as reported by UniFi Network. | keyword |
| unifi.log.firewall.rule | Name of the firewall rule that matched. | keyword |
| unifi.log.severity | Severity as reported by UniFi Network. | keyword |
| unifi.log.syslog_timestamp | Syslog timestamp as reported by UniFi Network. | keyword |

