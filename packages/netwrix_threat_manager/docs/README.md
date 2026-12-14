# Netwrix Threat Manager Integration

The Netwrix Threat Manager integration receives the **threats** detected by
[Netwrix Threat Manager](https://docs.netwrix.com/docs/threatmanager/3_2/administration/configuration/integrations/siem) (formerly
StealthDEFEND) in Active Directory and on file servers: ransomware behaviour, Golden Ticket and Kerberoasting, abnormal sign-ins,
privilege escalation, mass deletions and more. Threat Manager sends them over syslog with its built-in **CEF template**; the package
parses the CEF header and extensions, keeps the labelled custom fields (threat ID, definition, event count, process) and maps users,
hosts, files and addresses to ECS so the threats can be correlated with Windows, identity and endpoint data.

## What you can do with it

- Bring ransomware, Golden Ticket and abnormal sign-in detections into Elastic Security.
- Pivot from a threat to the user, domain controller or file server involved.
- Prioritise threats by severity and event count.

## Data streams

- **`threat`**: Threats detected by Netwrix Threat Manager.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Netwrix Threat Manager 3.x with the **CEF template** (or **ISO CEF**, **Raw CEF**, **CEF rsyslog** templates).

## Setup

1. In Threat Manager go to **Configuration > Integrations > SIEM** and add a SIEM integration.
2. Enter the address and port of your Elastic Agent (default 9023), select **TCP** or **UDP** and the **CEF template**.
3. Add the integration as a response action to the threat types you want to forward (or to all threats).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Netwrix Threat Manager** and select it.
3. Click **Add Netwrix Threat Manager**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Threats

Threats detected by Netwrix Threat Manager.

An example event for `threat` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "netwrix_threat_manager.threat",
        "namespace": "default",
        "type": "logs"
    },
    "destination": {
        "domain": "DC01.corp.example"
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
            "threat"
        ],
        "code": "Abnormal Behavior",
        "dataset": "netwrix_threat_manager.threat",
        "id": "7c1d2e3f-0001-4a5b-8c9d-000000000001",
        "kind": "alert",
        "module": "netwrix_threat_manager",
        "severity": 8,
        "type": [
            "indicator"
        ]
    },
    "host": {
        "hostname": "DC01.corp.example"
    },
    "input": {
        "type": "udp"
    },
    "log": {
        "syslog": {
            "priority": 14
        }
    },
    "message": "User jsmith authenticated from an unusual location",
    "netwrix_threat_manager": {
        "threat": {
            "cef_version": "0",
            "event_count": 12,
            "extensions": {
                "cn1": "12",
                "cn1Label": "EventCount",
                "cs1": "7c1d2e3f-0001-4a5b-8c9d-000000000001",
                "cs1Label": "ThreatId",
                "cs2": "User authenticated from an unusual location",
                "cs2Label": "ThreatDefinition",
                "dhost": "DC01.corp.example",
                "msg": "User jsmith authenticated from an unusual location",
                "rt": "Dec 01 2026 10:00:00",
                "src": "198.51.100.66",
                "suser": "CORP\\\\jsmith"
            },
            "severity": "8",
            "syslog_header": "Dec  1 10:00:00 NTM-SERVER01"
        }
    },
    "observer": {
        "product": "Threat Manager",
        "vendor": "Netwrix",
        "version": "3.2.0"
    },
    "related": {
        "hosts": [
            "DC01.corp.example"
        ],
        "ip": [
            "198.51.100.66"
        ],
        "user": [
            "jsmith"
        ]
    },
    "rule": {
        "description": "User authenticated from an unusual location",
        "name": "Abnormal Behavior"
    },
    "source": {
        "ip": "198.51.100.66"
    },
    "tags": [
        "forwarded",
        "netwrix_threat_manager-threat"
    ],
    "user": {
        "domain": "CORP",
        "name": "jsmith"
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
| netwrix_threat_manager.threat.cef_version | Cef version as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.event_count | Number of events that make up the threat. | long |
| netwrix_threat_manager.threat.extensions.cn1 | Cn1 as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.cn1Label | Cn1Label as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.cs1 | Cs1 as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.cs1Label | Cs1Label as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.cs2 | Cs2 as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.cs2Label | Cs2Label as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.cs3 | Cs3 as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.cs3Label | Cs3Label as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.dhost | Dhost as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.filePath | FilePath as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.fname | Fname as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.msg | Msg as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.rt | Rt as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.src | Src as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.extensions.suser | Suser as reported by Netwrix Threat Manager. | keyword |
| netwrix_threat_manager.threat.severity | CEF severity (0-10). | keyword |
| netwrix_threat_manager.threat.syslog_header | Syslog header as reported by Netwrix Threat Manager. | keyword |

