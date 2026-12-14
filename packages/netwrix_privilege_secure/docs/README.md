# Netwrix Privilege Secure Integration

The Netwrix Privilege Secure integration receives the events that
[Netwrix Privilege Secure](https://docs.netwrix.com/docs/privilegesecure/26_03/admin/configuration/siemserver) (for Access Management)
sends to a **SIEM server** with its built-in **CEF template**: just-in-time activity sessions (start and end, with the ephemeral account,
the target resource and the policy), console logins and failures, credential rotations and configuration changes. In a zero standing
privilege model these events are the authoritative record of who held which admin rights, on which server and when; in Elastic they can
be joined with the Windows and network events produced during the session.

## What you can do with it

- Know who held which admin rights, on which server and when (just-in-time sessions).
- Correlate privileged sessions with the Windows and network events they produced.
- Alert on PAM login failures and unexpected credential rotations.

## Data streams

- **`event`**: Netwrix Privilege Secure events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Netwrix Privilege Secure 4.x / 25.x / 26.x with the built-in **CEF** SIEM template.

## Setup

1. In Privilege Secure go to **Configuration > SIEM > SIEM Servers** and add a server.
2. Enter the address and port of your Elastic Agent (default 9024), the **TCP** or **UDP** server type and select the **CEF** template.
3. If TLS is required, configure the TCP input of this integration with a certificate (`tcp_options`).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Netwrix Privilege Secure** and select it.
3. Click **Add Netwrix Privilege Secure**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Events

Netwrix Privilege Secure events.

An example event for `event` looks as following:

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
        "dataset": "netwrix_privilege_secure.event",
        "namespace": "default",
        "type": "logs"
    },
    "destination": {
        "domain": "DC01.corp.example",
        "user": {
            "domain": "CORP",
            "name": "nps-jdoe-tmp"
        }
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
        "action": "ActivitySessionStarted",
        "category": [
            "session"
        ],
        "code": "ActivitySessionStarted",
        "dataset": "netwrix_privilege_secure.event",
        "id": "5e6f7a8b-0001-4c2d-9e0f-000000000001",
        "kind": "event",
        "module": "netwrix_privilege_secure",
        "severity": 5,
        "type": [
            "start"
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
            "priority": 134
        }
    },
    "message": "Activity session started",
    "netwrix_privilege_secure": {
        "event": {
            "cef_version": "0",
            "extensions": {
                "act": "Domain Admin Access",
                "cs1": "5e6f7a8b-0001-4c2d-9e0f-000000000001",
                "cs1Label": "SessionId",
                "cs2": "Tier0 Admins",
                "cs2Label": "Policy",
                "dhost": "DC01.corp.example",
                "duser": "CORP\\\\nps-jdoe-tmp",
                "msg": "Activity session started",
                "rt": "Dec 01 2026 10:00:00",
                "src": "10.0.1.20",
                "suser": "CORP\\\\jdoe"
            },
            "severity": "5",
            "syslog_header": "Dec  1 10:00:00 NPS01"
        }
    },
    "observer": {
        "product": "Privilege Secure",
        "vendor": "Netwrix",
        "version": "4.2.1"
    },
    "related": {
        "hosts": [
            "DC01.corp.example"
        ],
        "ip": [
            "10.0.1.20"
        ],
        "user": [
            "jdoe",
            "nps-jdoe-tmp"
        ]
    },
    "rule": {
        "name": "Domain Admin Access",
        "ruleset": "Tier0 Admins"
    },
    "source": {
        "ip": "10.0.1.20"
    },
    "tags": [
        "forwarded",
        "netwrix_privilege_secure-event"
    ],
    "user": {
        "domain": "CORP",
        "name": "jdoe"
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
| netwrix_privilege_secure.event.cef_version | Cef version as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.extensions.act | Act as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.extensions.cs1 | Cs1 as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.extensions.cs1Label | Cs1Label as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.extensions.cs2 | Cs2 as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.extensions.cs2Label | Cs2Label as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.extensions.dhost | Dhost as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.extensions.duser | Duser as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.extensions.msg | Msg as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.extensions.outcome | Outcome as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.extensions.rt | Rt as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.extensions.src | Src as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.extensions.suser | Suser as reported by Netwrix Privilege Secure. | keyword |
| netwrix_privilege_secure.event.severity | CEF severity (0-10). | keyword |
| netwrix_privilege_secure.event.syslog_header | Syslog header as reported by Netwrix Privilege Secure. | keyword |

