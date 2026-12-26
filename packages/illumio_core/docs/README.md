# Illumio Core Integration

The Illumio Core integration receives **audit events** that the Policy Compute Engine (PCE) forwards over syslog in
JSON: administrator sign-ins and failures, security policy and rule changes (with the before/after values), and VEN agent events
such as firewall tampering. Micro-segmentation policy is a security control; changes and tampering need to be audited next to the
rest of the infrastructure. Traffic flow summaries are not covered in this version.

## What you can do with it

- Audit changes to segmentation rules and policies, with before and after values.
- Alert on VEN firewall tampering on protected workloads.
- Detect failed sign-ins to the PCE console.

## Data streams

- **`audit`**: PCE audit events (JSON).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Illumio Core PCE 21.5 and later with syslog forwarding in JSON (RFC 5424).

## Setup

1. In the PCE web console go to **Settings > Event Settings** and select the **JSON** format.
2. Under **Syslog Destinations**, add the address of your Elastic Agent and the port of this integration (default 9027), UDP or TCP (TCP or TLS recommended).
3. Select **Audit Events** for this destination.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Illumio Core** and select it.
3. Click **Add Illumio Core**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit events

PCE audit events (JSON).

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.120Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "illumio_core.audit",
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
        "action": "user.sign_in",
        "category": [
            "authentication"
        ],
        "dataset": "illumio_core.audit",
        "id": "/orgs/1/events/5c3a2b10-1d2e-4f50-9a8b-0c1d2e3f4a01",
        "kind": "event",
        "module": "illumio_core",
        "outcome": "success",
        "severity": 6,
        "type": [
            "start"
        ]
    },
    "http": {
        "request": {
            "method": "POST"
        },
        "response": {
            "status_code": 302
        }
    },
    "illumio_core": {
        "audit": {
            "action": {
                "api_endpoint": "/login/users/sign_in",
                "api_method": "POST",
                "http_status_code": 302,
                "src_ip": "203.0.113.10",
                "uuid": "a1b2c3d4-0000-4000-8000-000000000001"
            },
            "created_by": {
                "user": {
                    "href": "/users/12",
                    "username": "jane@example.com"
                }
            },
            "event_type": "user.sign_in",
            "href": "/orgs/1/events/5c3a2b10-1d2e-4f50-9a8b-0c1d2e3f4a01",
            "notifications": [
                {
                    "info": {
                        "user": {
                            "href": "/users/12",
                            "username": "jane@example.com"
                        }
                    },
                    "notification_type": "user.login_session_created",
                    "uuid": "b1b2c3d4-0000-4000-8000-000000000001"
                }
            ],
            "pce_fqdn": "pce01.example.com",
            "severity": "info",
            "status": "success",
            "timestamp": "2026-12-01T10:00:00.120Z",
            "version": 2
        }
    },
    "input": {
        "type": "udp"
    },
    "log": {
        "syslog": {
            "appname": "illumio_pce/audit_events",
            "priority": 14
        }
    },
    "observer": {
        "hostname": "pce01.example.com",
        "product": "Illumio Core",
        "vendor": "Illumio"
    },
    "related": {
        "hosts": [
            "pce01.example.com"
        ],
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "jane@example.com"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "illumio_core-audit"
    ],
    "url": {
        "path": "/login/users/sign_in"
    },
    "user": {
        "name": "jane@example.com"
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
| illumio_core.audit.action.api_endpoint | Api endpoint as reported by Illumio Core. | keyword |
| illumio_core.audit.action.api_method | Api method as reported by Illumio Core. | keyword |
| illumio_core.audit.action.errors | Errors as reported by Illumio Core. | flattened |
| illumio_core.audit.action.http_status_code | Http status code as reported by Illumio Core. | long |
| illumio_core.audit.action.src_ip | Src ip as reported by Illumio Core. | keyword |
| illumio_core.audit.action.uuid | Uuid as reported by Illumio Core. | keyword |
| illumio_core.audit.created_by | Who created the event: user, agent, service account or system. | flattened |
| illumio_core.audit.event_type | Illumio event type (resource.verb, for example sec_rule.create). | keyword |
| illumio_core.audit.href | Href as reported by Illumio Core. | keyword |
| illumio_core.audit.notifications | Notifications attached to the event. | flattened |
| illumio_core.audit.pce_fqdn | FQDN of the PCE that generated the event. | keyword |
| illumio_core.audit.resource_changes | Resources changed by the event with before and after values. | flattened |
| illumio_core.audit.severity | Severity as reported by Illumio Core. | keyword |
| illumio_core.audit.status | success or failure (null for system events). | keyword |
| illumio_core.audit.timestamp | Timestamp as reported by Illumio Core. | date |
| illumio_core.audit.version | Version as reported by Illumio Core. | long |
| input.type | Type of filebeat input. | keyword |
| log.source.address | Source address from which the log event was read / sent from. | keyword |

