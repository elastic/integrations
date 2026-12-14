# Automox Integration

The Automox integration collects the console **audit trail** from the
[Automox Audit Trail API](https://developer.automox.com/openapi/audit-trail/overview): console sign-ins (including MFA failures),
policy and worklet changes, device actions and user and role management. Events are delivered by Automox in the
[OCSF](https://schema.ocsf.io/) schema and mapped to ECS. Patch and endpoint management consoles can push code to every device in the
fleet, so their audit trail deserves the same monitoring as a domain controller.

## What you can do with it

- Audit console sign-ins and MFA failures.
- Track policy and worklet changes that push code to the fleet.
- Detect unexpected user and role changes.

## Data streams

- **`audit`**: Automox console audit events in OCSF format.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Automox console go to **Settings > Secrets & Keys** and create an API key (a Global API key with access to the organization).
2. Copy the organization UUID (**Settings > Organization**).
3. The integration reads one day at a time with the API cursor, so restarts do not lose or duplicate events.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Automox** and select it.
3. Click **Add Automox**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit trail

Automox console audit events in OCSF format.

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.123Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "automox": {
        "audit": {
            "activity_id": 1,
            "activity_name": "Logon",
            "actor": {
                "user": {
                    "email_addr": "jane@example.com",
                    "name": "Jane Doe",
                    "uid": "4410"
                }
            },
            "category_name": "Identity & Access Management",
            "category_uid": 3,
            "class_name": "Authentication",
            "class_uid": 3002,
            "http_request": {
                "user_agent": "Mozilla/5.0"
            },
            "message": "User logged in to the Automox console",
            "metadata": {
                "product": {
                    "name": "Automox Console",
                    "vendor_name": "Automox"
                },
                "uid": "6672200dd10935351f936391",
                "version": "1.1.0"
            },
            "severity": "Informational",
            "severity_id": 1,
            "src_endpoint": {
                "ip": "203.0.113.10"
            },
            "status": "Success",
            "status_id": 1,
            "time": 1796119200123,
            "type_name": "Authentication: Logon",
            "type_uid": 300201
        }
    },
    "data_stream": {
        "dataset": "automox.audit",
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
        "action": "logon",
        "category": [
            "authentication"
        ],
        "code": "300201",
        "dataset": "automox.audit",
        "id": "6672200dd10935351f936391",
        "kind": "event",
        "module": "automox",
        "outcome": "success",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "User logged in to the Automox console",
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "jane@example.com",
            "Jane Doe"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "automox-audit"
    ],
    "user": {
        "email": "jane@example.com",
        "id": "4410",
        "name": "Jane Doe"
    },
    "user_agent": {
        "original": "Mozilla/5.0"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| automox.audit.activity_id | Activity id as reported by Automox. | keyword |
| automox.audit.activity_name | Activity name as reported by Automox. | keyword |
| automox.audit.actor.user.email_addr | Email addr as reported by Automox. | keyword |
| automox.audit.actor.user.name | Name as reported by Automox. | keyword |
| automox.audit.actor.user.uid | Uid as reported by Automox. | keyword |
| automox.audit.category_name | Category name as reported by Automox. | keyword |
| automox.audit.category_uid | Category uid as reported by Automox. | keyword |
| automox.audit.class_name | Class name as reported by Automox. | keyword |
| automox.audit.class_uid | OCSF class UID. | keyword |
| automox.audit.http_request.user_agent | User agent as reported by Automox. | keyword |
| automox.audit.message | Message as reported by Automox. | keyword |
| automox.audit.metadata.product.name | Name as reported by Automox. | keyword |
| automox.audit.metadata.product.vendor_name | Vendor name as reported by Automox. | keyword |
| automox.audit.metadata.uid | Unique ID of the event (also used as the API cursor). | keyword |
| automox.audit.metadata.version | Version as reported by Automox. | keyword |
| automox.audit.severity | Severity as reported by Automox. | keyword |
| automox.audit.severity_id | Severity id as reported by Automox. | keyword |
| automox.audit.src_endpoint.ip | Ip as reported by Automox. | keyword |
| automox.audit.status | Status as reported by Automox. | keyword |
| automox.audit.status_detail | Status detail as reported by Automox. | keyword |
| automox.audit.status_id | Status id as reported by Automox. | keyword |
| automox.audit.time | Time as reported by Automox. | long |
| automox.audit.type_name | Type name as reported by Automox. | keyword |
| automox.audit.type_uid | OCSF type UID. | keyword |
| automox.audit.web_resources | Web resources as reported by Automox. | flattened |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

