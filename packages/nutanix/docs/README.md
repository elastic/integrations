# Nutanix Prism Central Integration

The Nutanix Prism Central integration collects alerts and audit events of every registered cluster from the
[Prism Central v4 Monitoring API](https://developers.nutanix.com/api-reference?namespace=monitoring&version=v4.0). Audits show who
changed VMs, networks, roles and policies; alerts show capacity, availability and security problems.

## What you can do with it

- Monitor Prism Central alerts across all registered clusters.
- Audit VM, network, role and policy changes per user.
- Correlate infrastructure alerts with application incidents.

## Data streams

- **`alert`**: Alerts raised by Prism Central and the registered clusters.
- **`audit`**: Audit trail of user and system operations.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Requires Prism Central pc.2024.3 or later (v4 APIs and API key authentication).

## Setup

1. In Prism Central open **Admin Center > IAM > Service Accounts** and create a service account.
2. Assign it a role with read access to alerts and audits (for example **Prism Viewer**).
3. Generate an **API key** for the service account and copy it.
4. Prism Central often uses a self-signed certificate: add your CA under **SSL Configuration**.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Nutanix Prism Central** and select it.
3. Click **Add Nutanix Prism Central**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Alerts

Alerts raised by Prism Central and the registered clusters.

An example event for `alert` looks as following:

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
        "dataset": "nutanix.alert",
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
            "host"
        ],
        "code": "A1015",
        "dataset": "nutanix.alert",
        "id": "6d1a0000-0000-4000-8000-000000000001",
        "kind": "alert",
        "module": "nutanix",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "Storage container ctr-01 space usage is at 92%.",
    "nutanix": {
        "alert": {
            "alert_type": "A1015",
            "classifications": [
                "Storage"
            ],
            "cluster_uuid": "00059f00-0000-0000-0000-000000000001",
            "creation_time": "2026-12-01T10:00:00.000Z",
            "ext_id": "6d1a0000-0000-4000-8000-000000000001",
            "impact_types": [
                "CAPACITY"
            ],
            "is_acknowledged": false,
            "is_resolved": false,
            "is_user_defined": false,
            "last_updated_time": "2026-12-01T10:00:00.000Z",
            "message": "Storage container ctr-01 space usage is at 92%.",
            "originating_cluster_uuid": "00059f00-0000-0000-0000-000000000001",
            "service_name": "aos",
            "severity": "WARNING",
            "source_entity": {
                "ext_id": "c7000000-0000-4000-8000-0000000000aa",
                "name": "ctr-01",
                "type": "storage_container"
            },
            "title": "Storage container space usage high"
        }
    },
    "orchestrator": {
        "cluster": {
            "id": "00059f00-0000-0000-0000-000000000001"
        }
    },
    "rule": {
        "name": "Storage container space usage high"
    },
    "tags": [
        "forwarded",
        "nutanix-alert"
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
| nutanix.alert.alert_type | Alert type as reported by Nutanix Prism Central. | keyword |
| nutanix.alert.classifications | Classifications as reported by Nutanix Prism Central. | keyword |
| nutanix.alert.cluster_uuid | Cluster uuid as reported by Nutanix Prism Central. | keyword |
| nutanix.alert.creation_time | Creation time as reported by Nutanix Prism Central. | date |
| nutanix.alert.ext_id | Ext id as reported by Nutanix Prism Central. | keyword |
| nutanix.alert.impact_types | Impact types as reported by Nutanix Prism Central. | keyword |
| nutanix.alert.is_acknowledged | Is acknowledged as reported by Nutanix Prism Central. | boolean |
| nutanix.alert.is_resolved | Is resolved as reported by Nutanix Prism Central. | boolean |
| nutanix.alert.is_user_defined | Is user defined as reported by Nutanix Prism Central. | boolean |
| nutanix.alert.last_updated_time | Last updated time as reported by Nutanix Prism Central. | date |
| nutanix.alert.message | Message as reported by Nutanix Prism Central. | keyword |
| nutanix.alert.originating_cluster_uuid | Originating cluster uuid as reported by Nutanix Prism Central. | keyword |
| nutanix.alert.service_name | Service name as reported by Nutanix Prism Central. | keyword |
| nutanix.alert.severity | Severity as reported by Nutanix Prism Central. | keyword |
| nutanix.alert.source_entity.ext_id | Ext id as reported by Nutanix Prism Central. | keyword |
| nutanix.alert.source_entity.name | Name as reported by Nutanix Prism Central. | keyword |
| nutanix.alert.source_entity.type | Type as reported by Nutanix Prism Central. | keyword |
| nutanix.alert.title | Title as reported by Nutanix Prism Central. | keyword |


### Audits

Audit trail of user and system operations.

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:10:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "nutanix.audit",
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
        "action": "UPDATE",
        "category": [
            "configuration"
        ],
        "dataset": "nutanix.audit",
        "id": "a0d10000-0000-4000-8000-000000000001",
        "kind": "event",
        "module": "nutanix",
        "outcome": "success",
        "type": [
            "change"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "VM 'vm-web-01' was powered off",
    "nutanix": {
        "audit": {
            "affected_entities": [
                {
                    "ext_id": "v0000000-0000-4000-8000-000000000001",
                    "name": "vm-web-01",
                    "type": "vm"
                }
            ],
            "cluster_reference": {
                "ext_id": "00059f00-0000-0000-0000-000000000001",
                "name": "PRD-CL01"
            },
            "creation_time": "2026-12-01T10:10:00.000Z",
            "ext_id": "a0d10000-0000-4000-8000-000000000001",
            "message": "VM 'vm-web-01' was powered off",
            "operation_end_time": "2026-12-01T10:10:00.000Z",
            "operation_start_time": "2026-12-01T10:09:58.000Z",
            "operation_type": "UPDATE",
            "parameters": [
                {
                    "param_name": "power_state",
                    "param_value": {
                        "string_value": "OFF"
                    }
                }
            ],
            "service_name": "Acropolis",
            "source_entity": {
                "ext_id": "v0000000-0000-4000-8000-000000000001",
                "name": "vm-web-01",
                "type": "vm"
            },
            "status": "SUCCEEDED",
            "user_reference": {
                "ext_id": "u0000000-0000-4000-8000-000000000001",
                "name": "admin"
            }
        }
    },
    "orchestrator": {
        "cluster": {
            "name": "PRD-CL01"
        }
    },
    "related": {
        "user": [
            "admin"
        ]
    },
    "tags": [
        "forwarded",
        "nutanix-audit"
    ],
    "user": {
        "id": "u0000000-0000-4000-8000-000000000001",
        "name": "admin"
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
| nutanix.audit.affected_entities | Affected entities as reported by Nutanix Prism Central. | flattened |
| nutanix.audit.cluster_reference.ext_id | Ext id as reported by Nutanix Prism Central. | keyword |
| nutanix.audit.cluster_reference.name | Name as reported by Nutanix Prism Central. | keyword |
| nutanix.audit.creation_time | Creation time as reported by Nutanix Prism Central. | date |
| nutanix.audit.ext_id | Ext id as reported by Nutanix Prism Central. | keyword |
| nutanix.audit.message | Message as reported by Nutanix Prism Central. | keyword |
| nutanix.audit.operation_end_time | Operation end time as reported by Nutanix Prism Central. | date |
| nutanix.audit.operation_start_time | Operation start time as reported by Nutanix Prism Central. | date |
| nutanix.audit.operation_type | Operation type as reported by Nutanix Prism Central. | keyword |
| nutanix.audit.parameters | Parameters as reported by Nutanix Prism Central. | flattened |
| nutanix.audit.service_name | Service name as reported by Nutanix Prism Central. | keyword |
| nutanix.audit.source_entity.ext_id | Ext id as reported by Nutanix Prism Central. | keyword |
| nutanix.audit.source_entity.name | Name as reported by Nutanix Prism Central. | keyword |
| nutanix.audit.source_entity.type | Type as reported by Nutanix Prism Central. | keyword |
| nutanix.audit.status | Status as reported by Nutanix Prism Central. | keyword |
| nutanix.audit.user_reference.ext_id | Ext id as reported by Nutanix Prism Central. | keyword |
| nutanix.audit.user_reference.name | Name as reported by Nutanix Prism Central. | keyword |

