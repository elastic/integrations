# Lacework FortiCNAPP Integration

The Lacework FortiCNAPP integration collects **alerts** from the [Lacework API v2](https://docs.fortinet.com/document/forticnapp/latest/api-reference/932048)
(`GET /api/v2/Alerts`): anomalies and policy violations across cloud accounts, workloads, containers and identities, with their
severity, status and the entities involved. One feed covers every Lacework surface, so the SOC can triage cloud detections next to
endpoint, identity and network events in Elastic Security.

## What you can do with it

- Triage cloud, workload and container detections in Elastic Security.
- Correlate cloud alerts with identity and endpoint activity.
- Track open and closed alerts by severity over time.

## Data streams

- **`alert`**: Lacework alerts with severity, status and entities.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Lacework FortiCNAPP (formerly Lacework) API v2.

## Setup

1. In the Lacework console go to **Settings > Configuration > API keys** and create an API key (a service user with read access is enough).
2. Download the key and copy the **keyId** and **secret**.
3. The integration exchanges them for a temporary bearer token (`POST /api/v2/access/tokens`) and renews it automatically.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Lacework FortiCNAPP** and select it.
3. Click **Add Lacework FortiCNAPP**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Alerts

Lacework alerts with severity, status and entities.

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
        "dataset": "lacework.alert",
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
        "action": "MaliciousFile",
        "category": [
            "threat"
        ],
        "dataset": "lacework.alert",
        "end": "2026-12-01T11:00:00.000Z",
        "id": "855628",
        "kind": "alert",
        "module": "lacework",
        "severity": 99,
        "start": "2026-12-01T10:00:00.000Z",
        "type": [
            "indicator"
        ]
    },
    "input": {
        "type": "cel"
    },
    "lacework": {
        "alert": {
            "alert_id": 855628,
            "alert_info": {
                "description": "A file matching a known malware hash was found on host web-01.",
                "subject": "Malicious file on web-01"
            },
            "alert_name": "Malicious file detected",
            "alert_type": "MaliciousFile",
            "derived_fields": {
                "category": "Anomaly",
                "source": "Agent",
                "sub_category": "Host Files"
            },
            "end_time": "2026-12-01T11:00:00.000Z",
            "entity_map": {
                "machine": [
                    {
                        "external_ip": "203.0.113.30",
                        "hostname": "web-01.example.com"
                    }
                ]
            },
            "severity": "Critical",
            "start_time": "2026-12-01T10:00:00.000Z",
            "status": "Open"
        }
    },
    "message": "A file matching a known malware hash was found on host web-01.",
    "rule": {
        "category": "MaliciousFile",
        "name": "Malicious file detected"
    },
    "tags": [
        "forwarded",
        "lacework-alert"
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
| lacework.alert.alert_id | Alert id as reported by Lacework. | keyword |
| lacework.alert.alert_info.description | Description as reported by Lacework. | keyword |
| lacework.alert.alert_info.subject | Subject as reported by Lacework. | keyword |
| lacework.alert.alert_name | Alert name as reported by Lacework. | keyword |
| lacework.alert.alert_type | Type of the alert (for example MaliciousFile, Compliance). | keyword |
| lacework.alert.derived_fields.category | Alert category (Anomaly, Policy, Composite…). | keyword |
| lacework.alert.derived_fields.source | Source as reported by Lacework. | keyword |
| lacework.alert.derived_fields.sub_category | Sub category as reported by Lacework. | keyword |
| lacework.alert.end_time | End time as reported by Lacework. | date |
| lacework.alert.entity_map | Entities involved in the alert (machines, users, resources). | flattened |
| lacework.alert.severity | Alert severity (Critical, High, Medium, Low, Info). | keyword |
| lacework.alert.start_time | Start time as reported by Lacework. | date |
| lacework.alert.status | Alert status (Open, In Progress, Closed). | keyword |

