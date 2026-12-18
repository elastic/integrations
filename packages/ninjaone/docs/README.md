# NinjaOne Integration

The NinjaOne integration collects the activity feed of the [NinjaOne Public API v2](https://app.ninjarmm.com/apidocs-v2/):
triggered conditions, remote access and remote shell sessions, scripts and automations run on devices, patching actions and
technician logins. RMM tools are a favourite target of intrusion operators; having their activity next to endpoint and identity
data lets you spot remote sessions or scripts that nobody asked for.

## What you can do with it

- Spot remote sessions, scripts and actions run through the RMM.
- Alert on triggered conditions next to security telemetry.
- Audit technician logins and activity per device.

## Data streams

- **`activity`**: NinjaOne activities: conditions, actions, system events and technician activity.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In NinjaOne go to **Administration > Apps > API > Client App IDs** and click **Add**.
2. Choose **API Services (machine-to-machine)**, allowed scope **Monitoring**, grant type **Client Credentials**.
3. Copy the **Client ID** and **Client Secret** and set the API URL of your region.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **NinjaOne** and select it.
3. Click **Add NinjaOne**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Activities

NinjaOne activities: conditions, actions, system events and technician activity.

An example event for `activity` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:05:00.123Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "ninjaone.activity",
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
        "action": "triggered",
        "category": [
            "host"
        ],
        "dataset": "ninjaone.activity",
        "id": "812345003",
        "kind": "alert",
        "module": "ninjaone",
        "provider": "CONDITION",
        "type": [
            "info"
        ]
    },
    "host": {
        "id": "1042"
    },
    "input": {
        "type": "cel"
    },
    "message": "Condition 'Disk usage' triggered on SRV-FILE-01",
    "ninjaone": {
        "activity": {
            "activity_time": 1796119500.123,
            "activity_type": "CONDITION",
            "device_id": 1042,
            "id": 812345003,
            "message": "Condition 'Disk usage' triggered on SRV-FILE-01",
            "priority": "HIGH",
            "series_uid": "c1b2a3d4-0000-4000-8000-000000000003",
            "severity": "MAJOR",
            "source_name": "Disk usage",
            "status": "TRIGGERED",
            "status_code": "TRIGGERED",
            "subject": "Disk C: above 95%",
            "type": "Condition"
        }
    },
    "rule": {
        "name": "Disk usage"
    },
    "tags": [
        "forwarded",
        "ninjaone-activity"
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
| ninjaone.activity.activity_result | Activity result as reported by NinjaOne. | keyword |
| ninjaone.activity.activity_time | Activity time as reported by NinjaOne. | double |
| ninjaone.activity.activity_type | Activity type (ACTION, CONDITION, SYSTEM, PATCH_MANAGEMENT, ...). | keyword |
| ninjaone.activity.data | Activity-specific payload. | flattened |
| ninjaone.activity.device_id | Device id as reported by NinjaOne. | keyword |
| ninjaone.activity.id | Id as reported by NinjaOne. | keyword |
| ninjaone.activity.message | Message as reported by NinjaOne. | keyword |
| ninjaone.activity.priority | Priority as reported by NinjaOne. | keyword |
| ninjaone.activity.series_uid | UID of the alert series. | keyword |
| ninjaone.activity.severity | Severity as reported by NinjaOne. | keyword |
| ninjaone.activity.source_name | Source name as reported by NinjaOne. | keyword |
| ninjaone.activity.status | Status as reported by NinjaOne. | keyword |
| ninjaone.activity.status_code | Status code as reported by NinjaOne. | keyword |
| ninjaone.activity.subject | Subject as reported by NinjaOne. | keyword |
| ninjaone.activity.type | Type as reported by NinjaOne. | keyword |
| ninjaone.activity.user_id | User id as reported by NinjaOne. | keyword |

