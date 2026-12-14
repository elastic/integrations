# Dell PowerProtect Data Manager Integration

The Dell PowerProtect Data Manager (PPDM) integration collects backup, restore and replication activities and system
alerts from the [PPDM REST API](https://developer.dell.com/apis/4378/versions/19.19.0/docs/introduction.md). Failed or missing
backups are an early ransomware-resilience signal, and PPDM security alerts (failed logins, retention lock changes) belong in
the SIEM.

## What you can do with it

- Alert on failed or partially failed backups before you need a restore.
- Monitor PowerProtect security alerts such as repeated failed logins.
- Report protection activity per asset, host and policy.

## Data streams

- **`activity`**: Protection, restore, replication and system jobs with their result.
- **`alert`**: System, protection and security alerts.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In PPDM go to **Administration > Users** and create a local user with the **User** (read-only) role.
2. Enter the PPDM URL (port 8443), user name and password.
3. PPDM ships a self-signed certificate: add your CA under **SSL Configuration** (`certificate_authorities`), or for a lab only set `verification_mode: none`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Dell PowerProtect Data Manager** and select it.
3. Click **Add Dell PowerProtect Data Manager**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Activities

Protection, restore, replication and system jobs with their result.

An example event for `activity` looks as following:

```json
{
    "@timestamp": "2026-12-01T01:00:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "dell_ppdm.activity",
        "namespace": "default",
        "type": "logs"
    },
    "dell_ppdm": {
        "activity": {
            "asset": {
                "id": "a1b2c3d4-0000-4000-8000-000000000010",
                "name": "vm-db-01",
                "type": "VMWARE_VIRTUAL_MACHINE"
            },
            "category": "PROTECT",
            "class": "COPY",
            "class_type": "JOB",
            "create_time": "2026-12-01T00:59:58.000Z",
            "duration": 750000,
            "end_time": "2026-12-01T01:12:30.000Z",
            "host": {
                "id": "h1",
                "name": "esx-01.example.local",
                "type": "ESXI"
            },
            "id": "8c6f1e2d-0000-4000-8000-000000000001",
            "name": "Protecting Virtual Machine vm-db-01",
            "progress": 100,
            "protection_policy": {
                "id": "p1",
                "name": "Gold-Daily"
            },
            "result": {
                "status": "OK"
            },
            "start_time": "2026-12-01T01:00:00.000Z",
            "state": "COMPLETED"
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
        "action": "PROTECT",
        "category": [
            "process"
        ],
        "dataset": "dell_ppdm.activity",
        "end": "2026-12-01T01:12:30.000Z",
        "id": "8c6f1e2d-0000-4000-8000-000000000001",
        "kind": "event",
        "module": "dell_ppdm",
        "outcome": "success",
        "start": "2026-12-01T01:00:00.000Z",
        "type": [
            "info"
        ]
    },
    "host": {
        "name": "esx-01.example.local"
    },
    "input": {
        "type": "cel"
    },
    "message": "Protecting Virtual Machine vm-db-01",
    "related": {
        "hosts": [
            "esx-01.example.local"
        ]
    },
    "tags": [
        "forwarded",
        "dell_ppdm-activity"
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
| dell_ppdm.activity.asset.id | Id as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.asset.name | Name as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.asset.type | Type as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.category | Category as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.class | Class as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.class_type | Class type as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.create_time | Create time as reported by Dell PowerProtect Data Manager. | date |
| dell_ppdm.activity.duration | Duration as reported by Dell PowerProtect Data Manager. | long |
| dell_ppdm.activity.end_time | End time as reported by Dell PowerProtect Data Manager. | date |
| dell_ppdm.activity.error_reason | Error reason as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.host.id | Id as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.host.name | Name as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.host.type | Type as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.id | Id as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.name | Name as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.progress | Progress as reported by Dell PowerProtect Data Manager. | long |
| dell_ppdm.activity.protection_policy.id | Id as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.protection_policy.name | Name as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.result.error.code | Code as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.result.error.reason | Reason as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.result.status | Status as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.activity.start_time | Start time as reported by Dell PowerProtect Data Manager. | date |
| dell_ppdm.activity.state | State as reported by Dell PowerProtect Data Manager. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |


### Alerts

System, protection and security alerts.

An example event for `alert` looks as following:

```json
{
    "@timestamp": "2026-12-01T01:31:15.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "dell_ppdm.alert",
        "namespace": "default",
        "type": "logs"
    },
    "dell_ppdm": {
        "alert": {
            "acknowledgement": {
                "acknowledge_state": "UNACKNOWLEDGED"
            },
            "alert_id": "PROT0010",
            "category": "PROTECTION",
            "detailed_description": "The protection job failed: Unable to quiesce the database.",
            "event_code": "PROT0010",
            "id": "f00d0000-0000-4000-8000-000000000001",
            "posted_time": "2026-12-01T01:31:15.000Z",
            "remediation": "Check the application agent logs on sql-01.example.local.",
            "severity": "CRITICAL",
            "source": "PPDM",
            "summary_message": "Protection job for asset sales failed."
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
        "category": [
            "host"
        ],
        "code": "PROT0010",
        "dataset": "dell_ppdm.alert",
        "id": "f00d0000-0000-4000-8000-000000000001",
        "kind": "alert",
        "module": "dell_ppdm",
        "reason": "The protection job failed: Unable to quiesce the database.",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "Protection job for asset sales failed.",
    "tags": [
        "forwarded",
        "dell_ppdm-alert"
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
| dell_ppdm.alert.acknowledgement.acknowledge_state | Acknowledge state as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.alert.alert_id | Alert id as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.alert.category | Category as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.alert.detailed_description | Detailed description as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.alert.event_code | Event code as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.alert.id | Id as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.alert.posted_time | Posted time as reported by Dell PowerProtect Data Manager. | date |
| dell_ppdm.alert.remediation | Remediation as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.alert.severity | Severity as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.alert.source | Source as reported by Dell PowerProtect Data Manager. | keyword |
| dell_ppdm.alert.summary_message | Summary message as reported by Dell PowerProtect Data Manager. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

