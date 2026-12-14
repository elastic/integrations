# Cisco Catalyst Center Integration

The Cisco Catalyst Center integration collects the platform audit log (who changed what on which device) and Assurance
issues from the [Catalyst Center Intent API](https://developer.cisco.com/docs/dna-center/). Audit logs feed change monitoring and
investigations; issues bring network health problems next to your other observability and security data.

## What you can do with it

- Audit who pushed which CLI or configuration change to network devices.
- Bring Assurance issues (interface down, onboarding failures) next to other telemetry.
- Correlate network changes with outages and security events.

## Data streams

- **`audit`**: Catalyst Center audit log (configuration changes, CLI commands pushed, logins).
- **`issue`**: Assurance issues (device, interface, wireless and client problems).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Catalyst Center go to **System > Users & Roles > User Management** and create a user with the **OBSERVER-ROLE**.
2. Enter the Catalyst Center URL, user name and password in the integration settings.
3. If Catalyst Center uses a private CA, add it under **SSL Configuration** (`certificate_authorities`).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Cisco Catalyst Center** and select it.
3. Click **Add Cisco Catalyst Center**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Catalyst Center audit log (configuration changes, CLI commands pushed, logins).

An example event for `audit` looks as following:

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
    "cisco_catalyst_center": {
        "audit": {
            "additional_details": {
                "client_ip": "10.10.20.100",
                "device_ip": "10.10.20.51"
            },
            "category": "INFO",
            "child_count": "0",
            "description": "Executing command 'interface GigabitEthernet1/0/1 shutdown' on device 10.10.20.51",
            "details": {
                "request_payload": "interface Gi1/0/1\nshutdown",
                "request_payload_descriptor": "CLI"
            },
            "domain": "Audit",
            "event_id": "AUDIT_LOG_EVENT",
            "instance_id": "c8ef37a4-1d2b-4c3e-9f80-000000000001",
            "name": "AUDIT_LOG",
            "namespace": "AUDIT_LOG",
            "severity": 1,
            "source": "NA",
            "tenant_id": "SYS0",
            "timestamp": 1796119200000,
            "tnt_id": "5f0a1b2c3d4e5f60718293a4",
            "type": "AUDIT_LOG",
            "user_id": "netadmin",
            "version": "1.0.0"
        }
    },
    "data_stream": {
        "dataset": "cisco_catalyst_center.audit",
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
            "configuration"
        ],
        "dataset": "cisco_catalyst_center.audit",
        "id": "c8ef37a4-1d2b-4c3e-9f80-000000000001",
        "kind": "event",
        "module": "cisco_catalyst_center",
        "severity": 1,
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "Executing command 'interface GigabitEthernet1/0/1 shutdown' on device 10.10.20.51",
    "related": {
        "ip": [
            "10.10.20.100"
        ],
        "user": [
            "netadmin"
        ]
    },
    "source": {
        "ip": "10.10.20.100"
    },
    "tags": [
        "forwarded",
        "cisco_catalyst_center-audit"
    ],
    "user": {
        "name": "netadmin"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| cisco_catalyst_center.audit.additional_details | Additional details as reported by Cisco Catalyst Center. | flattened |
| cisco_catalyst_center.audit.category | Category as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.child_count | Child count as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.description | Description as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.details | Details as reported by Cisco Catalyst Center. | flattened |
| cisco_catalyst_center.audit.domain | Domain as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.event_id | Event id as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.instance_id | Instance id as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.name | Name as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.namespace | Namespace as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.severity | Severity as reported by Cisco Catalyst Center. | long |
| cisco_catalyst_center.audit.source | Source as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.tenant_id | Tenant id as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.timestamp | Timestamp as reported by Cisco Catalyst Center. | long |
| cisco_catalyst_center.audit.tnt_id | Tnt id as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.type | Type as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.user_id | User id as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.audit.version | Version as reported by Cisco Catalyst Center. | keyword |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |


### Assurance issues

Assurance issues (device, interface, wireless and client problems).

An example event for `issue` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:05:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "cisco_catalyst_center": {
        "issue": {
            "ai_driven": "No",
            "category": "Connectivity",
            "device_id": "dev-0001",
            "device_role": "ACCESS",
            "issue_id": "1a2b3c4d-0000-4000-8000-000000000001",
            "issue_occurence_count": 3,
            "last_occurence_time": 1796119500000,
            "name": "Interface GigabitEthernet1/0/24 is down on switch SW-ACC-01",
            "priority": "P2",
            "site_id": "site-paris-hq",
            "status": "active"
        }
    },
    "data_stream": {
        "dataset": "cisco_catalyst_center.issue",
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
            "network"
        ],
        "dataset": "cisco_catalyst_center.issue",
        "id": "1a2b3c4d-0000-4000-8000-000000000001",
        "kind": "alert",
        "module": "cisco_catalyst_center",
        "type": [
            "info"
        ]
    },
    "host": {
        "id": "dev-0001"
    },
    "input": {
        "type": "cel"
    },
    "message": "Interface GigabitEthernet1/0/24 is down on switch SW-ACC-01",
    "tags": [
        "forwarded",
        "cisco_catalyst_center-issue"
    ]
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| cisco_catalyst_center.issue.ai_driven | Ai driven as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.issue.category | Category as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.issue.client_mac | Client mac as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.issue.device_id | Device id as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.issue.device_role | Device role as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.issue.issue_id | Issue id as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.issue.issue_occurence_count | Issue occurence count as reported by Cisco Catalyst Center. | long |
| cisco_catalyst_center.issue.last_occurence_time | Last occurence time as reported by Cisco Catalyst Center. | long |
| cisco_catalyst_center.issue.name | Name as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.issue.priority | Priority as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.issue.site_id | Site id as reported by Cisco Catalyst Center. | keyword |
| cisco_catalyst_center.issue.status | Status as reported by Cisco Catalyst Center. | keyword |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

