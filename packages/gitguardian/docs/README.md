# GitGuardian Integration

The GitGuardian integration collects the workspace **audit log** (token creation, role changes, incident triage,
integration changes) and **secret incidents** (hard-coded credentials found in code, with detector, severity and validity) from the
[GitGuardian API](https://api.gitguardian.com/docs). Leaked secrets that are still valid are one of the most common initial access
vectors; having them next to cloud and identity logs lets you check whether a leaked key was actually used.

## What you can do with it

- Alert on valid secrets leaked in code.
- Check whether a leaked key was then used in cloud or identity logs.
- Audit token creation and role changes in GitGuardian.

## Data streams

- **`audit`**: Workspace audit log events.
- **`incident`**: Secret incidents (leaked credentials) with detector, severity and validity.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In GitGuardian go to **API > Service accounts** (or **Personal access tokens**).
2. Create a token with the scopes `audit_logs:read` and `incidents:read`.
3. Use the API URL of your region (US, EU) or your self-hosted instance.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **GitGuardian** and select it.
3. Click **Add GitGuardian**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Workspace audit log events.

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
    "data_stream": {
        "dataset": "gitguardian.audit",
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
        "action": "personal_access_token.created",
        "category": [
            "configuration",
            "iam"
        ],
        "dataset": "gitguardian.audit",
        "id": "16909424",
        "kind": "event",
        "module": "gitguardian",
        "type": [
            "info",
            "creation"
        ]
    },
    "gitguardian": {
        "audit": {
            "action_type": "CREATE",
            "data": {
                "name": "ci-scanner",
                "scopes": [
                    "scan",
                    "incidents:read"
                ]
            },
            "date": "2026-12-01T10:00:00.123456Z",
            "event_name": "personal_access_token.created",
            "id": 16909424,
            "ip": "203.0.113.10",
            "member_email": "jane@example.com",
            "member_id": 313030,
            "member_name": "Jane Doe",
            "target_id": "8812",
            "target_type": "PersonalAccessToken"
        }
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "jane@example.com",
            "Jane Doe",
            "313030"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "gitguardian-audit"
    ],
    "user": {
        "email": "jane@example.com",
        "id": "313030",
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
| gitguardian.audit.action_type | Action type as reported by GitGuardian. | keyword |
| gitguardian.audit.api_token_id | Api token id as reported by GitGuardian. | keyword |
| gitguardian.audit.data | Event-specific details. | flattened |
| gitguardian.audit.date | Date as reported by GitGuardian. | date |
| gitguardian.audit.event_name | Name of the audited event. | keyword |
| gitguardian.audit.id | Id as reported by GitGuardian. | keyword |
| gitguardian.audit.ip | Ip as reported by GitGuardian. | keyword |
| gitguardian.audit.member_email | Member email as reported by GitGuardian. | keyword |
| gitguardian.audit.member_id | Member id as reported by GitGuardian. | keyword |
| gitguardian.audit.member_name | Member name as reported by GitGuardian. | keyword |
| gitguardian.audit.target_id | Target id as reported by GitGuardian. | keyword |
| gitguardian.audit.target_type | Target type as reported by GitGuardian. | keyword |
| input.type | Type of filebeat input. | keyword |


### Secret incidents

Secret incidents (leaked credentials) with detector, severity and validity.

An example event for `incident` looks as following:

```json
{
    "@timestamp": "2026-12-01T09:12:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "gitguardian.incident",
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
            "vulnerability"
        ],
        "dataset": "gitguardian.incident",
        "id": "551234",
        "kind": "alert",
        "module": "gitguardian",
        "reference": "https://dashboard.gitguardian.com/workspace/1/incidents/551234",
        "severity": 99,
        "type": [
            "info"
        ]
    },
    "gitguardian": {
        "incident": {
            "date": "2026-12-01T09:12:00Z",
            "detector": {
                "display_name": "AWS Keys",
                "family": "Api",
                "name": "aws_iam",
                "nature": "specific"
            },
            "gitguardian_url": "https://dashboard.gitguardian.com/workspace/1/incidents/551234",
            "id": 551234,
            "occurrences_count": 3,
            "publicly_exposed": false,
            "regression": false,
            "secret_hash": "Ri9FjVgdOlPnBmujoxP4XPJcbe82BhJXB",
            "secret_revoked": false,
            "severity": "critical",
            "status": "TRIGGERED",
            "tags": [
                "FROM_HISTORICAL_SCAN",
                "SENSITIVE_FILE"
            ],
            "validity": "valid"
        }
    },
    "input": {
        "type": "cel"
    },
    "message": "AWS Keys secret detected (valid)",
    "rule": {
        "id": "aws_iam",
        "name": "AWS Keys"
    },
    "tags": [
        "forwarded",
        "gitguardian-incident"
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
| gitguardian.incident.assignee_email | Assignee email as reported by GitGuardian. | keyword |
| gitguardian.incident.date | Date as reported by GitGuardian. | date |
| gitguardian.incident.detector.display_name | Display name as reported by GitGuardian. | keyword |
| gitguardian.incident.detector.family | Family as reported by GitGuardian. | keyword |
| gitguardian.incident.detector.name | Name as reported by GitGuardian. | keyword |
| gitguardian.incident.detector.nature | Nature as reported by GitGuardian. | keyword |
| gitguardian.incident.gitguardian_url | Gitguardian url as reported by GitGuardian. | keyword |
| gitguardian.incident.id | Id as reported by GitGuardian. | keyword |
| gitguardian.incident.occurrences_count | Occurrences count as reported by GitGuardian. | long |
| gitguardian.incident.publicly_exposed | Publicly exposed as reported by GitGuardian. | boolean |
| gitguardian.incident.regression | Regression as reported by GitGuardian. | boolean |
| gitguardian.incident.secret_hash | Hash of the secret (the secret itself is never returned). | keyword |
| gitguardian.incident.secret_revoked | Secret revoked as reported by GitGuardian. | boolean |
| gitguardian.incident.severity | Severity as reported by GitGuardian. | keyword |
| gitguardian.incident.status | Status as reported by GitGuardian. | keyword |
| gitguardian.incident.tags | Tags as reported by GitGuardian. | keyword |
| gitguardian.incident.validity | Whether the secret is still valid (valid, invalid, failed_to_check, no_checker, unknown). | keyword |
| input.type | Type of filebeat input. | keyword |

