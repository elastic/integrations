# Checkmarx One Integration

The Checkmarx One integration collects the platform **audit log** through the
[Audit Events REST API](https://docs.checkmarx.com/en/34965-588162-version-3-56---march-22,-2026.html) (`GET /api/audit-events`), which
replaced the legacy Audit Trail API in 2026. It covers sign-ins, API key and role changes, project and policy changes and the triage of
SAST, SCA and API security results (for example a finding marked *Not exploitable*). Triage changes are how real vulnerabilities get
silenced, so they belong in the SIEM with the person and the IP that made them.

## What you can do with it

- Audit who marked findings as not exploitable.
- Track API key and role changes.
- Investigate platform sign-ins per user and IP.

## Data streams

- **`audit`**: Checkmarx One audit events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Checkmarx One open **Identity and Access Management > API Keys** and generate an API key for a user with `view-audit-trail`.
2. Note your tenant name and the AST and IAM URLs of your region.
3. The API key is exchanged for a short-lived access token by the integration; it is stored as a secret.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Checkmarx One** and select it.
3. Click **Add Checkmarx One**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit events

Checkmarx One audit events.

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
    "checkmarx_one": {
        "audit": {
            "action_type": "login",
            "action_user_id": "jane.doe",
            "audit_resource": "user",
            "data": {
                "method": "sso"
            },
            "event_date": "2026-12-01T10:00:00.000Z",
            "event_type": "login",
            "id": "a1f2c3d4-0001-4b5c-9d8e-000000000001",
            "ip_address": "203.0.113.10",
            "status": "success"
        }
    },
    "data_stream": {
        "dataset": "checkmarx_one.audit",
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
        "action": "login",
        "category": [
            "authentication"
        ],
        "dataset": "checkmarx_one.audit",
        "id": "a1f2c3d4-0001-4b5c-9d8e-000000000001",
        "kind": "event",
        "module": "checkmarx_one",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "jane.doe"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "checkmarx_one-audit"
    ],
    "user": {
        "name": "jane.doe"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| checkmarx_one.audit.action_type | Action type as reported by Checkmarx One. | keyword |
| checkmarx_one.audit.action_user_id | Action user id as reported by Checkmarx One. | keyword |
| checkmarx_one.audit.audit_resource | Audit resource as reported by Checkmarx One. | keyword |
| checkmarx_one.audit.data | Event-specific details (before/after values for triage). | flattened |
| checkmarx_one.audit.event_date | Event date as reported by Checkmarx One. | date |
| checkmarx_one.audit.event_type | Audited event type, for example `sast-result.update` or `apisec-results.update`. | keyword |
| checkmarx_one.audit.id | Id as reported by Checkmarx One. | keyword |
| checkmarx_one.audit.ip_address | Ip address as reported by Checkmarx One. | keyword |
| checkmarx_one.audit.status | Status as reported by Checkmarx One. | keyword |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

