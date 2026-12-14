# Zendesk Integration

The Zendesk integration collects the account audit log (settings changes, role changes, sign-ins, exports, app installs)
from the [Zendesk Audit Logs API](https://developer.zendesk.com/api-reference/ticketing/account-configuration/audit_logs/).
The audit log requires a Zendesk Suite Enterprise plan (or Support Enterprise).

## What you can do with it

- Track admin and role changes on your Zendesk account.
- Alert on bulk data exports and unusual sign-in locations of agents.
- Keep a searchable, long-term audit trail beyond Zendesk's retention.

## Data streams

- **`audit`**: Collects the Zendesk account audit log.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Zendesk Admin Center go to **Apps and integrations > APIs > Zendesk API**.
2. Enable **Token access** and click **Add API token**; copy the token.
3. Use the email of an admin and the token in the integration settings.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Zendesk** and select it.
3. Click **Add Zendesk**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Collects the Zendesk account audit log.

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T09:30:12.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "zendesk.audit",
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
        "action": "update",
        "category": [
            "iam",
            "configuration"
        ],
        "dataset": "zendesk.audit",
        "id": "498483",
        "kind": "event",
        "module": "zendesk",
        "type": [
            "change"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "Role changed from Light Agent to Admin",
    "related": {
        "ip": [
            "203.0.113.21"
        ],
        "user": [
            "Jane Admin",
            "1234"
        ]
    },
    "source": {
        "ip": "203.0.113.21"
    },
    "tags": [
        "forwarded",
        "zendesk-audit"
    ],
    "url": {
        "original": "https://example.zendesk.com/api/v2/audit_logs/498483.json"
    },
    "user": {
        "id": "1234",
        "name": "Jane Admin"
    },
    "zendesk": {
        "audit": {
            "action": "update",
            "action_label": "Updated",
            "actor_id": 1234,
            "actor_name": "Jane Admin",
            "change_description": "Role changed from Light Agent to Admin",
            "created_at": "2026-12-01T09:30:12Z",
            "id": 498483,
            "ip_address": "203.0.113.21",
            "source_id": 3456,
            "source_label": "John Doe",
            "source_type": "user",
            "url": "https://example.zendesk.com/api/v2/audit_logs/498483.json"
        }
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
| zendesk.audit.action | Action performed (create, update, destroy, login, exported...). | keyword |
| zendesk.audit.action_label | Action label as reported by Zendesk. | keyword |
| zendesk.audit.actor_id | ID of the user who made the change. | keyword |
| zendesk.audit.actor_name | Actor name as reported by Zendesk. | keyword |
| zendesk.audit.change_description | Human readable description of the change. | keyword |
| zendesk.audit.created_at | Created at as reported by Zendesk. | date |
| zendesk.audit.id | Id as reported by Zendesk. | keyword |
| zendesk.audit.ip_address | Ip address as reported by Zendesk. | keyword |
| zendesk.audit.source_id | Source id as reported by Zendesk. | keyword |
| zendesk.audit.source_label | Source label as reported by Zendesk. | keyword |
| zendesk.audit.source_type | Type of the object that changed. | keyword |
| zendesk.audit.url | Url as reported by Zendesk. | keyword |

