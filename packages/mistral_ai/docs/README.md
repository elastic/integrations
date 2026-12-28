# Mistral AI Integration

The Mistral AI integration collects the **audit logs** of a Mistral AI organization: API keys, members, workspaces, agents, datasets and settings, from the [Admin API](https://docs.mistral.ai/api/endpoint/beta/admin/audit-logs). Mistral AI marks this API as beta.

## What you can do with it

- Audit new API keys and their owners.
- Follow member and workspace changes.
- Detect mass deletion of datasets, agents or libraries.

## Data streams

- **`audit`**: Audit logs of the organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Sign in to the Mistral AI admin console as an organization administrator.
2. Create an **admin API key**.
3. Fill in the key.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Mistral AI** and select it.
3. Click **Add Mistral AI**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Audit logs of the organization.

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
    "data_stream": {
        "dataset": "mistral_ai.audit",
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
        "action": "api_key.created",
        "category": [
            "configuration",
            "iam"
        ],
        "dataset": "mistral_ai.audit",
        "id": "1001",
        "kind": "event",
        "module": "mistral_ai",
        "type": [
            "change",
            "creation"
        ]
    },
    "input": {
        "type": "cel"
    },
    "mistral_ai": {
        "audit": {
            "actor_metadata": {
                "email": "jane@example.com"
            },
            "actor_type": "HUMAN",
            "created_at": "2026-12-01T10:00:00Z",
            "event_type": "api_key.created",
            "log_id": 1001,
            "organization_uuid": "6f1d2c1e-7c0b-4f0e-9a51-0d5a3a2b7c11",
            "target_metadata": {
                "name": "ci"
            },
            "target_type": "API_KEY",
            "workspace_uuid": "7f1d2c1e-7c0b-4f0e-9a51-0d5a3a2b7c12"
        }
    },
    "organization": {
        "id": "6f1d2c1e-7c0b-4f0e-9a51-0d5a3a2b7c11"
    },
    "related": {
        "user": [
            "jane@example.com"
        ]
    },
    "tags": [
        "forwarded",
        "mistral_ai-audit"
    ],
    "user": {
        "email": "jane@example.com"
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
| mistral_ai.audit.actor_metadata.email | Email as reported by Mistral AI. | keyword |
| mistral_ai.audit.actor_metadata.name | Name as reported by Mistral AI. | keyword |
| mistral_ai.audit.actor_type | HUMAN, API_KEY or OTHER. | keyword |
| mistral_ai.audit.created_at | Created at as reported by Mistral AI. | date |
| mistral_ai.audit.event_type | Event type as reported by Mistral AI. | keyword |
| mistral_ai.audit.log_id | Log id as reported by Mistral AI. | keyword |
| mistral_ai.audit.organization_uuid | Organization uuid as reported by Mistral AI. | keyword |
| mistral_ai.audit.target_metadata | Target metadata as reported by Mistral AI. | flattened |
| mistral_ai.audit.target_type | Type of the object concerned. | keyword |
| mistral_ai.audit.workspace_uuid | Workspace uuid as reported by Mistral AI. | keyword |

