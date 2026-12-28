# Azure DevOps Integration

The Azure DevOps integration collects the organization audit log (repositories, pipelines, permissions, policies,
personal access tokens, extensions...) from the [Audit Log API](https://learn.microsoft.com/rest/api/azure/devops/audit/audit-log/query).
It helps detect supply-chain risks such as weakened branch policies, new service connections or long-lived tokens.

## What you can do with it

- Detect new personal access tokens, service connections and permission changes.
- Alert when branch policies or pipeline protections are weakened.
- Investigate supply-chain activity per user, project and IP address.

## Data streams

- **`audit`**: Azure DevOps organization audit events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Make sure auditing is enabled: **Organization settings > Policies > Log Audit Events**.
2. Create a personal access token (or use a service principal PAT) with the **Audit Log: Read** scope.
3. Set the URL to `https://auditservice.dev.azure.com/<organization>` and paste the token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Azure DevOps** and select it.
3. Click **Add Azure DevOps**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Azure DevOps organization audit events.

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
    "azure_devops": {
        "audit": {
            "activity_id": "aaaaaaaa-bbbb-cccc-dddd-000000000001",
            "actor_client_id": "00000000-0000-0000-0000-000000000000",
            "actor_cuid": "9f0e1d2c-3b4a-5968-7a8b-9c0d1e2f3a4b",
            "authentication_mechanism": "AAD_Cookie",
            "category": "create",
            "category_display_name": "Create",
            "data": {
                "repo_id": "c0ffee00-0000-4000-8000-000000000003",
                "repo_name": "payments-api"
            },
            "project_id": "5e6f7a8b-0000-4000-8000-000000000002",
            "project_name": "WebApp",
            "scope_display_name": "example-org (Organization)",
            "scope_id": "0a1b2c3d-0000-4000-8000-000000000001",
            "scope_type": "organization",
            "timestamp": "2026-12-01T10:00:00.1234567Z"
        }
    },
    "cloud": {
        "provider": "azure"
    },
    "data_stream": {
        "dataset": "azure_devops.audit",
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
        "action": "Git.RepositoryCreated",
        "category": [
            "configuration"
        ],
        "dataset": "azure_devops.audit",
        "id": "08585061234567890123;00000001;0000;00000000000000000000000000000001",
        "kind": "event",
        "module": "azure_devops",
        "provider": "Git",
        "type": [
            "creation"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "Created repository payments-api in project WebApp.",
    "related": {
        "ip": [
            "203.0.113.30"
        ],
        "user": [
            "jane.doe@example.com",
            "9f0e1d2c-3b4a-5968-7a8b-9c0d1e2f3a4b",
            "Jane Doe"
        ]
    },
    "source": {
        "ip": "203.0.113.30"
    },
    "tags": [
        "forwarded",
        "azure_devops-audit"
    ],
    "transaction": {
        "id": "11111111-2222-3333-4444-555555555555"
    },
    "user": {
        "email": "jane.doe@example.com",
        "full_name": "Jane Doe",
        "id": "9f0e1d2c-3b4a-5968-7a8b-9c0d1e2f3a4b"
    },
    "user_agent": {
        "original": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| azure_devops.audit.activity_id | Activity id as reported by Azure DevOps. | keyword |
| azure_devops.audit.actor_client_id | Actor client id as reported by Azure DevOps. | keyword |
| azure_devops.audit.actor_cuid | Actor cuid as reported by Azure DevOps. | keyword |
| azure_devops.audit.authentication_mechanism | Authentication mechanism as reported by Azure DevOps. | keyword |
| azure_devops.audit.category | Category as reported by Azure DevOps. | keyword |
| azure_devops.audit.category_display_name | Category display name as reported by Azure DevOps. | keyword |
| azure_devops.audit.data | Action specific details. | flattened |
| azure_devops.audit.project_id | Project id as reported by Azure DevOps. | keyword |
| azure_devops.audit.project_name | Project name as reported by Azure DevOps. | keyword |
| azure_devops.audit.scope_display_name | Scope display name as reported by Azure DevOps. | keyword |
| azure_devops.audit.scope_id | Scope id as reported by Azure DevOps. | keyword |
| azure_devops.audit.scope_type | Scope type as reported by Azure DevOps. | keyword |
| azure_devops.audit.timestamp | Timestamp as reported by Azure DevOps. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

