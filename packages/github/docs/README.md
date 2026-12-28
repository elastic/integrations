# GitHub Integration

The GitHub integration collects events from the [GitHub API](https://docs.github.com/en/rest) and Azure Eventhub. It can also retrieve global advisories (reviewed or unreviewed) from the GitHub Security Advisories database, and collect an inventory of organization members and teams for entity analytics, and the dependency inventory (SBOM) of repositories.

## Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it. This functionality is in beta and is subject to change. Beta features are not subject to the support SLA of official GA features.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

## What do I need to use this integration?

To use this integration, the following prerequisites must be met:

For GitHub Enterprise Cloud:
  - You must be an enterprise owner.
  - Your enterprise account must be on a GitHub Enterprise Cloud plan that includes audit log access.

For GitHub Enterprise Server:
  - You need to be a site administrator to access the audit log for the entire instance.
  - The audit log is part of the server deployment. Ensure audit logging is enabled in the server configuration.

For Organizations:
  - You must be an organization owner.
  - You must be using GitHub Enterprise Cloud.
  - The organization must be part of an enterprise plan that includes audit log functionality.

The prerequisites of the Dependencies data stream are different. See [Requirements](#requirements) in the Dependencies section.

## Logs

### Audit

The GitHub audit log records all events related to the GitHub organization/enterprise. See [Organization audit log actions](https://docs.github.com/en/organizations/keeping-your-organization-secure/reviewing-the-audit-log-for-your-organization#audit-log-actions) and [Enterprise audit log actions](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/about-the-audit-log-for-your-enterprise) for more details.

The GitHub integration can collect audit logs from the following sources: [GitHub API](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/using-the-audit-log-api-for-your-enterprise), [Azure Event Hubs](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-azure-event-hubs), [Azure Blob Storage](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-azure-blob-storage), [AWS S3 or AWS SQS](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-amazon-s3) and [Google Cloud Storage](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-google-cloud-storage).

When using GitHub API to collect audit log events, below requirements must be met for Personal Access Token (PAT):
 - You must use a Personal Access Token with `read:audit_log` scope. This applies to both organization and enterprise admins.
 - If you're an enterprise admin, ensure your token also includes `admin:enterprise` scope to access enterprise-wide logs.

To collect audit log events from Azure Event Hubs, follow the [guide](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-azure-event-hubs) to setup audit log streaming.

**Authentication (Azure Event Hub):** The Event Hub input supports two authentication methods: **connection string** (default) and **client secret** (Microsoft Entra ID). For setup steps, required RBAC roles (Azure Event Hubs Data Receiver, Storage Blob Data Contributor), and configuration options, see the [Azure Logs integration](https://docs.elastic.co/integrations/azure) or [Filebeat azure-eventhub input](https://www.elastic.co/guide/en/beats/filebeat/current/filebeat-input-azure-eventhub.html) documentation.

To collect audit log events from Azure Blob Storage, follow the [guide](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-azure-blob-storage) to setup audit log streaming.
To collect audit log events from AWS S3 or AWS SQS, follow the [guide](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-amazon-s3) to setup audit log streaming. For more details, refer to this [documentation](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise).
To collect audit log events from Google Cloud Storage, follow the [guide](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise#setting-up-streaming-to-google-cloud-storage) to setup audit log streaming.

For Filebeat input documentation, refer to the following pages:
 - [Azure Event Hub](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-azure-eventhub)
 - [Azure Blob Storage](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-azure-blob-storage)
 - [AWS S3](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-aws-s3)
 - [Google Cloud Storage](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-gcs)

*This integration is not compatible with GitHub Enterprise server.*

#### Routing API request events to a separate data stream

When GitHub audit log streaming has [API Request Events](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise) enabled, `api.request` events are typically much higher in volume than regular audit records. To manage their retention and index lifecycle independently, enable the **Route API request events to a separate data stream** setting on the audit data stream. When enabled, events with `event.action` set to `api.request` are routed to the `github.api_requests` data stream (`logs-github.api_requests-*`) instead of `github.audit`.

Notes:
 - The setting is available on the streaming inputs only (AWS S3/SQS, Azure Blob Storage, Azure Event Hub and Google Cloud Storage). GitHub does not return `api.request` events through the REST audit log API, so the setting does not apply to the API input.
 - Enabling the setting only affects new data; existing documents remain in `logs-github.audit-*`. Queries that must span old and new data should target both data streams.
 - The rerouted documents keep the `github.*` field names, and carry a `route_api_request_events` tag.
 - Routing on its own does not change retention. To apply a different retention, customize the `logs-github.api_requests@custom` component template (for example, set `index.lifecycle.name` to an ILM policy, or set a data stream lifecycle `data_retention`).

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| aws.s3.bucket.arn | The AWS S3 bucket ARN. | keyword |
| aws.s3.bucket.name | The AWS S3 bucket name. | keyword |
| aws.s3.object.key | The AWS S3 Object key. | keyword |
| azure.storage.blob.content_type | The content type of the Azure Blob Storage blob object | keyword |
| azure.storage.blob.name | The name of the Azure Blob Storage blob object | keyword |
| azure.storage.container.name | The name of the Azure Blob Storage container | keyword |
| data_stream.dataset | Data stream dataset name. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset | constant_keyword |
| event.module | Event module | constant_keyword |
| gcs.storage.bucket.name | The name of the Google Cloud Storage Bucket. | keyword |
| gcs.storage.object.content_type | The content type of the Google Cloud Storage object. | keyword |
| gcs.storage.object.name | The content type of the Google Cloud Storage object. | keyword |
| github.active |  | boolean |
| github.actor_id | The id of the actor who performed the action. | keyword |
| github.actor_ip | The IP address of the entity performing the action. | ip |
| github.actor_is_bot |  | boolean |
| github.actor_location.country_name |  | keyword |
| github.actor_location.ip |  | ip |
| github.audit_log_stream_enabled |  | boolean |
| github.audit_log_stream_id |  | keyword |
| github.audit_log_stream_sink |  | keyword |
| github.audit_log_stream_sink_details |  | keyword |
| github.blocked_user | The username of the account being blocked. | keyword |
| github.business |  | keyword |
| github.business_id |  | keyword |
| github.category | GitHub action category. | keyword |
| github.changes.billing_plan |  | keyword |
| github.changes.roles |  | keyword |
| github.commit_id |  | keyword |
| github.data.event |  | keyword |
| github.data.head_branch |  | keyword |
| github.data.head_sha |  | keyword |
| github.data.started_at |  | date |
| github.data.trigger_id |  | keyword |
| github.data.workflow_id |  | keyword |
| github.data.workflow_run_id |  | keyword |
| github.device |  | keyword |
| github.events |  | keyword |
| github.events_object |  | object |
| github.forked_repository |  | keyword |
| github.hashed_token | SHA-256 hash of the token used for authentication. | keyword |
| github.hook_id |  | keyword |
| github.integration | The GitHub App that triggered the event. | keyword |
| github.login_method |  | keyword |
| github.logout_reason |  | keyword |
| github.message |  | keyword |
| github.multi_repo |  | boolean |
| github.name |  | keyword |
| github.new_role |  | keyword |
| github.number |  | long |
| github.old_role |  | keyword |
| github.operation_type |  | keyword |
| github.org | GitHub organization name. | keyword |
| github.org_id |  | keyword |
| github.permission | GitHub user permissions for the event. | keyword |
| github.programmatic_access_type | Type of authentication used. | keyword |
| github.public_repo |  | boolean |
| github.publicly_leaked |  | boolean |
| github.pull_request_id |  | keyword |
| github.pull_request_title |  | keyword |
| github.pull_request_url |  | keyword |
| github.query_string | The query string of the API request. GraphQL API request queries regularly exceed the default `ignore_above` limit of 1024, which leaves them unindexed. | keyword |
| github.query_string.text | Multi-field of `github.query_string`. | match_only_text |
| github.reason |  | keyword |
| github.repo | GitHub repository name. | keyword |
| github.repo_id |  | keyword |
| github.repositories_added |  | keyword |
| github.repositories_added_names | The name of the repository added to a GitHub App installation. | keyword |
| github.repositories_removed |  | keyword |
| github.repositories_removed_names | The name of the repository removed from a GitHub App installation. | keyword |
| github.repository | The name of the repository. | keyword |
| github.repository_public | Whether the GitHub repository is publicly visible. | boolean |
| github.repository_selection | Whether all repositories have been selected or there's a selection involved. | keyword |
| github.request_body | The request body of the API request. GraphQL API request queries regularly exceed the default `ignore_above` limit of 1024, which leaves them unindexed. | keyword |
| github.request_body.text | Multi-field of `github.request_body`. | match_only_text |
| github.request_category |  | keyword |
| github.request_method | The HTTP method of the API request. | keyword |
| github.route | The API route template of the API request. | keyword |
| github.ruleset_bypass_actors.actor_id |  | long |
| github.ruleset_bypass_actors.actor_type |  | keyword |
| github.ruleset_bypass_actors.bypass_mode |  | keyword |
| github.ruleset_bypass_actors.id |  | long |
| github.ruleset_bypass_actors_added.actor_id |  | long |
| github.ruleset_bypass_actors_added.actor_type |  | keyword |
| github.ruleset_bypass_actors_added.bypass_mode |  | keyword |
| github.ruleset_bypass_actors_added.id |  | long |
| github.ruleset_bypass_actors_deleted.actor_id |  | long |
| github.ruleset_bypass_actors_deleted.actor_type |  | keyword |
| github.ruleset_bypass_actors_deleted.bypass_mode |  | keyword |
| github.ruleset_bypass_actors_deleted.id |  | long |
| github.ruleset_bypass_actors_updated.actor_id |  | long |
| github.ruleset_bypass_actors_updated.actor_type |  | keyword |
| github.ruleset_bypass_actors_updated.bypass_mode |  | keyword |
| github.ruleset_bypass_actors_updated.id |  | long |
| github.ruleset_conditions.id |  | long |
| github.ruleset_conditions.old_parameters |  | object |
| github.ruleset_conditions.old_parameters.exclude |  | keyword |
| github.ruleset_conditions.old_parameters.include |  | keyword |
| github.ruleset_conditions.old_parameters.repository_ids |  | keyword |
| github.ruleset_conditions.parameters |  | object |
| github.ruleset_conditions.parameters.exclude |  | keyword |
| github.ruleset_conditions.parameters.include |  | keyword |
| github.ruleset_conditions.parameters.repository_ids |  | keyword |
| github.ruleset_conditions.target |  | keyword |
| github.ruleset_conditions_added.id |  | long |
| github.ruleset_conditions_added.old_parameters |  | object |
| github.ruleset_conditions_added.old_parameters.exclude |  | keyword |
| github.ruleset_conditions_added.old_parameters.include |  | keyword |
| github.ruleset_conditions_added.old_parameters.repository_ids |  | keyword |
| github.ruleset_conditions_added.parameters |  | object |
| github.ruleset_conditions_added.parameters.exclude |  | keyword |
| github.ruleset_conditions_added.parameters.include |  | keyword |
| github.ruleset_conditions_added.parameters.repository_ids |  | keyword |
| github.ruleset_conditions_added.target |  | keyword |
| github.ruleset_conditions_deleted.id |  | long |
| github.ruleset_conditions_deleted.old_parameters |  | object |
| github.ruleset_conditions_deleted.old_parameters.exclude |  | keyword |
| github.ruleset_conditions_deleted.old_parameters.include |  | keyword |
| github.ruleset_conditions_deleted.old_parameters.repository_ids |  | keyword |
| github.ruleset_conditions_deleted.parameters |  | object |
| github.ruleset_conditions_deleted.parameters.exclude |  | keyword |
| github.ruleset_conditions_deleted.parameters.include |  | keyword |
| github.ruleset_conditions_deleted.parameters.repository_ids |  | keyword |
| github.ruleset_conditions_deleted.target |  | keyword |
| github.ruleset_conditions_updated.id |  | long |
| github.ruleset_conditions_updated.old_parameters |  | object |
| github.ruleset_conditions_updated.old_parameters.exclude |  | keyword |
| github.ruleset_conditions_updated.old_parameters.include |  | keyword |
| github.ruleset_conditions_updated.old_parameters.repository_ids |  | keyword |
| github.ruleset_conditions_updated.parameters |  | object |
| github.ruleset_conditions_updated.parameters.exclude |  | keyword |
| github.ruleset_conditions_updated.parameters.include |  | keyword |
| github.ruleset_conditions_updated.parameters.repository_ids |  | keyword |
| github.ruleset_conditions_updated.target |  | keyword |
| github.ruleset_enforcement | Enforcement state of the ruleset (active, disabled, evaluate). | keyword |
| github.ruleset_id | Unique identifier of the ruleset. | keyword |
| github.ruleset_name | Name of the ruleset. | keyword |
| github.ruleset_old_enforcement | Previous enforcement state of the ruleset on update (active, disabled, evaluate). | keyword |
| github.ruleset_old_name | Previous name of the ruleset, emitted on rename. | keyword |
| github.ruleset_source_type | Source type of the ruleset (Organization, Repository). | keyword |
| github.secret_type |  | keyword |
| github.secret_type_display_name |  | keyword |
| github.secrets_updated |  | keyword |
| github.source_branch |  | keyword |
| github.status_code | The HTTP response status code of the API request. | long |
| github.target_branch |  | keyword |
| github.team | GitHub team name. | keyword |
| github.token_id |  | keyword |
| github.token_scopes | Scopes associated with the token used to perform the action. | keyword |
| github.topic |  | keyword |
| github.transport_protocol | The type of protocol (for example, HTTP or SSH) used to transfer Git data. | long |
| github.transport_protocol_name | A human readable name for the protocol (for example, HTTP or SSH) used to transfer Git data. | keyword |
| github.user_agent | The user agent of the entity performing the action. | keyword |
| github.user_id |  | keyword |
| github.version |  | keyword |
| github.visibility | The repository visibility, for example `public` or `private`. | keyword |
| host.containerized | If the host is a container. | boolean |
| host.os.build | OS build information. | keyword |
| host.os.codename | OS codename, if any. | keyword |
| input.type | Type of Filebeat input. | keyword |
| log.offset | Log offset. | long |


An example event for `audit` looks as following:

```json
{
    "@timestamp": "2020-11-18T17:05:48.837Z",
    "agent": {
        "ephemeral_id": "df3107a1-9f4a-4336-ae3a-ecad098902d4",
        "id": "5630df5f-562b-4c5a-bcc1-b151fbca02c4",
        "name": "elastic-agent-43214",
        "type": "filebeat",
        "version": "9.4.4"
    },
    "data_stream": {
        "dataset": "github.audit",
        "namespace": "74498",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "5630df5f-562b-4c5a-bcc1-b151fbca02c4",
        "snapshot": false,
        "version": "9.4.4"
    },
    "event": {
        "action": "repo.destroy",
        "agent_id_status": "verified",
        "category": [
            "configuration",
            "web"
        ],
        "created": "2026-08-26T18:19:24.835Z",
        "dataset": "github.audit",
        "id": "LwW2vpJZCDS-WUmo9Z-ifw",
        "ingested": "2026-08-26T18:19:25Z",
        "kind": "event",
        "module": "github",
        "original": "{\"_document_id\":\"LwW2vpJZCDS-WUmo9Z-ifw\",\"action\":\"repo.destroy\",\"actor\":\"monalisa\",\"created_at\":1605719148837,\"org\":\"mona-org\",\"repo\":\"mona-org/mona-test-repo\",\"visibility\":\"private\"}",
        "type": [
            "change"
        ]
    },
    "github": {
        "category": "repo",
        "org": "mona-org",
        "repo": "mona-org/mona-test-repo",
        "visibility": "private"
    },
    "input": {
        "type": "httpjson"
    },
    "related": {
        "user": [
            "monalisa"
        ]
    },
    "tags": [
        "forwarded",
        "github-audit",
        "preserve_original_event"
    ],
    "user": {
        "name": "monalisa"
    }
}
```

### API Request

The API Request data stream receives GitHub `api.request` audit log events rerouted from the audit data stream when the **Route API request events to a separate data stream** setting is enabled on a streaming audit input. It has no inputs of its own.

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| aws.s3.bucket.arn | The AWS S3 bucket ARN. | keyword |
| aws.s3.bucket.name | The AWS S3 bucket name. | keyword |
| aws.s3.object.key | The AWS S3 Object key. | keyword |
| azure.storage.blob.content_type | The content type of the Azure Blob Storage blob object | keyword |
| azure.storage.blob.name | The name of the Azure Blob Storage blob object | keyword |
| azure.storage.container.name | The name of the Azure Blob Storage container | keyword |
| data_stream.dataset | Data stream dataset name. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset | constant_keyword |
| event.module | Event module | constant_keyword |
| gcs.storage.bucket.name | The name of the Google Cloud Storage Bucket. | keyword |
| gcs.storage.object.content_type | The content type of the Google Cloud Storage object. | keyword |
| gcs.storage.object.name | The content type of the Google Cloud Storage object. | keyword |
| github.active |  | boolean |
| github.actor_id | The id of the actor who performed the action. | keyword |
| github.actor_ip | The IP address of the entity performing the action. | ip |
| github.actor_is_bot |  | boolean |
| github.actor_location.country_name |  | keyword |
| github.actor_location.ip |  | ip |
| github.audit_log_stream_enabled |  | boolean |
| github.audit_log_stream_id |  | keyword |
| github.audit_log_stream_sink |  | keyword |
| github.audit_log_stream_sink_details |  | keyword |
| github.blocked_user | The username of the account being blocked. | keyword |
| github.business |  | keyword |
| github.business_id |  | keyword |
| github.category | GitHub action category. | keyword |
| github.changes.billing_plan |  | keyword |
| github.changes.roles |  | keyword |
| github.commit_id |  | keyword |
| github.data.event |  | keyword |
| github.data.head_branch |  | keyword |
| github.data.head_sha |  | keyword |
| github.data.started_at |  | date |
| github.data.trigger_id |  | keyword |
| github.data.workflow_id |  | keyword |
| github.data.workflow_run_id |  | keyword |
| github.device |  | keyword |
| github.events |  | keyword |
| github.events_object |  | object |
| github.forked_repository |  | keyword |
| github.hashed_token | SHA-256 hash of the token used for authentication. | keyword |
| github.hook_id |  | keyword |
| github.integration | The GitHub App that triggered the event. | keyword |
| github.login_method |  | keyword |
| github.logout_reason |  | keyword |
| github.message |  | keyword |
| github.multi_repo |  | boolean |
| github.name |  | keyword |
| github.new_role |  | keyword |
| github.number |  | long |
| github.old_role |  | keyword |
| github.operation_type |  | keyword |
| github.org | GitHub organization name. | keyword |
| github.org_id |  | keyword |
| github.permission | GitHub user permissions for the event. | keyword |
| github.programmatic_access_type | Type of authentication used. | keyword |
| github.public_repo |  | boolean |
| github.publicly_leaked |  | boolean |
| github.pull_request_id |  | keyword |
| github.pull_request_title |  | keyword |
| github.pull_request_url |  | keyword |
| github.query_string | The query string of the API request. GraphQL API request queries regularly exceed the default `ignore_above` limit of 1024, which leaves them unindexed. | keyword |
| github.query_string.text | Multi-field of `github.query_string`. | match_only_text |
| github.reason |  | keyword |
| github.repo | GitHub repository name. | keyword |
| github.repo_id |  | keyword |
| github.repositories_added |  | keyword |
| github.repositories_added_names | The name of the repository added to a GitHub App installation. | keyword |
| github.repositories_removed |  | keyword |
| github.repositories_removed_names | The name of the repository removed from a GitHub App installation. | keyword |
| github.repository | The name of the repository. | keyword |
| github.repository_public | Whether the GitHub repository is publicly visible. | boolean |
| github.repository_selection | Whether all repositories have been selected or there's a selection involved. | keyword |
| github.request_body | The request body of the API request. GraphQL API request queries regularly exceed the default `ignore_above` limit of 1024, which leaves them unindexed. | keyword |
| github.request_body.text | Multi-field of `github.request_body`. | match_only_text |
| github.request_category |  | keyword |
| github.request_method | The HTTP method of the API request. | keyword |
| github.route | The API route template of the API request. | keyword |
| github.ruleset_bypass_actors.actor_id |  | long |
| github.ruleset_bypass_actors.actor_type |  | keyword |
| github.ruleset_bypass_actors.bypass_mode |  | keyword |
| github.ruleset_bypass_actors.id |  | long |
| github.ruleset_bypass_actors_added.actor_id |  | long |
| github.ruleset_bypass_actors_added.actor_type |  | keyword |
| github.ruleset_bypass_actors_added.bypass_mode |  | keyword |
| github.ruleset_bypass_actors_added.id |  | long |
| github.ruleset_bypass_actors_deleted.actor_id |  | long |
| github.ruleset_bypass_actors_deleted.actor_type |  | keyword |
| github.ruleset_bypass_actors_deleted.bypass_mode |  | keyword |
| github.ruleset_bypass_actors_deleted.id |  | long |
| github.ruleset_bypass_actors_updated.actor_id |  | long |
| github.ruleset_bypass_actors_updated.actor_type |  | keyword |
| github.ruleset_bypass_actors_updated.bypass_mode |  | keyword |
| github.ruleset_bypass_actors_updated.id |  | long |
| github.ruleset_conditions.id |  | long |
| github.ruleset_conditions.old_parameters |  | object |
| github.ruleset_conditions.old_parameters.exclude |  | keyword |
| github.ruleset_conditions.old_parameters.include |  | keyword |
| github.ruleset_conditions.old_parameters.repository_ids |  | keyword |
| github.ruleset_conditions.parameters |  | object |
| github.ruleset_conditions.parameters.exclude |  | keyword |
| github.ruleset_conditions.parameters.include |  | keyword |
| github.ruleset_conditions.parameters.repository_ids |  | keyword |
| github.ruleset_conditions.target |  | keyword |
| github.ruleset_conditions_added.id |  | long |
| github.ruleset_conditions_added.old_parameters |  | object |
| github.ruleset_conditions_added.old_parameters.exclude |  | keyword |
| github.ruleset_conditions_added.old_parameters.include |  | keyword |
| github.ruleset_conditions_added.old_parameters.repository_ids |  | keyword |
| github.ruleset_conditions_added.parameters |  | object |
| github.ruleset_conditions_added.parameters.exclude |  | keyword |
| github.ruleset_conditions_added.parameters.include |  | keyword |
| github.ruleset_conditions_added.parameters.repository_ids |  | keyword |
| github.ruleset_conditions_added.target |  | keyword |
| github.ruleset_conditions_deleted.id |  | long |
| github.ruleset_conditions_deleted.old_parameters |  | object |
| github.ruleset_conditions_deleted.old_parameters.exclude |  | keyword |
| github.ruleset_conditions_deleted.old_parameters.include |  | keyword |
| github.ruleset_conditions_deleted.old_parameters.repository_ids |  | keyword |
| github.ruleset_conditions_deleted.parameters |  | object |
| github.ruleset_conditions_deleted.parameters.exclude |  | keyword |
| github.ruleset_conditions_deleted.parameters.include |  | keyword |
| github.ruleset_conditions_deleted.parameters.repository_ids |  | keyword |
| github.ruleset_conditions_deleted.target |  | keyword |
| github.ruleset_conditions_updated.id |  | long |
| github.ruleset_conditions_updated.old_parameters |  | object |
| github.ruleset_conditions_updated.old_parameters.exclude |  | keyword |
| github.ruleset_conditions_updated.old_parameters.include |  | keyword |
| github.ruleset_conditions_updated.old_parameters.repository_ids |  | keyword |
| github.ruleset_conditions_updated.parameters |  | object |
| github.ruleset_conditions_updated.parameters.exclude |  | keyword |
| github.ruleset_conditions_updated.parameters.include |  | keyword |
| github.ruleset_conditions_updated.parameters.repository_ids |  | keyword |
| github.ruleset_conditions_updated.target |  | keyword |
| github.ruleset_enforcement | Enforcement state of the ruleset (active, disabled, evaluate). | keyword |
| github.ruleset_id | Unique identifier of the ruleset. | keyword |
| github.ruleset_name | Name of the ruleset. | keyword |
| github.ruleset_old_enforcement | Previous enforcement state of the ruleset on update (active, disabled, evaluate). | keyword |
| github.ruleset_old_name | Previous name of the ruleset, emitted on rename. | keyword |
| github.ruleset_source_type | Source type of the ruleset (Organization, Repository). | keyword |
| github.secret_type |  | keyword |
| github.secret_type_display_name |  | keyword |
| github.secrets_updated |  | keyword |
| github.source_branch |  | keyword |
| github.status_code | The HTTP response status code of the API request. | long |
| github.target_branch |  | keyword |
| github.team | GitHub team name. | keyword |
| github.token_id |  | keyword |
| github.token_scopes | Scopes associated with the token used to perform the action. | keyword |
| github.topic |  | keyword |
| github.transport_protocol | The type of protocol (for example, HTTP or SSH) used to transfer Git data. | long |
| github.transport_protocol_name | A human readable name for the protocol (for example, HTTP or SSH) used to transfer Git data. | keyword |
| github.user_agent | The user agent of the entity performing the action. | keyword |
| github.user_id |  | keyword |
| github.version |  | keyword |
| github.visibility | The repository visibility, for example `public` or `private`. | keyword |
| host.containerized | If the host is a container. | boolean |
| host.os.build | OS build information. | keyword |
| host.os.codename | OS codename, if any. | keyword |
| input.type | Type of Filebeat input. | keyword |
| log.offset | Log offset. | long |



### Code Scanning

The Code Scanning lets you retrieve all security vulnerabilities and coding errors from a repository setup using GitHub Advanced Security Code Scanning feature. Refer to [About code scanning](https://docs.github.com/en/code-security/code-scanning/automatically-scanning-your-code-for-vulnerabilities-and-errors/about-code-scanning) for more details.

To use this integration, GitHub Apps must have the `security_events` read permission. 
Or use a personal access token with the `security_events` scope for private repos or `public_repo` scope for public repos. Refer to [List code scanning alerts](https://docs.github.com/en/enterprise-cloud@latest/rest/code-scanning#list-code-scanning-alerts-for-a-repository).

**Exported fields**

| Field | Description | Type | Unit | Metric Type |
|---|---|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |  |  |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |  |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |  |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |  |  |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |  |  |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |  |  |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |  |  |
| github.code_scanning.created_at | The time that the alert was created in ISO 8601 format - `YYYY-MM-DDTHH:MM:SSZ`. | date |  |  |
| github.code_scanning.dismissed_at | The time that the alert was dismissed in ISO 8601 format - `YYYY-MM-DDTHH:MM:SSZ`. | date |  |  |
| github.code_scanning.dismissed_by.email |  | keyword |  |  |
| github.code_scanning.dismissed_by.html_url |  | keyword |  |  |
| github.code_scanning.dismissed_by.id |  | integer |  |  |
| github.code_scanning.dismissed_by.login |  | keyword |  |  |
| github.code_scanning.dismissed_by.name |  | keyword |  |  |
| github.code_scanning.dismissed_by.site_admin |  | boolean |  |  |
| github.code_scanning.dismissed_by.type |  | keyword |  |  |
| github.code_scanning.dismissed_by.url |  | keyword |  |  |
| github.code_scanning.dismissed_comment | The dismissal comment associated with the dismissal of the alert. | keyword |  |  |
| github.code_scanning.dismissed_reason | The reason for dismissing or closing the alert. | keyword |  |  |
| github.code_scanning.fixed_at | The time that the alert was no longer detected and was considered fixed in ISO 8601 format - `YYYY-MM-DDTHH:MM:SSZ`. | date |  |  |
| github.code_scanning.html_url | The GitHub URL of the alert resource. | keyword |  |  |
| github.code_scanning.instances_url | The REST API URL for fetching the list of instances for an alert. | keyword |  |  |
| github.code_scanning.most_recent_instance.analysis_key | Identifies the configuration under which the analysis was executed. For example, in GitHub Actions this includes the workflow filename and job name. | keyword |  |  |
| github.code_scanning.most_recent_instance.category | Identifies the configuration under which the analysis was executed. Used to distinguish between multiple analyses for the same tool and commit, but performed on different languages or different parts of the code. | keyword |  |  |
| github.code_scanning.most_recent_instance.classifications | Classifications that have been applied to the file that triggered the alert.\nFor example identifying it as documentation, or a generated file. | keyword |  |  |
| github.code_scanning.most_recent_instance.commit_sha | GitHub commit sha. | keyword |  |  |
| github.code_scanning.most_recent_instance.environment | Identifies the variable values associated with the environment in which the analysis that generated this alert instance was performed, such as the language that was analyzed. | keyword |  |  |
| github.code_scanning.most_recent_instance.html_url |  | keyword |  |  |
| github.code_scanning.most_recent_instance.location.end_column |  | integer |  |  |
| github.code_scanning.most_recent_instance.location.end_line |  | integer |  |  |
| github.code_scanning.most_recent_instance.location.path |  | keyword |  |  |
| github.code_scanning.most_recent_instance.location.start_column |  | integer |  |  |
| github.code_scanning.most_recent_instance.location.start_line |  | integer |  |  |
| github.code_scanning.most_recent_instance.ref | The full Git reference, formatted as `refs/heads/\<branch name\>`,\n`refs/pull/\<number\>/merge`, or `refs/pull/\<number\>/head`. | keyword |  |  |
| github.code_scanning.most_recent_instance.state | State of a code scanning alert. | keyword |  |  |
| github.code_scanning.number | The security alert number. | integer |  |  |
| github.code_scanning.rule.full_description | Description of the rule used to detect the alert. | text |  |  |
| github.code_scanning.rule.help | Detailed documentation for the rule as GitHub Flavored Markdown. | text |  |  |
| github.code_scanning.rule.security_severity_level | The security severity of the alert. | keyword |  |  |
| github.code_scanning.rule.severity | The severity of the alert. | keyword |  |  |
| github.code_scanning.state | State of a code scanning alert. | keyword |  |  |
| github.code_scanning.time_to_resolution.sec | The time taken to either dismiss or fix the alert in seconds. | long | s | gauge |
| github.code_scanning.tool.guid | The GUID of the tool used to generate the code scanning analysis, if provided in the uploaded SARIF data. | keyword |  |  |
| github.code_scanning.tool.name | The name of the tool used to generate the code scanning analysis. | keyword |  |  |
| github.code_scanning.tool.version | The version of the tool used to generate the code scanning analysis. | keyword |  |  |
| github.code_scanning.updated_at | The time that the alert was last updated in ISO 8601 format - `YYYY-MM-DDTHH:MM:SSZ`. | date |  |  |
| github.code_scanning.url | The REST API URL of the alert resource. | keyword |  |  |
| github.repository.description | The repository description. | text |  |  |
| github.repository.fork | Whether the repository is a fork. | boolean |  |  |
| github.repository.full_name | The full, globally unique, name of the repository. | keyword |  |  |
| github.repository.html_url | The URL to view the repository on GitHub.com. | keyword |  |  |
| github.repository.id | A unique identifier of the repository. | integer |  |  |
| github.repository.is_in_organization | Indicates if a repository is either owned by an organization, or is a private fork of an organization repository. | boolean |  |  |
| github.repository.name | The name of the repository. | keyword |  |  |
| github.repository.owner.email | The public email of repository owner. | keyword |  |  |
| github.repository.owner.html_url | The HTTP URL for the repository owner. | keyword |  |  |
| github.repository.owner.id | ID of the repository owner. | integer |  |  |
| github.repository.owner.login | Login username of repository owner. | keyword |  |  |
| github.repository.owner.name | Name of repository owner. | keyword |  |  |
| github.repository.owner.site_admin | Whether the owner is a site administrator. | boolean |  |  |
| github.repository.owner.type | The type of the repository owner. Example - User. | keyword |  |  |
| github.repository.owner.url | The URL to get more information about the repository owner from the GitHub API. | keyword |  |  |
| github.repository.private | Whether the repository is private. | boolean |  |  |
| github.repository.url | The URL to get more information about the repository from the GitHub API. | keyword |  |  |
| host.containerized | If the host is a container. | boolean |  |  |
| host.os.build | OS build information. | keyword |  |  |
| host.os.codename | OS codename, if any. | keyword |  |  |
| input.type | Input Type. | keyword |  |  |
| labels.is_transform_source | Distinguishes between documents that are a source for a transform and documents that are an output of a transform, to facilitate easier filtering. | constant_keyword |  |  |
| log.offset | Log Offset. | long |  |  |


An example event for `code_scanning` looks as following:

```json
{
    "@timestamp": "2022-06-29T18:03:27.000Z",
    "agent": {
        "ephemeral_id": "6c65668b-dc0b-4fd3-b079-a6958c108f1a",
        "id": "657dc0a8-dc87-4d1c-ac21-88ae15f78303",
        "name": "elastic-agent-99972",
        "type": "filebeat",
        "version": "8.19.10"
    },
    "data_stream": {
        "dataset": "github.code_scanning",
        "namespace": "46826",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "657dc0a8-dc87-4d1c-ac21-88ae15f78303",
        "snapshot": false,
        "version": "8.19.10"
    },
    "event": {
        "agent_id_status": "verified",
        "created": "2022-06-29T18:03:27.000Z",
        "dataset": "github.code_scanning",
        "ingested": "2026-03-31T09:09:30Z",
        "kind": "alert",
        "original": "{\"created_at\":\"2022-06-29T18:03:27Z\",\"html_url\":\"https://github.com/sample_owner/sample_repo/security/code-scanning/91\",\"most_recent_instance\":{\"analysis_key\":\".github/workflows/codeql-analysis.yml:analyze\",\"category\":\".github/workflows/codeql-analysis.yml:analyze/language:javascript\",\"classifications\":[],\"commit_sha\":\"3244e8b15cc1b8f2732eecd69fc1890b737f0dda\",\"location\":{\"end_column\":50,\"end_line\":67,\"path\":\"routes/chatbot.ts\",\"start_column\":23,\"start_line\":67},\"message\":{\"text\":\"(Experimental) This may be a database query that depends on a user-provided value. Identified using machine learning.(Experimental) This may be a database query that depends on a user-provided value. Identified using machine learning.\"},\"ref\":\"refs/heads/master\",\"state\":\"open\"},\"number\":90,\"rule\":{\"description\":\"SQL database query built from user-controlled sources (experimental)\",\"id\":\"js/ml-powered/sql-injection\",\"security_severity_level\":\"high\",\"severity\":\"error\",\"tags\":[\"experimental\",\"external/cwe/cwe-089\",\"security\"]},\"state\":\"open\",\"tool\":{\"name\":\"CodeQL\",\"version\":\"2.9.4\"},\"updated_at\":\"2022-06-29T18:03:27Z\",\"url\":\"https://api.github.com/repos/sample_owner/sample_repo/code-scanning/alerts/91\"}",
        "type": [
            "creation"
        ]
    },
    "github": {
        "code_scanning": {
            "created_at": "2022-06-29T18:03:27Z",
            "html_url": "https://github.com/sample_owner/sample_repo/security/code-scanning/91",
            "most_recent_instance": {
                "analysis_key": ".github/workflows/codeql-analysis.yml:analyze",
                "category": ".github/workflows/codeql-analysis.yml:analyze/language:javascript",
                "commit_sha": "3244e8b15cc1b8f2732eecd69fc1890b737f0dda",
                "location": {
                    "end_column": 50,
                    "end_line": 67,
                    "path": "routes/chatbot.ts",
                    "start_column": 23,
                    "start_line": 67
                },
                "ref": "refs/heads/master",
                "state": "open"
            },
            "number": 90,
            "rule": {
                "security_severity_level": "high",
                "severity": "error"
            },
            "state": "open",
            "tool": {
                "name": "CodeQL",
                "version": "2.9.4"
            },
            "updated_at": "2022-06-29T18:03:27Z",
            "url": "https://api.github.com/repos/sample_owner/sample_repo/code-scanning/alerts/91"
        },
        "repository": {
            "html_url": "https://github.com/sample_owner/sample_repo",
            "name": "sample_repo",
            "owner": {
                "login": "sample_owner"
            },
            "url": "https://api.github.com/repos/sample_owner/sample_repo"
        }
    },
    "input": {
        "type": "httpjson"
    },
    "message": "(Experimental) This may be a database query that depends on a user-provided value. Identified using machine learning.(Experimental) This may be a database query that depends on a user-provided value. Identified using machine learning.",
    "rule": {
        "description": "SQL database query built from user-controlled sources (experimental)",
        "id": "js/ml-powered/sql-injection"
    },
    "tags": [
        "forwarded",
        "github-code-scanning",
        "preserve_original_event",
        "experimental",
        "external/cwe/cwe-089",
        "security"
    ]
}
```


### Secret Scanning

The GitHub Secret Scanning lets you retrieve secret scanning for advanced security alerts from a repository setup using GitHub Advanced Security Secret Scanning feature. Refer to [About Secret scanning](https://docs.github.com/en/enterprise-cloud@latest/code-security/secret-scanning/about-secret-scanning) for more details.

To use this integration, GitHub Apps must have the `secret_scanning_alerts` read permission. 
Or you must be an administrator for the repository or for the organization that owns the repository, and you must use a personal access token with the `repo` scope or `security_events` scope. For public repositories, you may instead use the `public_repo` scope. Refer to [List secret scanning alerts](https://docs.github.com/en/enterprise-cloud@latest/rest/secret-scanning#list-secret-scanning-alerts-for-a-repository)

**Exported fields**

| Field | Description | Type | Unit | Metric Type |
|---|---|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |  |  |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |  |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |  |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |  |  |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |  |  |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |  |  |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |  |  |
| github.repository.description | The repository description. | text |  |  |
| github.repository.fork | Whether the repository is a fork. | boolean |  |  |
| github.repository.full_name | The full, globally unique, name of the repository. | keyword |  |  |
| github.repository.html_url | The URL to view the repository on GitHub.com. | keyword |  |  |
| github.repository.id | A unique identifier of the repository. | integer |  |  |
| github.repository.is_in_organization | Indicates if a repository is either owned by an organization, or is a private fork of an organization repository. | boolean |  |  |
| github.repository.name | The name of the repository. | keyword |  |  |
| github.repository.owner.email | The public email of repository owner. | keyword |  |  |
| github.repository.owner.html_url | The HTTP URL for the repository owner. | keyword |  |  |
| github.repository.owner.id | ID of the repository owner. | integer |  |  |
| github.repository.owner.login | Login username of repository owner. | keyword |  |  |
| github.repository.owner.name | Name of repository owner. | keyword |  |  |
| github.repository.owner.site_admin | Whether the owner is a site administrator. | boolean |  |  |
| github.repository.owner.type | The type of the repository owner. Example - User. | keyword |  |  |
| github.repository.owner.url | The URL to get more information about the repository owner from the GitHub API. | keyword |  |  |
| github.repository.private | Whether the repository is private. | boolean |  |  |
| github.repository.url | The URL to get more information about the repository from the GitHub API. | keyword |  |  |
| github.secret_scanning.created_at | The time that the alert was created in ISO 8601 format - `YYYY-MM-DDTHH:MM:SSZ`. | date |  |  |
| github.secret_scanning.html_url | The GitHub URL of the alert resource. | keyword |  |  |
| github.secret_scanning.locations_url | The REST API URL of the code locations for this alert. | keyword |  |  |
| github.secret_scanning.number | The security alert number. | integer |  |  |
| github.secret_scanning.push_protection_bypassed | Whether push protection was bypassed for the detected secret. | boolean |  |  |
| github.secret_scanning.push_protection_bypassed_at | The time that push protection was bypassed in ISO 8601 format - `YYYY-MM-DDTHH:MM:SSZ`. | date |  |  |
| github.secret_scanning.push_protection_bypassed_by.email |  | keyword |  |  |
| github.secret_scanning.push_protection_bypassed_by.html_url |  | keyword |  |  |
| github.secret_scanning.push_protection_bypassed_by.id |  | integer |  |  |
| github.secret_scanning.push_protection_bypassed_by.login |  | keyword |  |  |
| github.secret_scanning.push_protection_bypassed_by.name |  | keyword |  |  |
| github.secret_scanning.push_protection_bypassed_by.node_id |  | keyword |  |  |
| github.secret_scanning.push_protection_bypassed_by.site_admin |  | boolean |  |  |
| github.secret_scanning.push_protection_bypassed_by.type |  | keyword |  |  |
| github.secret_scanning.push_protection_bypassed_by.url |  | keyword |  |  |
| github.secret_scanning.resolution | Required when the `state` is `resolved`. The reason for resolving the alert. | keyword |  |  |
| github.secret_scanning.resolved_at | The time that the alert was resolved in ISO 8601 format - `YYYY-MM-DDTHH:MM:SSZ`. | date |  |  |
| github.secret_scanning.resolved_by.email |  | keyword |  |  |
| github.secret_scanning.resolved_by.html_url |  | keyword |  |  |
| github.secret_scanning.resolved_by.id |  | integer |  |  |
| github.secret_scanning.resolved_by.login |  | keyword |  |  |
| github.secret_scanning.resolved_by.name |  | keyword |  |  |
| github.secret_scanning.resolved_by.node_id |  | keyword |  |  |
| github.secret_scanning.resolved_by.site_admin |  | boolean |  |  |
| github.secret_scanning.resolved_by.type |  | keyword |  |  |
| github.secret_scanning.resolved_by.url |  | keyword |  |  |
| github.secret_scanning.secret | The secret that was detected. | keyword |  |  |
| github.secret_scanning.secret_type | The type of secret that secret scanning detected. | keyword |  |  |
| github.secret_scanning.secret_type_display_name | User-friendly name for the detected secret, matching the `secret_type`. | keyword |  |  |
| github.secret_scanning.state | State of the secret scanning alert. | keyword |  |  |
| github.secret_scanning.time_to_resolution.sec | The time taken to either fix the secret in seconds. | long | s | gauge |
| github.secret_scanning.updated_at | The time that the alert was last updated in ISO 8601 format - `YYYY-MM-DDTHH:MM:SSZ`. | date |  |  |
| github.secret_scanning.url | The REST API URL of the alert resource | keyword |  |  |
| host.containerized | If the host is a container. | boolean |  |  |
| host.os.build | OS build information. | keyword |  |  |
| host.os.codename | OS codename, if any. | keyword |  |  |
| input.type | Input Type. | keyword |  |  |
| labels.is_transform_source | Distinguishes between documents that are a source for a transform and documents that are an output of a transform, to facilitate easier filtering. | constant_keyword |  |  |
| log.offset | Log Offset. | long |  |  |


An example event for `secret_scanning` looks as following:

```json
{
    "@timestamp": "2022-06-30T18:07:27.000Z",
    "agent": {
        "ephemeral_id": "76bf950f-eb95-421a-9235-c05bdecf22ae",
        "id": "6535f117-003b-4bbf-9e9e-634e9b499bc8",
        "name": "elastic-agent-33203",
        "type": "filebeat",
        "version": "8.19.10"
    },
    "data_stream": {
        "dataset": "github.secret_scanning",
        "namespace": "78803",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "6535f117-003b-4bbf-9e9e-634e9b499bc8",
        "snapshot": false,
        "version": "8.19.10"
    },
    "event": {
        "agent_id_status": "verified",
        "created": "2022-06-30T18:07:27Z",
        "dataset": "github.secret_scanning",
        "ingested": "2026-03-31T09:14:05Z",
        "kind": "alert",
        "original": "{\"created_at\":\"2022-06-30T18:07:27Z\",\"html_url\":\"https://github.com/sample_owner/sample_repo/security/secret-scanning/3\",\"number\":3,\"push_protection_bypassed\":true,\"push_protection_bypassed_by\":{\"html_url\":\"https://github.com/sample_owner\",\"login\":\"sample_owner\",\"type\":\"User\",\"url\":\"https://api.github.com/users/sample_owner\"},\"resolution\":\"revoked\",\"resolved_by\":{\"login\":\"sample_owner\",\"type\":\"User\",\"url\":\"https://api.github.com/users/sample_owner\"},\"secret\":\"npm_2vYJ3QzGXoGbEgMYduYS1k2M4D0wDu2opJbl\",\"secret_type\":\"npm_access_token\",\"secret_type_display_name\":\"npm Access Token\",\"state\":\"open\",\"url\":\"https://api.github.com/repos/sample_owner/sample_repo/secret-scanning/alerts/3\"}",
        "type": [
            "creation"
        ]
    },
    "github": {
        "repository": {
            "html_url": "https://github.com/sample_owner/sample_repo",
            "name": "sample_repo",
            "owner": {
                "login": "sample_owner"
            },
            "url": "https://api.github.com/repos/sample_owner/sample_repo"
        },
        "secret_scanning": {
            "created_at": "2022-06-30T18:07:27Z",
            "html_url": "https://github.com/sample_owner/sample_repo/security/secret-scanning/3",
            "number": 3,
            "push_protection_bypassed": true,
            "push_protection_bypassed_by": {
                "html_url": "https://github.com/sample_owner",
                "login": "sample_owner",
                "type": "User",
                "url": "https://api.github.com/users/sample_owner"
            },
            "resolution": "revoked",
            "resolved_by": {
                "login": "sample_owner",
                "type": "User",
                "url": "https://api.github.com/users/sample_owner"
            },
            "secret": "npXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXbl",
            "secret_type": "npm_access_token",
            "secret_type_display_name": "npm Access Token",
            "state": "open",
            "url": "https://api.github.com/repos/sample_owner/sample_repo/secret-scanning/alerts/3"
        }
    },
    "input": {
        "type": "httpjson"
    },
    "tags": [
        "forwarded",
        "github-secret-scanning",
        "preserve_original_event",
        "hide_secret"
    ]
}
```

### Dependabot

The GitHub Dependabot lets you retrieve known vulnerabilites in dependencies from a repository setup using GitHub Advanced Security Dependabot feature. Check [About Dependabot](https://docs.github.com/en/code-security/dependabot/dependabot-alerts) for more details.

To use this integration, you must be an administrator for the repository or for the organization that owns the repository, and you must use a personal access token with the `repo` scope or `security_events` scope. For public repositories, you may instead use the `public_repo` scope. Check [Authenticating with GraphQL](https://docs.github.com/en/graphql/guides/forming-calls-with-graphql#authenticating-with-graphql) and [Token Issue](https://github.com/dependabot/feedback/issues/169)

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| github.dependabot.created_at | When was the alert created. | date |
| github.dependabot.dependabot_update.error.body | The body of the error. | text |
| github.dependabot.dependabot_update.error.error_type | The error code. | keyword |
| github.dependabot.dependabot_update.error.title | The title of the error. | keyword |
| github.dependabot.dependabot_update.pull_request.closed | If the pull request is closed. | boolean |
| github.dependabot.dependabot_update.pull_request.closed_at | Identifies the date and time when the pull request was closed. | date |
| github.dependabot.dependabot_update.pull_request.created_at | Identifies the date and time when the pull request was created. | date |
| github.dependabot.dependabot_update.pull_request.merged | Whether or not the pull request was merged. | boolean |
| github.dependabot.dependabot_update.pull_request.merged_at | The date and time that the pull request was merged. | date |
| github.dependabot.dependabot_update.pull_request.number | Identifies the pull request number. | integer |
| github.dependabot.dependabot_update.pull_request.title | Identifies the pull request title. | keyword |
| github.dependabot.dependabot_update.pull_request.url | The HTTP URL for this pull request. | keyword |
| github.dependabot.dependency_scope | The scope of an alert's dependency. | keyword |
| github.dependabot.dismiss_reason | The reason the alert was dismissed. | keyword |
| github.dependabot.dismissed_at | When was the alert dismissed. | date |
| github.dependabot.dismisser.login | The username of the dismisser. | keyword |
| github.dependabot.dismisser.url | The HTTP URL for this user. | keyword |
| github.dependabot.fixed_at | When was the alert fixed. | date |
| github.dependabot.number | Identifies the alert number. | integer |
| github.dependabot.security_advisory.classification | The classification of the advisory. | keyword |
| github.dependabot.security_advisory.cvss.vector_string | The CVSS vector string associated with this advisory. | keyword |
| github.dependabot.security_advisory.cwes | CWEs associated with this Advisory. | nested |
| github.dependabot.security_advisory.cwes.cwe_id | The id of the CWE. | keyword |
| github.dependabot.security_advisory.cwes.description | The name of this CWE. | keyword |
| github.dependabot.security_advisory.cwes.name | A detailed description of this CWE. | keyword |
| github.dependabot.security_advisory.ghsa_id | The GitHub Security Advisory ID. | keyword |
| github.dependabot.security_advisory.identifiers | A list of identifiers for this advisory. | nested |
| github.dependabot.security_advisory.identifiers.type | The identifier type, e.g. GHSA, CVE. | keyword |
| github.dependabot.security_advisory.identifiers.value | The identifier. | keyword |
| github.dependabot.security_advisory.origin | The organization that originated the advisory. | keyword |
| github.dependabot.security_advisory.permalink | The permalink for the advisory. | keyword |
| github.dependabot.security_advisory.published_at | When the advisory was published. | date |
| github.dependabot.security_advisory.severity | The severity of the advisory. | keyword |
| github.dependabot.security_advisory.summary | A short plaintext summary of the advisory. | keyword |
| github.dependabot.security_advisory.updated_at | When the advisory was last updated. | date |
| github.dependabot.security_advisory.withdrawn_at | When the advisory was withdrawn, if it has been withdrawn. | date |
| github.dependabot.security_vulnerability.first_patched_version.identifier | The first version containing a fix for the vulnerability. | keyword |
| github.dependabot.security_vulnerability.package.ecosystem | The ecosystem the package belongs to, e.g. RUBYGEMS, NPM. | keyword |
| github.dependabot.security_vulnerability.package.name | The package name. | keyword |
| github.dependabot.security_vulnerability.updated_at | When the vulnerability was last updated. | date |
| github.dependabot.security_vulnerability.vulnerable_version_range | A string that describes the vulnerable package versions. | keyword |
| github.dependabot.state | Identifies the state of the alert. | keyword |
| github.dependabot.vulnerable_manifest_filename | The vulnerable manifest filename. | keyword |
| github.dependabot.vulnerable_manifest_path | The vulnerable manifest path. | keyword |
| github.dependabot.vulnerable_requirements | The vulnerable requirements. | keyword |
| github.repository.description | The repository description. | text |
| github.repository.fork | Whether the repository is a fork. | boolean |
| github.repository.full_name | The full, globally unique, name of the repository. | keyword |
| github.repository.html_url | The URL to view the repository on GitHub.com. | keyword |
| github.repository.id | A unique identifier of the repository. | integer |
| github.repository.is_in_organization | Indicates if a repository is either owned by an organization, or is a private fork of an organization repository. | boolean |
| github.repository.name | The name of the repository. | keyword |
| github.repository.owner.email | The public email of repository owner. | keyword |
| github.repository.owner.html_url | The HTTP URL for the repository owner. | keyword |
| github.repository.owner.id | ID of the repository owner. | integer |
| github.repository.owner.login | Login username of repository owner. | keyword |
| github.repository.owner.name | Name of repository owner. | keyword |
| github.repository.owner.site_admin | Whether the owner is a site administrator. | boolean |
| github.repository.owner.type | The type of the repository owner. Example - User. | keyword |
| github.repository.owner.url | The URL to get more information about the repository owner from the GitHub API. | keyword |
| github.repository.private | Whether the repository is private. | boolean |
| github.repository.url | The URL to get more information about the repository from the GitHub API. | keyword |
| host.containerized | If the host is a container. | boolean |
| host.os.build | OS build information. | keyword |
| host.os.codename | OS codename, if any. | keyword |
| input.type | Input Type. | keyword |
| labels.is_transform_source | Distinguishes between documents that are a source for a transform and documents that are an output of a transform, to facilitate easier filtering. | constant_keyword |
| log.offset | Log Offset. | long |


An example event for `dependabot` looks as following:

```json
{
    "@timestamp": "2022-07-11T11:39:07.000Z",
    "agent": {
        "ephemeral_id": "5214cf35-8a66-4be7-96da-1dc6661e0593",
        "id": "366a1ed3-6bef-438c-8e7c-703c36a6fda8",
        "name": "elastic-agent-60939",
        "type": "filebeat",
        "version": "8.19.10"
    },
    "data_stream": {
        "dataset": "github.dependabot",
        "namespace": "95927",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "366a1ed3-6bef-438c-8e7c-703c36a6fda8",
        "snapshot": false,
        "version": "8.19.10"
    },
    "event": {
        "agent_id_status": "verified",
        "created": "2022-07-11T11:39:07.000Z",
        "dataset": "github.dependabot",
        "ingested": "2026-03-31T09:11:17Z",
        "kind": "alert",
        "original": "{\"createdAt\":\"2022-07-11T11:39:07Z\",\"dependabotUpdate\":{\"error\":{\"body\":\"The currently installed version can't be determined.\\n\\nTo resolve the issue add a supported lockfile (package-lock.json or yarn.lock).\",\"errorType\":\"dependency_file_not_supported\",\"title\":\"Dependabot can't update vulnerable dependencies without a lockfile\"},\"pullRequest\":null},\"dependencyScope\":\"RUNTIME\",\"dismissReason\":null,\"dismissedAt\":null,\"dismisser\":null,\"fixedAt\":null,\"number\":1,\"repository\":{\"description\":\"OWASP Juice Shop: Probably the most modern and sophisticated insecure web application\",\"isInOrganization\":false,\"isPrivate\":false,\"name\":\"sample_repo\",\"owner\":{\"login\":\"sample_owner\",\"url\":\"https://github.com/sample_owner\"},\"url\":\"https://github.com/sample_owner/sample_repo\"},\"securityAdvisory\":{\"classification\":\"GENERAL\",\"cvss\":{\"score\":0,\"vectorString\":null},\"cwes\":{\"nodes\":[{\"cweId\":\"CWE-20\",\"description\":\"The product receives input or data, but it does not validate or incorrectly validates that the input has the properties that are required to process the data safely and correctly.\",\"name\":\"Improper Input Validation\"}]},\"description\":\"Versions 4.2.1 and earlier of `jsonwebtoken` are affected by a verification bypass vulnerability. This is a result of weak validation of the JWT algorithm type, occuring when an attacker is allowed to arbitrarily specify the JWT algorithm.\\n\\n\\n\\n\\n## Recommendation\\n\\nUpdate to version 4.2.2 or later.\",\"ghsaId\":\"GHSA-c7hr-j4mj-j2w6\",\"identifiers\":[{\"type\":\"GHSA\",\"value\":\"GHSA-c7hr-j4mj-j2w6\"},{\"type\":\"CVE\",\"value\":\"CVE-2015-9235\"}],\"origin\":\"UNSPECIFIED\",\"permalink\":\"https://github.com/advisories/GHSA-c7hr-j4mj-j2w6\",\"publishedAt\":\"2018-10-09T00:38:30Z\",\"references\":[{\"url\":\"https://nvd.nist.gov/vuln/detail/CVE-2015-9235\"},{\"url\":\"https://github.com/auth0/node-jsonwebtoken/commit/1bb584bc382295eeb7ee8c4452a673a77a68b687\"},{\"url\":\"https://auth0.com/blog/2015/03/31/critical-vulnerabilities-in-json-web-token-libraries/\"},{\"url\":\"https://github.com/advisories/GHSA-c7hr-j4mj-j2w6\"},{\"url\":\"https://www.npmjs.com/advisories/17\"},{\"url\":\"https://www.timmclean.net/2015/02/25/jwt-alg-none.html\"},{\"url\":\"https://nodesecurity.io/advisories/17\"}],\"severity\":\"CRITICAL\",\"summary\":\"Verification Bypass in jsonwebtoken\",\"updatedAt\":\"2021-01-08T19:00:39Z\",\"withdrawnAt\":null},\"securityVulnerability\":{\"firstPatchedVersion\":{\"identifier\":\"4.2.2\"},\"package\":{\"ecosystem\":\"NPM\",\"name\":\"jsonwebtoken\"},\"severity\":\"CRITICAL\",\"updatedAt\":\"2018-11-30T19:54:28Z\",\"vulnerableVersionRange\":\"\\u003c 4.2.2\"},\"state\":\"OPEN\",\"vulnerableManifestFilename\":\"package.json\",\"vulnerableManifestPath\":\"package.json\",\"vulnerableRequirements\":\"= 0.4.0\"}",
        "start": "2022-07-11T11:39:07Z",
        "type": [
            "creation"
        ]
    },
    "github": {
        "dependabot": {
            "created_at": "2022-07-11T11:39:07Z",
            "dependabot_update": {
                "error": {
                    "body": "The currently installed version can't be determined.\n\nTo resolve the issue add a supported lockfile (package-lock.json or yarn.lock).",
                    "error_type": "dependency_file_not_supported",
                    "title": "Dependabot can't update vulnerable dependencies without a lockfile"
                }
            },
            "dependency_scope": "RUNTIME",
            "number": 1,
            "security_advisory": {
                "classification": "GENERAL",
                "cwes": [
                    {
                        "cwe_id": "CWE-20",
                        "description": "The product receives input or data, but it does not validate or incorrectly validates that the input has the properties that are required to process the data safely and correctly.",
                        "name": "Improper Input Validation"
                    }
                ],
                "ghsa_id": "GHSA-c7hr-j4mj-j2w6",
                "identifiers": [
                    {
                        "type": "GHSA",
                        "value": "GHSA-c7hr-j4mj-j2w6"
                    },
                    {
                        "type": "CVE",
                        "value": "CVE-2015-9235"
                    }
                ],
                "origin": "UNSPECIFIED",
                "permalink": "https://github.com/advisories/GHSA-c7hr-j4mj-j2w6",
                "published_at": "2018-10-09T00:38:30Z",
                "severity": "CRITICAL",
                "summary": "Verification Bypass in jsonwebtoken",
                "updated_at": "2021-01-08T19:00:39Z"
            },
            "security_vulnerability": {
                "first_patched_version": {
                    "identifier": "4.2.2"
                },
                "package": {
                    "ecosystem": "NPM",
                    "name": "jsonwebtoken"
                },
                "updated_at": "2018-11-30T19:54:28Z",
                "vulnerable_version_range": "< 4.2.2"
            },
            "state": "open",
            "vulnerable_manifest_filename": "package.json",
            "vulnerable_manifest_path": "package.json",
            "vulnerable_requirements": "= 0.4.0"
        },
        "repository": {
            "description": "OWASP Juice Shop: Probably the most modern and sophisticated insecure web application",
            "is_in_organization": false,
            "name": "sample_repo",
            "owner": {
                "login": "sample_owner",
                "url": "https://github.com/sample_owner"
            },
            "private": false,
            "url": "https://github.com/sample_owner/sample_repo"
        }
    },
    "input": {
        "type": "httpjson"
    },
    "tags": [
        "forwarded",
        "github-dependabot",
        "preserve_original_event"
    ],
    "vulnerability": {
        "classification": "CVSS",
        "description": "Versions 4.2.1 and earlier of `jsonwebtoken` are affected by a verification bypass vulnerability. This is a result of weak validation of the JWT algorithm type, occuring when an attacker is allowed to arbitrarily specify the JWT algorithm.\n\n\n\n\n## Recommendation\n\nUpdate to version 4.2.2 or later.",
        "enumeration": "CVE",
        "id": "CVE-2015-9235",
        "reference": [
            "https://nvd.nist.gov/vuln/detail/CVE-2015-9235",
            "https://github.com/auth0/node-jsonwebtoken/commit/1bb584bc382295eeb7ee8c4452a673a77a68b687",
            "https://auth0.com/blog/2015/03/31/critical-vulnerabilities-in-json-web-token-libraries/",
            "https://github.com/advisories/GHSA-c7hr-j4mj-j2w6",
            "https://www.npmjs.com/advisories/17",
            "https://www.timmclean.net/2015/02/25/jwt-alg-none.html",
            "https://nodesecurity.io/advisories/17"
        ],
        "scanner": {
            "vendor": "Github"
        },
        "score": {
            "base": 0
        },
        "severity": "critical"
    }
}
```

### Issues

The GitHub Issues datastream lets you retrieve github issues, including pull requests, issue assignees, comments, labels, and milestones. Check [About Issues](https://docs.github.com/en/rest/issues/issues?apiVersion=latest) for more details. You can retrieve issues for specific repository or for entire organization. Since GitHub API considers pull requests as issues, users can use `github.issues.is_pr` field to filter for only pull requests. 

All issues including `closed` are retrieved by default. If users want to retrieve only `open` requests, you need to change `State` parameter to `open`.

To use this integration, users must use GitHub Apps or Personal Access Token with `read` permission to repositories or organization. Refer to [GitHub Apps Permissions Required](https://docs.github.com/en/rest/overview/permissions-required-for-github-apps?apiVersion=latest) and [Personal Access Token Permissions Required](https://docs.github.com/en/rest/overview/permissions-required-for-fine-grained-personal-access-tokens?apiVersion=latest) for more details.

**Note**: The Issues API can fetch a maximum of 30,000 issues when querying at the organization level. No limitation exists when querying for the repository level.

**Note**: Ensure the GitHub Personal Access Token includes following fine-grained permission for the repository:
- At least `Read-only` permission on Issues
- At least `Read-only` permission on Metadata
If misconfigured, the integration could run successfully without any data being processed. Alternatively, you might encounter an error like `⁠GET: server returned a 404 (Not Found)`.

#### Upgrading to version 2.32.0

Version 2.32.0 recreates the latest-issues transform with destination index `logs-github_latest.dest_issues-2` so the additional Issues API field mappings can take effect. The `logs-github_latest.issues` alias moves to the new index when it is created. The transform rebuilds the latest issue state from retained documents in `logs-github.issues-*`; source documents that have expired cannot be recovered this way.

The previous destination index, `logs-github_latest.dest_issues-1`, is not deleted automatically. After upgrading, verify that the transform has caught up and the alias points to the new index. Before removing the old index, preserve any issue records that are no longer available in the source data stream and take a snapshot if needed. Once the new index contains the records you need, delete only `logs-github_latest.dest_issues-1`. Keeping both destination indices can produce duplicate results and field type conflicts in wildcard queries.

**Exported fields**

| Field | Description | Type | Unit | Metric Type |
|---|---|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |  |  |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |  |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |  |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |  |  |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |  |  |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |  |  |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |  |  |
| github.issues.active_lock_reason |  | keyword |  |  |
| github.issues.assignee.email |  | keyword |  |  |
| github.issues.assignee.html_url |  | keyword |  |  |
| github.issues.assignee.id |  | integer |  |  |
| github.issues.assignee.login |  | keyword |  |  |
| github.issues.assignee.name |  | keyword |  |  |
| github.issues.assignee.site_admin |  | boolean |  |  |
| github.issues.assignee.type |  | keyword |  |  |
| github.issues.assignee.url |  | keyword |  |  |
| github.issues.assignee.user_view_type |  | keyword |  |  |
| github.issues.assignees | Information of users who were assigned the issue. | flattened |  |  |
| github.issues.author_association |  | keyword |  |  |
| github.issues.body |  | text |  |  |
| github.issues.closed_at | The time that the issue was closed in ISO 8601 format - `YYYY-MM-DDTHH:MM:SSZ`. | date |  |  |
| github.issues.closed_by.email |  | keyword |  |  |
| github.issues.closed_by.html_url |  | keyword |  |  |
| github.issues.closed_by.id |  | integer |  |  |
| github.issues.closed_by.login |  | keyword |  |  |
| github.issues.closed_by.name |  | keyword |  |  |
| github.issues.closed_by.site_admin |  | boolean |  |  |
| github.issues.closed_by.type |  | keyword |  |  |
| github.issues.closed_by.url |  | keyword |  |  |
| github.issues.closed_by.user_view_type |  | keyword |  |  |
| github.issues.comments |  | integer |  |  |
| github.issues.comments_url |  | keyword |  |  |
| github.issues.created_at | The time that the issue was created in ISO 8601 format - `YYYY-MM-DDTHH:MM:SSZ`. | date |  |  |
| github.issues.draft |  | boolean |  |  |
| github.issues.events_url |  | keyword |  |  |
| github.issues.html_url |  | keyword |  |  |
| github.issues.id | The id of GitHub issue. | integer |  |  |
| github.issues.is_pr |  | boolean |  |  |
| github.issues.issue_dependencies_summary.blocked_by |  | integer |  |  |
| github.issues.issue_dependencies_summary.blocking |  | integer |  |  |
| github.issues.issue_dependencies_summary.total_blocked_by |  | integer |  |  |
| github.issues.issue_dependencies_summary.total_blocking |  | integer |  |  |
| github.issues.issue_field_values.value |  | keyword |  |  |
| github.issues.labels.description |  | keyword |  |  |
| github.issues.labels.integration |  | keyword |  |  |
| github.issues.labels.name |  | keyword |  |  |
| github.issues.labels.team |  | keyword |  |  |
| github.issues.labels_url |  | keyword |  |  |
| github.issues.locked |  | boolean |  |  |
| github.issues.node_id | The node_id of GitHub issue. | keyword |  |  |
| github.issues.number |  | integer |  |  |
| github.issues.pinned_comment.body |  | match_only_text |  |  |
| github.issues.pull_request.diff_url |  | keyword |  |  |
| github.issues.pull_request.html_url |  | keyword |  |  |
| github.issues.pull_request.patch_url |  | keyword |  |  |
| github.issues.pull_request.url |  | keyword |  |  |
| github.issues.repository_url | The repository containing the GitHub issue. | keyword |  |  |
| github.issues.state |  | keyword |  |  |
| github.issues.state_reason |  | keyword |  |  |
| github.issues.sub_issues_summary.completed |  | integer |  |  |
| github.issues.sub_issues_summary.percent_completed |  | integer |  |  |
| github.issues.sub_issues_summary.total |  | integer |  |  |
| github.issues.time_to_close.sec | The time taken to close an issue in seconds. | long | s | gauge |
| github.issues.timeline_url |  | keyword |  |  |
| github.issues.title |  | keyword |  |  |
| github.issues.updated_at | The time that the issue was last updated in ISO 8601 format - `YYYY-MM-DDTHH:MM:SSZ`. | date |  |  |
| github.issues.url | The url of GitHub issue. | keyword |  |  |
| github.issues.user.email |  | keyword |  |  |
| github.issues.user.html_url |  | keyword |  |  |
| github.issues.user.id |  | integer |  |  |
| github.issues.user.login |  | keyword |  |  |
| github.issues.user.name |  | keyword |  |  |
| github.issues.user.site_admin |  | boolean |  |  |
| github.issues.user.type |  | keyword |  |  |
| github.issues.user.url |  | keyword |  |  |
| github.issues.user.user_view_type |  | keyword |  |  |
| github.repository.description | The repository description. | text |  |  |
| github.repository.fork | Whether the repository is a fork. | boolean |  |  |
| github.repository.full_name | The full, globally unique, name of the repository. | keyword |  |  |
| github.repository.html_url | The URL to view the repository on GitHub.com. | keyword |  |  |
| github.repository.id | A unique identifier of the repository. | integer |  |  |
| github.repository.is_in_organization | Indicates if a repository is either owned by an organization, or is a private fork of an organization repository. | boolean |  |  |
| github.repository.name | The name of the repository. | keyword |  |  |
| github.repository.owner.email | The public email of repository owner. | keyword |  |  |
| github.repository.owner.html_url | The HTTP URL for the repository owner. | keyword |  |  |
| github.repository.owner.id | ID of the repository owner. | integer |  |  |
| github.repository.owner.login | Login username of repository owner. | keyword |  |  |
| github.repository.owner.name | Name of repository owner. | keyword |  |  |
| github.repository.owner.site_admin | Whether the owner is a site administrator. | boolean |  |  |
| github.repository.owner.type | The type of the repository owner. Example - User. | keyword |  |  |
| github.repository.owner.url | The URL to get more information about the repository owner from the GitHub API. | keyword |  |  |
| github.repository.private | Whether the repository is private. | boolean |  |  |
| github.repository.url | The URL to get more information about the repository from the GitHub API. | keyword |  |  |
| host.containerized | If the host is a container. | boolean |  |  |
| host.os.build | OS build information. | keyword |  |  |
| host.os.codename | OS codename, if any. | keyword |  |  |
| input.type | Input Type. | keyword |  |  |
| labels.is_transform_source | Distinguishes between documents that are a source for a transform and documents that are an output of a transform, to facilitate easier filtering. | constant_keyword |  |  |
| log.offset | Log Offset. | long |  |  |


An example event for `issues` looks as following:

```json
{
    "@timestamp": "2011-04-22T13:33:48.000Z",
    "agent": {
        "ephemeral_id": "0b2e9d17-5d3a-47aa-af61-77c9a8a9f3c1",
        "id": "5fa7bb32-e0b8-4f48-be83-56cdb5575267",
        "name": "elastic-agent-75889",
        "type": "filebeat",
        "version": "9.5.5"
    },
    "data_stream": {
        "dataset": "github.issues",
        "namespace": "78706",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "5fa7bb32-e0b8-4f48-be83-56cdb5575267",
        "snapshot": false,
        "version": "9.5.5"
    },
    "event": {
        "action": "opened",
        "agent_id_status": "verified",
        "created": "2011-04-22T13:33:48.000Z",
        "dataset": "github.issues",
        "ingested": "2026-10-23T08:16:36Z",
        "kind": "event",
        "module": "github",
        "original": "{\"active_lock_reason\":\"too heated\",\"assignee\":{\"avatar_url\":\"https://github.com/images/error/octocat_happy.gif\",\"events_url\":\"https://api.github.com/users/octocat/events{/privacy}\",\"followers_url\":\"https://api.github.com/users/octocat/followers\",\"following_url\":\"https://api.github.com/users/octocat/following{/other_user}\",\"gists_url\":\"https://api.github.com/users/octocat/gists{/gist_id}\",\"gravatar_id\":\"\",\"html_url\":\"https://github.com/octocat\",\"id\":1,\"login\":\"octocat\",\"node_id\":\"MDQ6VXNlcjE=\",\"organizations_url\":\"https://api.github.com/users/octocat/orgs\",\"received_events_url\":\"https://api.github.com/users/octocat/received_events\",\"repos_url\":\"https://api.github.com/users/octocat/repos\",\"site_admin\":false,\"starred_url\":\"https://api.github.com/users/octocat/starred{/owner}{/repo}\",\"subscriptions_url\":\"https://api.github.com/users/octocat/subscriptions\",\"type\":\"User\",\"url\":\"https://api.github.com/users/octocat\"},\"assignees\":[{\"avatar_url\":\"https://github.com/images/error/octocat_happy.gif\",\"events_url\":\"https://api.github.com/users/octocat/events{/privacy}\",\"followers_url\":\"https://api.github.com/users/octocat/followers\",\"following_url\":\"https://api.github.com/users/octocat/following{/other_user}\",\"gists_url\":\"https://api.github.com/users/octocat/gists{/gist_id}\",\"gravatar_id\":\"\",\"html_url\":\"https://github.com/octocat\",\"id\":1,\"login\":\"octocat\",\"node_id\":\"MDQ6VXNlcjE=\",\"organizations_url\":\"https://api.github.com/users/octocat/orgs\",\"received_events_url\":\"https://api.github.com/users/octocat/received_events\",\"repos_url\":\"https://api.github.com/users/octocat/repos\",\"site_admin\":false,\"starred_url\":\"https://api.github.com/users/octocat/starred{/owner}{/repo}\",\"subscriptions_url\":\"https://api.github.com/users/octocat/subscriptions\",\"type\":\"User\",\"url\":\"https://api.github.com/users/octocat\"}],\"author_association\":\"COLLABORATOR\",\"body\":\"I'm having a problem with this.\",\"closed_at\":null,\"closed_by\":{\"avatar_url\":\"https://github.com/images/error/octocat_happy.gif\",\"events_url\":\"https://api.github.com/users/octocat/events{/privacy}\",\"followers_url\":\"https://api.github.com/users/octocat/followers\",\"following_url\":\"https://api.github.com/users/octocat/following{/other_user}\",\"gists_url\":\"https://api.github.com/users/octocat/gists{/gist_id}\",\"gravatar_id\":\"\",\"html_url\":\"https://github.com/octocat\",\"id\":1,\"login\":\"octocat\",\"node_id\":\"MDQ6VXNlcjE=\",\"organizations_url\":\"https://api.github.com/users/octocat/orgs\",\"received_events_url\":\"https://api.github.com/users/octocat/received_events\",\"repos_url\":\"https://api.github.com/users/octocat/repos\",\"site_admin\":false,\"starred_url\":\"https://api.github.com/users/octocat/starred{/owner}{/repo}\",\"subscriptions_url\":\"https://api.github.com/users/octocat/subscriptions\",\"type\":\"User\",\"url\":\"https://api.github.com/users/octocat\"},\"comments\":0,\"comments_url\":\"https://api.github.com/repos/octocat/Hello-World/issues/1347/comments\",\"created_at\":\"2011-04-22T13:33:48Z\",\"events_url\":\"https://api.github.com/repos/octocat/Hello-World/issues/1347/events\",\"html_url\":\"https://github.com/octocat/Hello-World/issues/1347\",\"id\":1,\"labels\":[{\"color\":\"f29513\",\"default\":true,\"description\":\"Something isn't working\",\"id\":208045946,\"name\":\"bug\",\"node_id\":\"MDU6TGFiZWwyMDgwNDU5NDY=\",\"url\":\"https://api.github.com/repos/octocat/Hello-World/labels/bug\"}],\"labels_url\":\"https://api.github.com/repos/octocat/Hello-World/issues/1347/labels{/name}\",\"locked\":true,\"milestone\":{\"closed_at\":\"2013-02-12T13:22:01Z\",\"closed_issues\":8,\"created_at\":\"2011-04-10T20:09:31Z\",\"creator\":{\"avatar_url\":\"https://github.com/images/error/octocat_happy.gif\",\"events_url\":\"https://api.github.com/users/octocat/events{/privacy}\",\"followers_url\":\"https://api.github.com/users/octocat/followers\",\"following_url\":\"https://api.github.com/users/octocat/following{/other_user}\",\"gists_url\":\"https://api.github.com/users/octocat/gists{/gist_id}\",\"gravatar_id\":\"\",\"html_url\":\"https://github.com/octocat\",\"id\":1,\"login\":\"octocat\",\"node_id\":\"MDQ6VXNlcjE=\",\"organizations_url\":\"https://api.github.com/users/octocat/orgs\",\"received_events_url\":\"https://api.github.com/users/octocat/received_events\",\"repos_url\":\"https://api.github.com/users/octocat/repos\",\"site_admin\":false,\"starred_url\":\"https://api.github.com/users/octocat/starred{/owner}{/repo}\",\"subscriptions_url\":\"https://api.github.com/users/octocat/subscriptions\",\"type\":\"User\",\"url\":\"https://api.github.com/users/octocat\"},\"description\":\"Tracking milestone for version 1.0\",\"due_on\":\"2012-10-09T23:39:01Z\",\"html_url\":\"https://github.com/octocat/Hello-World/milestones/v1.0\",\"id\":1002604,\"labels_url\":\"https://api.github.com/repos/octocat/Hello-World/milestones/1/labels\",\"node_id\":\"MDk6TWlsZXN0b25lMTAwMjYwNA==\",\"number\":1,\"open_issues\":4,\"state\":\"open\",\"title\":\"v1.0\",\"updated_at\":\"2014-03-03T18:58:10Z\",\"url\":\"https://api.github.com/repos/octocat/Hello-World/milestones/1\"},\"node_id\":\"MDU6SXNzdWUx\",\"number\":1347,\"pull_request\":{\"diff_url\":\"https://github.com/octocat/Hello-World/pull/1347.diff\",\"html_url\":\"https://github.com/octocat/Hello-World/pull/1347\",\"patch_url\":\"https://github.com/octocat/Hello-World/pull/1347.patch\",\"url\":\"https://api.github.com/repos/octocat/Hello-World/pulls/1347\"},\"repository_url\":\"https://api.github.com/repos/octocat/Hello-World\",\"state\":\"open\",\"state_reason\":\"completed\",\"title\":\"Found a bug\",\"updated_at\":\"2011-04-22T13:33:48Z\",\"url\":\"https://api.github.com/repos/octocat/Hello-World/issues/1347\",\"user\":{\"avatar_url\":\"https://github.com/images/error/octocat_happy.gif\",\"events_url\":\"https://api.github.com/users/octocat/events{/privacy}\",\"followers_url\":\"https://api.github.com/users/octocat/followers\",\"following_url\":\"https://api.github.com/users/octocat/following{/other_user}\",\"gists_url\":\"https://api.github.com/users/octocat/gists{/gist_id}\",\"gravatar_id\":\"\",\"html_url\":\"https://github.com/octocat\",\"id\":1,\"login\":\"octocat\",\"node_id\":\"MDQ6VXNlcjE=\",\"organizations_url\":\"https://api.github.com/users/octocat/orgs\",\"received_events_url\":\"https://api.github.com/users/octocat/received_events\",\"repos_url\":\"https://api.github.com/users/octocat/repos\",\"site_admin\":false,\"starred_url\":\"https://api.github.com/users/octocat/starred{/owner}{/repo}\",\"subscriptions_url\":\"https://api.github.com/users/octocat/subscriptions\",\"type\":\"User\",\"url\":\"https://api.github.com/users/octocat\"}}",
        "reason": "completed",
        "type": [
            "creation"
        ]
    },
    "github": {
        "issues": {
            "active_lock_reason": "too heated",
            "assignee": {
                "html_url": "https://github.com/octocat",
                "id": 1,
                "login": "octocat",
                "site_admin": false,
                "type": "User",
                "url": "https://api.github.com/users/octocat"
            },
            "assignees": {
                "html_url": "https://github.com/octocat",
                "id": 1,
                "login": "octocat",
                "site_admin": false,
                "type": "User",
                "url": "https://api.github.com/users/octocat"
            },
            "author_association": "COLLABORATOR",
            "body": "I'm having a problem with this.",
            "closed_by": {
                "html_url": "https://github.com/octocat",
                "id": 1,
                "login": "octocat",
                "site_admin": false,
                "type": "User",
                "url": "https://api.github.com/users/octocat"
            },
            "comments": 0,
            "comments_url": "https://api.github.com/repos/octocat/Hello-World/issues/1347/comments",
            "created_at": "2011-04-22T13:33:48.000Z",
            "events_url": "https://api.github.com/repos/octocat/Hello-World/issues/1347/events",
            "html_url": "https://github.com/octocat/Hello-World/issues/1347",
            "id": 1,
            "is_pr": true,
            "labels": {
                "description": "Something isn't working",
                "name": "bug"
            },
            "labels_url": "https://api.github.com/repos/octocat/Hello-World/issues/1347/labels{/name}",
            "locked": true,
            "node_id": "MDU6SXNzdWUx",
            "number": 1347,
            "pull_request": {
                "diff_url": "https://github.com/octocat/Hello-World/pull/1347.diff",
                "html_url": "https://github.com/octocat/Hello-World/pull/1347",
                "patch_url": "https://github.com/octocat/Hello-World/pull/1347.patch",
                "url": "https://api.github.com/repos/octocat/Hello-World/pulls/1347"
            },
            "repository_url": "https://api.github.com/repos/octocat/Hello-World",
            "state": "open",
            "state_reason": "completed",
            "title": "Found a bug",
            "updated_at": "2011-04-22T13:33:48.000Z",
            "url": "https://api.github.com/repos/octocat/Hello-World/issues/1347",
            "user": {
                "html_url": "https://github.com/octocat",
                "id": 1,
                "login": "octocat",
                "site_admin": false,
                "type": "User",
                "url": "https://api.github.com/users/octocat"
            }
        },
        "repository": {
            "html_url": "https://github.com/octocat/Hello-World",
            "name": "Hello-World",
            "owner": {
                "login": "octocat"
            },
            "url": "https://api.github.com/repos/octocat/Hello-World"
        }
    },
    "input": {
        "type": "httpjson"
    },
    "labels": {
        "is_transform_source": "true"
    },
    "related": {
        "user": [
            "octocat"
        ]
    },
    "tags": [
        "forwarded",
        "github-issues",
        "preserve_original_event"
    ],
    "user": {
        "id": "1",
        "name": "octocat"
    }
}
```

### Security Advisories

The GitHub Security Advisories datastream lets you retrieve reviewed and unreviewed global security advisories from the GitHub advisory database. Check [Working with security advisories](https://docs.github.com/en/code-security/security-advisories) for more details.

To use this integration, you may [create a fine-grained personal access token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#creating-a-fine-grained-personal-access-token) (GitHub App user access tokens, GitHub App installation access tokens, Fine-grained personal access tokens). This fine-grained token does not require any permissions. Authentication is not required when accessing data from public repositories, so you can leave the API key field blank in that case.

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| github.security_advisory.credits.avatar_url |  | keyword |
| github.security_advisory.credits.events_url |  | keyword |
| github.security_advisory.credits.followers_url |  | keyword |
| github.security_advisory.credits.following_url |  | keyword |
| github.security_advisory.credits.gists_url |  | keyword |
| github.security_advisory.credits.html_url |  | keyword |
| github.security_advisory.credits.id |  | long |
| github.security_advisory.credits.login |  | keyword |
| github.security_advisory.credits.node_id |  | keyword |
| github.security_advisory.credits.organizations_url |  | keyword |
| github.security_advisory.credits.received_events_url |  | keyword |
| github.security_advisory.credits.repos_url |  | keyword |
| github.security_advisory.credits.site_admin |  | boolean |
| github.security_advisory.credits.starred_url |  | keyword |
| github.security_advisory.credits.subscriptions_url |  | keyword |
| github.security_advisory.credits.type |  | keyword |
| github.security_advisory.credits.url |  | keyword |
| github.security_advisory.credits.user.avatar_url |  | keyword |
| github.security_advisory.credits.user.events_url |  | keyword |
| github.security_advisory.credits.user.followers_url |  | keyword |
| github.security_advisory.credits.user.following_url |  | keyword |
| github.security_advisory.credits.user.gists_url |  | keyword |
| github.security_advisory.credits.user.gravatar_id |  | keyword |
| github.security_advisory.credits.user.html_url |  | keyword |
| github.security_advisory.credits.user.id |  | long |
| github.security_advisory.credits.user.login |  | keyword |
| github.security_advisory.credits.user.node_id |  | keyword |
| github.security_advisory.credits.user.organizations_url |  | keyword |
| github.security_advisory.credits.user.received_events_url |  | keyword |
| github.security_advisory.credits.user.repos_url |  | keyword |
| github.security_advisory.credits.user.site_admin |  | boolean |
| github.security_advisory.credits.user.starred_url |  | keyword |
| github.security_advisory.credits.user.subscriptions_url |  | keyword |
| github.security_advisory.credits.user.type |  | keyword |
| github.security_advisory.credits.user.url |  | keyword |
| github.security_advisory.credits.user.user_view_type |  | keyword |
| github.security_advisory.credits.user_view_type |  | keyword |
| github.security_advisory.cve_id |  | keyword |
| github.security_advisory.cvss.score |  | float |
| github.security_advisory.cvss.vector_string |  | keyword |
| github.security_advisory.cvss_severities.cvss_v3.score |  | float |
| github.security_advisory.cvss_severities.cvss_v3.vector_string |  | keyword |
| github.security_advisory.cvss_severities.cvss_v4.score |  | float |
| github.security_advisory.cvss_severities.cvss_v4.vector_string |  | keyword |
| github.security_advisory.cwes.cwe_id |  | keyword |
| github.security_advisory.cwes.name |  | keyword |
| github.security_advisory.description |  | match_only_text |
| github.security_advisory.epss.percentage |  | float |
| github.security_advisory.epss.percentile |  | float |
| github.security_advisory.ghsa_id |  | keyword |
| github.security_advisory.github_reviewed_at |  | date |
| github.security_advisory.html_url |  | keyword |
| github.security_advisory.identifiers.type |  | keyword |
| github.security_advisory.identifiers.value |  | keyword |
| github.security_advisory.nvd_published_at |  | date |
| github.security_advisory.published_at |  | date |
| github.security_advisory.references |  | keyword |
| github.security_advisory.repository_advisory_url |  | keyword |
| github.security_advisory.severity |  | keyword |
| github.security_advisory.source_code_location |  | keyword |
| github.security_advisory.summary |  | keyword |
| github.security_advisory.type |  | keyword |
| github.security_advisory.updated_at |  | date |
| github.security_advisory.url |  | keyword |
| github.security_advisory.vulnerabilities.first_patched_version |  | keyword |
| github.security_advisory.vulnerabilities.package.ecosystem |  | keyword |
| github.security_advisory.vulnerabilities.package.name |  | keyword |
| github.security_advisory.vulnerabilities.vulnerable_version_range |  | keyword |
| github.security_advisory.withdrawn_at |  | date |
| input.type | Type of filebeat input. | keyword |


An example event for `security_advisories` looks as following:

```json
{
    "@timestamp": "2026-04-24T05:57:27.225Z",
    "agent": {
        "ephemeral_id": "31ed0e78-957c-462b-b201-4068ee3c76a8",
        "id": "015adde9-572c-425b-b861-e378d104de20",
        "name": "elastic-agent-17838",
        "type": "filebeat",
        "version": "8.19.10"
    },
    "data_stream": {
        "dataset": "github.security_advisories",
        "namespace": "70395",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "015adde9-572c-425b-b861-e378d104de20",
        "snapshot": false,
        "version": "8.19.10"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "vulnerability"
        ],
        "dataset": "github.security_advisories",
        "ingested": "2026-04-24T05:57:30Z",
        "kind": "enrichment",
        "type": [
            "info"
        ]
    },
    "github": {
        "security_advisory": {
            "cve_id": "CVE-2025-23096",
            "cvss_severities": {
                "cvss_v3": {
                    "score": 0
                },
                "cvss_v4": {
                    "score": 0
                }
            },
            "description": "An issue was discovered in Samsung Mobile Processor Exynos 1280, 2200, 1380, 1480, 2400. A Double Free in the mobile processor leads to privilege escalation.",
            "ghsa_id": "GHSA-vpq6-j9hp-2h3w",
            "html_url": "https://github.com/advisories/GHSA-vpq6-j9hp-2h3w",
            "identifiers": [
                {
                    "type": "GHSA",
                    "value": "GHSA-vpq6-j9hp-2h3w"
                },
                {
                    "type": "CVE",
                    "value": "CVE-2025-23096"
                }
            ],
            "nvd_published_at": "2025-06-04T15:15:23.000Z",
            "published_at": "2025-06-04T15:30:41.000Z",
            "references": [
                "https://nvd.nist.gov/vuln/detail/CVE-2025-23096",
                "https://semiconductor.samsung.com/support/quality-support/product-security-updates",
                "https://semiconductor.samsung.com/support/quality-support/product-security-updates/cve-2025-23096",
                "https://github.com/advisories/GHSA-vpq6-j9hp-2h3w"
            ],
            "severity": "unknown",
            "summary": "An issue was discovered in Samsung Mobile Processor Exynos 1280, 2200, 1380, 1480, 2400. A Double...",
            "type": "unreviewed",
            "updated_at": "2025-06-04T15:30:46.000Z",
            "url": "https://api.github.com/advisories/GHSA-vpq6-j9hp-2h3w"
        }
    },
    "input": {
        "type": "cel"
    },
    "tags": [
        "forwarded",
        "github-security-advisories"
    ],
    "url": {
        "domain": "github.com",
        "full": "https://github.com/advisories/GHSA-vpq6-j9hp-2h3w",
        "original": "https://github.com/advisories/GHSA-vpq6-j9hp-2h3w",
        "path": "/advisories/GHSA-vpq6-j9hp-2h3w",
        "scheme": "https"
    },
    "vulnerability": {
        "classification": "CVSS",
        "description": "An issue was discovered in Samsung Mobile Processor Exynos 1280, 2200, 1380, 1480, 2400. A Double Free in the mobile processor leads to privilege escalation.",
        "enumeration": "CVE",
        "id": "CVE-2025-23096",
        "severity": "unknown"
    }
}
```

### Members

The GitHub Members data stream collects a snapshot of all organization members and their security-relevant attributes using the [GitHub GraphQL API](https://docs.github.com/en/graphql). Each collection cycle produces one document per member, making this an entity inventory stream suited for identity analytics, entity risk scoring, and SIEM identity graphs.

Data collected per member includes: organization role (MEMBER or ADMIN), two-factor authentication enrollment status (optional, see below), full profile attributes (name, email, company, location, bio), and team memberships including the member's role within each team (MAINTAINER or MEMBER).

The data stream issues two GraphQL queries per collection cycle against `POST https://api.github.com/graphql`:

1. **`organization.membersWithRole`** — paginated list of all org members with their role and 2FA status.
2. **`organization.teams`** (with nested `team.members`) — paginated list of all teams and their members, used to populate team membership. For each team where the member is a `MAINTAINER`, the pipeline sets `user.entity.relationships.administers.entity.id` to that team's GitHub node id. The same id is `entity.id` on the teams data stream.

**Authentication:** This data stream requires a **Classic Personal Access Token (PAT)**. Fine-grained PATs do not support the `admin:org` scope or the `membersWithRole` GraphQL query reliably and cannot be used.

The required scopes depend on which fields you want to collect:

| Scope | Required? | Data unlocked |
|---|---|---|
| `read:org` | **Required** | Member roster (`role`, member list) and team memberships |
| `read:user` | **Required** | Profile fields: `name`, `email`, `company`, `location`, `bio`, `pronouns`, `avatarUrl`, `websiteUrl`, `twitterUsername`, `createdAt`, `updatedAt`, and boolean flags (`isSiteAdmin`, `isEmployee`, `isHireable`, etc.) |
| `admin:org` | Optional | `hasTwoFactorEnabled` MFA status. The token holder must also be an **organization owner**. Without this scope the field is omitted rather than set to `false`. Enable the **Collect MFA Status** option in the integration config alongside this scope. |

To generate a Classic PAT: navigate to **GitHub → Settings → Developer settings → Personal access tokens → Tokens (classic)**, select the scopes above, then paste the generated token into the **Personal Access Token** field of the integration.

**SAML SSO organizations:** If the organization enforces SAML single sign-on, the token must be explicitly authorized for the organization after creation. On the token list page, click **Configure SSO** next to the token, then click **Authorize** next to the organization name. Without this step the API returns a SAML enforcement error regardless of which scopes are selected.

Refer to [Creating a personal access token (classic)](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#creating-a-personal-access-token-classic) and [Scopes for OAuth apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps) for more details.

**Note:** GitHub App bot accounts (login ending in `[bot]`) are excluded by default. Enable the **Include Bot Accounts** option to include them.

**Note:** The `billing_manager` organization role is only available via the REST API (`GET /orgs/{org}/memberships/{username}`) and is not returned by the GraphQL `membersWithRole` query. Members with this role appear with role `MEMBER` in this data stream.

**Note:** For GitHub Enterprise Server, override the **API URL** setting to point to your GHES instance (e.g. `https://github.example.com/api`). This data stream appends `/graphql` to the API URL, and GHES serves GraphQL at `<HOSTNAME>/api/graphql` — the `/api/v3` prefix used by the REST-based data streams does not apply here.

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| ecs.version | ECS version this event conforms to. `ecs.version` is a required field and must exist in all events. When querying across multiple indices -- which may conform to slightly different ECS versions -- this field lets integrations adjust to the schema version of the events. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| event.original | Raw text message of entire event. Used to demonstrate log integrity or where the full log message (before splitting it up in multiple parts) may be required, e.g. for reindex. This field is not indexed and doc_values are disabled. It cannot be searched, but it can be retrieved from `_source`. If users wish to override this and index this field, please see `Field data types` in the `Elasticsearch Reference`. | keyword |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| github.members.avatar_url | URL to the member's GitHub avatar image. | keyword |
| github.members.bio | Short biography from the member's GitHub profile. | keyword |
| github.members.company | Company listed on the member's GitHub profile. | keyword |
| github.members.created_at | Timestamp when the GitHub account was created. | date |
| github.members.database_id | Database (REST API) integer ID of the GitHub user. | long |
| github.members.has_two_factor_enabled | Whether two-factor authentication is enabled for this member. Only present when collect_mfa_status is enabled and the token has admin:org scope. | boolean |
| github.members.is_bounty_hunter | True if the user has participated in the GitHub Bug Bounty program. | boolean |
| github.members.is_campus_expert | True if the user is a GitHub Campus Expert. | boolean |
| github.members.is_developer_program_member | True if the user is a member of the GitHub Developer Program. | boolean |
| github.members.is_employee | True if the user is a GitHub employee. | boolean |
| github.members.is_github_star | True if the user is a GitHub Star. | boolean |
| github.members.is_hireable | True if the user has indicated they are available for hire. | boolean |
| github.members.is_site_admin | True if the user is a GitHub site administrator. | boolean |
| github.members.location | Location listed on the member's GitHub profile. | keyword |
| github.members.maintained_team_names | Display names of teams where the member is a MAINTAINER. | keyword |
| github.members.pronouns | Pronouns set on the member's GitHub profile. | keyword |
| github.members.role | Organization membership role (ADMIN or MEMBER). | keyword |
| github.members.teams.combined_slug | Combined slug in the form org/team-slug. | keyword |
| github.members.teams.database_id | Database integer ID of the team. | long |
| github.members.teams.id | GraphQL node ID of the team. | keyword |
| github.members.teams.name | Display name of the team. | keyword |
| github.members.teams.parent_team_id | GraphQL node ID of the parent team, if any. | keyword |
| github.members.teams.parent_team_slug | Slug of the parent team, if any. | keyword |
| github.members.teams.privacy | Team visibility: SECRET or VISIBLE. | keyword |
| github.members.teams.role | The member's role in this team: MEMBER or MAINTAINER. | keyword |
| github.members.teams.slug | URL-safe slug of the team name. | keyword |
| github.members.twitter_username | Twitter/X username from the member's GitHub profile. | keyword |
| github.members.updated_at | Timestamp of the most recent GitHub profile update. | date |
| github.members.url | GitHub profile URL of the member. | keyword |
| github.members.website_url | Personal website URL from the member's GitHub profile. | keyword |
| host.containerized | If the host is a container. | boolean |
| host.os.build | OS build information. | keyword |
| host.os.codename | OS codename, if any. | keyword |
| input.type | Input Type. | keyword |
| log.offset | Log Offset. | long |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| user.email | User email address. | keyword |
| user.entity.attributes.mfa_enabled | Indicates whether multi-factor authentication is enabled for this entity. Typically applicable to User entities. | boolean |
| user.entity.id | A unique identifier for the entity. When multiple identifiers exist, this should be the most stable and commonly used identifier that: 1) persists across the entity's lifecycle, 2) ensures uniqueness within its scope, 3) is commonly used for queries and correlation, and 4) is readily available in most observations (logs/events). For entities with dedicated field sets (for example, host, user), this value should match the corresponding \*.id field. Alternative identifiers (for example, ARNs values in AWS, URLs) can be preserved in the raw field. | keyword |
| user.entity.last_seen_timestamp | Indicates the date/time when this entity was last "seen," usually based upon the last event/log that is initiated by this entity. | date |
| user.entity.name | The name of the entity. The keyword field enables exact matches for filtering and aggregations, while the text field enables full-text search. For entities with dedicated field sets (for example, `host`), this field should mirrors the corresponding \*.name value. | keyword |
| user.entity.name.text | Multi-field of `user.entity.name`. | match_only_text |
| user.entity.relationships.administers.entity.id | Identifiers of referenced entities, using the same meaning as root `entity.id` (stable id for correlation within scope). | keyword |
| user.entity.source | The module or integration that provided this entity data (similar to event.module). | keyword |
| user.entity.type | A standardized high-level classification of the entity. This provides a normalized way to group similar entities across different providers or systems. Example values: `bucket`, `database`, `container`, `function`, `queue`, `host`, `user`, `application`, `session`, `cloud`, `orchestrator`, etc. If an entity is nested under a top-level namespace like `host` or `cloud`, or similar, its type array should include the matching value — for example, `host` or `cloud`. | keyword |
| user.full_name | User's full name, if available. | keyword |
| user.full_name.text | Multi-field of `user.full_name`. | match_only_text |
| user.id | Unique identifier of the user. | keyword |
| user.name | Short name or login of the user. | keyword |
| user.name.text | Multi-field of `user.name`. | match_only_text |
| user.roles | Array of user roles at the time of the event. | keyword |


An example event for `members` looks as following:

```json
{
    "@timestamp": "2026-10-26T10:55:38.850Z",
    "agent": {
        "ephemeral_id": "bbfe7bfa-8df0-4795-86c0-4d99af33689f",
        "id": "380e6368-940a-4529-8e8e-52c62443e06f",
        "name": "elastic-agent-27574",
        "type": "filebeat",
        "version": "8.19.10"
    },
    "data_stream": {
        "dataset": "github.members",
        "namespace": "12419",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "380e6368-940a-4529-8e8e-52c62443e06f",
        "snapshot": false,
        "version": "8.19.10"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "iam"
        ],
        "dataset": "github.members",
        "ingested": "2026-10-26T10:55:41Z",
        "kind": "asset",
        "type": [
            "user",
            "info"
        ]
    },
    "github": {
        "members": {
            "avatar_url": "https://avatars.githubusercontent.com/u/00000000?v=4",
            "bio": "Software engineer",
            "company": "Example Corp",
            "created_at": "2018-03-15T09:00:00.000Z",
            "database_id": 12345678,
            "is_bounty_hunter": false,
            "is_campus_expert": false,
            "is_developer_program_member": false,
            "is_employee": false,
            "is_github_star": false,
            "is_hireable": true,
            "is_site_admin": false,
            "location": "San Francisco, CA",
            "maintained_team_names": [
                "Backend Team"
            ],
            "pronouns": "she/her",
            "role": "ADMIN",
            "teams": [
                {
                    "combined_slug": "example-org/backend-team",
                    "database_id": 1001,
                    "id": "T_kgDOAABBCC",
                    "name": "Backend Team",
                    "parent_team_id": "",
                    "parent_team_slug": "",
                    "privacy": "VISIBLE",
                    "role": "MAINTAINER",
                    "slug": "backend-team"
                },
                {
                    "combined_slug": "example-org/frontend-team",
                    "database_id": 1002,
                    "id": "T_kgDOAADDEE",
                    "name": "Frontend Team",
                    "parent_team_id": "",
                    "parent_team_slug": "",
                    "privacy": "SECRET",
                    "role": "MEMBER",
                    "slug": "frontend-team"
                }
            ],
            "twitter_username": "aliceexample",
            "updated_at": "2026-01-01T12:00:00.000Z",
            "url": "https://github.com/alice-example",
            "website_url": "https://alice.example.com"
        }
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "user": [
            "alice-example",
            "Alice Example",
            "alice@example.com",
            "U_kgDOABCDEF"
        ]
    },
    "tags": [
        "forwarded",
        "github-members"
    ],
    "user": {
        "email": "alice@example.com",
        "entity": {
            "id": "U_kgDOABCDEF",
            "last_seen_timestamp": "2026-10-26T10:55:38.850Z",
            "name": "alice-example",
            "relationships": {
                "administers": {
                    "entity": {
                        "id": [
                            "T_kgDOAABBCC"
                        ]
                    }
                }
            },
            "source": "github",
            "type": [
                "user"
            ]
        },
        "full_name": "Alice Example",
        "id": "U_kgDOABCDEF",
        "name": "alice-example",
        "roles": [
            "ADMIN"
        ]
    }
}
```

### Teams

The GitHub Teams data stream collects one document per organization team using the [GitHub GraphQL API](https://docs.github.com/en/graphql) `organization.teams` query. Each document is a generic entity (`event.kind: asset`). It does not set `user.*` fields, so team documents do not create user entities.

`entity.id` is the team's GitHub node id (for example `T_kgDOAABBCC`). That value is the same id written to `user.entity.relationships.administers.entity.id` on the member document of each maintainer of the team. `github.teams.combined_slug` keeps the `org/team-slug` value, which can change on rename.

**Authentication:** Classic personal access token with the `read:org` scope. Fine-grained PATs are not supported. For GitHub Enterprise Server, set **API URL** to the instance API root (for example `https://github.example.com/api`). This data stream calls `<API URL>/graphql`.

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| ecs.version | ECS version this event conforms to. `ecs.version` is a required field and must exist in all events. When querying across multiple indices -- which may conform to slightly different ECS versions -- this field lets integrations adjust to the schema version of the events. | keyword |
| entity.id | A unique identifier for the entity. When multiple identifiers exist, this should be the most stable and commonly used identifier that: 1) persists across the entity's lifecycle, 2) ensures uniqueness within its scope, 3) is commonly used for queries and correlation, and 4) is readily available in most observations (logs/events). For entities with dedicated field sets (for example, host, user), this value should match the corresponding \*.id field. Alternative identifiers (for example, ARNs values in AWS, URLs) can be preserved in the raw field. | keyword |
| entity.last_seen_timestamp | Indicates the date/time when this entity was last "seen," usually based upon the last event/log that is initiated by this entity. | date |
| entity.name | The name of the entity. The keyword field enables exact matches for filtering and aggregations, while the text field enables full-text search. For entities with dedicated field sets (for example, `host`), this field should mirrors the corresponding \*.name value. | keyword |
| entity.name.text | Multi-field of `entity.name`. | match_only_text |
| entity.reference | A URI, URL, or other direct reference to access or locate the entity in its source system. This could be an API endpoint, web console URL, or other addressable location. Format can vary by entity type and source system. | keyword |
| entity.source | The module or integration that provided this entity data (similar to event.module). | keyword |
| entity.sub_type | The specific type designation for the entity as defined by its provider or system. This field provides more granular classification than the type field. Examples: `aws_s3_bucket`, `gcp_cloud_storage_bucket`, `azure_blob_container` would all map to entity type `bucket`.  `hardware` , `virtual` , `container` , `node` , `cloud_instance` would all map to entity type `host`. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| event.original | Raw text message of entire event. Used to demonstrate log integrity or where the full log message (before splitting it up in multiple parts) may be required, e.g. for reindex. This field is not indexed and doc_values are disabled. It cannot be searched, but it can be retrieved from `_source`. If users wish to override this and index this field, please see `Field data types` in the `Elasticsearch Reference`. | keyword |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| github.teams.combined_slug | Organization and team slug, `org/team-slug` (`combinedSlug` in the raw event). | keyword |
| github.teams.created_at | Timestamp when the GitHub team was created (`createdAt` in the raw event). | date |
| github.teams.database_id | GitHub database ID of the team (`databaseId` in the raw event). | long |
| github.teams.description | Team description. Omitted when the team has no description. | keyword |
| github.teams.id | GitHub GraphQL node ID of the team (for example, `T_kgDOAABBCC`). Stable across renames. The ingest pipeline copies this value to `entity.id`. | keyword |
| github.teams.name | Display name of the team. | keyword |
| github.teams.parent_team_id | GraphQL node ID of the parent team, when the team is nested. | keyword |
| github.teams.parent_team_slug | Slug of the parent team, when the team is nested. | keyword |
| github.teams.privacy | Team visibility, `SECRET` or `VISIBLE`. | keyword |
| github.teams.slug | URL slug of the team. | keyword |
| github.teams.updated_at | Timestamp when the GitHub team was last updated (`updatedAt` in the raw event). | date |
| host.containerized | If the host is a container. | boolean |
| host.os.build | OS build information. | keyword |
| host.os.codename | OS codename, if any. | keyword |
| input.type | Input Type. | keyword |
| log.offset | Log Offset. | long |


An example event for `teams` looks as following:

```json
{
    "@timestamp": "2026-10-22T11:27:32.951Z",
    "agent": {
        "ephemeral_id": "39786a36-342a-4e90-bb4e-9aa0fbb1a7fe",
        "id": "ae847fa7-4c9a-489e-b85b-8155d1a146af",
        "name": "elastic-agent-32951",
        "type": "filebeat",
        "version": "8.19.10"
    },
    "data_stream": {
        "dataset": "github.teams",
        "namespace": "70987",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "ae847fa7-4c9a-489e-b85b-8155d1a146af",
        "snapshot": false,
        "version": "8.19.10"
    },
    "entity": {
        "id": "T_kgDOAABBCC",
        "last_seen_timestamp": "2026-10-22T11:27:32.951Z",
        "name": "Backend Team",
        "reference": "https://github.com/orgs/example-org/teams/backend-team",
        "source": "github",
        "sub_type": "GitHub Team"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "iam"
        ],
        "dataset": "github.teams",
        "ingested": "2026-10-22T11:27:35Z",
        "kind": "asset",
        "type": [
            "group",
            "info"
        ]
    },
    "github": {
        "teams": {
            "combined_slug": "example-org/backend-team",
            "created_at": "2020-01-15T10:00:00.000Z",
            "database_id": 1001,
            "description": "Backend services",
            "id": "T_kgDOAABBCC",
            "name": "Backend Team",
            "privacy": "VISIBLE",
            "slug": "backend-team",
            "updated_at": "2026-08-01T12:00:00.000Z"
        }
    },
    "input": {
        "type": "cel"
    },
    "tags": [
        "forwarded",
        "github-teams"
    ]
}
```

### Dependencies

The Dependencies data stream collects the software dependency inventory of GitHub repositories. For every selected repository it asks GitHub for a Software Bill of Materials (SBOM) in SPDX 2.3 format using the [REST API](https://docs.github.com/en/rest/dependency-graph/sboms), and stores it as one document in the `github.dependencies` data stream.

This data stream needs Elastic Agent 9.5.7 or later on the 9.5 line, or 9.6.0 or later, and therefore the integration requires Kibana 9.5.7 or later on the 9.5 line, or 9.6.0 or later. Version 3.1.0 is the last version of the integration for earlier Kibana versions.

#### Compatibility

* GitHub.com (`https://api.github.com`) is the only tested target.
* GitHub Enterprise Server is not supported. No published version of it has the asynchronous SBOM endpoints that this integration needs.
* Elastic Agent 9.5.7 or later on the 9.5 line, or 9.6.0 or later. Earlier versions of Elastic Agent cannot download the SBOM report, because they fail when they follow the redirect to the download location.

#### How it works

The integration uses only the asynchronous SBOM report flow of the GitHub REST API:

1. It lists the repositories to collect: all repositories of an organization, or the repositories you name.
2. For each repository it asks GitHub to generate an SBOM report.
3. It checks the report every `Report check interval` (10 seconds by default) until GitHub says it is ready. Reports are usually ready within 10 seconds.
4. It downloads the report from the temporary download location that GitHub gives. The access token is not sent to that location.
5. It writes one document with the SBOM, plus the repository details and the report details. The ingest pipeline converts the field names of the SBOM from camelCase to snake_case (`versionInfo` becomes `version_info`, `SPDXID` becomes `spdxid`, `spdxElementId` becomes `spdx_element_id`). The values are not changed.

A full collection of all selected repositories is called a sweep. A new sweep starts every `Interval` (24 hours by default). Sweeps never overlap: if a sweep takes longer than the interval, the next sweep starts after it ends. The integration does not skip repositories that did not change. Every sweep stores a new snapshot of every selected repository.

The integration saves its progress, so that a restart continues the sweep and the reports that were requested but not yet downloaded. The saved progress is small: the number of repositories already handled and the list of pending reports. A sweep that stopped with an error is resumed: the Elastic Agent keeps the last saved progress when the run stops with an error, so the next interval continues the same sweep (with its start time and its pending reports) after the repositories that were already handled. If the set of repositories changes between a restart and the resumed sweep, a repository can be collected twice or be skipped until the next sweep.

When GitHub says that a rate limit is used up, the integration waits for the time that GitHub gives in the response headers. It does not use fixed limits.

#### What data does the Dependencies data stream collect?

The `dependencies` data stream has two kinds of documents:

* SBOM documents (`event.kind: asset`, without `event.outcome`): one document per repository and sweep. The document holds the SBOM in `github.dependencies.sbom`, with values as received and field names converted to snake_case, for example `version_info` and `license_concluded` (the `relationships` are stored but not searchable), details of the repository in `github.dependencies.repository`, and details of the report in `github.dependencies.snapshot`. A repository without dependencies still produces a document that holds only the entry for the repository itself.
* Error documents (`event.kind: event`, `event.outcome: failure`): one document for each repository or report that could not be collected. `error.type` tells in which step the failure happened (`discover_repositories`, `get_repository`, `generate_report`, `fetch_report`, `report_timeout`, `sbom_too_large`, `repository_archived` or `configuration`). `error.message` explains the failure. `sbom_too_large` means that the SBOM has more objects in arrays than Elasticsearch accepts, see the Very large SBOMs section. `repository_archived` means that a repository in **Repositories** is archived and **Include archived repositories** is off, so it was skipped. A failure is never written as an empty SBOM.

#### Supported use cases

* Find which repositories contain a package at a version, for example during a supply chain incident.
* Keep an inventory of the dependencies and licenses of all repositories of an organization.
* Check that SBOM generation works for every repository: a repository with no document, or with an error document, was not collected.

#### Search for a package at a version

Each SBOM document stores all packages of one repository as an array of objects. Elasticsearch flattens such an array. A search for the package name in `github.dependencies.sbom.packages.name` together with the version in `github.dependencies.sbom.packages.version_info` can therefore match a repository that has the name in one package and the version in another package.

To avoid this, every document has the field `github.dependencies.snapshot.package_name_versions`. It has one keyword value per package, built as `name@version_info`, for example `lodash@4.17.21`. When a package has no `version_info`, the value is only the package name. A search for one value always matches one package.

KQL:

```
github.dependencies.snapshot.package_name_versions: "lodash@4.17.21"
```

ES|QL:

```
FROM logs-github.dependencies-*
| WHERE MV_CONTAINS(github.dependencies.snapshot.package_name_versions, "lodash@4.17.21")
| KEEP github.dependencies.repository.full_name
```

#### ECS package fields

Each SBOM document also has the ECS fields `package.name`, `package.version`, `package.type`, and `package.license`, so that the data works with ECS based searches, dashboards, and rules. They are lists with the values of all dependencies of the repository:

* `package.name`: the `name` of each package.
* `package.version`: the `version_info` of each package.
* `package.type`: the package ecosystem, taken from the purl of the package (`npm`, `golang`, `maven`, `pypi`, `cargo`, `gem`, `nuget`, `composer`, `pub`, `githubactions`, and so on).
* `package.license`: `license_concluded`, or `license_declared` when there is no concluded license. The value `NOASSERTION` is left out.

Every list has no duplicates and no empty values, so a repository with 200 packages of the same ecosystem has one `package.type` value. The root entry of the SBOM (the entry that the document `DESCRIBES`, which is the repository itself) is not a dependency, so it is not in these lists. It stays in `github.dependencies.sbom.packages`. `package.reference` is not set: GitHub does not give a URL for a dependency (`download_location` is `NOASSERTION`), and a purl is not a URL.

The lists are independent of each other. The position of a name in `package.name` does not match the position of its version in `package.version`. **A search for a package name together with a version must use `github.dependencies.snapshot.package_name_versions`, not `package.name` and `package.version`**, otherwise it can match a repository that has the name and the version in different packages. Use `package.name`, `package.type` and `package.license` alone for questions such as "which repositories use a Go module" or "which repositories use a package with a GPL license".

`package.license` holds SPDX license identifiers and SPDX expressions exactly as GitHub reports them, for example `MIT`, `GPL-2.0-or-later` or `MIT OR GPL-3.0`. A search for "GPL" must therefore use a pattern and not an exact value:

KQL:

```
package.license: *GPL*
```

ES|QL (the fields are lists, so an `==` or `LIKE` comparison on the list itself does not match. Use `MV_CONTAINS` for one exact value, or `MV_EXPAND` before a pattern):

```
FROM logs-github.dependencies-*
| WHERE MV_CONTAINS(package.license, "GPL-3.0-only")
| STATS repositories = COUNT_DISTINCT(github.dependencies.repository.full_name)

FROM logs-github.dependencies-*
| MV_EXPAND package.license
| WHERE package.license LIKE "*GPL*"
| STATS repositories = COUNT_DISTINCT(github.dependencies.repository.full_name) BY package.license
```

Each sweep adds one document per repository, so count distinct repositories when the time range covers more than one sweep.

Limits of this search:

* `version_info` is what GitHub reports. It can be a range such as `^2.0.0`, or a branch name, and about 1% of the packages have no version. The values are only as exact as the data of GitHub.
* Versions are text. You cannot search for a version range such as lodash below 4.17.21.
* Packages are not stored as `nested` objects. A `nested` mapping would reject SBOMs with more than 10,000 packages by default, and ES|QL does not support it.

#### Latest SBOM of each repository

Each sweep stores a new SBOM document for every repository, so the `github.dependencies` data stream holds one document per repository and sweep. The package also installs a transform, `logs-github.latest_dependencies-default-1.0.0`, that keeps only the newest SBOM of each repository in a separate index. Use it for questions about the current inventory, such as "which repositories use package X now?", without counting a repository once for each sweep.

* Source: `logs-github.dependencies-*`, SBOM documents only (`event.kind: asset`). Error documents (`event.kind: event`) are not copied, so a repository whose latest collection failed keeps its last good SBOM in the latest index, and its error document stays in the data stream.
* Key: `github.dependencies.repository.id`, the numeric repository ID, which does not change when a repository is renamed. The unique key also has `data_stream.namespace`, so there is one document per repository and namespace in the latest index, the one with the newest `event.ingested`, see Namespace below.
* Destination index: `logs-github_latest.dest_dependencies-1`. Query it through the alias `logs-github_latest.dependencies`, for example `FROM logs-github_latest.dependencies`. The documents have the same fields as the source documents. They have `labels.is_transform_source: false`, and the source documents have `true`.
* Retention: a document is deleted from the latest index when its `event.ingested` is more than 30 days old (`retention_policy.time.max_age: 30d`). A repository that no sweep collected for 30 days, for example a deleted or archived repository, leaves the latest index that way. **The retention must be longer than the collection interval** (24 hours by default, plus the duration of a sweep). If you set the interval to 30 days or more, the latest index becomes empty between two sweeps. Keep the interval well below the retention. The transform does not change the retention of the data stream, which is 30 days by default.
* Namespace: the transform reads the data streams of all namespaces, and the destination index is shared by them. The field `data_stream.namespace` is a `keyword` in the destination index (it is a `constant_keyword` in the data stream), so documents of every namespace are accepted. Each namespace keeps its own newest SBOM of each repository: a repository that you collect in two namespaces has two documents in the latest index, one for each namespace, and a query that counts repositories must count distinct `github.dependencies.repository.id` values, as the dashboard does. This differs from the other latest transforms of this package, which still accept one namespace only.
* Index settings: the destination index is a separate index. A setting that you change on the data stream, for example `index.mapping.array_objects.limit` (together with `Maximum objects in arrays`), is not applied to it. Apply the same setting to `logs-github_latest.dest_dependencies-1`, because it holds the same large SBOM documents.
* Frequency: the transform checks for new SBOM documents every 30 seconds, and reads only documents that were ingested more than 120 seconds before. A new SBOM is in the latest index a few minutes after it is collected.
* Page size: SBOM documents can be very large (the largest seen has about 8.5 MB and 45,000 objects in arrays), so the transform reads 10 documents at a time (`max_page_search_size: 10`, the lowest value that Elasticsearch accepts) instead of the default 500.

#### Dashboard

The package installs the dashboard **[Logs GitHub] Dependency inventory**. Panels about the current inventory read the latest index `logs-github_latest.dependencies`, so they show each repository with its newest SBOM, once for each namespace. The counts of repositories count distinct repository IDs, so a repository that you collect in two namespaces counts once. Panels about collection sweeps and errors read `logs-github.dependencies-*`, because the latest index has neither error documents nor the sweep history. The sections are:

* Collection overview: the repositories in the latest index and the package entries in their SBOMs (latest index, one value for each repository: the larger count when its namespaces differ; the count includes the entry for the repository itself), error documents, repositories with errors, SBOM documents and minutes since the last document (data stream), and a table of the collection sweeps (data stream).
* Packages (latest index): repositories by package ecosystem (`package.type`), repositories by package license, the most used packages, and the repositories with the most SBOM package entries.
* Package search (latest index): a table of repositories with their visibility, filtered by the **Package at version (name@version)** control, which uses `github.dependencies.snapshot.package_name_versions`. The controls list values from the time range of the dashboard.
* Raw data (latest index): a saved search of the SBOM documents in the latest index, with the repository visibility and the namespace in its columns (a repository that you collect in two namespaces has a row for each). Expand a row to inspect the complete document, including its JSON. Package versions and licenses are independent lists. Use the name@version field to identify a specific package version.
* Errors (data stream): error documents by `error.type`, and a table of the repositories with errors, with the repository visibility, the HTTP status and the message.

The dashboard opens with a time range of 30 days, which matches the retention of the latest index. All panels follow the time range of the dashboard. The latest index holds the newest SBOM of each repository collected in the last 30 days, so with 30 days the panels that read it show the whole latest index. A shorter range shows only the repositories whose newest SBOM was generated in that range (`@timestamp` is the SBOM creation time, or the collection time when the SBOM has none). The panels that read the data stream count the sweeps of the time range: with 30 days they count the sweeps of the last 30 days, which is also the default retention of the data stream, and a shorter range shows fewer sweeps (one day is one sweep with the default interval of 24 hours). The controls filter by repository, package ecosystem, package license and package at a version. They list the values of the documents in the time range of the dashboard, so with a shorter range they do not list repositories that were collected earlier. The package panels group by package values and can be slow over many repositories.

#### Requirements

* A GitHub personal access token:
  * Fine-grained token (preferred): resource owner is the organization, access to all repositories, and the repository permissions **Contents: read** and **Metadata: read**. If the organization requires approval of fine-grained tokens, an owner must approve it. One fine-grained token covers one organization.
  * Classic token: scope `repo`. This also gives write access, because GitHub has no read-only scope for private repositories. If the organization uses SAML single sign-on, authorize the token for the organization. Without that, GitHub answers 404 or 403, and organization listings can silently miss repositories.
  * GitHub App installation tokens expire after one hour and are not supported.
* The dependency graph must be enabled on the repositories. It is off by default, also for public repositories. Organization owners can enable it for many repositories with a security configuration. It does not need a GitHub Advanced Security license. Repositories without it cannot produce an SBOM.
* Network access from Elastic Agent to `api.github.com:443` and to the SBOM download host. At the time of writing this is `dgpproduction.blob.core.windows.net:443`. GitHub does not document it, so `*.blob.core.windows.net:443` is the safer entry. Proxy and TLS settings of the integration apply to both hosts.

#### Deployment

The `dependencies` data stream works with Elastic Managed and with Elastic Agent-based installations. Elastic Managed deployments need the managed Elastic Agent in version 9.5.7 or later on the 9.5 line, or 9.6.0 or later.

#### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

#### Set up steps in GitHub

1. Enable the dependency graph on the repositories to collect.
2. Create the access token described in Requirements.

##### Vendor resources

- [REST API endpoints for software bill of materials (SBOM)](https://docs.github.com/en/rest/dependency-graph/sboms)
- [About the dependency graph](https://docs.github.com/en/code-security/concepts/supply-chain-security/about-the-dependency-graph)
- [Permissions required for fine-grained personal access tokens](https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens)
- [Rate limits for the REST API](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)

#### Set up steps in Kibana

1. In Kibana, go to **Management** → **Integrations** and add the **GitHub** integration.
2. Enter the **Access token**.
3. Select the repositories in one of two ways. Set exactly one of them. If you set both or none, or if you set **Include repositories** or **Exclude repositories** together with **Repositories**, the integration writes one error document with the type `configuration` and stops. Values of zero for the report settings are rejected in the same way. A page size outside 1 to 100 is not rejected: the nearest value from 1 to 100 is used.
   * **Organization**: collects every repository that the organization owns and the token can access, including forks that the organization owns. Archived repositories are skipped unless you turn on **Include archived repositories** (see the settings table in the next step). Forks owned by other accounts are never collected. Optionally set **Include repositories** and **Exclude repositories** with exact repository names, without the owner. Letter case is ignored, as on GitHub. A repository in both lists is excluded. A skipped archived repository gets no request and no document, like an excluded repository. The integration also keeps only repositories whose owner is the organization, so a repository of another account is never collected even if GitHub lists it.
   * **Repositories**: a list of `owner/repository` names. An entry must be `owner/repository`. The owner can have letters, digits and hyphens, and the repository name can have letters, digits, hyphens, underscores and dots. Any other value is a configuration error. The organization name is checked in the same way. An archived repository in the list gets one error document with the type `repository_archived` and no report request, unless you turn on **Include archived repositories**.
4. Optionally change the other settings:

| Setting | Default | Meaning |
|---|---|---|
| Include archived repositories | off | Archived repositories are skipped by default. GitHub often has no dependency graph for them (404), so turning this on collects their inventories but also produces more error documents. This is an advanced setting. |
| Interval | `24h` | Time between two sweeps. |
| Report check interval | `10s` | Time between two checks of a report that is not ready. Each check uses one request from the GitHub rate limit. |
| Pending report timeout | `6h` | A report that is still pending when it is checked after this time (counted from the report request) is dropped and an error document is written. A report is never dropped without a check, so a long rate limit wait does not drop reports. Keep it above one hour (the longest rate limit wait) and below one week (the time GitHub keeps a report). This setting is hidden by default and can be changed under advanced options. |
| Maximum pending reports | `50` | Reports that are requested and not yet downloaded. No more reports are requested until some are downloaded. |
| Maximum tries per request | `3` | Tries for one repository or report before an error document is written. Rate limit pauses are not counted. |
| Page size | `100` | Repositories per page when an organization is listed. A value outside 1 to 100 is replaced by the nearest value from 1 to 100. |
| HTTP client timeout | `60s` | Timeout of one request. |
| Enable request tracing | off | Debug only. On Elastic Agent 9.5.7 and 9.6.0 the trace contains the signed download URL, which is valid for 5 minutes. |

#### Validation

After the first sweep, open Discover and select the `logs-github.dependencies-*` data view. You should see one SBOM document for each selected repository. Filter on `event.outcome: failure` to see the repositories that could not be collected. A few minutes later, `FROM logs-github_latest.dependencies | STATS COUNT(*)` returns the number of repositories that have an SBOM, one document for each.

#### Troubleshooting

- No data after the integration was added: a sweep of many repositories takes time. GitHub has been observed to allow about 100 report requests per minute (this limit is not documented), and every report needs at least one more request from a budget of 5,000 per hour. A sweep of 6,000 repositories takes more than an hour.
- `generate_report` error with status 404: GitHub answers 404 when the repository does not exist, when the token has no access to it, when the repository was renamed, or when the dependency graph is disabled for it. The integration does not make an extra request to tell these apart. Archived repositories and forks often return 404. Archived repositories are skipped by default, so this mostly concerns forks, and archived repositories when **Include archived repositories** is on.
- `fetch_report` error with status 404: the report does not exist or has expired.
- Status 401 (`Bad credentials`): the token is invalid, revoked, or expired. The integration writes exactly one error document, and the input goes into a degraded state. The Elastic Agent keeps the progress that it saved before the error, so the next interval continues the same sweep (it does not start a new one) and the repositories handled before the error get no new document in that run. This is the same for every failure that stops the run: configuration errors, a next page URL outside the API URL, and an organization with no selected repository. It does not try the other repositories with a bad token.
- An error document without a status code (`http.response.status_code` is missing), for example `no such host` or `connection refused` in `error.message`: the request got no answer from GitHub or from the report download host. The integration tries the request again up to `Maximum tries per request` times, then writes the error document (`discover_repositories` stops the run, as for status 401). Check the network, the proxy and the API URL.
- Status 403 that is not a rate limit: the token has no permission, or SAML single sign-on is not authorized for the token.
- `report_timeout` error: a check made after `Pending report timeout` still showed that GitHub had not finished the report. The repository is collected again in the next sweep.
- Download errors on Elastic Agent older than 9.5.7 or 9.6.0 (`http: read on closed response body`): upgrade Elastic Agent.
- Documents are missing and the Elastic Agent logs show errors from the Elasticsearch output with status 413: the SBOM is larger than Elasticsearch accepts. See the Very large SBOMs section.
- An error document with `error.type` `sbom_too_large`: the SBOM has more objects in arrays than `Maximum objects in arrays` (default 50,000, the Elasticsearch limit `index.mapping.array_objects.limit`). The SBOM was not stored. See the Very large SBOMs section for the remedies.
- A repository has no document and no error document: its SBOM was most likely rejected by Elasticsearch after the integration sent it, for example because of indexing pressure, so the integration cannot write an error document for it. Check three places. First, search the Elastic Agent logs for `es_rejected_execution_exception` (indexing pressure) and for status 413 (request too large). Second, read the failure store with the `::failures` selector, `FROM logs-github.dependencies-*::failures | KEEP @timestamp, error.type, error.message, document.source`. The repository is inside the stored source document in `document.source`. A `document_parsing_exception` for the object-array limit should not appear when `Maximum objects in arrays` matches the Elasticsearch limit. Third, make sure the repository is not in `Exclude repositories` and that the sweep finished. See the Very large SBOMs section for the causes and remedies.

#### Performance and scaling

* Output size: one document has about the size of its SBOM. Small repositories give a few KB, a repository with 4,000 packages about 3 MB, and the largest SBOM seen (28,000 packages, 248,000 relationships) about 72 MB. For 5,600 repositories, expect roughly 0.5 to 1.6 GB of JSON per sweep.
* Large documents: Elasticsearch limits what it accepts for one document and one request. See the Very large SBOMs section.
* Run limit: one run of the input can make at most 100,000 evaluation steps. A step is one API request or one wait. A sweep needs about 3 steps per repository (one to request the report, one or two to check it) plus about 60 steps for listing 6,000 repositories and a few waits for rate limits, so about 18,000 steps for 6,000 repositories. If a sweep still reaches the limit, the run ends, the saved progress is kept, and the rest of the sweep continues at the next interval. Reports that stay pending for a long time use more steps, one per check.
* Memory: Elastic Agent holds the downloaded report and its decoded form in memory while it handles one repository. The largest report seen was 72 MB.
* Retention: every sweep stores a new snapshot of every repository. The data stream keeps 30 days of data by default, using an ILM policy on stacks with ILM and a data stream lifecycle on Serverless. Change the retention to match your needs. The latest index keeps a repository for 30 days after its newest SBOM was ingested, see Latest SBOM of each repository. The `_id` of a document is built from the repository ID and the report namespace, so the same report delivered twice is stored once.
* GitHub rate limits: the token shares the `core` rate limit (5,000 requests per hour) with other users of the same token. Other GitHub data streams that use the same token reduce the budget.

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

#### Very large SBOMs

A few repositories have a very large SBOM. One document has about the size of its SBOM, and the largest SBOM seen has about 28,000 packages and about 72 MB. Elasticsearch has limits that such a document can reach. The numbers in this section were observed in one test on an Elastic Cloud Serverless project with Elastic Agent 9.6.0. They are observations, not guarantees.

##### The two limits

* Indexing pressure: Elasticsearch limits the memory used by the indexing requests that are running. A document needs about 4.8 times its size in memory. A document of about 72 MB was rejected even when it was the only document in the request, with `es_rejected_execution_exception` (the message includes `rejected execution of primary operation` and `max_primary_bytes=322122547`). On Serverless, the limit grows with the project (161 MB on a first run and 322 MB later) and you cannot change it. Elastic Agent does not retry the request. The rejection appears only in the Elastic Agent log. There is no document and no error document.
* Object-array limit: the setting `index.mapping.array_objects.limit` (default 50,000) caps the number of objects in all arrays of one document. Every object that is an element of an array counts: the entries of `packages`, the `external_refs` of every package, and the entries of `relationships`. In one test on Serverless, an SBOM with exactly 50,000 such objects was accepted and one with 50,001 was rejected. The count is the same when a field is not indexed (`enabled: false`), so `relationships` and `external_refs` count even if they were not indexed. Arrays of strings do not count. A repository with about 12,900 packages (about 9.7 MB) went over the limit. Elasticsearch sends such a document to the data stream failure store (`logs-github.dependencies-<namespace>::failures`) with `document_parsing_exception` ("The total number of objects across all arrays in the document has exceeded the allowed limit of [50000]"), and the data stream gets no document. On Serverless you cannot change this setting. **The integration checks this limit itself**, see "SBOMs over the object-array limit" below.

##### SBOMs over the object-array limit

The integration counts the objects in arrays of every SBOM before it sends it. It counts the objects in every array at the top level of the SBOM and in the arrays inside the objects of those arrays (for example `packages`, `relationships` and the `external_refs` of each package), so an array that GitHub adds to the SBOM later is counted too. Precisely: the count is the number of objects that are elements of a top-level array, plus the number of objects that are elements of an array that is a direct field of one of those objects. Arrays inside other objects (for example a field that is an object with an array) and deeper levels are not counted, because SPDX 2.3 has none. When the count is above `Maximum objects in arrays` (advanced setting, default 50,000), the integration writes an error document instead of the SBOM, so the repository is not lost silently. The error document has `event.kind: event`, `event.outcome: failure` and `error.type: sbom_too_large`. Its `error.message` says how many objects the SBOM has and which limit it is over. It has the repository, the sweep, the SBOM metadata (`spdx_version`, `name`, `document_namespace`, `creation_info`) and the counts `github.dependencies.snapshot.package_count`, `relationship_count` and `array_object_count`. It does not have any array of the SBOM: every top-level field that is an array (`packages`, `relationships` and any other) is left out, and the other fields are kept. A repository has one document in a sweep: either the SBOM or this error document. The SBOM documents also have `array_object_count`, so you can see which repositories are close to the limit.

To find these repositories, search for `error.type: sbom_too_large`, or use the errors table of the dashboard.

* If you raised `index.mapping.array_objects.limit` on a self-managed deployment or Elastic Cloud Hosted, set `Maximum objects in arrays` to the same value.
* The count covers the SBOM only. It assumes that nothing else in the document is an array of objects (the Elastic Agent, ECS and repository fields have none today), so there is no headroom: an SBOM with exactly 50,000 objects is accepted. The `repo-at-limit` script test of the package is the canary for this assumption.
* `0` turns the check off. Elasticsearch then rejects such an SBOM and it goes to the failure store, as described in The two limits. A negative value is a configuration error.
* The check does not look at the size of the document. A large SBOM below the object limit can still be rejected because of indexing pressure (see The two limits).

##### `relationships` is stored but not searchable

`github.dependencies.sbom.relationships` is stored in the document source (with snake_case field names), but it is not indexed (`enabled: false`). You can see it in the document view of Discover, but you cannot search it, and ES|QL cannot return it (it comes back as `null`). You cannot aggregate on its fields either, for example `relationship_type`. The number of entries is in `github.dependencies.snapshot.relationship_count`. The package search does not need relationships. Not indexing them saves index size and mapping work, but it does not lower the object count for the limit above.

##### Documents lost together with a large one

With the default output settings, Elastic Agent sends many documents in one bulk request. Elasticsearch rejected the whole bulk request that contained the 72 MB document, so 10 small repositories in the same request were lost too. They also have no document and no error document, only Elastic Agent log lines.

To avoid this, use a dedicated Elasticsearch output that sends one document per request:

1. In Kibana, go to **Fleet** → **Settings** → **Outputs** and select **Add output**.
2. Select the type **Elasticsearch**. Copy the host and the authentication settings of your current output. On Serverless and Elastic Cloud Hosted, the new output needs the same host and the same credentials or API key as the default output.
3. Set the performance preset to **Custom** and enter this in **Advanced YAML configuration**:

   ```yaml
   bulk_max_size: 1
   queue.mem.events: 32
   queue.mem.flush.min_events: 1
   queue.mem.flush.timeout: 1s
   ```

   `queue.mem.events` must be at least 32. A lower value makes the Elastic Agent component fail.
4. In the agent policy of this integration, select the new output as **Output for integrations**.

Changing the output restarts all inputs of the policy and starts a new collection, so a new collection starts and the repositories get another document. On Serverless, the default (preconfigured) output allows only a change of its preset and YAML, so a new output is the clean way. With this output, a sweep of about 1,000 repositories took about 35 minutes in our measurement, with no throttling.

The output does not help with the large document itself. It is still rejected, but it no longer takes other repositories with it.

##### Find the repositories that are missing

* Count the repositories with a document, and compare the count with the number you expect. In ES|QL:

  ```
  FROM logs-github.dependencies-*
  | STATS repositories = COUNT_DISTINCT(github.dependencies.repository.full_name) BY event.kind
  ```

  The dashboard shows the same counts. To compare names, list the repositories that have a document and check your expected list against it:

  ```
  FROM logs-github.dependencies-*
  | STATS documents = COUNT(*) BY github.dependencies.repository.full_name
  | SORT github.dependencies.repository.full_name
  ```

* Search the Elastic Agent logs for `es_rejected_execution_exception`.
* Read the failure store with the `::failures` selector. The repository is inside the stored source document:

  ```
  FROM logs-github.dependencies-*::failures
  | KEEP @timestamp, error.type, error.message, document.source
  ```

##### Remedies

* Add the repositories that cannot be indexed to `Exclude repositories`, so the integration does not collect them. This works with `Organization`. With `Repositories`, remove them from the list.
* Or collect them with a separate agent policy and output. For example, create a policy with this integration in explicit mode that lists only the large repositories (`owner/repository`), and send it to a self-managed or Elastic Cloud Hosted deployment where you can raise the limits below.
* On self-managed Elasticsearch and Elastic Cloud Hosted, you can raise `index.mapping.array_objects.limit` with the index settings of the `logs-github.dependencies@custom` component template. This was not tested.
* General Elasticsearch behavior, not tested with this integration: the indexing pressure limit is set with `indexing_pressure.memory.limit`. A request must also be at most `http.max_content_length` bytes (100 MB by default, a static setting in `elasticsearch.yml`, or in the user settings on Elastic Cloud Hosted), otherwise Elasticsearch answers with status 413. You might not be able to change this setting on Serverless.

#### API usage

These APIs are used by the Dependencies data stream:

* `GET /orgs/{org}/repos`: lists the repositories of an organization (organization mode).
* `GET /repos/{owner}/{repo}`: reads a repository (repository list mode).
* `GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report`: asks for an SBOM report.
* `GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report/{sbom_uuid}`: checks the report. When it is ready GitHub redirects to a temporary download location. The integration sets `resource.redirect.forward_headers: false`, so the access token is never sent to the download location (accepted by Elastic Agent 9.5.7 and later).

The synchronous endpoint `GET /repos/{owner}/{repo}/dependency-graph/sbom` is deprecated by GitHub and is never used.

#### Dependencies fields

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| ecs.version | ECS version this event conforms to. `ecs.version` is a required field and must exist in all events. When querying across multiple indices -- which may conform to slightly different ECS versions -- this field lets integrations adjust to the schema version of the events. | keyword |
| error.code | Error code describing the error. | keyword |
| error.id | Unique identifier for the error. | keyword |
| error.message | Error message. | match_only_text |
| error.type | The type of the error, for example the class name of the exception. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.created | `event.created` contains the date/time when the event was first read by an agent, or by your pipeline. This field is distinct from `@timestamp` in that `@timestamp` typically contain the time extracted from the original event. In most situations, these two timestamps will be slightly different. The difference can be used to calculate the delay between your source generating an event, and the time when your agent first processed it. This can be used to monitor your agent's or pipeline's ability to keep up with your event source. In case the two timestamps are identical, `@timestamp` should be used. | date |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| event.original | Raw text message of entire event. Used to demonstrate log integrity or where the full log message (before splitting it up in multiple parts) may be required, e.g. for reindex. This field is not indexed and doc_values are disabled. It cannot be searched, but it can be retrieved from `_source`. If users wish to override this and index this field, please see `Field data types` in the `Elasticsearch Reference`. | keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| github.dependencies.error.request_id | Value of the `X-GitHub-Request-Id` response header of the failed request. GitHub support can use it to find the request. | keyword |
| github.dependencies.repository.archived | Whether the repository is archived. | boolean |
| github.dependencies.repository.default_branch | Name of the default branch. The SBOM describes this branch. | keyword |
| github.dependencies.repository.disabled | Whether GitHub has blocked access to the repository. | boolean |
| github.dependencies.repository.fork | Whether the repository is a fork. | boolean |
| github.dependencies.repository.full_name | Repository name with the owner, as `owner/repository`. | keyword |
| github.dependencies.repository.html_url | URL of the repository page on GitHub. | keyword |
| github.dependencies.repository.id | Numeric repository ID. It does not change when the repository is renamed. | long |
| github.dependencies.repository.name | Repository name, without the owner. | keyword |
| github.dependencies.repository.node_id | GraphQL node ID of the repository. | keyword |
| github.dependencies.repository.owner.id | Numeric ID of the repository owner. | long |
| github.dependencies.repository.owner.login | Login of the repository owner. | keyword |
| github.dependencies.repository.owner.type | Owner type, `Organization` or `User`. | keyword |
| github.dependencies.repository.private | Whether the repository is private. | boolean |
| github.dependencies.repository.pushed_at | Time of the last push to the repository. | date |
| github.dependencies.repository.visibility | Repository visibility, `public`, `private` or `internal`. | keyword |
| github.dependencies.sbom.comment | Comment from GitHub, for example that exact versions could not be resolved for some packages. | match_only_text |
| github.dependencies.sbom.creation_info.created | Time when GitHub generated the SBOM. | date |
| github.dependencies.sbom.creation_info.creators | Tools that created the SBOM. | keyword |
| github.dependencies.sbom.data_license | License of the SBOM document itself. | keyword |
| github.dependencies.sbom.document_namespace | URI that is new for every generated SBOM. | keyword |
| github.dependencies.sbom.name | Name of the SBOM, as `com.github.\<owner\>/\<repository\>`. | keyword |
| github.dependencies.sbom.packages.copyright_text | Copyright text as received. It can contain names and email addresses of copyright holders. | match_only_text |
| github.dependencies.sbom.packages.download_location | Download location. It is `NOASSERTION` for dependencies. | keyword |
| github.dependencies.sbom.packages.external_refs.reference_category | Category of the reference, `PACKAGE-MANAGER`. | keyword |
| github.dependencies.sbom.packages.external_refs.reference_locator | Package URL (purl) of the package. | keyword |
| github.dependencies.sbom.packages.external_refs.reference_type | Type of the reference, `purl`. | keyword |
| github.dependencies.sbom.packages.files_analyzed | Whether files of the package were analyzed. | boolean |
| github.dependencies.sbom.packages.license_concluded | SPDX license expression concluded for the package. | keyword |
| github.dependencies.sbom.packages.license_declared | SPDX license expression declared by the package. Only the root entry has it. | keyword |
| github.dependencies.sbom.packages.name | Package name. | keyword |
| github.dependencies.sbom.packages.spdxid | SPDX ID of the package entry. | keyword |
| github.dependencies.sbom.packages.supplier | Supplier of the package, if GitHub provides it. | keyword |
| github.dependencies.sbom.packages.version_info | Version, version range or branch name. It can be missing. | keyword |
| github.dependencies.sbom.relationships | Relationships between the entries of `packages`, each with `spdx_element_id`, `related_spdx_element` and `relationship_type` (`DESCRIBES` or `DEPENDS_ON`). It can contain duplicates. It is kept in the document source but is not indexed, so it cannot be searched or used in aggregations. Use `snapshot.relationship_count` for the number of entries. | object |
| github.dependencies.sbom.spdx_version | SPDX version, for example `SPDX-2.3`. | keyword |
| github.dependencies.sbom.spdxid | SPDX ID of the document. | keyword |
| github.dependencies.snapshot.array_object_count | Number of objects in arrays of the SBOM: every object in the top-level arrays and in the arrays directly inside those objects, for example `packages`, their `external_refs` and `relationships`. Elasticsearch compares this number with `index.mapping.array_objects.limit` (default 50,000). It is also set on an `sbom_too_large` error document. | long |
| github.dependencies.snapshot.package_count | Number of entries in the `packages` array of the SBOM. It includes the entry for the repository itself. On an `sbom_too_large` error document the SBOM arrays are not stored, and this field still has the number. | long |
| github.dependencies.snapshot.package_name_versions | One value per package, built as `name@version_info`, for example `lodash@4.17.21`. When the package has no `version_info`, the value is only the `name`. Duplicates are removed. Search for one value of this field to find the repositories that contain a package at a version. The value always comes from one package. A search for `sbom.packages.name` and `sbom.packages.version_info` can match a name from one package and a version from another package. | keyword |
| github.dependencies.snapshot.relationship_count | Number of entries in the `relationships` array of the SBOM. | long |
| github.dependencies.snapshot.report_id | ID of the SBOM report that GitHub generated for this collection. | keyword |
| github.dependencies.snapshot.requested_at | Time when the report was requested. | date |
| github.dependencies.sweep_started_at | Time when the collection of all selected repositories (a sweep) started. | date |
| http.response.status_code | HTTP response status code. | long |
| input.type | Type of filebeat input. | keyword |
| labels.is_transform_source | Distinguishes between documents that are a source for a transform and documents that are an output of a transform, to facilitate easier filtering. | constant_keyword |
| organization.id | Unique identifier for the organization. | keyword |
| organization.name | Organization name. | keyword |
| organization.name.text | Multi-field of `organization.name`. | match_only_text |
| package.license | License under which the package was released. Use a short name, e.g. the license identifier from SPDX License List where possible (https://spdx.org/licenses/). | keyword |
| package.name | Package name | keyword |
| package.type | Type of package. This should contain the package file type, rather than the package manager name. Examples: rpm, dpkg, brew, npm, gem, nupkg, jar. | keyword |
| package.version | Package version | keyword |
| tags | List of keywords used to tag each event. | keyword |


#### Dependencies sample event

In the sample event below, Elasticsearch lists the values of an array of objects per field. The documents keep the array of objects as received.

An example event for `dependencies` looks as following:

```json
{
    "@timestamp": "2026-12-09T09:00:01.000Z",
    "agent": {
        "ephemeral_id": "ce5241d7-a808-468c-8098-b81607e8c29d",
        "id": "4c9c6a92-867f-49a2-809b-057d0c3bbc71",
        "name": "elastic-agent-58834",
        "type": "filebeat",
        "version": "9.6.0"
    },
    "data_stream": {
        "dataset": "github.dependencies",
        "namespace": "79491",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "4c9c6a92-867f-49a2-809b-057d0c3bbc71",
        "snapshot": false,
        "version": "9.6.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "package"
        ],
        "created": "2026-12-28T15:27:01.736Z",
        "dataset": "github.dependencies",
        "ingested": "2026-12-28T15:27:03Z",
        "kind": "asset",
        "module": "github",
        "type": [
            "info"
        ]
    },
    "github": {
        "dependencies": {
            "repository": {
                "archived": false,
                "default_branch": "main",
                "disabled": false,
                "fork": false,
                "full_name": "example-org/repo-alpha",
                "html_url": "https://github.example.com/example-org/repo-alpha",
                "id": 1001,
                "name": "repo-alpha",
                "node_id": "R_kgDOEXAMPLE1001",
                "owner": {
                    "id": 9001,
                    "login": "example-org",
                    "type": "Organization"
                },
                "private": true,
                "pushed_at": "2026-12-01T10:00:00.000Z",
                "visibility": "private"
            },
            "sbom": {
                "creation_info": {
                    "created": "2026-12-09T09:00:01.000Z",
                    "creators": [
                        "Tool: protobom-v0.0.0-example",
                        "Tool: GitHub.com-Dependency-Graph",
                        "Tool: dependabot"
                    ]
                },
                "data_license": "CC0-1.0",
                "document_namespace": "https://spdx.org/spdxdocs/protobom/00000000-0000-4000-8000-642480356421",
                "name": "com.github.example-org/repo-alpha",
                "packages": {
                    "copyright_text": "Copyright (c) Example Authors",
                    "download_location": [
                        "git+https://github.example.com/example-org/repo-alpha",
                        "NOASSERTION",
                        "NOASSERTION",
                        "NOASSERTION"
                    ],
                    "external_refs": {
                        "reference_category": [
                            "PACKAGE-MANAGER",
                            "PACKAGE-MANAGER",
                            "PACKAGE-MANAGER",
                            "PACKAGE-MANAGER"
                        ],
                        "reference_locator": [
                            "pkg:github/example-org/repo-alpha@main",
                            "pkg:npm/lodash@4.17.21",
                            "pkg:npm/express@4.18.2",
                            "pkg:cargo/internal-lib"
                        ],
                        "reference_type": [
                            "purl",
                            "purl",
                            "purl",
                            "purl"
                        ]
                    },
                    "files_analyzed": [
                        false,
                        false,
                        false,
                        false
                    ],
                    "license_concluded": [
                        "MIT",
                        "Apache-2.0",
                        "MIT"
                    ],
                    "license_declared": "Apache-2.0",
                    "name": [
                        "com.github.example-org/repo-alpha",
                        "lodash",
                        "express",
                        "internal-lib"
                    ],
                    "spdxid": [
                        "SPDXRef-github-example-org-repo-alpha-main-a1b2c3",
                        "SPDXRef-npm-lodash-4.17.21-000001",
                        "SPDXRef-npm-express-4.18.2-000002",
                        "SPDXRef-cargo-internal-lib-none-000003"
                    ],
                    "version_info": [
                        "main",
                        "4.17.21",
                        "4.18.2"
                    ]
                },
                "spdx_version": "SPDX-2.3",
                "spdxid": "SPDXRef-DOCUMENT"
            },
            "snapshot": {
                "array_object_count": 12,
                "package_count": 4,
                "package_name_versions": [
                    "com.github.example-org/repo-alpha@main",
                    "lodash@4.17.21",
                    "express@4.18.2",
                    "internal-lib"
                ],
                "relationship_count": 4,
                "report_id": "11111111-2222-4333-8444-000000001001",
                "requested_at": "2026-12-28T15:26:59.000Z"
            },
            "sweep_started_at": "2026-12-28T15:26:59.731Z"
        }
    },
    "input": {
        "type": "cel"
    },
    "labels": {
        "is_transform_source": "true"
    },
    "organization": {
        "id": "9001",
        "name": "example-org"
    },
    "package": {
        "license": [
            "MIT",
            "Apache-2.0"
        ],
        "name": [
            "lodash",
            "express",
            "internal-lib"
        ],
        "type": [
            "npm",
            "cargo"
        ],
        "version": [
            "4.17.21",
            "4.18.2"
        ]
    },
    "tags": [
        "forwarded",
        "github-dependencies"
    ]
}
```


### Data streams using ILM policies

#### dependencies Policy
| Key | Value |
|---|---|
| data_retention | 30d |

