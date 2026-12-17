# CircleCI Integration

The CircleCI integration collects the organization **audit log** that
[CircleCI audit log streaming](https://circleci.com/docs/guides/security/audit-logs/) writes to your Amazon S3 bucket: context and secret
access, API token creation, project and organization settings changes, permission changes, and workflow and job runs. CI/CD platforms
hold deployment credentials for production; context secret access and new API tokens are classic supply-chain attack signals that
belong in the SIEM, next to the cloud activity that the pipelines perform.

## What you can do with it

- Alert on context secret access and new API tokens.
- Audit project and organization setting changes.
- Correlate pipeline runs with production cloud activity.

## Data streams

- **`audit`**: CircleCI organization audit events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

CircleCI audit log streaming to Amazon S3 (Scale plan), JSON events written one per line.

## Setup

1. Create an S3 bucket and, recommended, an SQS queue receiving the bucket's `s3:ObjectCreated:*` notifications.
2. In CircleCI go to **Organization Settings > Security > Audit Logs > Streaming audit logs**, select **Amazon S3** and configure the
   IAM role (OIDC provider `https://oidc.circleci.com/org/<org-id>`) and the bucket.
3. In this integration set the SQS queue URL (or the bucket ARN) and AWS credentials with read access.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **CircleCI** and select it.
3. Click **Add CircleCI**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

CircleCI organization audit events.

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
    "circleci": {
        "audit": {
            "action": "context.secrets.accessed",
            "actor": {
                "id": "6a7b8c9d-0000-4000-8000-000000000001",
                "name": "jdoe",
                "type": "user"
            },
            "id": "8e3b7f2a-0001-4c5d-9e8f-a1b2c3d4e5f6",
            "metadata": {
                "source_ip": "203.0.113.10",
                "user_agent": "circleci-cli/0.1.30000"
            },
            "occurred_at": "2026-12-01T10:00:00.123Z",
            "payload": {
                "branch": "main",
                "job_id": "b1c2d3e4-0000-4000-8000-000000000200",
                "project_id": "d4e5f6a7-0000-4000-8000-000000000300"
            },
            "request": {
                "id": "req-0001",
                "ip_address": "203.0.113.10"
            },
            "scope": {
                "id": "0f1e2d3c-0000-4000-8000-000000000100",
                "name": "example-org",
                "type": "organization"
            },
            "success": true,
            "target": {
                "id": "c0ffee00-0000-4000-8000-000000000010",
                "name": "aws-prod",
                "type": "context"
            }
        }
    },
    "data_stream": {
        "dataset": "circleci.audit",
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
        "action": "context.secrets.accessed",
        "category": [
            "file"
        ],
        "dataset": "circleci.audit",
        "id": "8e3b7f2a-0001-4c5d-9e8f-a1b2c3d4e5f6",
        "kind": "event",
        "module": "circleci",
        "outcome": "success",
        "type": [
            "access"
        ]
    },
    "input": {
        "type": "aws-s3"
    },
    "organization": {
        "id": "0f1e2d3c-0000-4000-8000-000000000100",
        "name": "example-org"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "jdoe",
            "6a7b8c9d-0000-4000-8000-000000000001"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "circleci-audit"
    ],
    "user": {
        "id": "6a7b8c9d-0000-4000-8000-000000000001",
        "name": "jdoe"
    },
    "user_agent": {
        "original": "circleci-cli/0.1.30000"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| aws.s3.bucket.arn | ARN of the S3 bucket. | keyword |
| aws.s3.bucket.name | Name of the S3 bucket. | keyword |
| aws.s3.object.key | Key of the S3 object. | keyword |
| circleci.audit.action | Audited action, for example `context.secrets.accessed`. | keyword |
| circleci.audit.actor.id | Id as reported by CircleCI. | keyword |
| circleci.audit.actor.name | Name as reported by CircleCI. | keyword |
| circleci.audit.actor.type | Type as reported by CircleCI. | keyword |
| circleci.audit.id | Id as reported by CircleCI. | keyword |
| circleci.audit.metadata.source_ip | Source ip as reported by CircleCI. | keyword |
| circleci.audit.metadata.user_agent | User agent as reported by CircleCI. | keyword |
| circleci.audit.occurred_at | Occurred at as reported by CircleCI. | date |
| circleci.audit.payload | Action-specific details. | flattened |
| circleci.audit.request.id | Id as reported by CircleCI. | keyword |
| circleci.audit.request.ip_address | Ip address as reported by CircleCI. | keyword |
| circleci.audit.scope.id | Id as reported by CircleCI. | keyword |
| circleci.audit.scope.name | Name as reported by CircleCI. | keyword |
| circleci.audit.scope.type | Type as reported by CircleCI. | keyword |
| circleci.audit.success | Success as reported by CircleCI. | boolean |
| circleci.audit.target.id | Id as reported by CircleCI. | keyword |
| circleci.audit.target.name | Name as reported by CircleCI. | keyword |
| circleci.audit.target.type | Type of the object acted upon (context, project, job...). | keyword |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.offset | Log offset. | long |

