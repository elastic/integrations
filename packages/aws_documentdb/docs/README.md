# Amazon DocumentDB Integration

The Amazon DocumentDB integration collects DocumentDB (with MongoDB compatibility) audit events from CloudWatch Logs:
authentications and failed authentications, user and role management, DDL (create/drop) and authorization failures
(`authCheck`). Events are mapped to ECS so they work with Elastic Security rules and the Entity Analytics views.

## What you can do with it

- Detect failed authentications and authorization denials on DocumentDB clusters.
- Audit user, role and collection changes.
- Investigate database activity per client IP.

## Data streams

- **`audit`**: DocumentDB audit events (`/aws/docdb/<cluster>/audit`).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the cluster parameter group set `audit_logs` to `enabled` (or `ddl,dcl,auth` style values on newer engines) and reboot.
2. Modify the cluster and enable **Log exports > Audit**; logs go to `/aws/docdb/<cluster>/audit`.
3. Give the agent credentials (or a role) with `logs:FilterLogEvents` and `logs:DescribeLogGroups` on that log group.
4. Set the log group ARN (or name and region) in the integration.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Amazon DocumentDB** and select it.
3. Click **Add Amazon DocumentDB**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

DocumentDB audit events (`/aws/docdb/<cluster>/audit`).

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
    "aws_documentdb": {
        "audit": {
            "atype": "authenticate",
            "param": {
                "error": 0,
                "mechanism": "SCRAM-SHA-1",
                "success": true,
                "user": "appuser"
            },
            "remote_ip": "10.0.1.25:51234",
            "timestamp_utc": "2026-12-01 10:00:00.123",
            "ts": 1796119200123
        }
    },
    "cloud": {
        "provider": "aws"
    },
    "data_stream": {
        "dataset": "aws_documentdb.audit",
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
        "action": "authenticate",
        "category": [
            "database",
            "authentication"
        ],
        "dataset": "aws_documentdb.audit",
        "kind": "event",
        "module": "aws_documentdb",
        "outcome": "success",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "aws-cloudwatch"
    },
    "related": {
        "ip": [
            "10.0.1.25"
        ],
        "user": [
            "appuser"
        ]
    },
    "source": {
        "ip": "10.0.1.25",
        "port": 51234
    },
    "tags": [
        "forwarded",
        "aws_documentdb-audit"
    ],
    "user": {
        "name": "appuser"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| aws.cloudwatch.ingestion_time | The time the event was ingested in CloudWatch. | keyword |
| aws.cloudwatch.log_group | The name of the log group. | keyword |
| aws.cloudwatch.log_stream | The name of the log stream. | keyword |
| aws_documentdb.audit.atype | Atype as reported by Amazon DocumentDB. | keyword |
| aws_documentdb.audit.param.args | Args as reported by Amazon DocumentDB. | flattened |
| aws_documentdb.audit.param.command | Command as reported by Amazon DocumentDB. | keyword |
| aws_documentdb.audit.param.db | Db as reported by Amazon DocumentDB. | keyword |
| aws_documentdb.audit.param.error | Error as reported by Amazon DocumentDB. | long |
| aws_documentdb.audit.param.mechanism | Mechanism as reported by Amazon DocumentDB. | keyword |
| aws_documentdb.audit.param.message | Message as reported by Amazon DocumentDB. | keyword |
| aws_documentdb.audit.param.ns | Ns as reported by Amazon DocumentDB. | keyword |
| aws_documentdb.audit.param.result | Result as reported by Amazon DocumentDB. | long |
| aws_documentdb.audit.param.roles | Roles as reported by Amazon DocumentDB. | flattened |
| aws_documentdb.audit.param.success | Success as reported by Amazon DocumentDB. | boolean |
| aws_documentdb.audit.param.user | User as reported by Amazon DocumentDB. | keyword |
| aws_documentdb.audit.remote_ip | Remote ip as reported by Amazon DocumentDB. | keyword |
| aws_documentdb.audit.timestamp_utc | Timestamp utc as reported by Amazon DocumentDB. | keyword |
| aws_documentdb.audit.ts | Ts as reported by Amazon DocumentDB. | long |
| aws_documentdb.audit.user | User as reported by Amazon DocumentDB. | keyword |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

