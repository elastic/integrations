# Azure SQL Database Auditing Integration

The Azure SQL Database Auditing integration collects the `SQLSecurityAuditEvents` diagnostic category of Azure SQL
Database and Azure SQL Managed Instance through Azure Event Hubs: logins and failed logins, permission and schema changes, and the
statements you choose to audit. Fields are mapped to ECS (user, source, event outcome) so the logs work with Elastic Security rules.

## What you can do with it

- Detect failed logins and password spraying against Azure SQL.
- Audit schema and permission changes.
- Review sensitive queries per user, application and client host.

## Data streams

- **`audit`**: SQL Server audit records (`SQLSecurityAuditEvents`).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Enable auditing on the server or database (**Security > Auditing**) and choose **Event Hub** as destination,
   or add a diagnostic setting that sends the **SQLSecurityAuditEvents** category to an event hub.
2. Create a consumer group for Elastic Agent and a storage account for checkpoints.
3. Fill in the event hub name, connection string (Listen policy), storage account name and key.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Azure SQL Database Auditing** and select it.
3. Click **Add Azure SQL Database Auditing**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

SQL Server audit records (`SQLSecurityAuditEvents`).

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
    "azure_sql": {
        "audit": {
            "category": "SQLSecurityAuditEvents",
            "operation_name": "AuditEvent",
            "properties": {
                "action_id": "LGIS",
                "action_name": "DATABASE AUTHENTICATION SUCCEEDED",
                "application_name": "Microsoft SQL Server Management Studio",
                "class_type": "DB",
                "class_type_description": "DATABASE",
                "client_ip": "10.1.2.3",
                "database_name": "salesdb",
                "database_principal_id": 1,
                "database_principal_name": "dbo",
                "event_id": "c0ffee00-0000-4000-8000-000000000001",
                "event_time": "2026-12-01T10:00:00.1234567Z",
                "host_name": "WS-0042",
                "is_column_permission": "false",
                "is_server_level_audit": "false",
                "securable_class_type": "DATABASE",
                "sequence_number": 1,
                "server_instance_name": "sql-prd-01",
                "server_principal_id": 1,
                "server_principal_name": "sqladmin",
                "session_id": 64,
                "session_server_principal_name": "sqladmin",
                "succeeded": "true"
            },
            "resource_id": "/SUBSCRIPTIONS/00000000-1111-2222-3333-444444444444/RESOURCEGROUPS/RG-DATA/PROVIDERS/MICROSOFT.SQL/SERVERS/SQL-PRD-01/DATABASES/SALESDB",
            "time": "2026-12-01T10:00:00.1234567Z"
        }
    },
    "cloud": {
        "account": {
            "id": "00000000-1111-2222-3333-444444444444"
        },
        "instance": {
            "name": "sql-prd-01"
        },
        "provider": "azure"
    },
    "data_stream": {
        "dataset": "azure_sql.audit",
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
        "action": "DATABASE AUTHENTICATION SUCCEEDED",
        "category": [
            "database",
            "authentication"
        ],
        "code": "LGIS",
        "dataset": "azure_sql.audit",
        "id": "c0ffee00-0000-4000-8000-000000000001",
        "kind": "event",
        "module": "azure_sql",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "azure-eventhub"
    },
    "related": {
        "hosts": [
            "WS-0042"
        ],
        "ip": [
            "10.1.2.3"
        ],
        "user": [
            "sqladmin"
        ]
    },
    "source": {
        "domain": "WS-0042",
        "ip": "10.1.2.3"
    },
    "tags": [
        "forwarded",
        "azure_sql-audit"
    ],
    "user": {
        "name": "sqladmin"
    },
    "user_agent": {
        "original": "Microsoft SQL Server Management Studio"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| azure_sql.audit.category | Category as reported by Azure SQL Database. | keyword |
| azure_sql.audit.operation_name | Operation name as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.action_id | Action id as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.action_name | Action name as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.additional_information | Additional information as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.affected_rows | Affected rows as reported by Azure SQL Database. | long |
| azure_sql.audit.properties.application_name | Application name as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.class_type | Class type as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.class_type_description | Class type description as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.client_ip | Client ip as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.database_name | Database name as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.database_principal_id | Database principal id as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.database_principal_name | Database principal name as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.duration_milliseconds | Duration milliseconds as reported by Azure SQL Database. | long |
| azure_sql.audit.properties.event_id | Event id as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.event_time | Event time as reported by Azure SQL Database. | date |
| azure_sql.audit.properties.host_name | Host name as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.is_column_permission | Is column permission as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.is_server_level_audit | Is server level audit as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.object_name | Object name as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.response_rows | Response rows as reported by Azure SQL Database. | long |
| azure_sql.audit.properties.schema_name | Schema name as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.securable_class_type | Securable class type as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.sequence_number | Sequence number as reported by Azure SQL Database. | long |
| azure_sql.audit.properties.server_instance_name | Server instance name as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.server_principal_id | Server principal id as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.server_principal_name | Server principal name as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.session_id | Session id as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.session_server_principal_name | Session server principal name as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.statement | Statement as reported by Azure SQL Database. | keyword |
| azure_sql.audit.properties.succeeded | Succeeded as reported by Azure SQL Database. | keyword |
| azure_sql.audit.resource_id | Resource id as reported by Azure SQL Database. | keyword |
| azure_sql.audit.time | Time as reported by Azure SQL Database. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

