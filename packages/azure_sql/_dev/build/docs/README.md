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

{{event "audit"}}

{{fields "audit"}}
