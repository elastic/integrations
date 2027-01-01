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

{{event "audit"}}

{{fields "audit"}}
