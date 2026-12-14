# Neo4j Integration

The Neo4j integration collects the Neo4j `security.log` (logins, failed logins, user and role administration) and
`query.log` (executed Cypher queries with duration and failures). Logs must use the structured JSON layout available in Neo4j 5.

## What you can do with it

- Detect failed logins and new users or roles in Neo4j.
- Find slow and failing Cypher queries per user and client.
- Audit administrative commands run against the system database.

## Data streams

- **`security`**: Authentication and administration events (`security.log`).
- **`query`**: Executed Cypher queries (`query.log`).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Neo4j 5.x (self-managed or Aura log forwarding to files) with the JSON log layout.

## Setup

1. In `conf/server-logs.xml`, set the layout of the **SecurityLog** and **QueryLog** appenders to
   `<JsonTemplateLayout eventTemplateUri="classpath:org/neo4j/logging/QueryLogJsonLayout.json"/>` (query log) and
   `<JsonTemplateLayout eventTemplateUri="classpath:org/neo4j/logging/StructuredLayoutWithMessage.json"/>` (security log).
2. Make sure query logging is on: `db.logs.query.enabled=INFO` in `neo4j.conf`.
3. Default paths: `/var/log/neo4j/security.log` and `/var/log/neo4j/query.log`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Neo4j** and select it.
3. Click **Add Neo4j**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Security logs

Authentication and administration events (`security.log`).

{{event "security"}}

{{fields "security"}}

### Query logs

Executed Cypher queries (`query.log`).

{{event "query"}}

{{fields "query"}}
