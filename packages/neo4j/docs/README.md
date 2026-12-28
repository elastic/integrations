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

An example event for `security` looks as following:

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
    "data_stream": {
        "dataset": "neo4j.security",
        "namespace": "default",
        "type": "logs"
    },
    "destination": {
        "ip": "10.0.0.2",
        "port": 7687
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
        "category": [
            "authentication"
        ],
        "dataset": "neo4j.security",
        "kind": "event",
        "module": "neo4j",
        "outcome": "success",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "filestream"
    },
    "log": {
        "level": "INFO"
    },
    "message": "logged in",
    "neo4j": {
        "security": {
            "authenticated_user": "neo4j",
            "executing_user": "neo4j",
            "level": "INFO",
            "message": "logged in",
            "source": "bolt-session\tbolt\tneo4j-browser/v5.24.0\t\tclient/203.0.113.10:51234\tserver/10.0.0.2:7687>",
            "time": "2026-12-01 10:00:00.123+0000",
            "type": "security",
            "username": "neo4j"
        }
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "neo4j"
        ]
    },
    "source": {
        "ip": "203.0.113.10",
        "port": 51234
    },
    "tags": [
        "neo4j-security"
    ],
    "user": {
        "name": "neo4j"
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
| log.file.device_id | ID of the device containing the filesystem where the file resides. | keyword |
| log.file.fingerprint | The SHA-256 fingerprint that identifies the file. | keyword |
| log.file.inode | Inode number of the log file. | keyword |
| log.offset | Log offset. | long |
| neo4j.security.authenticated_user | Authenticated user as reported by Neo4j. | keyword |
| neo4j.security.database | Database as reported by Neo4j. | keyword |
| neo4j.security.executing_user | Executing user as reported by Neo4j. | keyword |
| neo4j.security.level | Level as reported by Neo4j. | keyword |
| neo4j.security.message | Message as reported by Neo4j. | keyword |
| neo4j.security.source | Source as reported by Neo4j. | keyword |
| neo4j.security.time | Time as reported by Neo4j. | date |
| neo4j.security.type | Type as reported by Neo4j. | keyword |
| neo4j.security.username | Username as reported by Neo4j. | keyword |


### Query logs

Executed Cypher queries (`query.log`).

An example event for `query` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:05:00.456Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "neo4j.query",
        "namespace": "default",
        "type": "logs"
    },
    "destination": {
        "ip": "10.0.0.2",
        "port": 7687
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
        "category": [
            "database"
        ],
        "dataset": "neo4j.query",
        "kind": "event",
        "module": "neo4j",
        "outcome": "success",
        "type": [
            "access"
        ]
    },
    "input": {
        "type": "filestream"
    },
    "log": {
        "level": "INFO"
    },
    "neo4j": {
        "query": {
            "allocated_bytes": 1024,
            "annotation_data": "{}",
            "authenticated_user": "neo4j",
            "cpu": 3,
            "database": "neo4j",
            "elapsed_time_ms": 12,
            "event": "success",
            "executing_user": "neo4j",
            "level": "INFO",
            "page_faults": 0,
            "page_hits": 10,
            "planning": 1,
            "query": "MATCH (n:Person) RETURN count(n)",
            "query_id": 123,
            "query_parameters": "{}",
            "runtime": "pipelined",
            "source": "bolt-session\tbolt\tcypher-shell/v5.24.0\t\tclient/203.0.113.10:51300\tserver/10.0.0.2:7687>",
            "time": "2026-12-01 10:05:00.456+0000",
            "transaction_id": 42,
            "type": "query",
            "username": "neo4j",
            "waiting": 0
        }
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "neo4j"
        ]
    },
    "source": {
        "ip": "203.0.113.10",
        "port": 51300
    },
    "tags": [
        "neo4j-query"
    ],
    "user": {
        "name": "neo4j"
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
| log.file.device_id | ID of the device containing the filesystem where the file resides. | keyword |
| log.file.fingerprint | The SHA-256 fingerprint that identifies the file. | keyword |
| log.file.inode | Inode number of the log file. | keyword |
| log.offset | Log offset. | long |
| neo4j.query.allocated_bytes | Allocated bytes as reported by Neo4j. | long |
| neo4j.query.annotation_data | Annotation data as reported by Neo4j. | keyword |
| neo4j.query.authenticated_user | Authenticated user as reported by Neo4j. | keyword |
| neo4j.query.cpu | Cpu as reported by Neo4j. | long |
| neo4j.query.database | Database as reported by Neo4j. | keyword |
| neo4j.query.elapsed_time_ms | Elapsed time ms as reported by Neo4j. | long |
| neo4j.query.event | Event as reported by Neo4j. | keyword |
| neo4j.query.executing_user | Executing user as reported by Neo4j. | keyword |
| neo4j.query.failure_reason | Failure reason as reported by Neo4j. | keyword |
| neo4j.query.level | Level as reported by Neo4j. | keyword |
| neo4j.query.page_faults | Page faults as reported by Neo4j. | long |
| neo4j.query.page_hits | Page hits as reported by Neo4j. | long |
| neo4j.query.planning | Planning as reported by Neo4j. | long |
| neo4j.query.query | Query as reported by Neo4j. | keyword |
| neo4j.query.query_id | Query id as reported by Neo4j. | keyword |
| neo4j.query.query_parameters | Query parameters as reported by Neo4j. | keyword |
| neo4j.query.runtime | Runtime as reported by Neo4j. | keyword |
| neo4j.query.source | Source as reported by Neo4j. | keyword |
| neo4j.query.time | Time as reported by Neo4j. | date |
| neo4j.query.transaction_id | Transaction id as reported by Neo4j. | keyword |
| neo4j.query.type | Type as reported by Neo4j. | keyword |
| neo4j.query.username | Username as reported by Neo4j. | keyword |
| neo4j.query.waiting | Waiting as reported by Neo4j. | long |

