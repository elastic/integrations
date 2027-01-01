# Twingate Integration

The Twingate integration collects the logs that [Twingate syncs to Amazon S3](https://www.twingate.com/docs/syncing-data-to-s3)
every 5 minutes, in JSON:

- **Network access events** (`network_access`): which user and device reached which private resource, through which connector and relay,
  with client IP, resource address and port, bytes sent and received.
- **Audit logs** (`audit_log`): administrative changes to resources, groups, policies, API keys and service accounts.
- **DNS filtering logs** (`dns_filtering`): queries blocked or allowed by Twingate DNS filtering, with the reasons.

Zero-trust access logs answer the key question of most investigations — who accessed what, from where — and the audit log shows who
changed access.

## What you can do with it

- Answer who accessed which private resource, from where.
- Audit changes to access policies, API keys and service accounts.
- Investigate DNS filtering blocks per user and device.

## Data streams

- **`log`**: Twingate network access events, audit logs and DNS filtering logs.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Twingate S3 sync (Settings > Reports > Sync to S3 Bucket), JSON objects written one per line.

## Setup

1. Create an S3 bucket and, recommended, an SQS queue that receives the bucket's `s3:ObjectCreated:*` notifications.
2. In the Twingate Admin Console go to **Settings > Reports > Sync to S3 Bucket**, configure the bucket (OIDC role or access key) and
   select the event streams (audit logs, network events, DNS filtering).
3. In this integration set the SQS queue URL (or the bucket ARN to poll the bucket) and AWS credentials with read access.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Twingate** and select it.
3. Click **Add Twingate**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Logs

Twingate network access events, audit logs and DNS filtering logs.

An example event for `log` looks as following:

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
        "dataset": "twingate.log",
        "namespace": "default",
        "type": "logs"
    },
    "destination": {
        "bytes": 18233,
        "domain": "db.prod.internal",
        "ip": "10.0.20.5",
        "port": 5432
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
        "action": "closed-connection",
        "category": [
            "network"
        ],
        "dataset": "twingate.log",
        "id": "a1b2c3d4-0001",
        "kind": "event",
        "module": "twingate",
        "type": [
            "connection",
            "end"
        ]
    },
    "host": {
        "id": "RGV2aWNlOjU2Nzg"
    },
    "input": {
        "type": "aws-s3"
    },
    "network": {
        "transport": "tcp"
    },
    "observer": {
        "name": "fearless-otter"
    },
    "related": {
        "hosts": [
            "db.prod.internal"
        ],
        "ip": [
            "203.0.113.10",
            "10.0.20.5"
        ],
        "user": [
            "jane@example.com",
            "VXNlcjoxMjM0"
        ]
    },
    "rule": {
        "name": "*.prod.internal"
    },
    "source": {
        "bytes": 4211,
        "geo": {
            "location": {
                "lat": 48.85,
                "lon": 2.35
            }
        },
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "twingate-log"
    ],
    "twingate": {
        "log": {
            "event": {
                "connection": {
                    "status": "closed"
                },
                "connector": {
                    "id": "Q29ubmVjdG9yOjE"
                },
                "relays": [
                    {
                        "ip": "34.0.0.10",
                        "name": "relay-eu",
                        "port": 443
                    }
                ],
                "remote_network": {
                    "id": "UmVtb3RlTmV0d29yazo5",
                    "name": "AWS-Prod"
                },
                "resource": {
                    "id": "UmVzb3VyY2U6MTA"
                },
                "time": "2026-12-01T10:00:00.123456+00:00",
                "version": 1
            },
            "event_type": "network_access"
        }
    },
    "user": {
        "email": "jane@example.com",
        "id": "VXNlcjoxMjM0"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| aws.s3.bucket.arn | ARN of the S3 bucket. | keyword |
| aws.s3.bucket.name | Name of the S3 bucket. | keyword |
| aws.s3.object.key | Key of the S3 object. | keyword |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.offset | Log offset. | long |
| twingate.log.event.actor.type | Type as reported by Twingate. | keyword |
| twingate.log.event.connection.status | Status as reported by Twingate. | keyword |
| twingate.log.event.connector.id | Id as reported by Twingate. | keyword |
| twingate.log.event.reasons | Reasons as reported by Twingate. | flattened |
| twingate.log.event.relays | Twingate relays used by the connection. | flattened |
| twingate.log.event.remote_network.id | Id as reported by Twingate. | keyword |
| twingate.log.event.remote_network.name | Name as reported by Twingate. | keyword |
| twingate.log.event.resource.id | Id as reported by Twingate. | keyword |
| twingate.log.event.status | Status as reported by Twingate. | keyword |
| twingate.log.event.targets | Objects impacted by an audit event. | flattened |
| twingate.log.event.time | Time as reported by Twingate. | date |
| twingate.log.event.version | Version as reported by Twingate. | keyword |
| twingate.log.event_type | Type of record: network_access, audit_log or dns_filtering. | keyword |

