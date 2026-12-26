# Authentic8 Silo Integration

The Authentic8 Silo integration collects the logs of [Silo for Safe Access and Silo for Research](https://www.authentic8.com/)
through the [Log Extract API](https://support.authentic8.com/support/solutions/articles/16000027682): Silo sign-ins (`AUTH`), sessions,
visited URLs, downloads and uploads (with SHA-256 hashes), blocked URLs, egress location changes and Silo Admin changes (`ADMIN_AUDIT`).
Silo isolates risky browsing in the cloud, so these logs are the only record of what analysts and users did there. Logs are kept 90
days by Authentic8; the integration tracks the API sequence number so restarts do not lose or duplicate records. Only clear-text logs
are supported (not the `ENC` encrypted log type).

## What you can do with it

- Audit isolated browsing: sessions, URLs, downloads and uploads.
- Track file hashes downloaded through Silo.
- Monitor Silo sign-ins and admin policy changes.

## Data streams

- **`log`**: All clear-text Silo log types.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Ask your Silo administrator to request a **Log Extract API token** from Authentic8 Support.
2. Note the exact name of your Silo organization.
3. The integration calls `POST https://extapi.authentic8.com/api/` with the `setauth` and `extractlog` commands (TLS 1.2).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Authentic8 Silo** and select it.
3. Click **Add Authentic8 Silo**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Logs

All clear-text Silo log types.

An example event for `log` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.400Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "authentic8_silo": {
        "log": {
            "action": "SAML SSO",
            "client_ip": "203.0.113.10",
            "create_ts": 1796119200.400867,
            "org_id": "9001",
            "result": "success",
            "seq_id": 23686753,
            "session_id": "f1b3310c0422f847446fe7661d896c6a",
            "type": "AUTH",
            "user_id": "551",
            "username": "jdoe"
        }
    },
    "data_stream": {
        "dataset": "authentic8_silo.log",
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
        "action": "auth",
        "category": [
            "authentication"
        ],
        "dataset": "authentic8_silo.log",
        "id": "23686753",
        "kind": "event",
        "module": "authentic8_silo",
        "outcome": "success",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "cel"
    },
    "organization": {
        "id": "9001"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "jdoe"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "authentic8_silo-log"
    ],
    "user": {
        "id": "551",
        "name": "jdoe"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| authentic8_silo.log.action | Action as reported by Authentic8. | keyword |
| authentic8_silo.log.admin_fullname | Admin fullname as reported by Authentic8. | keyword |
| authentic8_silo.log.audit_type | Audit type as reported by Authentic8. | keyword |
| authentic8_silo.log.bytes | Bytes as reported by Authentic8. | long |
| authentic8_silo.log.changed_fields | Changed fields as reported by Authentic8. | keyword |
| authentic8_silo.log.client_ip | Client ip as reported by Authentic8. | keyword |
| authentic8_silo.log.content_type | Content type as reported by Authentic8. | keyword |
| authentic8_silo.log.create_ts | Create ts as reported by Authentic8. | double |
| authentic8_silo.log.domain | Domain as reported by Authentic8. | keyword |
| authentic8_silo.log.egress_location | Silo egress location used for the session. | keyword |
| authentic8_silo.log.file_id | File id as reported by Authentic8. | keyword |
| authentic8_silo.log.hash | Hash as reported by Authentic8. | keyword |
| authentic8_silo.log.message | Message as reported by Authentic8. | keyword |
| authentic8_silo.log.method | Method as reported by Authentic8. | keyword |
| authentic8_silo.log.new_values | New values as reported by Authentic8. | flattened |
| authentic8_silo.log.old_values | Old values as reported by Authentic8. | flattened |
| authentic8_silo.log.org_id | Org id as reported by Authentic8. | keyword |
| authentic8_silo.log.org_name | Org name as reported by Authentic8. | keyword |
| authentic8_silo.log.path | Path as reported by Authentic8. | keyword |
| authentic8_silo.log.port | Port as reported by Authentic8. | long |
| authentic8_silo.log.reason | Reason as reported by Authentic8. | keyword |
| authentic8_silo.log.result | Result as reported by Authentic8. | keyword |
| authentic8_silo.log.scheme | Scheme as reported by Authentic8. | keyword |
| authentic8_silo.log.seq_id | Sequence number of the log record (used as the API cursor). | keyword |
| authentic8_silo.log.session_id | Session id as reported by Authentic8. | keyword |
| authentic8_silo.log.source | Source as reported by Authentic8. | keyword |
| authentic8_silo.log.status | Status as reported by Authentic8. | long |
| authentic8_silo.log.tab_id | Tab id as reported by Authentic8. | keyword |
| authentic8_silo.log.target | Target as reported by Authentic8. | keyword |
| authentic8_silo.log.type | Silo log type (AUTH, SESSION, URL, DOWNLOAD, UPLOAD, ADMIN_AUDIT, LOCATION CHANGE, BLOCKED URL, TRANSLATION, A8SS). | keyword |
| authentic8_silo.log.url | Url as reported by Authentic8. | keyword |
| authentic8_silo.log.user_id | User id as reported by Authentic8. | keyword |
| authentic8_silo.log.username | Username as reported by Authentic8. | keyword |
| authentic8_silo.log.users | Users as reported by Authentic8. | keyword |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

