# JFrog Artifactory Integration

The JFrog Artifactory integration collects the Artifactory request log (every artifact download, upload and API call
with user and status) and the JFrog Router access log. It supports software supply-chain monitoring: unexpected uploads,
anonymous or brute-force access, and token API abuse.

## What you can do with it

- Detect unexpected artifact uploads and anonymous or denied access.
- Monitor token API usage and failed authentications.
- Analyse download volumes per repository, user and client.

## Data streams

- **`request`**: Artifactory service request log (`artifactory-request.log`).
- **`router`**: JFrog Router access log (`router-request.log`, Traefik JSON format).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Tested with the log formats of Artifactory 7.x (`artifactory-request.log` and `router-request.log`).

## Setup

1. Install Elastic Agent on the Artifactory host (or mount `$JFROG_HOME/artifactory/var/log` into the agent container).
2. Default paths: `/opt/jfrog/artifactory/var/log/artifactory-request.log` and `/opt/jfrog/artifactory/var/log/router-request.log`.
3. Make sure request logging is enabled (default in 7.x).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **JFrog Artifactory** and select it.
3. Click **Add JFrog Artifactory**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Request logs

Artifactory service request log (`artifactory-request.log`).

An example event for `request` looks as following:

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
        "dataset": "jfrog_artifactory.request",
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
        "category": [
            "web"
        ],
        "dataset": "jfrog_artifactory.request",
        "kind": "event",
        "module": "jfrog_artifactory",
        "outcome": "success",
        "type": [
            "access"
        ]
    },
    "http": {
        "request": {
            "method": "GET"
        },
        "response": {
            "body": {
                "bytes": 2
            },
            "status_code": 200
        }
    },
    "input": {
        "type": "filestream"
    },
    "jfrog_artifactory": {
        "request": {
            "duration_ms": 5,
            "method": "GET",
            "remote_address": "203.0.113.10",
            "request_content_length": -1,
            "response_content_length": 2,
            "status_code": 200,
            "timestamp": "2026-12-01T10:00:00.123Z",
            "trace_id": "f0e1d2c3b4a59687",
            "url": "/api/system/ping",
            "user_agent": "JFrog-CLI/2.50.0",
            "username": "admin"
        }
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "admin"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "jfrog_artifactory-request"
    ],
    "trace": {
        "id": "f0e1d2c3b4a59687"
    },
    "url": {
        "original": "/api/system/ping",
        "path": "/api/system/ping"
    },
    "user": {
        "name": "admin"
    },
    "user_agent": {
        "original": "JFrog-CLI/2.50.0"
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
| jfrog_artifactory.request.duration_ms | Duration ms as reported by JFrog Artifactory. | long |
| jfrog_artifactory.request.method | Method as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.request.remote_address | Remote address as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.request.request_content_length | Request content length as reported by JFrog Artifactory. | long |
| jfrog_artifactory.request.response_content_length | Response content length as reported by JFrog Artifactory. | long |
| jfrog_artifactory.request.status_code | Status code as reported by JFrog Artifactory. | long |
| jfrog_artifactory.request.timestamp | Timestamp as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.request.trace_id | Trace id as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.request.url | Url as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.request.user_agent | User agent as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.request.username | Username as reported by JFrog Artifactory. | keyword |
| log.file.device_id | ID of the device containing the filesystem where the file resides. | keyword |
| log.file.fingerprint | The SHA-256 fingerprint that identifies the file. | keyword |
| log.file.inode | Inode number of the log file. | keyword |
| log.offset | Log offset. | long |


### Router access logs

JFrog Router access log (`router-request.log`, Traefik JSON format).

An example event for `router` looks as following:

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
        "dataset": "jfrog_artifactory.router",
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
        "category": [
            "web",
            "network"
        ],
        "dataset": "jfrog_artifactory.router",
        "duration": 5123456,
        "kind": "event",
        "module": "jfrog_artifactory",
        "outcome": "success",
        "type": [
            "access"
        ]
    },
    "http": {
        "request": {
            "method": "GET"
        },
        "response": {
            "body": {
                "bytes": 512
            },
            "status_code": 200
        },
        "version": "1.1"
    },
    "input": {
        "type": "filestream"
    },
    "jfrog_artifactory": {
        "router": {
            "backend_addr": "localhost:8081",
            "client_addr": "203.0.113.10:51234",
            "client_host": "203.0.113.10",
            "downstream_content_size": 512,
            "downstream_status": 200,
            "duration": 5123456,
            "level": "info",
            "request_method": "GET",
            "request_path": "/artifactory/api/system/ping",
            "request_protocol": "HTTP/1.1",
            "request_uber_trace_id": "f0e1d2c3b4a59687:f0e1d2c3b4a59687:0:1",
            "request_user_agent": "JFrog-CLI/2.50.0",
            "router_name": "artifactory",
            "start_utc": "2026-12-01T10:00:00.123456Z",
            "time": "2026-12-01T10:00:00Z"
        }
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "jfrog_artifactory-router"
    ],
    "url": {
        "original": "/artifactory/api/system/ping",
        "path": "/artifactory/api/system/ping"
    },
    "user_agent": {
        "original": "JFrog-CLI/2.50.0"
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
| jfrog_artifactory.router.backend_addr | Backend addr as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.router.client_addr | Client addr as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.router.client_host | Client host as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.router.downstream_content_size | Downstream content size as reported by JFrog Artifactory. | long |
| jfrog_artifactory.router.downstream_status | Downstream status as reported by JFrog Artifactory. | long |
| jfrog_artifactory.router.duration | Duration as reported by JFrog Artifactory. | long |
| jfrog_artifactory.router.level | Level as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.router.request_method | Request method as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.router.request_path | Request path as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.router.request_protocol | Request protocol as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.router.request_uber_trace_id | Request uber trace id as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.router.request_user_agent | Request user agent as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.router.router_name | Router name as reported by JFrog Artifactory. | keyword |
| jfrog_artifactory.router.start_utc | Start utc as reported by JFrog Artifactory. | date |
| jfrog_artifactory.router.time | Time as reported by JFrog Artifactory. | date |
| log.file.device_id | ID of the device containing the filesystem where the file resides. | keyword |
| log.file.fingerprint | The SHA-256 fingerprint that identifies the file. | keyword |
| log.file.inode | Inode number of the log file. | keyword |
| log.offset | Log offset. | long |

