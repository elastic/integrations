# Proxmox VE Integration

The Proxmox VE integration collects cluster tasks (backups, VM start/stop/migrate, restores...) and the cluster log
(authentication, task start and errors) from the [Proxmox VE API](https://pve.proxmox.com/pve-docs/api-viewer/). It covers a gap
for many teams moving from VMware: who did what on the hypervisors, failed logins and failed backups.

## What you can do with it

- Audit who started, stopped, migrated or backed up virtual machines.
- Detect failed logins on the Proxmox VE API and web UI.
- Alert on failed backup tasks.

## Data streams

- **`task`**: Recent cluster tasks with their user, node and result.
- **`log`**: Cluster log entries (authentication, task start, errors).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Proxmox web UI go to **Datacenter > Permissions > Users** and create `elastic@pve` (realm Proxmox VE).
2. Give it the **PVEAuditor** role on `/` (**Datacenter > Permissions > Add > User Permission**).
3. Under **API Tokens** add a token for `elastic@pve` (for example `agent`), keep **Privilege Separation** checked and grant the token **PVEAuditor** on `/` as well.
4. Copy the token ID (`elastic@pve!agent`) and secret.
5. Proxmox uses a self-signed certificate by default: add the cluster CA (`/etc/pve/pve-root-ca.pem`) under **SSL Configuration**.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Proxmox VE** and select it.
3. Click **Add Proxmox VE**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Tasks

Recent cluster tasks with their user, node and result.

An example event for `task` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "proxmox.task",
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
        "action": "vzdump",
        "category": [
            "process"
        ],
        "dataset": "proxmox.task",
        "end": "2026-12-01T10:05:00.000Z",
        "id": "UPID:pve1:00001234:0005ABCD:692D6B20:vzdump::root@pam:",
        "kind": "event",
        "module": "proxmox",
        "outcome": "success",
        "start": "2026-12-01T10:00:00.000Z",
        "type": [
            "info"
        ]
    },
    "host": {
        "name": "pve1"
    },
    "input": {
        "type": "cel"
    },
    "process": {
        "pid": 4660
    },
    "proxmox": {
        "task": {
            "endtime": 1796119500,
            "node": "pve1",
            "pid": 4660,
            "pstart": 371661,
            "starttime": 1796119200,
            "status": "OK",
            "type": "vzdump",
            "upid": "UPID:pve1:00001234:0005ABCD:692D6B20:vzdump::root@pam:",
            "user": "root@pam"
        }
    },
    "related": {
        "hosts": [
            "pve1"
        ],
        "user": [
            "root@pam"
        ]
    },
    "tags": [
        "forwarded",
        "proxmox-task"
    ],
    "user": {
        "name": "root@pam"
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
| proxmox.task.endtime | Endtime as reported by Proxmox VE. | long |
| proxmox.task.id | Id as reported by Proxmox VE. | keyword |
| proxmox.task.node | Node as reported by Proxmox VE. | keyword |
| proxmox.task.pid | Pid as reported by Proxmox VE. | keyword |
| proxmox.task.pstart | Pstart as reported by Proxmox VE. | long |
| proxmox.task.starttime | Starttime as reported by Proxmox VE. | long |
| proxmox.task.status | Status as reported by Proxmox VE. | keyword |
| proxmox.task.tokenid | Tokenid as reported by Proxmox VE. | keyword |
| proxmox.task.type | Type as reported by Proxmox VE. | keyword |
| proxmox.task.upid | Upid as reported by Proxmox VE. | keyword |
| proxmox.task.user | User as reported by Proxmox VE. | keyword |


### Cluster log

Cluster log entries (authentication, task start, errors).

An example event for `log` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:10.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "proxmox.log",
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
            "host",
            "authentication"
        ],
        "dataset": "proxmox.log",
        "kind": "event",
        "module": "proxmox",
        "outcome": "success",
        "type": [
            "info"
        ]
    },
    "host": {
        "name": "pve1"
    },
    "input": {
        "type": "cel"
    },
    "log": {
        "syslog": {
            "severity": {
                "code": 6
            }
        }
    },
    "message": "successful auth for user 'root@pam'",
    "process": {
        "name": "pvedaemon",
        "pid": 2211
    },
    "proxmox": {
        "log": {
            "msg": "successful auth for user 'root@pam'",
            "node": "pve1",
            "pid": 2211,
            "pri": 6,
            "tag": "pvedaemon",
            "time": 1796119210,
            "uid": 2101,
            "user": "root@pam"
        }
    },
    "related": {
        "hosts": [
            "pve1"
        ],
        "user": [
            "root@pam"
        ]
    },
    "tags": [
        "forwarded",
        "proxmox-log"
    ],
    "user": {
        "name": "root@pam"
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
| proxmox.log.msg | Msg as reported by Proxmox VE. | keyword |
| proxmox.log.node | Node as reported by Proxmox VE. | keyword |
| proxmox.log.pid | Pid as reported by Proxmox VE. | keyword |
| proxmox.log.pri | Pri as reported by Proxmox VE. | long |
| proxmox.log.tag | Tag as reported by Proxmox VE. | keyword |
| proxmox.log.time | Time as reported by Proxmox VE. | long |
| proxmox.log.uid | Uid as reported by Proxmox VE. | keyword |
| proxmox.log.user | User as reported by Proxmox VE. | keyword |

