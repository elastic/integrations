# TeamViewer Integration

The TeamViewer integration collects company audit events (sessions, policy and user changes) and remote connection
reports from the [TeamViewer Web API](https://webapi.teamviewer.com/api/v1/docs/index). Remote access tools are a common
target and persistence path, so these events help detect unexpected sessions, policy weakening and account changes.

## What you can do with it

- Spot remote sessions to sensitive servers outside business hours.
- Detect policy weakening (file transfer, remote input) and new user accounts.
- Measure who connects to which device, and for how long.

## Data streams

- **`audit`**: Company audit events (sessions, policies, user and group management).
- **`connection`**: Remote connection reports (who connected to which device, when and for how long).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Sign in to the TeamViewer Management Console as a company administrator.
2. Go to **Edit profile > Apps** and click **Create script token**.
3. Grant **Event logging: allow reading event logs** and **Connection reporting: view connection entries of all users**.
4. Copy the token into the integration settings. Event logging requires a TeamViewer Tensor (or Corporate) licence.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **TeamViewer** and select it.
3. Click **Add TeamViewer**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit events

Company audit events (sessions, policies, user and group management).

An example event for `audit` looks as following:

```json
{
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "teamviewer.audit",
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
        "action": "StartedSession",
        "category": [
            "configuration",
            "session"
        ],
        "dataset": "teamviewer.audit",
        "kind": "event",
        "module": "teamviewer",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "user": [
            "Jane Doe",
            "jane@example.com",
            "12345"
        ]
    },
    "tags": [
        "forwarded",
        "teamviewer-audit"
    ],
    "teamviewer": {
        "audit": {
            "affected_item": "WS-0042",
            "author": {
                "account_id": "12345",
                "account_name": "Jane Doe",
                "email": "jane@example.com"
            },
            "event_details": [
                {
                    "new_value": "1234567890",
                    "property_name": "PartnerID"
                }
            ],
            "event_name": "StartedSession",
            "event_type": "Session",
            "remoting_session_id": "e1b6c1aa-6c39-4c0e-9d2a-1f2e3d4c5b6a",
            "timestamp": "2026-12-01T08:00:05Z"
        }
    },
    "user": {
        "email": "jane@example.com",
        "id": "12345",
        "name": "Jane Doe"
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
| teamviewer.audit.affected_item | Affected item as reported by TeamViewer. | keyword |
| teamviewer.audit.author.account_id | Account id as reported by TeamViewer. | keyword |
| teamviewer.audit.author.account_name | Account name as reported by TeamViewer. | keyword |
| teamviewer.audit.author.email | Email as reported by TeamViewer. | keyword |
| teamviewer.audit.event_details | Event details as reported by TeamViewer. | flattened |
| teamviewer.audit.event_name | Event name as reported by TeamViewer. | keyword |
| teamviewer.audit.event_type | Event type as reported by TeamViewer. | keyword |
| teamviewer.audit.remoting_session_id | Remoting session id as reported by TeamViewer. | keyword |
| teamviewer.audit.timestamp | Timestamp as reported by TeamViewer. | date |


### Connection reports

Remote connection reports (who connected to which device, when and for how long).

An example event for `connection` looks as following:

```json
{
    "@timestamp": "2026-12-01T09:00:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "teamviewer.connection",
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
            "session",
            "network"
        ],
        "dataset": "teamviewer.connection",
        "end": "2026-12-01T09:25:00.000Z",
        "id": "8d64f2a1-1111-4c3b-9e2a-000000000001",
        "kind": "event",
        "module": "teamviewer",
        "start": "2026-12-01T09:00:00.000Z",
        "type": [
            "connection",
            "end"
        ]
    },
    "group": {
        "id": "g9",
        "name": "Support"
    },
    "host": {
        "id": "d5678",
        "name": "WS-0042"
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "hosts": [
            "WS-0042"
        ],
        "user": [
            "Jane Doe",
            "u1234"
        ]
    },
    "tags": [
        "forwarded",
        "teamviewer-connection"
    ],
    "teamviewer": {
        "connection": {
            "billing_state": "Bill",
            "deviceid": "d5678",
            "devicename": "WS-0042",
            "end_date": "2026-12-01T09:25:00Z",
            "fee": 0,
            "groupid": "g9",
            "groupname": "Support",
            "id": "8d64f2a1-1111-4c3b-9e2a-000000000001",
            "start_date": "2026-12-01T09:00:00Z",
            "support_session_type": 1,
            "userid": "u1234",
            "username": "Jane Doe"
        }
    },
    "user": {
        "id": "u1234",
        "name": "Jane Doe"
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
| teamviewer.connection.billing_state | Billing state as reported by TeamViewer. | keyword |
| teamviewer.connection.deviceid | Deviceid as reported by TeamViewer. | keyword |
| teamviewer.connection.devicename | Devicename as reported by TeamViewer. | keyword |
| teamviewer.connection.end_date | End date as reported by TeamViewer. | date |
| teamviewer.connection.fee | Fee as reported by TeamViewer. | long |
| teamviewer.connection.groupid | Groupid as reported by TeamViewer. | keyword |
| teamviewer.connection.groupname | Groupname as reported by TeamViewer. | keyword |
| teamviewer.connection.id | Id as reported by TeamViewer. | keyword |
| teamviewer.connection.start_date | Start date as reported by TeamViewer. | date |
| teamviewer.connection.support_session_type | Support session type as reported by TeamViewer. | long |
| teamviewer.connection.userid | Userid as reported by TeamViewer. | keyword |
| teamviewer.connection.username | Username as reported by TeamViewer. | keyword |

