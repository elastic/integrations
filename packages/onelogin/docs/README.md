# OneLogin Integration

The OneLogin integration collects identity and access events (logins, MFA, administration, app access) from the
[OneLogin Events API v2](https://developers.onelogin.com/api-docs/2/events/list-events) so that you can search, alert on and
investigate them in Elastic Security.

## What you can do with it

- Detect brute force and impossible-travel sign-ins using OneLogin risk scores and source IPs.
- Audit privileged changes: role assignments, app access grants and MFA resets.
- Correlate OneLogin identities with endpoint and network activity in Elastic Security.

## Data streams

- **`event`**: Collects all OneLogin events (authentication, MFA, user and app administration).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

### Create OneLogin API credentials

1. Sign in to OneLogin as an account owner or administrator.
2. Go to **Developers > API Credentials** and click **New Credential**.
3. Name it (for example `elastic-agent`) and select **Read all** scope.
4. Copy the **Client ID** and **Client Secret**.
5. Note your API URL: `https://<subdomain>.onelogin.com`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **OneLogin** and select it.
3. Click **Add OneLogin**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Events

Collects all OneLogin events (authentication, MFA, user and app administration).

An example event for `event` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:15:30.123Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "onelogin.event",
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
            "iam",
            "authentication"
        ],
        "code": "5",
        "dataset": "onelogin.event",
        "id": "999999001",
        "kind": "event",
        "module": "onelogin",
        "reason": "Login from a new device",
        "risk_score": 12,
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "onelogin": {
        "event": {
            "account_id": 123456,
            "actor_user_id": 4410001,
            "actor_user_name": "Jane Doe",
            "app_id": 870001,
            "app_name": "Salesforce",
            "created_at": "2026-12-01T10:15:30.123Z",
            "event_type_id": 5,
            "id": 999999001,
            "ipaddr": "203.0.113.10",
            "risk_reasons": "Login from a new device",
            "risk_score": 12,
            "user_id": 4410001,
            "user_name": "Jane Doe"
        }
    },
    "organization": {
        "id": "123456"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "Jane Doe",
            "4410001"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "onelogin-event"
    ],
    "user": {
        "id": "4410001",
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
| onelogin.event.account_id | Account id as reported by OneLogin. | keyword |
| onelogin.event.actor_user_id | Actor user id as reported by OneLogin. | keyword |
| onelogin.event.actor_user_name | Actor user name as reported by OneLogin. | keyword |
| onelogin.event.app_id | App id as reported by OneLogin. | keyword |
| onelogin.event.app_name | App name as reported by OneLogin. | keyword |
| onelogin.event.created_at | Created at as reported by OneLogin. | date |
| onelogin.event.error_description | Error description as reported by OneLogin. | keyword |
| onelogin.event.event_type_id | Event type ID; see GET /api/1/events/types for names. | keyword |
| onelogin.event.id | Unique ID of the event. | keyword |
| onelogin.event.ipaddr | IP address of the client. | keyword |
| onelogin.event.notes | Notes as reported by OneLogin. | keyword |
| onelogin.event.risk_reasons | Risk reasons as reported by OneLogin. | keyword |
| onelogin.event.risk_score | OneLogin risk score (0-100) of the event. | long |
| onelogin.event.role_id | Role id as reported by OneLogin. | keyword |
| onelogin.event.role_name | Role name as reported by OneLogin. | keyword |
| onelogin.event.user_id | User id as reported by OneLogin. | keyword |
| onelogin.event.user_name | User name as reported by OneLogin. | keyword |

