# FusionAuth Integration

The FusionAuth integration collects the **login records** and the **audit log** of administrator actions from the [FusionAuth API](https://fusionauth.io/docs/apis/).

## What you can do with it

- Detect one address that signs in to many accounts.
- Audit administrator changes to tenants, applications and keys.
- Correlate customer logins with application and network events.

## Data streams

- **`audit`**: Actions of administrators and API keys.
- **`login`**: Login records of the applications.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In FusionAuth go to **Settings > API Keys**.
2. Create a global key (no tenant) limited to **GET** on `/api/system/audit-log/search` and `/api/system/login-record/search`.
3. Fill in the URL of the instance and the key.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **FusionAuth** and select it.
3. Click **Add FusionAuth**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit log

Actions of administrators and API keys.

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
        "dataset": "fusionauth.audit",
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
            "configuration"
        ],
        "dataset": "fusionauth.audit",
        "id": "11",
        "kind": "event",
        "module": "fusionauth",
        "reason": "FusionAuth User Interface",
        "type": [
            "change",
            "creation"
        ]
    },
    "fusionauth": {
        "audit": {
            "id": 11,
            "insert_instant": 1796119200000,
            "insert_user": "admin@example.com",
            "message": "Created the API key with Id [9a1b]",
            "reason": "FusionAuth User Interface"
        }
    },
    "input": {
        "type": "cel"
    },
    "message": "Created the API key with Id [9a1b]",
    "related": {
        "user": [
            "admin@example.com"
        ]
    },
    "tags": [
        "forwarded",
        "fusionauth-audit"
    ],
    "user": {
        "name": "admin@example.com"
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
| fusionauth.audit.data | Data as reported by FusionAuth. | flattened |
| fusionauth.audit.id | Id as reported by FusionAuth. | keyword |
| fusionauth.audit.insert_instant | Insert instant as reported by FusionAuth. | long |
| fusionauth.audit.insert_user | User or API key that made the change. | keyword |
| fusionauth.audit.message | Message as reported by FusionAuth. | keyword |
| fusionauth.audit.reason | Reason as reported by FusionAuth. | keyword |
| input.type | Type of filebeat input. | keyword |


### Login records

Login records of the applications.

An example event for `login` looks as following:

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
        "dataset": "fusionauth.login",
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
        "action": "login",
        "category": [
            "authentication"
        ],
        "dataset": "fusionauth.login",
        "kind": "event",
        "module": "fusionauth",
        "outcome": "success",
        "type": [
            "start"
        ]
    },
    "fusionauth": {
        "login": {
            "application_id": "10000000-0000-0002-0000-000000000001",
            "application_name": "Shop",
            "instant": 1796119200000,
            "ip_address": "203.0.113.10",
            "location": {
                "city": "Paris",
                "country": "FR",
                "display_string": "Paris, IDF, FR",
                "latitude": 48.85,
                "longitude": 2.35,
                "region": "IDF"
            },
            "login_id": "jane@example.com",
            "user_id": "3c219e58-ed0e-4b18-ad48-f4f92793ae32"
        }
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "jane@example.com",
            "3c219e58-ed0e-4b18-ad48-f4f92793ae32"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "fusionauth-login"
    ],
    "user": {
        "id": "3c219e58-ed0e-4b18-ad48-f4f92793ae32",
        "name": "jane@example.com"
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
| fusionauth.login.application_id | Application id as reported by FusionAuth. | keyword |
| fusionauth.login.application_name | Application the user signed in to. | keyword |
| fusionauth.login.instant | Instant as reported by FusionAuth. | long |
| fusionauth.login.ip_address | Ip address as reported by FusionAuth. | keyword |
| fusionauth.login.location.city | City as reported by FusionAuth. | keyword |
| fusionauth.login.location.country | Country as reported by FusionAuth. | keyword |
| fusionauth.login.location.display_string | Display string as reported by FusionAuth. | keyword |
| fusionauth.login.location.latitude | Latitude as reported by FusionAuth. | double |
| fusionauth.login.location.longitude | Longitude as reported by FusionAuth. | double |
| fusionauth.login.location.region | Region as reported by FusionAuth. | keyword |
| fusionauth.login.login_id | Login id as reported by FusionAuth. | keyword |
| fusionauth.login.user_id | User id as reported by FusionAuth. | keyword |
| input.type | Type of filebeat input. | keyword |

