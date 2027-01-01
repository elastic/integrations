# Postman Integration

The Postman integration collects the **audit logs** of a Postman team: sign-ins, members, groups, roles, API keys, single sign-on, SCIM, billing and team settings, from the [Postman API](https://learning.postman.com/api-docs/api-reference/audit-logs/).

## What you can do with it

- Alert on new API keys, disabled multi-factor authentication and role changes in the Postman team.
- Investigate sign-ins to Postman by user, method and address.
- Follow members and groups that are added, removed or synchronized by SCIM.

## Data streams

- **`audit`**: Audit logs of the Postman team.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

The audit logs are available on Postman Enterprise plans. Postman keeps them for up to 180 days, depending on the plan.

## Setup

1. Sign in to Postman with an account that can read the [audit logs](https://learning.postman.com/docs/administration/managing-your-team/audit-logs/) of the team.
2. Open **Settings > API keys** and generate a key. The key has the same rights as its owner.
3. Use `https://api.postman.com`, or the EU address if your team data is hosted in the EU.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Postman** and select it.
3. Click **Add Postman**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- `401`: the key is missing, wrong or expired. `403`: the plan or the region of the team does not give access to the audit logs.
- `429`: the Postman API accepts 300 requests per minute for each user, and each plan has a monthly limit. Use a longer interval.
- The API filters by day and not by time. Each run reads the events again from the day before the last collected event, and keeps only the new ones.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit logs

Audit logs of the Postman team.

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T09:58:12.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "postman.audit",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "snapshot": false,
        "version": "9.4.0"
    },
    "event": {
        "action": "user.login_password_error",
        "category": [
            "authentication"
        ],
        "dataset": "postman.audit",
        "id": "95427045",
        "kind": "event",
        "module": "postman",
        "outcome": "failure",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "Jane Doe entered a wrong password.",
    "organization": {
        "id": "9876",
        "name": "Example team"
    },
    "postman": {
        "audit": {
            "data": {
                "actor": {
                    "active": true
                }
            },
            "timestamp": "2026-12-01T09:58:12.000Z"
        }
    },
    "related": {
        "ip": [
            "198.51.100.7"
        ],
        "user": [
            "12345678",
            "jane-doe",
            "jane-doe@example.com"
        ]
    },
    "source": {
        "as": {
            "number": 64501,
            "organization": {
                "name": "Documentation ASN"
            }
        },
        "geo": {
            "city_name": "Amsterdam",
            "continent_name": "Europe",
            "country_iso_code": "NL",
            "country_name": "Netherlands",
            "location": {
                "lat": 52.37404,
                "lon": 4.88969
            },
            "region_iso_code": "NL-NH",
            "region_name": "North Holland"
        },
        "ip": "198.51.100.7"
    },
    "tags": [
        "forwarded",
        "postman-audit"
    ],
    "user": {
        "email": "jane-doe@example.com",
        "full_name": "Jane Doe",
        "id": "12345678",
        "name": "jane-doe",
        "target": {
            "email": "jane-doe@example.com",
            "full_name": "Jane Doe",
            "id": "12345678",
            "name": "jane-doe"
        }
    },
    "user_agent": {
        "original": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| postman.audit.data.actor.active | Whether the account that made the change is active. | boolean |
| postman.audit.data.variables | Details of the event. They depend on the action. | flattened |
| postman.audit.timestamp | Time of the event. | date |

