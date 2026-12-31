# PagerDuty Integration

The PagerDuty integration collects the **audit records** of a PagerDuty account: changes to users, teams, schedules, escalation policies and services, from the [Audit Records API](https://developer.pagerduty.com/docs/audit-records-api).

## What you can do with it

- Alert when somebody deletes a service, a schedule or an escalation policy.
- See who gave the administrator role, with the old and the new values.
- Audit the changes made with an API key.

## Data streams

- **`audit`**: Audit records of the PagerDuty account.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The audit records need a PagerDuty plan with the audit trail.

1. As an administrator or the account owner, open **Integrations > API Access Keys**.
2. Create a read-only key.
3. Fill in the key. For an account in the EU service region, use `https://api.eu.pagerduty.com`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **PagerDuty** and select it.
3. Click **Add PagerDuty**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Audit records of the PagerDuty account.

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:10:00.120Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "pagerduty.audit",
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
        "action": "delete",
        "category": [
            "configuration"
        ],
        "dataset": "pagerduty.audit",
        "id": "PDREC3",
        "kind": "event",
        "module": "pagerduty",
        "type": [
            "deletion"
        ]
    },
    "input": {
        "type": "cel"
    },
    "pagerduty": {
        "audit": {
            "actors": [
                {
                    "html_url": "https://example.pagerduty.com/users/PUSER1",
                    "id": "PUSER1",
                    "self": "https://api.pagerduty.com/users/PUSER1",
                    "summary": "Jane Doe",
                    "type": "user_reference"
                }
            ],
            "details": {
                "resource": {
                    "html_url": "https://example.pagerduty.com/services/PSVC1",
                    "id": "PSVC1",
                    "self": "https://api.pagerduty.com/services/PSVC1",
                    "summary": "Payments",
                    "type": "service_reference"
                }
            },
            "execution_context": {
                "request_id": "req-3"
            },
            "execution_time": "2026-12-01T10:10:00.120Z",
            "method": {
                "type": "browser"
            },
            "root_resource": {
                "html_url": "https://example.pagerduty.com/services/PSVC1",
                "id": "PSVC1",
                "self": "https://api.pagerduty.com/services/PSVC1",
                "summary": "Payments",
                "type": "service_reference"
            }
        }
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ]
    },
    "source": {
        "as": {
            "number": 64502,
            "organization": {
                "name": "Documentation ASN"
            }
        },
        "geo": {
            "city_name": "Madrid",
            "continent_name": "Europe",
            "country_iso_code": "ES",
            "country_name": "Spain",
            "location": {
                "lat": 40.41639,
                "lon": -3.7025
            },
            "region_iso_code": "ES-M",
            "region_name": "Madrid"
        },
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "pagerduty-audit"
    ]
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
| pagerduty.audit.actors | People, API keys or applications that made the change. | flattened |
| pagerduty.audit.details | Fields and references changed, with their old and new values. | flattened |
| pagerduty.audit.execution_context.request_id | Request id as reported by PagerDuty. | keyword |
| pagerduty.audit.execution_time | Execution time as reported by PagerDuty. | date |
| pagerduty.audit.method.type | How the change was made: browser, oauth, api_token, identity_provider or other. | keyword |
| pagerduty.audit.root_resource.html_url | Html url as reported by PagerDuty. | keyword |
| pagerduty.audit.root_resource.id | Id as reported by PagerDuty. | keyword |
| pagerduty.audit.root_resource.self | Self as reported by PagerDuty. | keyword |
| pagerduty.audit.root_resource.summary | Name of the changed resource. | keyword |
| pagerduty.audit.root_resource.type | Type of the changed resource. | keyword |

