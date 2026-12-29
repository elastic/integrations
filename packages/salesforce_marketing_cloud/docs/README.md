# Salesforce Marketing Cloud Integration

The Salesforce Marketing Cloud integration collects the **Audit Trail** of Marketing Cloud Engagement: the [security events](https://developer.salesforce.com/docs/atlas.en-us.noversion.mc-apis.meta/mc-apis/getSecurityEvents.htm), such as sign-ins, and the [audit events](https://developer.salesforce.com/docs/atlas.en-us.noversion.mc-apis.meta/mc-apis/getAuditEvents.htm), such as changes to users and data extensions. The Salesforce integration covers the CRM, which is another platform with another API.

## What you can do with it

- Detect failed sign-ins to the marketing platform.
- Find who changed or deleted a data extension that holds customer data.
- Keep the Audit Trail beyond the retention of Marketing Cloud.

## Data streams

- **`security`**: Sign-ins, sign-outs and other security events.
- **`audit`**: Changes to the objects of the account.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Marketing Cloud open **Setup > Security > Security Settings** and enable **Audit Trail** data collection.
2. Open **Setup > Apps > Installed Packages**, create a package and add an **API Integration** component of type **Server-to-Server**.
3. Give it the **Audit Logging** access and the scope **Data > Tracking Events > Read**.
4. Copy the client ID, the client secret, the REST base URI and the authentication base URI.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Salesforce Marketing Cloud** and select it.
3. Click **Add Salesforce Marketing Cloud**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Security events

Sign-ins, sign-outs and other security events.

An example event for `security` looks as following:

```json
{
    "@timestamp": "2026-12-01T04:00:00.667-06:00",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "salesforce_marketing_cloud.security",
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
        "action": "Login",
        "category": [
            "authentication"
        ],
        "dataset": "salesforce_marketing_cloud.security",
        "id": "3784335848",
        "kind": "event",
        "module": "salesforce_marketing_cloud",
        "outcome": "success",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "cel"
    },
    "organization": {
        "id": "100200"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "7201",
            "jane.doe",
            "Jane Doe"
        ]
    },
    "salesforce_marketing_cloud": {
        "security": {
            "created_date": "2026-12-01T04:00:00.667",
            "event_source": {
                "id": 1,
                "name": "Marketing Cloud UI"
            },
            "event_type": {
                "id": 1
            },
            "login_status": {
                "id": 0,
                "name": "Login Successful"
            },
            "member_id": 100200
        }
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
        "salesforce_marketing_cloud-security"
    ],
    "user": {
        "full_name": "Jane Doe",
        "id": "7201",
        "name": "jane.doe"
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
| salesforce_marketing_cloud.security.created_date | Time of the event in the Marketing Cloud system time (UTC-6). | keyword |
| salesforce_marketing_cloud.security.event_source.id | Code of the source of the event. | keyword |
| salesforce_marketing_cloud.security.event_source.name | Part of the platform where the event comes from. | keyword |
| salesforce_marketing_cloud.security.event_type.id | Code of the type of event. | keyword |
| salesforce_marketing_cloud.security.login_status.id | Code of the result of the sign-in. | keyword |
| salesforce_marketing_cloud.security.login_status.name | Result of the sign-in. | keyword |
| salesforce_marketing_cloud.security.member_id | Business unit of the event. | keyword |


### Audit events

Changes to the objects of the account.

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T04:00:00.667-06:00",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "salesforce_marketing_cloud.audit",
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
        "action": "Create",
        "category": [
            "configuration"
        ],
        "dataset": "salesforce_marketing_cloud.audit",
        "id": "9001",
        "kind": "event",
        "module": "salesforce_marketing_cloud",
        "type": [
            "creation"
        ]
    },
    "input": {
        "type": "cel"
    },
    "organization": {
        "id": "100200"
    },
    "related": {
        "user": [
            "7201",
            "jane.doe",
            "Jane Doe"
        ]
    },
    "salesforce_marketing_cloud": {
        "audit": {
            "created_date": "2026-12-01T04:00:00.667",
            "member_id": 100200,
            "object": {
                "id": "o1",
                "name": "Customers"
            },
            "object_type": {
                "id": 11,
                "name": "Data Extension"
            },
            "operation": {
                "id": 1
            },
            "transaction_id": "5b1f6f0e-0d1f-4a50-9a57-6f3fdf2d1c11"
        }
    },
    "tags": [
        "forwarded",
        "salesforce_marketing_cloud-audit"
    ],
    "user": {
        "full_name": "Jane Doe",
        "id": "7201",
        "name": "jane.doe"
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
| salesforce_marketing_cloud.audit.created_date | Time of the event in the Marketing Cloud system time (UTC-6). | keyword |
| salesforce_marketing_cloud.audit.member_id | Business unit of the event. | keyword |
| salesforce_marketing_cloud.audit.object.id | Identifier of the object concerned. | keyword |
| salesforce_marketing_cloud.audit.object.name | Name of the object concerned. | keyword |
| salesforce_marketing_cloud.audit.object_type.id | Code of the type of object. | keyword |
| salesforce_marketing_cloud.audit.object_type.name | Type of the object concerned. | keyword |
| salesforce_marketing_cloud.audit.operation.id | Code of the operation. | keyword |
| salesforce_marketing_cloud.audit.transaction_id | Transaction that recorded the event. | keyword |

