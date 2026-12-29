# Oracle NetSuite Integration

The Oracle NetSuite integration collects the **login audit trail** and the **system notes** (who changed which field of which record, with the old and the new value) of a [NetSuite](https://www.netsuite.com) account, with SuiteQL queries on the SuiteTalk REST API.

## What you can do with it

- Find many failed sign-ins on one account, or sign-ins from a new address.
- Alert when the bank account of a vendor changes.
- See who gave a role or an access right, and when.

## Data streams

- **`login`**: Sign-ins to NetSuite, successful or not, by the web pages and by the APIs.
- **`change`**: Changes of the fields of the records, with the old and the new value.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In **Setup > Company > Enable Features > SuiteCloud**, turn on **REST Web Services** and **Token-Based Authentication**.
2. Create a role with the permissions **REST Web Services**, **Log in using Access Tokens**, **SuiteAnalytics Workbook**, **View Login Audit Trail**, and the permission to see the system notes. Give this role to a user for the integration.
3. In **Setup > Integration > Manage Integrations**, create an integration record with **Token-Based Authentication** and copy the consumer key and secret.
4. In **Setup > Users/Roles > Access Tokens**, create a token for this user, role and integration, and copy its ID and secret.
5. In **Home > Set Preferences** of the integration user, read the **Time Zone** and enter it in the integration: NetSuite gives its dates in this time zone.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Oracle NetSuite** and select it.
3. Click **Add Oracle NetSuite**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- `401` or `INVALID_LOGIN`: check the four keys, the account ID and the role of the token. The login audit trail of NetSuite gives the exact reason.
- `403` or `Record 'LoginAudit' was not found`: the role does not have the permission to see this data.
- The times are wrong by some hours: the time zone of the integration is not the one of the user.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Login audit trail

Sign-ins to NetSuite, successful or not, by the web pages and by the APIs.

An example event for `login` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "netsuite.login",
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
        "action": "login",
        "category": [
            "authentication"
        ],
        "dataset": "netsuite.login",
        "kind": "event",
        "module": "netsuite",
        "outcome": "success",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "cel"
    },
    "netsuite": {
        "login": {
            "event_time": "2026-12-01T10:00:00",
            "role_name": "Accountant",
            "status": "Success"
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
        "netsuite-login"
    ],
    "url": {
        "path": "/app/login/secure/enterpriselogin.nl"
    },
    "user": {
        "email": "jane.doe@example.com",
        "full_name": "Jane Doe"
    },
    "user_agent": {
        "original": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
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
| netsuite.login.detail | Reason of a failure. | keyword |
| netsuite.login.event_time | Time of the sign-in, in the time zone of the integration user. | keyword |
| netsuite.login.oauthappname | Name of the integration record, for a sign-in with a token. | keyword |
| netsuite.login.role_name | Role of the user in the session. | keyword |
| netsuite.login.status | Result: Success or Failure. | keyword |


### System notes

Changes of the fields of the records, with the old and the new value.

An example event for `change` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:30.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "netsuite.change",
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
        "action": "field-changed",
        "category": [
            "configuration"
        ],
        "dataset": "netsuite.change",
        "kind": "event",
        "module": "netsuite",
        "type": [
            "change"
        ]
    },
    "input": {
        "type": "cel"
    },
    "netsuite": {
        "change": {
            "event_time": "2026-12-01T10:00:30",
            "field": "CUSTENTITY_BANK_ACCOUNT",
            "new_value": "0002",
            "old_value": "0001",
            "record_id": "1204",
            "record_name": "Example Supplier",
            "record_type": "Vendor"
        }
    },
    "tags": [
        "forwarded",
        "netsuite-change"
    ],
    "user": {
        "full_name": "Jane Doe"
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
| netsuite.change.event_time | Time of the change, in the time zone of the integration user. | keyword |
| netsuite.change.field | Field that changed. | keyword |
| netsuite.change.new_value | Value after the change. | keyword |
| netsuite.change.old_value | Value before the change. | keyword |
| netsuite.change.record_id | Identifier of the record. | keyword |
| netsuite.change.record_name | Name of the record. | keyword |
| netsuite.change.record_type | Type of the record. | keyword |

