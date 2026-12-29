# Metabase Integration

The Metabase integration collects the usage logs of [Metabase](https://www.metabase.com/), to know who changed what, and who read which data:

- **Activity**: changes to users, groups, databases, settings, dashboards and questions, and refused permissions.
- **Views**: who opened which dashboard, question or table.
- **Queries**: who ran which query on which database, with the number of rows, the duration and the error.

Metabase has no API for its logs. This integration reads the [usage analytics](https://www.metabase.com/docs/latest/monitor/usage-analytics-reference) views of the Metabase application database through the Metabase API.

## What you can do with it

- Find who exported or queried sensitive tables, and how many rows.
- Alert on new administrators, API keys, public links and deleted databases.
- Follow refused permissions and access from unusual addresses.

## Data streams

- **`activity`**: Changes made in Metabase and refused permissions.
- **`view`**: Dashboards, questions and tables opened by users.
- **`query`**: Queries run by users, dashboards, subscriptions and embedded pages.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Self-hosted Metabase with a PostgreSQL, MySQL or MariaDB application database. Metabase only records activity and views on the **Pro and Enterprise** plans. Metabase Cloud is not supported, because it does not give access to its application database.

## Setup

1. On the database server create a read-only user that can only read the views `v_audit_log`, `v_view_log`, `v_query_log` and `v_users` of the Metabase application database. On MySQL and MariaDB these views run with the rights of the user who reads them, so the user also needs to read the tables `audit_log`, `view_log`, `query_execution`, `query` and `core_user`.
2. In Metabase go to **Admin settings > Databases** and add the application database with this user. Note the number at the end of its URL: it is the **Database ID**.
3. Create a group for Elastic. In **Admin settings > Permissions** let only this group and the administrators use this database, and let the group create native queries on it.
4. In **Admin settings > Settings > Authentication > API keys** create an API key for this group.
5. To collect IP addresses and user agents, turn on **Collect user data to display in usage analytics** in the general settings of Metabase.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Metabase** and select it.
3. Click **Add Metabase**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Everyone who can query the application database in Metabase can read its data. Never connect it with the user that Metabase itself uses, and check the permissions of the **All Users** group.
- The queries of this integration are recorded by Metabase too, and are collected with the others: a few events at each interval, with the user of the API key.
- Query texts can hold personal data. Limit who can read the data stream.
- Events arrive with a delay of at least one minute, so that no late row is missed.
- An error `query_failed` gives the message of the database, for example when a view cannot be read.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Activity logs

Changes made in Metabase and refused permissions.

An example event for `activity` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.120Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "metabase.activity",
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
        "action": "user-invited",
        "category": [
            "iam"
        ],
        "dataset": "metabase.activity",
        "id": "501",
        "kind": "event",
        "module": "metabase",
        "outcome": "success",
        "type": [
            "creation"
        ]
    },
    "input": {
        "type": "cel"
    },
    "metabase": {
        "activity": {
            "details": {
                "email": "sam@example.com",
                "is_active": true
            },
            "entity_id": 12,
            "entity_qualified_id": "user_12",
            "entity_type": "user",
            "timestamp": "2026-12-01T10:00:00.120Z"
        }
    },
    "related": {
        "user": [
            "4",
            "jane@example.com"
        ]
    },
    "tags": [
        "forwarded",
        "metabase-activity"
    ],
    "user": {
        "email": "jane@example.com",
        "full_name": "Jane Doe",
        "id": "4"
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
| metabase.activity.details | Details of the event. They depend on the topic. | flattened |
| metabase.activity.entity_id | ID of the item. | keyword |
| metabase.activity.entity_qualified_id | Type and ID of the item. | keyword |
| metabase.activity.entity_type | Type of the item. | keyword |
| metabase.activity.timestamp | Time of the event. | date |


### View logs

Dashboards, questions and tables opened by users.

An example event for `view` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.120Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "metabase.view",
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
        "category": [
            "web"
        ],
        "dataset": "metabase.view",
        "id": "801",
        "kind": "event",
        "module": "metabase",
        "outcome": "success",
        "type": [
            "access"
        ]
    },
    "input": {
        "type": "cel"
    },
    "metabase": {
        "view": {
            "auth_method": "session",
            "context": "dashboard",
            "entity_id": 9,
            "entity_qualified_id": "dashboard_9",
            "entity_type": "dashboard",
            "has_access": true,
            "is_preview": false,
            "metabase_version": "v1.58.0",
            "sanitized_user_agent": "Chrome/Linux",
            "timestamp": "2026-12-01T10:00:00.120Z"
        }
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "4",
            "jane@example.com"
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
        "metabase-view"
    ],
    "user": {
        "email": "jane@example.com",
        "full_name": "Jane Doe",
        "id": "4"
    },
    "user_agent": {
        "original": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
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
| metabase.view.auth_method | How the request was authenticated. | keyword |
| metabase.view.context | Where the item was viewed. | keyword |
| metabase.view.embedding_client | Embedding type, if the item was embedded. | keyword |
| metabase.view.embedding_hostname | Host name of the page that embeds the item. | keyword |
| metabase.view.embedding_path | Path of the page that embeds the item. | keyword |
| metabase.view.entity_id | ID of the item. | keyword |
| metabase.view.entity_qualified_id | Type and ID of the item. | keyword |
| metabase.view.entity_type | Type of the item. | keyword |
| metabase.view.has_access | Whether the user had access to the item. | boolean |
| metabase.view.is_preview | Whether it was a preview of an embedded page. | boolean |
| metabase.view.metabase_version | Version of Metabase. | keyword |
| metabase.view.sanitized_user_agent | Short form of the user agent. | keyword |
| metabase.view.timestamp | Time of the view. | date |


### Query logs

Queries run by users, dashboards, subscriptions and embedded pages.

An example event for `query` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.120Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "metabase.query",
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
        "action": "csv-download",
        "category": [
            "database"
        ],
        "dataset": "metabase.query",
        "id": "9001",
        "kind": "event",
        "module": "metabase",
        "outcome": "success",
        "type": [
            "access"
        ]
    },
    "input": {
        "type": "cel"
    },
    "metabase": {
        "query": {
            "auth_method": "session",
            "cache_hit": false,
            "database_id": 3,
            "database_qualified_id": "database_3",
            "is_db_routed": false,
            "is_impersonated": false,
            "is_native": true,
            "is_sandboxed": false,
            "metabase_version": "v1.58.0",
            "query": "{\"database\":3,\"type\":\"native\",\"native\":{\"query\":\"SELECT * FROM customers\"}}",
            "result_rows": 2000,
            "running_time_seconds": 0.152,
            "sanitized_user_agent": "Chrome/Linux",
            "started_at": "2026-12-01T10:00:00.120Z"
        }
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "4",
            "jane@example.com"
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
        "metabase-query"
    ],
    "user": {
        "email": "jane@example.com",
        "full_name": "Jane Doe",
        "id": "4"
    },
    "user_agent": {
        "original": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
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
| metabase.query.auth_method | How the request was authenticated. | keyword |
| metabase.query.cache_hit | Whether the result came from the cache. | boolean |
| metabase.query.card_id | ID of the question. | keyword |
| metabase.query.card_qualified_id | Card qualified id as reported by Metabase. | keyword |
| metabase.query.database_id | ID of the database that was queried. | keyword |
| metabase.query.database_qualified_id | Database qualified id as reported by Metabase. | keyword |
| metabase.query.is_db_routed | Whether database routing applied. | boolean |
| metabase.query.is_impersonated | Whether the connection used the database role of the user. | boolean |
| metabase.query.is_native | Whether the query was written in SQL. | boolean |
| metabase.query.is_sandboxed | Whether row security applied. | boolean |
| metabase.query.metabase_version | Version of Metabase. | keyword |
| metabase.query.query | Text of the query, in the JSON format of Metabase. | keyword |
| metabase.query.result_rows | Number of rows returned. | long |
| metabase.query.running_time_seconds | Duration in seconds. | double |
| metabase.query.sanitized_user_agent | Short form of the user agent. | keyword |
| metabase.query.started_at | Start time of the query. | date |

