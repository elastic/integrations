# Carbon Black App Control Integration

The Carbon Black App Control integration collects the **events** of a Carbon Black App Control server (formerly CB Protection and Bit9): blocked files, new files, policy changes, agent state and console sign-ins. It uses the [App Control REST API](https://developer.carbonblack.com/reference/enterprise-protection/8.0/rest-api/).

## What you can do with it

- Follow the files that App Control blocked, with the user, the host and the parent process.
- Spot new files that appear on the network and the installer that brought them.
- Audit policy changes and console sign-ins on the App Control server.

## Data streams

- **`event`**: Events of the App Control server and its agents.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

This integration uses version 1 of the App Control REST API, documented for App Control 8.0 and later. The Elastic Agent must be able to reach the App Control server over HTTPS. It does not cover Carbon Black Cloud or Carbon Black EDR, which have their own integrations.

## Setup

1. In the App Control console, create a user for Elastic with the **View events** permission. Add **View process command lines** if you want the command lines.
2. Generate an API token for this user and copy it.
3. Fill in the URL of the server and the token. If the server has a self-signed certificate, add its authority in the SSL configuration.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Carbon Black App Control** and select it.
3. Click **Add Carbon Black App Control**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An error 401 means that the token is wrong or that the user does not have the **View events** permission.
- The integration reads events in the order of their `id`. On the first run it goes back by the initial interval, then it continues after the last event read.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Events

Events of the App Control server and its agents.

An example event for `event` looks as following:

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
    "carbon_black_app_control": {
        "event": {
            "file_catalog_id": 88120,
            "installer_file_catalog_id": 0,
            "policy_id": 5,
            "policy_name": "High Enforcement",
            "process_file_catalog_id": 3011,
            "process_key": "00000000-0000-1a2c-01dc-62a6b2c4d5e6",
            "received_timestamp": "2026-12-01T10:00:07Z",
            "string_id": 1201,
            "timestamp": "2026-12-01T10:00:00Z",
            "type": 4,
            "type_name": "Policy Enforcement"
        }
    },
    "data_stream": {
        "dataset": "carbon_black_app_control.event",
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
        "action": "Execution block (unapproved file)",
        "category": [
            "file"
        ],
        "code": "801",
        "created": "2026-12-01T10:00:07.000Z",
        "dataset": "carbon_black_app_control.event",
        "id": "100201",
        "kind": "event",
        "module": "carbon_black_app_control",
        "severity": 5,
        "type": [
            "info"
        ]
    },
    "file": {
        "name": "setup.exe",
        "path": "c:\\users\\jane\\downloads\\setup.exe"
    },
    "host": {
        "domain": "EXAMPLE",
        "id": "42",
        "ip": [
            "10.20.0.15"
        ],
        "name": "WKS-0042"
    },
    "input": {
        "type": "cel"
    },
    "log": {
        "level": "notice"
    },
    "message": "File 'setup.exe' was blocked because it was unapproved.",
    "process": {
        "command_line": "\"c:\\users\\jane\\downloads\\setup.exe\" /s",
        "executable": "c:\\windows\\explorer.exe",
        "name": "explorer.exe"
    },
    "related": {
        "hosts": [
            "WKS-0042"
        ],
        "ip": [
            "10.20.0.15"
        ],
        "user": [
            "jane"
        ]
    },
    "rule": {
        "name": "Block unapproved executables"
    },
    "tags": [
        "forwarded",
        "carbon_black_app_control-event"
    ],
    "user": {
        "domain": "EXAMPLE",
        "name": "jane"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| carbon_black_app_control.event.ban_name | Name of the ban that applied. | keyword |
| carbon_black_app_control.event.file_catalog_id | Identifier of the file in the file catalog of the server. | keyword |
| carbon_black_app_control.event.indicator_name | Name of the advanced threat indicator that matched. | keyword |
| carbon_black_app_control.event.installer_file_catalog_id | Identifier of the installer in the file catalog of the server. | keyword |
| carbon_black_app_control.event.installer_file_name | Name of the installer that brought the file. | keyword |
| carbon_black_app_control.event.param1 | First internal parameter of the event. | keyword |
| carbon_black_app_control.event.param2 | Second internal parameter of the event. | keyword |
| carbon_black_app_control.event.param3 | Third internal parameter of the event. | keyword |
| carbon_black_app_control.event.policy_id | Identifier of the policy of the agent at the time of the event. | keyword |
| carbon_black_app_control.event.policy_name | Name of the policy of the agent at the time of the event. | keyword |
| carbon_black_app_control.event.process_file_catalog_id | Identifier of the process file in the file catalog of the server. | keyword |
| carbon_black_app_control.event.process_key | Key of the process, shared by App Control and other Carbon Black products. | keyword |
| carbon_black_app_control.event.received_timestamp | Time when the server received the event (UTC). | date |
| carbon_black_app_control.event.string_id | Internal identifier of the description text. | keyword |
| carbon_black_app_control.event.timestamp | Time when the event was created (UTC). | date |
| carbon_black_app_control.event.type | Number of the event type. | keyword |
| carbon_black_app_control.event.type_name | Name of the event type, such as Policy Enforcement or Discovery. | keyword |
| carbon_black_app_control.event.unified_source | Name of the server that created the event, in a unified deployment. | keyword |
| carbon_black_app_control.event.updater_name | Name of the updater that applied. | keyword |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

