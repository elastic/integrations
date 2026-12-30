# Filewall for Microsoft 365 Integration

The Filewall for Microsoft 365 integration collects the **inspection logs** of [Filewall](https://www.odi-x.com/) by ODI-X: email attachments of Exchange Online, and files of SharePoint, OneDrive and Teams that were sanitized, blocked or released.

## What you can do with it

- Alert when an antivirus engine finds malware in an email attachment or a shared file.
- Search the hash of a blocked file on endpoints.
- Audit files that an administrator released.

## Data streams

- **`email`**: Emails of Exchange Online inspected by Filewall, with the result of each attachment.
- **`file`**: Files of SharePoint, OneDrive and Teams inspected by Filewall.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Open the Filewall administration console and copy the API key.
2. Keep the default API endpoint unless Filewall gave you another one.
3. Fill in the API key.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Filewall for Microsoft 365** and select it.
3. Click **Add Filewall for Microsoft 365**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An error `401` or `403` means that the API key is wrong.
- `event.kind` is `alert` only when an engine found something: the antivirus, the static analysis or the check of the file type. A file blocked by a size or type policy stays an `event`.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Email logs

Emails of Exchange Online inspected by Filewall, with the result of each attachment.

An example event for `email` looks as following:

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
        "dataset": "filewall.email",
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
    "email": {
        "attachments": [
            {
                "file": {
                    "extension": "docm",
                    "hash": {
                        "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    },
                    "name": "invoice.docm"
                }
            }
        ],
        "direction": "inbound",
        "from": {
            "address": [
                "invoice@billing.example.net"
            ]
        },
        "message_id": "<e-1@billing.example.net>",
        "subject": "Overdue invoice",
        "to": {
            "address": [
                "jane@example.com"
            ]
        }
    },
    "event": {
        "action": "email_log",
        "category": [
            "email"
        ],
        "dataset": "filewall.email",
        "id": "e-1",
        "kind": "alert",
        "module": "filewall",
        "outcome": "success",
        "reason": "1 attachment processed",
        "reference": "https://admin.example.com/reports/e-1",
        "type": [
            "info"
        ]
    },
    "filewall": {
        "email": {
            "application": "exchange",
            "attachments": [
                {
                    "block_reason": "antivirus",
                    "name": "invoice.docm",
                    "original_sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                    "original_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "size": "18234",
                    "status": "blocked",
                    "type": "docm"
                }
            ],
            "block_reasons": [
                "antivirus"
            ],
            "direction": "incoming",
            "mail_id": "AAMk-e-1",
            "source_folder": "Inbox",
            "state": "completed",
            "status": "blocked",
            "timestamp": "2026-12-01 10:00:00"
        }
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "hash": [
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ],
        "user": [
            "[\"invoice@billing.example.net\"]",
            "[\"jane@example.com\"]"
        ]
    },
    "rule": {
        "id": "p-1",
        "name": "Default policy"
    },
    "tags": [
        "forwarded",
        "filewall-email"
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
| filewall.email.application | Microsoft 365 application of the event. | keyword |
| filewall.email.attachments | Attachments, with their status and hashes. | flattened |
| filewall.email.block_reasons | Reasons why attachments were blocked. | keyword |
| filewall.email.direction | Direction of the email. | keyword |
| filewall.email.mail_id | ID of the email in Filewall. | keyword |
| filewall.email.release_by_admin | Whether an administrator released the item. | keyword |
| filewall.email.release_reason | Reason of the release. | keyword |
| filewall.email.release_timestamp | Time of the release. | date |
| filewall.email.source_folder | Mailbox folder of the email. | keyword |
| filewall.email.state | Processing state. | keyword |
| filewall.email.status | Result: blocked, partial_blocked, succeed, sanitized, not_sanitized, not_supported or failed. | keyword |
| filewall.email.timestamp | Time of the event. | date |
| input.type | Type of filebeat input. | keyword |


### File logs

Files of SharePoint, OneDrive and Teams inspected by Filewall.

An example event for `file` looks as following:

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
        "dataset": "filewall.file",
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
        "action": "file_log",
        "category": [
            "file"
        ],
        "dataset": "filewall.file",
        "id": "f-1",
        "kind": "alert",
        "module": "filewall",
        "outcome": "success",
        "reason": "File processed",
        "reference": "https://admin.example.com/reports/f-1",
        "type": [
            "info"
        ]
    },
    "file": {
        "extension": "docx",
        "hash": {
            "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        },
        "name": "report.docx",
        "owner": "jane@example.com",
        "path": "/Shared/report.docx",
        "size": 20480
    },
    "filewall": {
        "file": {
            "application": "sharepoint",
            "block_reason": "antivirus",
            "drive_name": "Documents",
            "site_name": "Finance",
            "state": "completed",
            "status": "blocked",
            "timestamp": "2026-12-01 10:00:00",
            "version": "2.0"
        }
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "hash": [
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ],
        "user": [
            "jane@example.com"
        ]
    },
    "rule": {
        "id": "p-1",
        "name": "Default policy"
    },
    "tags": [
        "forwarded",
        "filewall-file"
    ],
    "user": {
        "email": "jane@example.com"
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
| filewall.file.application | Microsoft 365 application of the event. | keyword |
| filewall.file.block_reason | Reason of the block: antivirus, static_analysis, type_validation, cdr, cdr_init_failed, file_policy, size_limitation or encryption_filter. | keyword |
| filewall.file.drive_name | Name of the drive. | keyword |
| filewall.file.new_sha1 | SHA-1 hash of the sanitized copy. | keyword |
| filewall.file.new_sha256 | SHA-256 hash of the sanitized copy. | keyword |
| filewall.file.release_by_admin | Whether an administrator released the item. | keyword |
| filewall.file.release_reason | Reason of the release. | keyword |
| filewall.file.release_timestamp | Time of the release. | date |
| filewall.file.site_name | Name of the SharePoint site. | keyword |
| filewall.file.state | Processing state. | keyword |
| filewall.file.status | Result: blocked, partial_blocked, succeed, sanitized, not_sanitized, not_supported or failed. | keyword |
| filewall.file.timestamp | Time of the event. | date |
| filewall.file.version | Version of the file. | keyword |
| input.type | Type of filebeat input. | keyword |

