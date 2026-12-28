# ERPNext Integration

The ERPNext integration collects the audit trail of an [ERPNext](https://github.com/frappe/erpnext) site through the [REST API of the Frappe Framework](https://docs.frappe.io/framework/user/en/api/rest): **sign-ins**, **document changes** and **exports, prints and downloads**. The three logs belong to the framework, so the integration also works with other Frappe applications, such as Frappe HR.

## What you can do with it

- Detect password guessing, unexpected impersonations and sign-ins from new addresses.
- Follow changes to suppliers, bank accounts, payments, users and roles, with the old and the new values.
- Find who exported, printed or downloaded large amounts of business data.

## Data streams

- **`activity`**: Sign-ins, sign-outs, failed sign-ins and impersonations.
- **`version`**: Changes of the documents that have Track Changes turned on, with the old and the new values.
- **`access`**: Exports, prints, file downloads and backups: who took data out of the site.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

The integration reads the `Activity Log`, `Version` and `Access Log` document types, which have the same fields in Frappe Framework 15 and 16. The collection was checked against an ERPNext 15 server. Frappe Cloud and self-hosted sites use the same API.

## Setup

### Create a read-only user in ERPNext

1. Open **Role List** and create a role, for example `Audit Reader`, without desk access.
2. Open **Role Permission Manager** and give this role the **Read** permission, at level 0, on the document types `Activity Log`, `Version` and `Access Log`. By default only a System Manager can read them.
3. Create a user with this role only.
4. In the form of this user open **Settings > API Access** and choose **Generate Keys**. Copy the API secret, it is shown once.

### Choose what ERPNext records

- Document changes are written only for the document types that have **Track Changes** turned on. Check it for the ones that matter, such as Supplier, Bank Account, Payment Entry and User.
- **Log Settings** sets how many days ERPNext keeps its logs. The default for the Activity Log is 90 days. Keep that period longer than the longest stop of the Elastic Agent.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **ERPNext** and select it.
3. Click **Add ERPNext**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- `401`: the API key or the API secret is wrong, or the user is disabled.
- `403`: the role of the user cannot read the document type. Check the Role Permission Manager.
- The times of ERPNext have no offset. The integration reads the time zone of the site at each run and converts them. If the time zone of the site was changed, the entries written before the change are converted with the new one.
- The first run reads up to 12 hours more than the **Initial Interval**, because the time zone of the site can be behind UTC.
- Document changes hold the old and the new values of the fields, so they can hold business or personal data. ERPNext masks passwords. The content of printed pages is not collected.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Activity log

Sign-ins, sign-outs, failed sign-ins and impersonations.

An example event for `activity` looks as following:

```json
{
    "@timestamp": "2026-12-01T11:00:20.189+01:00",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "erpnext.activity",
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
    "erpnext": {
        "activity": {
            "communication_date": "2026-12-01T11:00:20.188+01:00",
            "owner": "Administrator",
            "status": "Success",
            "time_zone": "Europe/Paris"
        }
    },
    "event": {
        "action": "login",
        "category": [
            "authentication"
        ],
        "dataset": "erpnext.activity",
        "id": "atp64iae7j",
        "kind": "event",
        "module": "erpnext",
        "outcome": "success",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "Administrator logged in",
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "Administrator"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "erpnext-activity"
    ],
    "user": {
        "full_name": "Administrator",
        "name": "Administrator"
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
| erpnext.activity.communication_date | Date of the activity. | date |
| erpnext.activity.content | Text of the entry. | keyword |
| erpnext.activity.link_doctype | Document type of a second linked document. | keyword |
| erpnext.activity.link_name | Second linked document. | keyword |
| erpnext.activity.owner | Account of the session that wrote the entry. It is Guest for a failed sign-in. | keyword |
| erpnext.activity.reference_doctype | Document type the entry is about. | keyword |
| erpnext.activity.reference_name | Document the entry is about. | keyword |
| erpnext.activity.reference_owner | Creator of the document the entry is about. | keyword |
| erpnext.activity.status | Status of the entry: Success, Failed, Linked or Closed. | keyword |
| erpnext.activity.time_zone | Time zone of the site, read from the API and used to convert the dates. | keyword |
| erpnext.activity.timeline_doctype | Document type of the timeline that shows the entry. | keyword |
| erpnext.activity.timeline_name | Document whose timeline shows the entry. | keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |


### Document changes

Changes of the documents that have Track Changes turned on, with the old and the new values.

An example event for `version` looks as following:

```json
{
    "@timestamp": "2026-12-01T11:00:21.600+01:00",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "erpnext.version",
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
    "erpnext": {
        "version": {
            "changed_fields": [
                "supplier_details",
                "website"
            ],
            "changes": [
                {
                    "field": "supplier_details",
                    "new": "Paid by transfer"
                },
                {
                    "field": "website",
                    "new": "https://example.com"
                }
            ],
            "docname": "Example Supplies",
            "ref_doctype": "Supplier",
            "time_zone": "Europe/Paris"
        }
    },
    "event": {
        "action": "document-changed",
        "category": [
            "configuration"
        ],
        "dataset": "erpnext.version",
        "id": "au8b3sblm1",
        "kind": "event",
        "module": "erpnext",
        "type": [
            "change"
        ]
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "user": [
            "Administrator"
        ]
    },
    "tags": [
        "forwarded",
        "erpnext-version"
    ],
    "user": {
        "name": "Administrator"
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
| erpnext.version.changed_fields | Names of the fields and child tables that were changed. | keyword |
| erpnext.version.changes | Changed fields, with their old and new values. | flattened |
| erpnext.version.created_by | Account that created the document, for a document made by an import or a tool. | keyword |
| erpnext.version.docname | Name of the document that was changed. | keyword |
| erpnext.version.impersonated_by | Administrator who made the change while impersonating the user. | keyword |
| erpnext.version.ref_doctype | Type of the document that was changed. | keyword |
| erpnext.version.row_changes | Rows of child tables that were added, removed or changed, with their values. | flattened |
| erpnext.version.time_zone | Time zone of the site, read from the API and used to convert the dates. | keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |


### Access log

Exports, prints, file downloads and backups: who took data out of the site.

An example event for `access` looks as following:

```json
{
    "@timestamp": "2026-12-01T11:00:22.806+01:00",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "erpnext.access",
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
    "erpnext": {
        "access": {
            "export_from": "Supplier",
            "file_type": "CSV",
            "filters": "[]",
            "owner": "Administrator",
            "time_zone": "Europe/Paris"
        }
    },
    "event": {
        "action": "export",
        "category": [
            "database"
        ],
        "dataset": "erpnext.access",
        "id": "auklasimnh",
        "kind": "event",
        "module": "erpnext",
        "type": [
            "access"
        ]
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "user": [
            "Administrator"
        ]
    },
    "tags": [
        "forwarded",
        "erpnext-access"
    ],
    "user": {
        "name": "Administrator"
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
| erpnext.access.export_from | Document type that was exported or printed. It is File for a file download. | keyword |
| erpnext.access.file_type | Format of the file. | keyword |
| erpnext.access.filters | Filters of the export or the report. | keyword |
| erpnext.access.method | How the data left the site, such as Print, PDF or Export. For an export of the Data Export tool, the parent document type. | keyword |
| erpnext.access.owner | Account of the session that wrote the entry. It is Guest for a failed sign-in. | keyword |
| erpnext.access.reference_document | Document that was printed or downloaded. | keyword |
| erpnext.access.report_name | Report that was exported or printed. It is Backup for a download of a site backup. | keyword |
| erpnext.access.time_zone | Time zone of the site, read from the API and used to convert the dates. | keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

