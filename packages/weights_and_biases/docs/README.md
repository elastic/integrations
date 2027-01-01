# Weights & Biases Integration

The Weights & Biases integration collects the **audit logs** of a Weights & Biases organization: sign-ins, API keys, users, teams, webhook integrations, and access to projects, artifacts, runs and reports, from the [audit log API](https://docs.wandb.ai/platform/hosting/monitoring-usage/audit-logging).

## What you can do with it

- Detect one account that reads many model artifacts in a short time.
- Alert on new API keys, service accounts and webhook integrations.
- Find who deleted runs, projects or artifacts, and from which address.

## Data streams

- **`audit`**: Audit log entries of the organization or instance.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

The audit logs need an Enterprise plan on Multi-tenant Cloud. Dedicated Cloud and Self-Managed must support the `endDate`, `limit` and `cursor` parameters of the audit log API.

## Setup

1. Use the account of an organization administrator (Multi-tenant Cloud) or of an instance administrator (Dedicated Cloud and Self-Managed).
2. Create an API key for this account in **User Settings**.
3. If the account belongs to several organizations of the Multi-tenant Cloud, set **Default API organization** in **User Settings**.
4. Set the URL, and turn **Multi-tenant Cloud** off for Dedicated Cloud and Self-Managed.

The audit logs contain personal data, such as email addresses and IP addresses.

Multi-tenant Cloud only filters by day: each collection reads the entries of the current UTC day again and keeps the new ones. If your organization has many entries, use a longer **Interval**, such as `1h`.

The entries have no identifier. Two entries with exactly the same content and the same second are stored once.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Weights & Biases** and select it.
3. Click **Add Weights & Biases**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- **403**: the account is not an administrator of the organization or instance.
- **user is associated with multiple organizations**: set **Default API organization** in the **User Settings** of Weights & Biases.
- **404**: check **Multi-tenant Cloud** and the URL.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Audit log entries of the organization or instance.

An example event for `audit` looks as following:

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
        "dataset": "weights_and_biases.audit",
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
        "action": "user:login",
        "category": [
            "authentication"
        ],
        "dataset": "weights_and_biases.audit",
        "kind": "event",
        "module": "weights_and_biases",
        "outcome": "success",
        "type": [
            "start"
        ]
    },
    "http": {
        "response": {
            "status_code": 200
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
            "VXNlcjox",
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
        "weights_and_biases-audit"
    ],
    "user": {
        "email": "jane@example.com",
        "id": "VXNlcjox"
    },
    "weights_and_biases": {
        "audit": {
            "timestamp": "2026-12-01T10:00:00Z"
        }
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
| weights_and_biases.audit.artifact_asset | Identifier of the artifact. | keyword |
| weights_and_biases.audit.artifact_digest | Digest of the artifact. | keyword |
| weights_and_biases.audit.artifact_qualified_name | Full name of the artifact. | keyword |
| weights_and_biases.audit.artifact_sequence_asset | Identifier of the artifact sequence. | keyword |
| weights_and_biases.audit.cli_version | Version of the Python SDK that made the request. | keyword |
| weights_and_biases.audit.entity_asset | Identifier of the team or entity. | keyword |
| weights_and_biases.audit.entity_name | Name of the team or entity. | keyword |
| weights_and_biases.audit.integration_asset | Identifier of the integration. | keyword |
| weights_and_biases.audit.integration_type | Type of the integration, such as generic_webhook or slack. | keyword |
| weights_and_biases.audit.previous_webhook_host | Host of the webhook before the change. | keyword |
| weights_and_biases.audit.project_asset | Identifier of the project. | keyword |
| weights_and_biases.audit.project_name | Name of the project. | keyword |
| weights_and_biases.audit.report_asset | Identifier of the report. | keyword |
| weights_and_biases.audit.report_name | Name of the report. | keyword |
| weights_and_biases.audit.run_asset | Identifier of the run. | keyword |
| weights_and_biases.audit.run_id | Short identifier of the run. | keyword |
| weights_and_biases.audit.run_name | Name of the run. | keyword |
| weights_and_biases.audit.run_path | Path of the run: entity, project and run identifier. | keyword |
| weights_and_biases.audit.timestamp | Time of the entry. | date |
| weights_and_biases.audit.webhook_access_token_ref_changed | True if the reference to the access token of the webhook changed. | boolean |
| weights_and_biases.audit.webhook_delivery_outcome | Result of the webhook test: delivered, non_2xx, incomplete_response or no_response. | keyword |
| weights_and_biases.audit.webhook_endpoint_changed | True if the address of the webhook changed. | boolean |
| weights_and_biases.audit.webhook_host | Host of the webhook. | keyword |
| weights_and_biases.audit.webhook_receiver_status_code | HTTP status returned by the receiver of the webhook test. | long |
| weights_and_biases.audit.webhook_secret_ref_changed | True if the reference to the secret of the webhook changed. | boolean |

