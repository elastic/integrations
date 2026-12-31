# Scaleway Integration

The Scaleway integration collects the **audit log** of a Scaleway organization: who called which API on IAM, secrets, keys, instances and the other products, from the [Scaleway API](https://www.scaleway.com/en/developers/api/audit-trail/). It reads the API events; the sign-ins to the console are in another endpoint that this version does not read.

## What you can do with it

- Alert on new API keys and on changes to IAM policies.
- See who read or deleted a secret or an encryption key.
- Find API calls refused to a user or an application.

## Data streams

- **`audit`**: Audit log of a Scaleway organization: who called which API on IAM, secrets, keys, instances and the other products.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Scaleway console, create an IAM application with the permission set `AuditTrailReadOnly` on the organization.
2. Create an API key for it and copy the secret key.
3. Fill in the secret key, the identifier of the organization and the region. Events are kept in the region where they happen: add the integration once per region.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Scaleway** and select it.
3. Click **Add Scaleway**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a Scaleway organization: who called which API on IAM, secrets, keys, instances and the other products.

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.123Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "cloud": {
        "account": {
            "id": "0aa9e8c4-1111-4a5b-8c6d-000000000001"
        },
        "project": {
            "id": "0aa9e8c4-1111-4a5b-8c6d-000000000001"
        },
        "provider": "scaleway",
        "region": "fr-par"
    },
    "data_stream": {
        "dataset": "scaleway.audit",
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
        "action": "CreateAPIKey",
        "category": [
            "configuration",
            "iam"
        ],
        "dataset": "scaleway.audit",
        "id": "5f0c1a3e-0000-4000-8000-000000000001",
        "kind": "event",
        "module": "scaleway",
        "outcome": "success",
        "provider": "scaleway.iam.v1alpha1.Api",
        "type": [
            "creation"
        ]
    },
    "http": {
        "request": {
            "id": "7a1c1a3e-0000-4000-8000-000000000001"
        },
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
            "6170692e-7363-616c-6577-61792e636f6d"
        ]
    },
    "scaleway": {
        "audit": {
            "product_name": "iam",
            "recorded_at": "2026-12-01T10:00:00.123456Z",
            "request_body": {
                "description": "example"
            },
            "resources": [
                {
                    "id": "SCWXXXXXXXXXXXXXXXXX",
                    "type": "iam_api_key"
                }
            ]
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
        "scaleway-audit"
    ],
    "user": {
        "id": "6170692e-7363-616c-6577-61792e636f6d"
    },
    "user_agent": {
        "original": "scaleway-cli/2.34.0"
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
| scaleway.audit.product_name | Scaleway product, such as iam or secret-manager. | keyword |
| scaleway.audit.recorded_at | Time when the event was recorded. | date |
| scaleway.audit.request_body | Body of the request. | flattened |
| scaleway.audit.resources | Resources concerned by the call. | flattened |

