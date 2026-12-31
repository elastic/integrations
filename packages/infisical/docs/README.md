# Infisical Integration

The Infisical integration collects the **audit log** of an Infisical organization: sign-ins, access to secrets, identities, members, tokens and single sign-on settings, from the [Infisical API](https://infisical.com/docs/api-reference/endpoints/audit-logs/export-audit-log).

## What you can do with it

- See who read a production secret, from which address.
- Alert on failed sign-ins of machine identities.
- Audit changes to identities, members and single sign-on.

## Data streams

- **`audit`**: Audit log of an Infisical organization: sign-ins, access to secrets, identities, members, tokens and single sign-on settings.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

Audit logs need a paid plan of Infisical Cloud, or a license on your own server.

1. In **Organization Settings > Access Control > Machine Identities**, create an identity whose role can read **Audit Logs**.
2. Add **Token Auth** to it and create an access token. Choose its lifetime: by default it expires after 30 days.
3. Fill in the URL and the token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Infisical** and select it.
3. Click **Add Infisical**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If the collection stops after about 30 days, the access token has expired: create a new one with a longer lifetime.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of an Infisical organization: sign-ins, access to secrets, identities, members, tokens and single sign-on settings.

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:10:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "infisical.audit",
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
        "action": "delete-identity",
        "category": [
            "configuration",
            "iam"
        ],
        "dataset": "infisical.audit",
        "id": "5f0c1a3e-0000-4000-8000-000000000003",
        "kind": "event",
        "module": "infisical",
        "outcome": "success",
        "type": [
            "deletion"
        ]
    },
    "infisical": {
        "audit": {
            "actor": {
                "type": "user"
            },
            "created_at": "2026-12-01T10:10:00.000Z",
            "event": {
                "class": "management",
                "metadata": {
                    "identity_id": "id-9"
                }
            },
            "expires_at": "2027-12-01T10:00:00.000Z",
            "project_id": "7a1c1a3e-0000-4000-8000-000000000002",
            "project_name": "payments",
            "updated_at": "2026-12-01T10:10:00.000Z",
            "user_agent_type": "web"
        }
    },
    "input": {
        "type": "cel"
    },
    "organization": {
        "id": "7a1c1a3e-0000-4000-8000-000000000001"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "jane@example.com",
            "u-1"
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
        "infisical-audit"
    ],
    "user": {
        "email": "jane@example.com",
        "id": "u-1",
        "name": "jane@example.com"
    },
    "user_agent": {
        "original": "Mozilla/5.0 (X11; Linux x86_64)"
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
| infisical.audit.actor.type | Type of actor, such as user or identity. | keyword |
| infisical.audit.created_at | Time of the event. | date |
| infisical.audit.event.class | Class of the event: management, authentication, authorization or data-access. | keyword |
| infisical.audit.event.metadata | Details of the event. They depend on its type. | flattened |
| infisical.audit.expires_at | Time when Infisical deletes the record. | date |
| infisical.audit.project_id | Project id as reported by Infisical. | keyword |
| infisical.audit.project_name | Name of the project. | keyword |
| infisical.audit.updated_at | Time of the last update of the record. | date |
| infisical.audit.user_agent_type | Type of client, such as web or cli. | keyword |
| input.type | Type of filebeat input. | keyword |

