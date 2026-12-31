# OpenVPN CloudConnexa Integration

The OpenVPN CloudConnexa integration collects the **audit log** of an OpenVPN CloudConnexa network: changes to users, groups, networks, access rules and settings, from the [CloudConnexa API](https://openvpn.net/cloud-docs/developer/cloudconnexa-api.html). It reads the audit log of the administration, not the traffic of the connected devices.

## What you can do with it

- See who changed an access group or an access rule.
- Audit new users, networks and connectors.
- Find changes made from an unusual address.

## Data streams

- **`audit`**: Audit log of an OpenVPN CloudConnexa network: changes to users, groups, networks, access rules and settings.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the CloudConnexa administration portal, open **API & Logs > API** and click **Create Credentials**.
2. Give them read-only access and choose their lifetime.
3. Copy the client ID and the secret, and the URL of your API: `https://<cloud_id>.api.openvpn.com`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **OpenVPN CloudConnexa** and select it.
3. Click **Add OpenVPN CloudConnexa**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- The credentials have a lifetime. When they expire, create new ones.
- CloudConnexa gives only the days that your plan keeps. A longer initial interval is refused.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of an OpenVPN CloudConnexa network: changes to users, groups, networks, access rules and settings.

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
    "cloudconnexa": {
        "audit": {
            "entity_id": "ent-1",
            "entity_name": "sam",
            "entity_type": "USER",
            "fields": [
                {
                    "name": "name",
                    "new_value": "sam",
                    "old_value": "a"
                }
            ],
            "initiator_deleted": false,
            "initiator_first_name": "Jane",
            "initiator_last_name": "Doe",
            "initiator_type": "USER",
            "timestamp": "2026-12-01T10:00:00Z"
        }
    },
    "data_stream": {
        "dataset": "cloudconnexa.audit",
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
        "action": "CREATE",
        "category": [
            "configuration",
            "iam"
        ],
        "dataset": "cloudconnexa.audit",
        "id": "aud-1",
        "kind": "event",
        "module": "cloudconnexa",
        "type": [
            "creation"
        ]
    },
    "http": {
        "request": {
            "id": "req-1"
        }
    },
    "input": {
        "type": "cel"
    },
    "message": "CREATE USER sam",
    "organization": {
        "id": "example"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "jane",
            "jane@example.com",
            "usr-1"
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
        "cloudconnexa-audit"
    ],
    "user": {
        "email": "jane@example.com",
        "id": "usr-1",
        "name": "jane"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| cloudconnexa.audit.entity_id | Identifier of the object concerned. | keyword |
| cloudconnexa.audit.entity_name | Name of the object concerned. | keyword |
| cloudconnexa.audit.entity_type | Type of object concerned. | keyword |
| cloudconnexa.audit.fields | Values before and after the change. | flattened |
| cloudconnexa.audit.initiator_deleted | Whether the account of the actor was deleted since. | boolean |
| cloudconnexa.audit.initiator_first_name | First name of the actor. | keyword |
| cloudconnexa.audit.initiator_last_name | Last name of the actor. | keyword |
| cloudconnexa.audit.initiator_type | Type of actor. | keyword |
| cloudconnexa.audit.timestamp | Time of the event. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

