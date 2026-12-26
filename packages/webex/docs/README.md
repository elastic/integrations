# Cisco Webex Control Hub Integration

The Webex integration collects two feeds from Webex Control Hub:

- **Admin audit events** ([List Admin Audit Events](https://developer.webex.com/docs/api/v1/admin-audit-events)): role assignments,
  user and license changes, policy changes, compliance exports.
- **Security audit events** ([List Security Audit Events](https://developer.webex.com/docs/api/v1/security-audit-events)): user
  sign-ins and sign-outs with client, user agent and IP address.

This gives the SOC the same visibility it has on other collaboration suites: who changed the tenant, and who signed in from where.

## What you can do with it

- Audit admin role and policy changes in Control Hub.
- Monitor user sign-ins with client and IP address.
- Track compliance exports.

## Data streams

- **`admin_audit`**: Administrative actions performed in Control Hub.
- **`security_audit`**: User sign-in and sign-out events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Create a **Service App** (or an Integration) on [developer.webex.com](https://developer.webex.com) with the scope `audit:events_read`.
2. Have a **Full Administrator** authorize it in Control Hub, then copy the client ID, client secret and refresh token.
3. Copy your organization ID (Control Hub > Account, or `GET /v1/organizations`).
4. The integration refreshes the access token automatically; refresh tokens are valid for 90 days after their last use. When Webex returns a new refresh token, the integration keeps it in its cursor and uses it from then on, across Agent restarts. If that token is rejected, the integration falls back to the refresh token configured in the policy.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Cisco Webex Control Hub** and select it.
3. Click **Add Cisco Webex Control Hub**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Admin audit events

Administrative actions performed in Control Hub.

An example event for `admin_audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.000Z",
    "agent": {
        "ephemeral_id": "115d178e-ae73-4227-aae1-18fb0985c64e",
        "id": "80ede7ed-5ce4-475c-bea6-b568a9ccc751",
        "name": "elastic-agent-49004",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "cloud": {
        "account": {
            "id": "96b5535a-8e1b-448b-974c-c1578875a490"
        },
        "instance": {
            "id": "be019fbb-70bb-4188-aa3f-3c2256522cbc",
            "name": "4CBjTgWNfVN7CF"
        },
        "machine": {
            "type": "Standard_D4ads_v5"
        },
        "provider": "azure",
        "region": "westus2",
        "service": {
            "name": "Virtual Machines"
        }
    },
    "data_stream": {
        "dataset": "webex.admin_audit",
        "namespace": "15198",
        "type": "logs"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "80ede7ed-5ce4-475c-bea6-b568a9ccc751",
        "snapshot": false,
        "version": "9.4.0"
    },
    "event": {
        "action": "an-admin-role-was-assigned-to-a-user",
        "agent_id_status": "verified",
        "category": [
            "configuration",
            "iam"
        ],
        "dataset": "webex.admin_audit",
        "id": "MjAyNi0xMi0wMVQxMDowMDowMC4wMDBa",
        "ingested": "2026-12-17T19:21:06Z",
        "kind": "event",
        "module": "webex",
        "type": [
            "change"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "An admin role was assigned to a user.",
    "organization": {
        "id": "Y2lzY29zcGFyazovL3VzL09SR0FOSVpBVElPTi9leGFtcGxl",
        "name": "Example Corp"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "jane@example.com",
            "Jane Doe"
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
                "lat": 40.416389987803996,
                "lon": -3.702500034123659
            },
            "region_iso_code": "ES-M",
            "region_name": "Madrid"
        },
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "webex-admin_audit"
    ],
    "user": {
        "email": "jane@example.com",
        "id": "Y2lzY29zcGFyazovL3VzL1BFT1BMRS9hZG1pbg",
        "name": "Jane Doe"
    },
    "user_agent": {
        "original": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
    },
    "webex": {
        "admin_audit": {
            "created": "2026-12-01T10:00:00.000Z",
            "data": {
                "action_text": "Jane Doe assigned role Full Administrator to John Smith",
                "admin_roles": "Full_Admin",
                "event_category": "USERS",
                "target_id": "Y2lzY29zcGFyazovL3VzL1BFT1BMRS9qc21pdGg",
                "target_name": "John Smith",
                "target_org_id": "Y2lzY29zcGFyazovL3VzL09SR0FOSVpBVElPTi9leGFtcGxl",
                "target_org_name": "Example Corp",
                "target_type": "User",
                "tracking_id": "ATLAS_8f1c2d3e"
            }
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
| webex.admin_audit.created | Time at which the audited administrative action happened. | date |
| webex.admin_audit.data.action_text | Human-readable sentence describing the administrative action, including actor and target. | keyword |
| webex.admin_audit.data.admin_roles | Administrator roles held by the actor when the action was performed. | keyword |
| webex.admin_audit.data.event_category | Webex category of the administrative event, such as USERS or COMPLIANCE. | keyword |
| webex.admin_audit.data.target_id | Identifier of the object the action was performed on. | keyword |
| webex.admin_audit.data.target_name | Display name of the object the action was performed on. | keyword |
| webex.admin_audit.data.target_org_id | Identifier of the organization that owns the target object. | keyword |
| webex.admin_audit.data.target_org_name | Name of the organization that owns the target object. | keyword |
| webex.admin_audit.data.target_type | Type of the object the action was performed on, such as User or ComplianceExport. | keyword |
| webex.admin_audit.data.tracking_id | Webex tracking ID of the request that caused the event. | keyword |


### Security audit events

User sign-in and sign-out events.

An example event for `security_audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T09:58:00.000Z",
    "agent": {
        "ephemeral_id": "2c97eac9-503a-4c8e-9fa5-a3234ffd44bf",
        "id": "1b35009a-7364-4aad-ba68-e739f5209421",
        "name": "elastic-agent-78644",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "cloud": {
        "account": {
            "id": "96b5535a-8e1b-448b-974c-c1578875a490"
        },
        "instance": {
            "id": "be019fbb-70bb-4188-aa3f-3c2256522cbc",
            "name": "4CBjTgWNfVN7CF"
        },
        "machine": {
            "type": "Standard_D4ads_v5"
        },
        "provider": "azure",
        "region": "westus2",
        "service": {
            "name": "Virtual Machines"
        }
    },
    "data_stream": {
        "dataset": "webex.security_audit",
        "namespace": "17935",
        "type": "logs"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "1b35009a-7364-4aad-ba68-e739f5209421",
        "snapshot": false,
        "version": "9.4.0"
    },
    "event": {
        "action": "logged-in",
        "agent_id_status": "verified",
        "category": [
            "authentication"
        ],
        "dataset": "webex.security_audit",
        "id": "c2VjLTIwMjYtMTItMDEtMTA6MDA6MDA",
        "ingested": "2026-12-17T19:21:53Z",
        "kind": "event",
        "module": "webex",
        "outcome": "success",
        "type": [
            "info",
            "start"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "A user logged in",
    "organization": {
        "id": "Y2lzY29zcGFyazovL3VzL09SR0FOSVpBVElPTi9leGFtcGxl",
        "name": "Example Corp"
    },
    "related": {
        "ip": [
            "198.51.100.30"
        ],
        "user": [
            "john@example.com",
            "John Smith"
        ]
    },
    "source": {
        "as": {
            "number": 64501,
            "organization": {
                "name": "Documentation ASN"
            }
        },
        "geo": {
            "city_name": "Amsterdam",
            "continent_name": "Europe",
            "country_iso_code": "NL",
            "country_name": "Netherlands",
            "location": {
                "lat": 52.37403995823115,
                "lon": 4.889689916744828
            },
            "region_iso_code": "NL-NH",
            "region_name": "North Holland"
        },
        "ip": "198.51.100.30"
    },
    "tags": [
        "forwarded",
        "webex-security_audit"
    ],
    "user": {
        "email": "john@example.com",
        "id": "Y2lzY29zcGFyazovL3VzL1BFT1BMRS9qc21pdGg",
        "name": "John Smith"
    },
    "user_agent": {
        "original": "Webex/44.12 (Windows)"
    },
    "webex": {
        "security_audit": {
            "created": "2026-12-01T09:58:00.000Z",
            "data": {
                "actor_client_name": "Webex App",
                "event_category": "Logins",
                "tracking_id": "NATIVE_1a2b3c"
            }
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
| webex.security_audit.created | Time at which the sign-in or sign-out happened. | date |
| webex.security_audit.data.actor_client_name | Name of the Webex client used to sign in or out, such as Webex App. | keyword |
| webex.security_audit.data.event_category | Webex category of the security event, such as Logins or Logouts. | keyword |
| webex.security_audit.data.tracking_id | Webex tracking ID of the request that caused the event. | keyword |

