# Oracle Cloud Infrastructure Audit Integration

The Oracle Cloud Infrastructure (OCI) Audit integration collects every OCI control plane API call (who did what, from
where, on which resource and with which result) from the OCI Audit service. A Connector Hub sends the `_Audit` log group to an OCI
Stream, which Elastic Agent reads through the Kafka-compatible API, so no custom code or function is needed.

## What you can do with it

- Audit every Oracle Cloud API call: who, from where, on which resource.
- Detect IAM policy changes and resource deletions.
- Investigate failed API calls and unusual user agents.

## Data streams

- **`audit`**: OCI audit events (CloudEvents envelope written by the Connector Hub).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Create a **Stream** (Analytics & AI > Messaging > Streaming) and note its stream pool OCID and Kafka endpoint.
2. Create a **Connector** (Observability & Management > Connector Hub) with source **Logging**, log group `_Audit` (include subcompartments) and target the stream.
3. Create a user (or use an existing one) in a group allowed to `use stream-pull` on the stream pool, and generate an **auth token**.
4. In the integration, set the bootstrap server, the stream name as topic, username `<tenancy>/<user>/<stream pool OCID>` and the auth token as password.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Oracle Cloud Infrastructure Audit** and select it.
3. Click **Add Oracle Cloud Infrastructure Audit**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

OCI audit events (CloudEvents envelope written by the Connector Hub).

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.123Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "cloud": {
        "account": {
            "id": "ocid1.tenancy.oc1..aaaaaaaaexampletenancy000000000000000000000000000000"
        },
        "availability_zone": "AD1",
        "provider": "oracle"
    },
    "data_stream": {
        "dataset": "oci.audit",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "8.17.0"
    },
    "elastic_agent": {
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "snapshot": false,
        "version": "9.1.0"
    },
    "event": {
        "action": "TerminateInstance",
        "category": [
            "configuration"
        ],
        "dataset": "oci.audit",
        "id": "TerminateInstance-2026-12-01T10:00:00.123Z",
        "kind": "event",
        "module": "oci",
        "outcome": "success",
        "provider": "com.oraclecloud.ComputeApi.TerminateInstance",
        "type": [
            "deletion"
        ]
    },
    "http": {
        "request": {
            "id": "csid0123456789abcdef/0123456789abcdef",
            "method": "DELETE"
        },
        "response": {
            "status_code": 204
        }
    },
    "input": {
        "type": "kafka"
    },
    "oci": {
        "audit": {
            "data": {
                "availability_domain": "AD1",
                "compartment_id": "ocid1.compartment.oc1..aaaaaaaaexamplecompartment00000000000000000000000000",
                "compartment_name": "prod",
                "event_name": "TerminateInstance",
                "identity": {
                    "auth_type": "natv",
                    "ip_address": "203.0.113.40",
                    "principal_id": "ocid1.user.oc1..aaaaaaaaexampleuser0000000000000000000000000000000",
                    "principal_name": "jane.doe@example.com",
                    "tenant_id": "ocid1.tenancy.oc1..aaaaaaaaexampletenancy000000000000000000000000000000",
                    "user_agent": "Oracle-JavaSDK/3.40.0"
                },
                "request": {
                    "action": "DELETE",
                    "headers": {
                        "opc-request-id": [
                            "0123456789abcdef"
                        ]
                    },
                    "id": "csid0123456789abcdef/0123456789abcdef",
                    "path": "/20160918/instances/ocid1.instance.oc1.eu-paris-1.anrwiexample"
                },
                "resource_name": "web-01",
                "response": {
                    "response_time": "2026-12-01T10:00:00.123Z",
                    "status": "204"
                }
            },
            "dataschema": "2.0",
            "id": "TerminateInstance-2026-12-01T10:00:00.123Z",
            "oracle": {
                "compartmentid": "ocid1.compartment.oc1..aaaaaaaaexamplecompartment00000000000000000000000000",
                "ingestedtime": "2026-12-01T10:00:00.123Z",
                "loggroupid": "_Audit",
                "tenantid": "ocid1.tenancy.oc1..aaaaaaaaexampletenancy000000000000000000000000000000"
            },
            "source": "web-01",
            "specversion": "1.0",
            "time": "2026-12-01T10:00:00.123Z",
            "type": "com.oraclecloud.ComputeApi.TerminateInstance"
        }
    },
    "related": {
        "ip": [
            "203.0.113.40"
        ],
        "user": [
            "jane.doe@example.com",
            "ocid1.user.oc1..aaaaaaaaexampleuser0000000000000000000000000000000"
        ]
    },
    "source": {
        "ip": "203.0.113.40"
    },
    "tags": [
        "forwarded",
        "oci-audit"
    ],
    "url": {
        "path": "/20160918/instances/ocid1.instance.oc1.eu-paris-1.anrwiexample"
    },
    "user": {
        "id": "ocid1.user.oc1..aaaaaaaaexampleuser0000000000000000000000000000000",
        "name": "jane.doe@example.com"
    },
    "user_agent": {
        "original": "Oracle-JavaSDK/3.40.0"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| oci.audit.data.availability_domain | Availability domain as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.compartment_id | Compartment id as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.compartment_name | Compartment name as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.event_name | Event name as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.identity.auth_type | Auth type as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.identity.ip_address | Ip address as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.identity.principal_id | Principal id as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.identity.principal_name | Principal name as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.identity.tenant_id | Tenant id as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.identity.user_agent | User agent as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.request.action | Action as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.request.headers | Headers as reported by Oracle Cloud Infrastructure. | flattened |
| oci.audit.data.request.id | Id as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.request.path | Path as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.resource_name | Resource name as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.response.response_time | Response time as reported by Oracle Cloud Infrastructure. | date |
| oci.audit.data.response.status | Status as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.data.state_change | State change as reported by Oracle Cloud Infrastructure. | flattened |
| oci.audit.dataschema | Dataschema as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.id | Id as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.oracle.compartmentid | Compartmentid as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.oracle.ingestedtime | Ingestedtime as reported by Oracle Cloud Infrastructure. | date |
| oci.audit.oracle.loggroupid | Loggroupid as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.oracle.tenantid | Tenantid as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.source | Source as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.specversion | Specversion as reported by Oracle Cloud Infrastructure. | keyword |
| oci.audit.time | Time as reported by Oracle Cloud Infrastructure. | date |
| oci.audit.type | Type as reported by Oracle Cloud Infrastructure. | keyword |

