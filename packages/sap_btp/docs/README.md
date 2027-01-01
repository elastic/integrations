# SAP BTP Integration

The SAP BTP integration collects the **audit logs** of a subaccount of SAP Business Technology Platform, in the Cloud Foundry environment, with the [Audit Log Retrieval API](https://help.sap.com/docs/btp/sap-business-technology-platform/audit-log-retrieval-api-usage-for-subaccounts-in-cloud-foundry-environment):

- **Security events**: sign-ins and refused access.
- **Configuration changes**: for example role collections given to users, and identity providers.
- **Data access and data modification**: who read or changed personal data in the applications that log it.

It does not collect the Security Audit Log of ABAP systems, such as SAP S/4HANA.

## What you can do with it

- Alert when an administrator role collection is given to a user.
- Find repeated refused sign-ins across subaccounts.
- Follow new, changed and deleted identity providers.

## Data streams

- **`audit`**: Audit logs of the subaccount.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

The Audit Log Retrieval API version 2 for subaccounts in the Cloud Foundry environment.

## Setup

1. In your Cloud Foundry space create an instance of the `auditlog-management` service with the `default` plan: `cf create-service auditlog-management default elastic-auditlog`.
2. Create a service key: `cf create-service-key elastic-auditlog elastic-key`.
3. Show it with `cf service-key elastic-auditlog elastic-key` and fill in **Audit Log URL** (`url`), **Token URL** (`uaa.url`), **Client ID** (`uaa.clientid`) and **Client Secret** (`uaa.clientsecret`).
4. Add one integration policy per subaccount.

SAP recommends to create a new service key at least every 90 days. Service keys with an X.509 certificate instead of a client secret are not supported yet.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **SAP BTP** and select it.
3. Click **Add SAP BTP**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- SAP BTP gives audit logs some minutes late. If records are missing, raise **Collection Delay**.
- SAP keeps audit logs for 90 days by default. A longer initial interval does not return more.
- Each collection is itself recorded by SAP BTP, as a sign-in and a data access event of the client of the service key.
- An error `403` means that the service key does not belong to an `auditlog-management` instance.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit logs

Audit logs of the subaccount.

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.239Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.4.0"
    },
    "data_stream": {
        "dataset": "sap_btp.audit",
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
        "action": "security-events",
        "category": [
            "authentication"
        ],
        "dataset": "sap_btp.audit",
        "id": "e3a533c1-57b3-42b5-b514-8934ec5b6001",
        "kind": "event",
        "module": "sap_btp",
        "outcome": "success",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "ClientAuthenticationSuccess ('Client authentication success'): principal=sb-app!b3034, origin=[remoteAddress=203.0.113.10, clientId=sb-app!b3034], identityZoneId=[c6da83a8-dc72-4374-b8f7-42b37a990001]",
    "organization": {
        "id": "c6da83a8-dc72-4374-b8f7-42b37a990001"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "sb-app!b3034"
        ]
    },
    "sap_btp": {
        "audit": {
            "als_service_id": "c18f9b6d-a8af-431c-a187-749ebc590001",
            "app_or_service_id": "5fb40c3a-d36a-42c7-adc8-e4abd83d0001",
            "message": {
                "category": "audit.security-events",
                "event": {
                    "level": "INFO",
                    "message": "ClientAuthenticationSuccess ('Client authentication success'): principal=sb-app!b3034, origin=[remoteAddress=203.0.113.10, clientId=sb-app!b3034], identityZoneId=[c6da83a8-dc72-4374-b8f7-42b37a990001]",
                    "msgId": "a2cf08ee-eedd-455b-bbd6-400d6b610001",
                    "msgNo": 1,
                    "version": "1.0"
                },
                "id": "cb046a0f-cc23-406b-a1d2-22ee6cf80001",
                "ip": "10.0.0.15",
                "tenant": "c6da83a8-dc72-4374-b8f7-42b37a990001",
                "time": "2026-12-01T10:00:00.239Z",
                "user": "sb-app!b3034",
                "uuid": "e3a533c1-57b3-42b5-b514-8934ec5b6001"
            },
            "org_id": "82f1da92-e5b3-4cc5-8c90-964165af0001",
            "space_id": "82f1da92-e5b3-4cc5-8c90-964165af0002",
            "time": "2026-12-01T10:00:00.239Z"
        }
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "sap_btp-audit"
    ],
    "user": {
        "name": "sb-app!b3034"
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
| sap_btp.audit.als_service_id | ID of the instance of the audit log service. | keyword |
| sap_btp.audit.app_or_service_id | ID of the application or service that wrote the record. | keyword |
| sap_btp.audit.message.attributes | Attributes that were read or changed, with their old and new values. | flattened |
| sap_btp.audit.message.category | Category as reported by SAP BTP. | keyword |
| sap_btp.audit.message.data_subject | Person or account that the data is about. | flattened |
| sap_btp.audit.message.event | Content of a security event. Its fields depend on the application. | flattened |
| sap_btp.audit.message.id | Id as reported by SAP BTP. | keyword |
| sap_btp.audit.message.ip | IP address given by the application. It can be an internal address. | keyword |
| sap_btp.audit.message.object | Object that was read or changed. | flattened |
| sap_btp.audit.message.tenant | Tenant as reported by SAP BTP. | keyword |
| sap_btp.audit.message.time | Time as reported by SAP BTP. | date |
| sap_btp.audit.message.user | User as reported by SAP BTP. | keyword |
| sap_btp.audit.message.uuid | Uuid as reported by SAP BTP. | keyword |
| sap_btp.audit.org_id | ID of the Cloud Foundry organization. | keyword |
| sap_btp.audit.space_id | ID of the Cloud Foundry space. | keyword |
| sap_btp.audit.time | Time of the record. | date |

