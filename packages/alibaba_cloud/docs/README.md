# Alibaba Cloud ActionTrail Integration

The Alibaba Cloud ActionTrail integration collects API calls and console sign-ins across your Alibaba Cloud accounts.
ActionTrail delivers the trail to a Simple Log Service (SLS) Logstore, and Elastic Agent consumes it through the
[Kafka-compatible SLS endpoint](https://www.alibabacloud.com/help/en/sls/user-guide/use-kafka-protocol-to-consume-logs).

## What you can do with it

- Audit Alibaba Cloud API calls and console sign-ins across accounts.
- Detect RAM policy changes and permission errors.
- Investigate resource deletions by user, access key and source IP.

## Data streams

- **`actiontrail`**: ActionTrail API calls and console sign-ins.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In ActionTrail create a trail (all regions, read and write events) delivered to an SLS project and Logstore.
2. Create a RAM user with the `AliyunLogReadOnlyAccess` policy (or a policy limited to that Logstore) and an AccessKey pair.
3. In the integration set the endpoint `<project>.<region>.log.aliyuncs.com:10012`, topic = Logstore name, username = project name,
   password = `<AccessKey ID>#<AccessKey Secret>`. TLS is enabled by default.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Alibaba Cloud ActionTrail** and select it.
3. Click **Add Alibaba Cloud ActionTrail**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### ActionTrail events

ActionTrail API calls and console sign-ins.

An example event for `actiontrail` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "alibaba_cloud": {
        "actiontrail": {
            "acs_region": "eu-central-1",
            "additional_event_data": {
                "login_account": "jane.doe@1234567890123456.onaliyun.com",
                "mfa_used": "true"
            },
            "event_id": "5C2E0F3A-50857178-4A7B-9C1D",
            "event_name": "ConsoleSignin",
            "event_source": "signin.aliyun.com",
            "event_time": "2026-12-01T10:00:00Z",
            "event_type": "ConsoleSignin",
            "event_version": "1",
            "is_global": false,
            "request_id": "8A1B2C3D-0000-4000-8000-000000000001",
            "service_name": "Signin",
            "source_ip_address": "203.0.113.50",
            "user_agent": "AlibabaCloud (Linux) Terraform/1.9.0",
            "user_identity": {
                "access_key_id": "LTAI5tExampleKeyId000000",
                "account_id": "1234567890123456",
                "principal_id": "203000000000000001",
                "type": "ram-user",
                "user_name": "jane.doe"
            }
        }
    },
    "cloud": {
        "account": {
            "id": "1234567890123456"
        },
        "provider": "alibaba_cloud",
        "region": "eu-central-1"
    },
    "data_stream": {
        "dataset": "alibaba_cloud.actiontrail",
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
        "action": "ConsoleSignin",
        "category": [
            "configuration",
            "authentication"
        ],
        "dataset": "alibaba_cloud.actiontrail",
        "id": "5C2E0F3A-50857178-4A7B-9C1D",
        "kind": "event",
        "module": "alibaba_cloud",
        "outcome": "success",
        "provider": "signin.aliyun.com",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "kafka"
    },
    "related": {
        "ip": [
            "203.0.113.50"
        ],
        "user": [
            "jane.doe",
            "203000000000000001"
        ]
    },
    "source": {
        "ip": "203.0.113.50"
    },
    "tags": [
        "forwarded",
        "alibaba_cloud-actiontrail"
    ],
    "user": {
        "id": "203000000000000001",
        "name": "jane.doe"
    },
    "user_agent": {
        "original": "AlibabaCloud (Linux) Terraform/1.9.0"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| alibaba_cloud.actiontrail.acs_region | Acs region as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.additional_event_data | Additional event data as reported by Alibaba Cloud ActionTrail. | flattened |
| alibaba_cloud.actiontrail.error_code | Error code as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.error_message | Error message as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.event_id | Event id as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.event_name | Event name as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.event_source | Event source as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.event_time | Event time as reported by Alibaba Cloud ActionTrail. | date |
| alibaba_cloud.actiontrail.event_type | Event type as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.event_version | Event version as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.is_global | Is global as reported by Alibaba Cloud ActionTrail. | boolean |
| alibaba_cloud.actiontrail.request_id | Request id as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.request_parameters | Request parameters as reported by Alibaba Cloud ActionTrail. | flattened |
| alibaba_cloud.actiontrail.service_name | Service name as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.source_ip_address | Source ip address as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.user_agent | User agent as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.user_identity.access_key_id | Access key id as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.user_identity.account_id | Account id as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.user_identity.principal_id | Principal id as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.user_identity.type | Type as reported by Alibaba Cloud ActionTrail. | keyword |
| alibaba_cloud.actiontrail.user_identity.user_name | User name as reported by Alibaba Cloud ActionTrail. | keyword |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

