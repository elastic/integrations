# Buildkite Integration

The Buildkite integration collects the organization **audit log** from the
[Buildkite audit events API](https://buildkite.com/docs/apis/rest-api/organizations/audit-events): member and team changes,
pipeline and cluster changes, API token and SSO settings, agent token creation. CI/CD systems hold deployment credentials, so
their configuration changes are a common target in supply-chain attacks. This integration addresses
[elastic/integrations#18165](https://github.com/elastic/integrations/issues/18165).

## What you can do with it

- Detect new admins, team changes and new API tokens in the CI/CD organization.
- Audit pipeline and cluster changes that could alter deployments.
- Investigate supply-chain activity per user and IP address.

## Data streams

- **`audit`**: Organization audit log events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Buildkite Pipelines on the Enterprise plan (the audit log is an Enterprise feature).

## Setup

1. In Buildkite, as an organization administrator, open **Personal Settings > API Access Tokens** and create a token with the `read_audit_events` scope for your organization.
2. Copy your organization slug from the URL `https://buildkite.com/<slug>`.
3. The API returns events newest first; the integration keeps a time cursor and only reads pages until it reaches events it already collected.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Buildkite** and select it.
3. Click **Add Buildkite**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit events

Organization audit log events.

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:05:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "buildkite": {
        "audit": {
            "actor": {
                "name": "Jane Doe",
                "type": "User",
                "uuid": "01234567-89ab-4cde-8f01-23456789abcd"
            },
            "context": {
                "request_ip": "203.0.113.10",
                "request_user_agent": "Mozilla/5.0",
                "type": "WebContext"
            },
            "data": {
                "role": "admin"
            },
            "graphql_id": "QXVkaXRFdmVudC0tLTAxOTMxZmE3",
            "occurred_at": "2026-12-01T10:05:00.000Z",
            "subject": {
                "name": "sam@example.com",
                "type": "OrganizationMember",
                "uuid": "22345678-9abc-4def-8012-3456789abcde"
            },
            "type": "OrganizationMemberUpdatedEvent",
            "url": "https://api.buildkite.com/v2/organizations/example-org/audit_events/01931fa7-b1c0-7abc-8abc-0123456789ab",
            "uuid": "01931fa7-b1c0-7abc-8abc-0123456789ab"
        }
    },
    "data_stream": {
        "dataset": "buildkite.audit",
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
        "action": "OrganizationMemberUpdatedEvent",
        "category": [
            "configuration",
            "iam"
        ],
        "dataset": "buildkite.audit",
        "id": "01931fa7-b1c0-7abc-8abc-0123456789ab",
        "kind": "event",
        "module": "buildkite",
        "reference": "https://api.buildkite.com/v2/organizations/example-org/audit_events/01931fa7-b1c0-7abc-8abc-0123456789ab",
        "type": [
            "change"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "OrganizationMemberUpdatedEvent on OrganizationMember sam@example.com",
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "Jane Doe",
            "01234567-89ab-4cde-8f01-23456789abcd"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "buildkite-audit"
    ],
    "user": {
        "id": "01234567-89ab-4cde-8f01-23456789abcd",
        "name": "Jane Doe"
    },
    "user_agent": {
        "original": "Mozilla/5.0"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| buildkite.audit.actor.name | Name as reported by Buildkite. | keyword |
| buildkite.audit.actor.type | Type as reported by Buildkite. | keyword |
| buildkite.audit.actor.uuid | Uuid as reported by Buildkite. | keyword |
| buildkite.audit.context.api_access_token_uuid | Api access token uuid as reported by Buildkite. | keyword |
| buildkite.audit.context.api_auth_type | Api auth type as reported by Buildkite. | keyword |
| buildkite.audit.context.request_ip | Request ip as reported by Buildkite. | keyword |
| buildkite.audit.context.request_user_agent | Request user agent as reported by Buildkite. | keyword |
| buildkite.audit.context.type | Context of the request: WebContext or APIContext. | keyword |
| buildkite.audit.data | Event-specific details. | flattened |
| buildkite.audit.graphql_id | GraphQL ID of the audit event. | keyword |
| buildkite.audit.occurred_at | Occurred at as reported by Buildkite. | date |
| buildkite.audit.subject.name | Name as reported by Buildkite. | keyword |
| buildkite.audit.subject.type | Type of the entity acted upon. | keyword |
| buildkite.audit.subject.uuid | Uuid as reported by Buildkite. | keyword |
| buildkite.audit.type | Audit event type in class-style form (for example PipelineUpdatedEvent). | keyword |
| buildkite.audit.url | Url as reported by Buildkite. | keyword |
| buildkite.audit.uuid | Uuid as reported by Buildkite. | keyword |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

