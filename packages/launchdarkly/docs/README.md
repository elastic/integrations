# LaunchDarkly Integration

The LaunchDarkly integration collects the **audit log** of a LaunchDarkly account: changes to feature flags, segments, projects, members, roles and access tokens, from the [LaunchDarkly REST API](https://launchdarkly.com/docs/api/audit-log).

## What you can do with it

- Link a production incident to the flag that changed just before.
- Alert on new access tokens and role changes.
- Keep the change history beyond the retention of your plan.

## Data streams

- **`audit`**: Audit log entries of the LaunchDarkly account.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In LaunchDarkly go to **Settings > Authorization**.
2. Create an access token with the **Reader** role.
3. Use the URL of your LaunchDarkly instance (commercial, EU or federal).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **LaunchDarkly** and select it.
3. Click **Add LaunchDarkly**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit log

Audit log entries of the LaunchDarkly account.

An example event for `audit` looks as following:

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
    "data_stream": {
        "dataset": "launchdarkly.audit",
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
        "action": "turned on the flag",
        "category": [
            "configuration"
        ],
        "dataset": "launchdarkly.audit",
        "kind": "event",
        "module": "launchdarkly",
        "type": [
            "change"
        ]
    },
    "input": {
        "type": "cel"
    },
    "launchdarkly": {
        "audit": {
            "_account_id": "57be",
            "_id": "65a1",
            "_links": {
                "self": {
                    "href": "/api/v2/auditlog/65a1",
                    "type": "application/json"
                }
            },
            "accesses": [
                {
                    "action": "updateOn",
                    "resource": "proj/shop:env/production:flag/new-checkout"
                }
            ],
            "date": 1796119200000,
            "description": "- Turned on the flag",
            "kind": "flag",
            "member": {
                "_id": "569f",
                "email": "jane@example.com",
                "first_name": "Jane",
                "last_name": "Doe"
            },
            "name": "New checkout",
            "target": {
                "name": "New checkout",
                "resources": [
                    "proj/shop:env/production:flag/new-checkout"
                ]
            },
            "title": "Jane Doe turned on the flag New checkout in Production",
            "title_verb": "turned on the flag"
        }
    },
    "message": "Jane Doe turned on the flag New checkout in Production",
    "related": {
        "user": [
            "jane@example.com"
        ]
    },
    "tags": [
        "forwarded",
        "launchdarkly-audit"
    ],
    "user": {
        "email": "jane@example.com"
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
| launchdarkly.audit._account_id |  account id as reported by LaunchDarkly. | keyword |
| launchdarkly.audit._id |  id as reported by LaunchDarkly. | keyword |
| launchdarkly.audit._links.self.href | Href as reported by LaunchDarkly. | keyword |
| launchdarkly.audit._links.self.type | Type as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.accesses | Actions and resources of the change. | flattened |
| launchdarkly.audit.date | Date as reported by LaunchDarkly. | long |
| launchdarkly.audit.description | Description as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.kind | Kind of resource that was changed. | keyword |
| launchdarkly.audit.member._id |  id as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.member.email | Email as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.member.first_name | First name as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.member.last_name | Last name as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.name | Name as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.target.name | Name as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.target.resources | Resources as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.title | Title as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.title_verb | Title verb as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.token._id |  id as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.token.ending | Ending as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.token.name | Name as reported by LaunchDarkly. | keyword |
| launchdarkly.audit.token.service_token | Service token as reported by LaunchDarkly. | boolean |

