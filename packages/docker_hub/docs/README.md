# Docker Hub Integration

The Docker Hub integration collects the **audit log** of a Docker organization: image pushes, repository, team, member, single sign-on and access token changes, from the [Docker Hub API](https://docs.docker.com/reference/api/hub/latest/). It is about the registry; the existing Docker integration collects metrics and logs of the Docker engine.

## What you can do with it

- See who pushed which image and tag, and when.
- Detect deleted repositories and new access tokens.
- Audit team and member changes of the organization.

## Data streams

- **`audit`**: Audit log events of the Docker organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

Audit logs need a Docker Team or Business subscription.

1. Open **Docker Home > Admin Console > Access tokens**.
2. Create an organization access token that can read the audit logs.
3. Fill in the organization name and the token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Docker Hub** and select it.
3. Click **Add Docker Hub**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit log

Audit log events of the Docker organization.

An example event for `audit` looks as following:

```json
{
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "docker_hub.audit",
        "namespace": "default",
        "type": "logs"
    },
    "docker_hub": {
        "audit": {
            "account": "example",
            "action": "repo.tag.push",
            "action_description": "pushed the tag latest with the digest sha256:c1ae9c435032 to the repository example/web",
            "actor": "jdoe",
            "data": {
                "digest": "sha256:c1ae9c435032a276f80220c7d9b40f76266bbe79243d34f9cda30b76fe114dfa",
                "tag": "latest"
            },
            "name": "example/web",
            "timestamp": "2026-12-01T10:10:00Z"
        }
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
        "action": "repo.tag.push",
        "category": [
            "configuration",
            "package"
        ],
        "dataset": "docker_hub.audit",
        "kind": "event",
        "module": "docker_hub",
        "type": [
            "change",
            "creation"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "pushed the tag latest with the digest sha256:c1ae9c435032 to the repository example/web",
    "organization": {
        "name": "example"
    },
    "related": {
        "user": [
            "jdoe"
        ]
    },
    "tags": [
        "forwarded",
        "docker_hub-audit"
    ],
    "user": {
        "name": "jdoe"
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
| docker_hub.audit.account | Account as reported by Docker. | keyword |
| docker_hub.audit.action | Action as reported by Docker. | keyword |
| docker_hub.audit.action_description | Action description as reported by Docker. | keyword |
| docker_hub.audit.actor | Actor as reported by Docker. | keyword |
| docker_hub.audit.data | Details of the event, they depend on the action. | flattened |
| docker_hub.audit.name | Repository, organization or member concerned. | keyword |
| docker_hub.audit.timestamp | Timestamp as reported by Docker. | date |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

