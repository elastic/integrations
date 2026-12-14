# Hoxhunt Integration

The Hoxhunt integration collects **incidents** from Hoxhunt Respond through the
[Hoxhunt external GraphQL API](https://app.hoxhunt.com/docs/graphql-external/). An incident groups the suspicious emails that
employees reported with the Hoxhunt button: number of reports, escalation, SOC classification and state. User-reported phishing
is often the first signal of a campaign; with incidents in Elastic you can pivot from a reported email to the clicks, sign-ins and
endpoint activity that followed. A valid Incident Orchestration (Respond) license is required.

## What you can do with it

- Bring user-reported phishing incidents into the SOC queue.
- Pivot from a reported campaign to clicks, sign-ins and endpoint activity.
- Follow escalations and SOC classifications over time.

## Data streams

- **`incident`**: Hoxhunt Respond incidents (created or updated).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Sign in to [admin.hoxhunt.com](https://admin.hoxhunt.com) with the **Admin** or **Role Management Admin** role.
2. Go to **Account settings > Access tokens**, click **Create a new token** and copy it (it is shown once).
3. Tokens belong to the admin who created them: if that admin is removed, create a new token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Hoxhunt** and select it.
3. Click **Add Hoxhunt**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Incidents

Hoxhunt Respond incidents (created or updated).

An example event for `incident` looks as following:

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
        "dataset": "hoxhunt.incident",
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
        "action": "open",
        "category": [
            "email",
            "threat"
        ],
        "created": "2026-12-01T09:00:00.000Z",
        "dataset": "hoxhunt.incident",
        "id": "INC-1042",
        "kind": "alert",
        "module": "hoxhunt",
        "reference": "https://admin.hoxhunt.com/response/incidents/6750a1b2c3d4e5f6a7b8c901",
        "severity": 73,
        "type": [
            "indicator"
        ]
    },
    "hoxhunt": {
        "incident": {
            "_id": "6750a1b2c3d4e5f6a7b8c901",
            "created_at": "2026-12-01T09:00:00.000Z",
            "escalation": {
                "escalated_at": "2026-12-01T09:30:00.000Z",
                "reason": "Threat count above 10"
            },
            "first_reported_at": "2026-12-01T09:00:00.000Z",
            "global_threat_count": 160,
            "has_sensitive_information": false,
            "human_readable_id": "INC-1042",
            "last_reported_at": "2026-12-01T09:45:00.000Z",
            "policy_name": "Campaign",
            "severity": "MAJOR",
            "state": "OPEN",
            "threat_count": 14,
            "updated_at": "2026-12-01T10:00:00.000Z",
            "web_ui_url": "https://admin.hoxhunt.com/response/incidents/6750a1b2c3d4e5f6a7b8c901"
        }
    },
    "input": {
        "type": "cel"
    },
    "message": "Hoxhunt incident INC-1042 (Campaign): 14 reports",
    "rule": {
        "name": "Campaign"
    },
    "tags": [
        "forwarded",
        "hoxhunt-incident"
    ]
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
| hoxhunt.incident._id |  id as reported by Hoxhunt. | keyword |
| hoxhunt.incident.created_at | Created at as reported by Hoxhunt. | date |
| hoxhunt.incident.escalation.escalated_at | Escalated at as reported by Hoxhunt. | date |
| hoxhunt.incident.escalation.reason | Reason as reported by Hoxhunt. | keyword |
| hoxhunt.incident.first_reported_at | First reported at as reported by Hoxhunt. | date |
| hoxhunt.incident.global_threat_count | Related threats across the whole Hoxhunt network. | long |
| hoxhunt.incident.has_sensitive_information | Has sensitive information as reported by Hoxhunt. | boolean |
| hoxhunt.incident.human_readable_id | Human readable id as reported by Hoxhunt. | keyword |
| hoxhunt.incident.last_reported_at | Last reported at as reported by Hoxhunt. | date |
| hoxhunt.incident.policy_name | Policy name as reported by Hoxhunt. | keyword |
| hoxhunt.incident.severity | Severity as reported by Hoxhunt. | keyword |
| hoxhunt.incident.soc_classification | Classification set by the SOC (for example MALICIOUS, SPAM, SAFE). | keyword |
| hoxhunt.incident.state | State as reported by Hoxhunt. | keyword |
| hoxhunt.incident.threat_count | Number of reported emails in the incident. | long |
| hoxhunt.incident.updated_at | Updated at as reported by Hoxhunt. | date |
| hoxhunt.incident.web_ui_url | Web ui url as reported by Hoxhunt. | keyword |
| input.type | Type of filebeat input. | keyword |

