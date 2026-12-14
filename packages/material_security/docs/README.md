# Material Security Integration

The Material Security integration receives the events that Material pushes through an **event subscription**
(webhook) — the delivery method Material documents for SIEMs:

- **Issue Change**: phishing, account takeover, malware and data-loss detections (issues) when they are created or change status,
  with severity, the affected account and the remediation applied to messages.
- **Audit Log Updated**: administrator and analyst activity in Material (sign-ins, remediations, sensitivity and configuration changes,
  role and API changes), with actor, target and before/after values.

The deprecated *New Case Created* event is not supported (Material recommends Issue Change and Audit Log Updated instead).

## What you can do with it

- Alert on phishing, account takeover and data-loss detections in Google Workspace and Microsoft 365.
- Audit analyst remediations (quarantine, account lockdown) and admin changes.
- Correlate email detections with identity and endpoint data.

## Data streams

- **`event`**: Issue changes and audit logs pushed by Material Security.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Material Security event subscriptions (webhook) with the `Issue Change` and `Audit Log Updated` events.

## Setup

1. Expose the Elastic Agent HTTP endpoint (listen address, port and URL path of this integration) over HTTPS — configure the TLS
   settings, or put it behind a reverse proxy.
2. Choose a long random token and set **Secret value** to `Bearer <token>`.
3. In Material go to **Integrations > SIEM**, create an event subscription pointing to `https://<agent-host>:<port>/<path>` with the
   header `Authorization: Bearer <token>`, and subscribe to **Issue Change** and **Audit Log Updated**.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Material Security** and select it.
3. Click **Add Material Security**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Events

Issue changes and audit logs pushed by Material Security.

An example event for `event` looks as following:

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
    "data_stream": {
        "dataset": "material_security.event",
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
        "action": "issue-open",
        "category": [
            "email",
            "threat"
        ],
        "dataset": "material_security.event",
        "id": "evt-0001",
        "kind": "alert",
        "module": "material_security",
        "severity": 73,
        "type": [
            "indicator"
        ]
    },
    "input": {
        "type": "http_endpoint"
    },
    "material_security": {
        "event": {
            "account": {
                "email": "jane@example.com",
                "u_acct_id": "acct_1042"
            },
            "after": {
                "status": "OPEN"
            },
            "before": {
                "status": "NEW"
            },
            "event_id": "evt-0001",
            "issue": {
                "detection_id": "det_phish_credential_harvest",
                "id": "iss_7f3a2c",
                "severity": "HIGH",
                "status": "OPEN"
            },
            "message_change": {
                "action": "quarantined",
                "message_count": 37
            },
            "tenant": {
                "u_domain_id": "dom_example"
            },
            "timestamp": "2026-12-01T10:00:00.123Z",
            "type": "Issue Change"
        }
    },
    "related": {
        "user": [
            "jane@example.com"
        ]
    },
    "rule": {
        "id": "det_phish_credential_harvest"
    },
    "tags": [
        "forwarded",
        "material_security-event"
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
| material_security.event.account.email | Email as reported by Material Security. | keyword |
| material_security.event.account.u_acct_id | U acct id as reported by Material Security. | keyword |
| material_security.event.after | After as reported by Material Security. | flattened |
| material_security.event.audit_log.action | Audited action. | keyword |
| material_security.event.audit_log.actor.ip | Ip as reported by Material Security. | keyword |
| material_security.event.audit_log.actor.realm | Realm as reported by Material Security. | keyword |
| material_security.event.audit_log.actor.system | System as reported by Material Security. | boolean |
| material_security.event.audit_log.actor.user.email | Email as reported by Material Security. | keyword |
| material_security.event.audit_log.actor.user.name | Name as reported by Material Security. | keyword |
| material_security.event.audit_log.category | Category as reported by Material Security. | keyword |
| material_security.event.audit_log.change | Change as reported by Material Security. | flattened |
| material_security.event.audit_log.error.message | Message as reported by Material Security. | keyword |
| material_security.event.audit_log.error.type | Type as reported by Material Security. | keyword |
| material_security.event.audit_log.target | Target as reported by Material Security. | flattened |
| material_security.event.before | Before as reported by Material Security. | flattened |
| material_security.event.event_id | Event id as reported by Material Security. | keyword |
| material_security.event.get_material_base_url.url | Url as reported by Material Security. | keyword |
| material_security.event.issue.detection_id | Material detection that raised the issue. | keyword |
| material_security.event.issue.id | Id as reported by Material Security. | keyword |
| material_security.event.issue.severity | Severity as reported by Material Security. | keyword |
| material_security.event.issue.status | Status as reported by Material Security. | keyword |
| material_security.event.message_change | Changes applied to the messages of the issue (remediation). | flattened |
| material_security.event.org_id | Org id as reported by Material Security. | keyword |
| material_security.event.tenant.u_domain_id | U domain id as reported by Material Security. | keyword |
| material_security.event.timestamp | Timestamp as reported by Material Security. | date |
| material_security.event.type | Event subscription type (Issue Change). | keyword |
| material_security.event.u_domain_id | U domain id as reported by Material Security. | keyword |

