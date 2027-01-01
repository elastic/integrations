# Push Security Integration

The Push Security integration receives the [webhooks](https://developer.pushsecurity.com/webhooks-v1) of the Push Security browser security platform:

- **Detections**: phishing, stolen credentials, malware delivery, malicious browser extensions, blocked URLs and custom detections.
- **Controls**: warnings and blocks shown to users, for example on a phishing page or a file upload.
- **Activity**: sign-ins, file downloads and uploads, and messages to AI assistants.
- **Audit**: actions of the administrators of Push Security.
- **Entities**: accounts, applications, browsers, extensions, employees and findings that appear or change.

## What you can do with it

- Alert when a user meets a phishing page or a malicious browser extension.
- Find sign-ins that use a weak or leaked password.
- Correlate a stolen session with the sign-ins of your identity provider.

## Data streams

- **`event`**: Detections, controls, activity, audit events and entities sent by Push Security.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Version 1 of the Push Security webhooks.

## Setup

1. Choose the listen address, the port and the URL path of this integration, and make them reachable from the [addresses of Push Security](https://developer.pushsecurity.com/webhooks-v1) over HTTPS. Set the TLS settings, or use a reverse proxy.
2. Choose a long random token and set **Secret value** to `Bearer <token>`.
3. In the Push administration console go to **Settings > Webhooks**, add a webhook with the URL `https://<agent-host>:<port>/<path>` and select the events to receive.
4. In the same place add the custom header `Authorization` with the value `Bearer <token>`.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Push Security** and select it.
3. Click **Add Push Security**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Push Security signs its webhooks in the `X-Signature` header. The signature also covers a time stamp, which the Elastic Agent cannot check, so this integration checks a secret header instead. Always set it.
- Some events hold private content, for example the text sent to an AI assistant or pasted in a page. Do not select these events in Push Security if you do not want to store them, and limit who can read the data stream.
- Push Security sends an event again when it gets no answer. These copies get the same document ID.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Events

Detections, controls, activity, audit events and entities sent by Push Security.

An example event for `event` looks as following:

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
    "data_stream": {
        "dataset": "push_security.event",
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
        "action": "phishing",
        "category": [
            "threat"
        ],
        "dataset": "push_security.event",
        "id": "c478966c-f927-411c-b919-179832d3d001",
        "kind": "alert",
        "module": "push_security",
        "reference": "https://app.pushsecurity.com/detections/d-1",
        "severity": 73,
        "type": [
            "indicator"
        ]
    },
    "input": {
        "type": "http_endpoint"
    },
    "message": "Phishing attack detected for jane@example.com",
    "organization": {
        "id": "1d7e9a3e-9a43-4a2d-8d35-3a0f3b1c0001"
    },
    "push_security": {
        "event": {
            "category": "DETECTION",
            "friendly_name": "Phishing",
            "new": {
                "archived": false,
                "browser": "CHROME",
                "browser_id": "b-1",
                "creation_timestamp": 1796119200,
                "detection_type": "PHISHING",
                "employee": {
                    "chatops_enabled": false,
                    "creation_timestamp": 1764496800,
                    "department": "Finance",
                    "email": "jane@example.com",
                    "first_name": "Jane",
                    "id": "0c1f5f5e-7b1f-4e0a-9a55-6b8c2c7d0001",
                    "last_name": "Doe",
                    "licensed": true,
                    "location": "Paris"
                },
                "employee_id": "0c1f5f5e-7b1f-4e0a-9a55-6b8c2c7d0001",
                "id": "d-1",
                "last_activity_timestamp": 1796119200,
                "response": "BLOCKED",
                "severity": "HIGH"
            },
            "timestamp": 1796119200,
            "type": "CREATE",
            "version": "1"
        }
    },
    "related": {
        "user": [
            "jane@example.com",
            "0c1f5f5e-7b1f-4e0a-9a55-6b8c2c7d0001"
        ]
    },
    "tags": [
        "forwarded",
        "push_security-event"
    ],
    "user": {
        "email": "jane@example.com",
        "id": "0c1f5f5e-7b1f-4e0a-9a55-6b8c2c7d0001"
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
| push_security.event.actor.email | Email as reported by Push Security. | keyword |
| push_security.event.actor.role | Role of the administrator. | keyword |
| push_security.event.actor.source | Where the action was made, for example UI. | keyword |
| push_security.event.actor.source_ip_address | Source ip address as reported by Push Security. | keyword |
| push_security.event.actor.user_agent | User agent as reported by Push Security. | keyword |
| push_security.event.category | Category: DETECTION, CONTROL, ACTIVITY, AUDIT or ENTITY. | keyword |
| push_security.event.friendly_name | Name of the event. | keyword |
| push_security.event.new | State of the object after the event. Its fields depend on the object. | flattened |
| push_security.event.timestamp | Time of the event. | long |
| push_security.event.type | CREATE, UPDATE or DELETE. | keyword |
| push_security.event.version | Version of the webhook. | keyword |

