# Thinkst Canary Integration

The Thinkst Canary integration collects incidents raised by Canary devices and Canarytokens from the
[Canary Console API](https://docs.canary.tools/incidents/queries.html). Canary incidents are high-fidelity signals of an
attacker interacting with a decoy, so they are indexed as alerts (`event.kind: alert`).

## What you can do with it

- Get high-fidelity alerts as soon as someone touches a Canary or a Canarytoken.
- Pivot from the attacker's source IP to every other event in Elastic.
- Track incident volume per decoy and per network segment.

## Data streams

- **`incident`**: Incidents from Canary devices and Canarytokens.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Canary Console go to **Settings > API** and enable the API.
2. Copy the **auth token** and the console URL (`https://<id>.canary.tools`).
3. The integration reads incidents only and keeps the newest `updated_id` as its cursor, so restarts do not duplicate incidents.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Thinkst Canary** and select it.
3. Click **Add Thinkst Canary**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Incidents

Incidents from Canary devices and Canarytokens.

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
        "dataset": "thinkst_canary.incident",
        "namespace": "default",
        "type": "logs"
    },
    "destination": {
        "ip": "10.0.0.5",
        "port": 0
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
        "action": "Host Port Scan",
        "category": [
            "intrusion_detection",
            "network"
        ],
        "code": "5003",
        "dataset": "thinkst_canary.incident",
        "id": "incident:canaryport:000000000aabbccd:10.0.0.99:1796119200",
        "kind": "alert",
        "module": "thinkst_canary",
        "type": [
            "info"
        ]
    },
    "host": {
        "id": "000000000aabbccd",
        "name": "FileServer-Canary"
    },
    "input": {
        "type": "cel"
    },
    "message": "Host Port Scan",
    "observer": {
        "product": "Canary",
        "vendor": "Thinkst"
    },
    "related": {
        "hosts": [
            "FileServer-Canary",
            "ws-0099.corp.example"
        ],
        "ip": [
            "10.0.0.99",
            "10.0.0.5"
        ]
    },
    "source": {
        "domain": "ws-0099.corp.example",
        "ip": "10.0.0.99",
        "port": 0
    },
    "tags": [
        "forwarded",
        "thinkst_canary-incident"
    ],
    "thinkst_canary": {
        "incident": {
            "description": {
                "acknowledged": "False",
                "created": "1796119200",
                "created_std": "2026-12-01 10:00:00 UTC+0000",
                "description": "Host Port Scan",
                "dst_host": "10.0.0.5",
                "dst_port": "0",
                "events": [
                    {
                        "ports": [
                            22,
                            80,
                            443,
                            445
                        ],
                        "timestamp": 1796119200,
                        "timestamp_std": "2026-12-01 10:00:00 UTC+0000"
                    }
                ],
                "events_count": "1",
                "local_time": "2026-12-01 10:00:00",
                "logtype": "5003",
                "name": "FileServer-Canary",
                "node_id": "000000000aabbccd",
                "notified": "True",
                "src_host": "10.0.0.99",
                "src_host_reverse": "ws-0099.corp.example",
                "src_port": "0"
            },
            "id": "incident:canaryport:000000000aabbccd:10.0.0.99:1796119200",
            "summary": "Host Port Scan",
            "updated": "Mon, 01 Dec 2026 10:00:00 GMT",
            "updated_id": 101,
            "updated_std": "2026-12-01 10:00:00 UTC+0000",
            "updated_time": "1796119200"
        }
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
| thinkst_canary.incident.description.acknowledged | Acknowledged as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.description.created | Created as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.description.created_std | Created std as reported by Thinkst Canary. | date |
| thinkst_canary.incident.description.description | Description as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.description.dst_host | Dst host as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.description.dst_port | Dst port as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.description.events | Events as reported by Thinkst Canary. | flattened |
| thinkst_canary.incident.description.events_count | Events count as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.description.local_time | Local time as reported by Thinkst Canary. | date |
| thinkst_canary.incident.description.logtype | Canary log type code of the incident. | keyword |
| thinkst_canary.incident.description.memo | Memo as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.description.name | Name as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.description.node_id | Node id as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.description.notified | Notified as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.description.src_host | Src host as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.description.src_host_reverse | Src host reverse as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.description.src_port | Src port as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.id | Id as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.summary | Summary as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.updated | Updated as reported by Thinkst Canary. | keyword |
| thinkst_canary.incident.updated_id | Monotonic update ID used as the collection cursor. | keyword |
| thinkst_canary.incident.updated_std | Updated std as reported by Thinkst Canary. | date |
| thinkst_canary.incident.updated_time | Updated time as reported by Thinkst Canary. | keyword |

