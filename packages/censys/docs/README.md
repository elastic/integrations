# Censys Attack Surface Management Integration

The Censys Attack Surface Management integration collects **risk events** from the Censys ASM API: each time a risk
is opened or closed on an internet-facing asset you own (exposed remote access, expired certificate, vulnerable software…).
External exposures are the entry point of many intrusions; having them in Elastic lets you check whether an exposed host was
attacked and prioritise remediation with the rest of your security data.

## What you can do with it

- Follow risks opened and closed on your internet-facing assets.
- Check whether an exposed host was targeted, using the rest of your logs.
- Prioritise external exposures by severity and asset.

## Data streams

- **`risk_event`**: Risk opened and closed on your attack surface.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Censys ASM (app.censys.io) with API access (ASM Advanced or Enterprise). The new Censys Platform API (`api.platform.censys.io`, v3) is not covered yet.

## Setup

1. Sign in to the Censys ASM console and open **Integrations**.
2. Copy the **API Key**.
3. Leave the API URL at `https://app.censys.io/api` unless Censys gave you another endpoint.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Censys Attack Surface Management** and select it.
3. Click **Add Censys Attack Surface Management**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Risk events

Risk opened and closed on your attack surface.

An example event for `risk_event` looks as following:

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
    "censys": {
        "risk_event": {
            "delta": {
                "context": {
                    "ip": "203.0.113.25",
                    "port": 443,
                    "type": "host"
                },
                "name": "Expired TLS certificate",
                "risk_type": "expired-tls-certificate",
                "severity": "high"
            },
            "id": 7741,
            "op": "open",
            "reason": "New exposure detected",
            "src": "risk",
            "src_id": "host:203.0.113.25:443",
            "ts": "2026-12-01T10:00:00.000Z"
        }
    },
    "data_stream": {
        "dataset": "censys.risk_event",
        "namespace": "default",
        "type": "logs"
    },
    "destination": {
        "ip": "203.0.113.25",
        "port": 443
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
            "vulnerability"
        ],
        "dataset": "censys.risk_event",
        "id": "7741",
        "kind": "event",
        "module": "censys",
        "reason": "New exposure detected",
        "severity": 73,
        "type": [
            "info"
        ]
    },
    "host": {
        "ip": [
            "203.0.113.25"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "open: Expired TLS certificate (host:203.0.113.25:443)",
    "related": {
        "ip": [
            "203.0.113.25"
        ]
    },
    "tags": [
        "forwarded",
        "censys-risk_event"
    ],
    "vulnerability": {
        "description": "Expired TLS certificate",
        "id": "expired-tls-certificate",
        "scanner": {
            "vendor": "Censys"
        },
        "severity": "high"
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| censys.risk_event.delta | Risk details carried by the event (risk type, severity, asset context). | flattened |
| censys.risk_event.id | Id as reported by Censys. | keyword |
| censys.risk_event.op | Operation on the risk (open, close…). | keyword |
| censys.risk_event.reason | Reason as reported by Censys. | keyword |
| censys.risk_event.src | Source of the event. | keyword |
| censys.risk_event.src_id | Identifier of the affected asset. | keyword |
| censys.risk_event.ts | Ts as reported by Censys. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

