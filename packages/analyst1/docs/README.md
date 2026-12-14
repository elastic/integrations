# Analyst1 Integration

The Analyst1 integration collects the threat indicators that analysts **task to a sensor** in
[Analyst1](https://analyst1.com/). A sensor represents a detection system; tasking it is how Analyst1 decides which IP addresses,
domains, URLs and file hashes must be watched for. Each interval the integration reads the sensor's current taskings and indexes one
document per indicator in `threat.indicator.*`, so Elastic Security indicator match rules can alert when the indicators appear in your
logs. Removing an indicator from the sensor stops it from being refreshed; set the index lifecycle (or the indicator match rule look-back)
to match.

## What you can do with it

- Detect the indicators tasked by your analysts with indicator match rules.
- Keep one curated threat feed per Elastic deployment (Analyst1 sensor).
- Enrich investigations with Analyst1 indicator references.

## Data streams

- **`indicator`**: Indicators currently tasked to the Analyst1 sensor.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Analyst1 create (or reuse) a **sensor** for Elastic and task the indicators you want to detect on it. Note its ID.
2. Create an **OAuth client** (client ID and secret) for API v1.1.
3. Use the base URL of your Analyst1 instance.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Analyst1** and select it.
3. Click **Add Analyst1**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Indicators

Indicators currently tasked to the Analyst1 sensor.

An example event for `indicator` looks as following:

```json
{
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "analyst1": {
        "indicator": {
            "classification": "U",
            "id": 1001,
            "links": {
                "details": {
                    "href": "https://analyst1.example.com/api/1_1/indicator/1001"
                }
            },
            "sensor_id": 401,
            "sensor_version": 4,
            "type": "ip",
            "value": "198.51.100.7"
        }
    },
    "data_stream": {
        "dataset": "analyst1.indicator",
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
        "category": [
            "threat"
        ],
        "dataset": "analyst1.indicator",
        "id": "1001",
        "kind": "enrichment",
        "module": "analyst1",
        "reference": "https://analyst1.example.com/api/1_1/indicator/1001",
        "type": [
            "indicator"
        ]
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "ip": [
            "198.51.100.7"
        ]
    },
    "tags": [
        "forwarded",
        "analyst1-indicator"
    ],
    "threat": {
        "feed": {
            "name": "Analyst1 sensor 401"
        },
        "indicator": {
            "ip": "198.51.100.7",
            "marking": {
                "tlp": "CLEAR"
            },
            "provider": "Analyst1",
            "reference": "https://analyst1.example.com/api/1_1/indicator/1001",
            "type": "ipv4-addr"
        }
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| analyst1.indicator.classification | Classification marking (U = unclassified). | keyword |
| analyst1.indicator.file_hashes.md5 | Md5 as reported by Analyst1. | keyword |
| analyst1.indicator.file_hashes.sha1 | Sha1 as reported by Analyst1. | keyword |
| analyst1.indicator.file_hashes.sha256 | Sha256 as reported by Analyst1. | keyword |
| analyst1.indicator.id | Id as reported by Analyst1. | keyword |
| analyst1.indicator.links.details.href | Href as reported by Analyst1. | keyword |
| analyst1.indicator.sensor_id | Sensor id as reported by Analyst1. | keyword |
| analyst1.indicator.sensor_version | Version of the sensor taskings when collected. | long |
| analyst1.indicator.type | Type as reported by Analyst1. | keyword |
| analyst1.indicator.value | Value as reported by Analyst1. | keyword |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.module | Event module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

