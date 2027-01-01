# AttackIQ Integration

The AttackIQ integration collects the results of breach and attack simulation scenarios from the
[AttackIQ Platform API](https://help.attackiq.com/hc/en-us/categories/api): which MITRE ATT&CK technique was emulated on which asset,
and whether it was prevented or detected. In Elastic, each simulated technique can be lined up with the alerts your detection rules
raised (or did not raise) on the same host at the same time, which turns simulation results into a measurable detection-coverage
gap list.

## What you can do with it

- Measure which emulated ATT&CK techniques were prevented or detected.
- Line up simulation results with the alerts your rules raised on the same host.
- Build a detection-coverage gap list per technique.

## Data streams

- **`result`**: Results of AttackIQ scenarios run on assets.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Sign in to AttackIQ and open the user menu, then **API token** (or ask an administrator to issue one).
2. Use your platform URL (`https://<company>.attackiq.com` or the Flex URL).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **AttackIQ** and select it.
3. Click **Add AttackIQ**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Scenario results

Results of AttackIQ scenarios run on assets.

An example event for `result` looks as following:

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
    "attackiq": {
        "result": {
            "assessment_name": "Ransomware readiness",
            "asset": {
                "ipv4_address": "10.20.1.12"
            },
            "created": "2026-12-01T09:55:00.000000Z",
            "detected": false,
            "job_state_name": "Completed",
            "mitre_techniques": [
                {
                    "id": "T1003.001",
                    "name": "LSASS Memory",
                    "tactic": "Credential Access"
                }
            ],
            "modified": "2026-12-01T10:00:00.000000Z",
            "prevented": false,
            "project_id": "9d8c7b6a-0000-4000-8000-000000000001",
            "project_name": "Ransomware readiness",
            "scenario": {
                "tags": [
                    "T1003.001"
                ]
            }
        }
    },
    "data_stream": {
        "dataset": "attackiq.result",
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
        "action": "failed",
        "category": [
            "intrusion_detection"
        ],
        "dataset": "attackiq.result",
        "id": "3f1a2b3c-0001-4d5e-8f90-a1b2c3d4e5f6",
        "kind": "event",
        "module": "attackiq",
        "outcome": "failure",
        "reason": "The scenario was not prevented",
        "type": [
            "info"
        ]
    },
    "host": {
        "hostname": "WS-FIN-012",
        "id": "5c4b3a29-0000-4000-8000-000000000020",
        "ip": [
            "10.20.1.12"
        ],
        "name": "WS-FIN-012",
        "os": {
            "full": "Windows 11 Enterprise"
        }
    },
    "input": {
        "type": "cel"
    },
    "related": {
        "hosts": [
            "WS-FIN-012"
        ],
        "ip": [
            "10.20.1.12"
        ]
    },
    "rule": {
        "id": "a6f3f2e1-0000-4000-8000-000000000010",
        "name": "Credential Dumping via LSASS Memory"
    },
    "tags": [
        "forwarded",
        "attackiq-result"
    ],
    "threat": {
        "framework": "MITRE ATT&CK",
        "technique": {
            "id": [
                "T1003.001"
            ],
            "name": [
                "LSASS Memory"
            ]
        }
    }
}
```

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| attackiq.result.assessment_name | Assessment name as reported by AttackIQ. | keyword |
| attackiq.result.asset.ipv4_address | Ipv4 address as reported by AttackIQ. | keyword |
| attackiq.result.created | Created as reported by AttackIQ. | date |
| attackiq.result.detected | Whether a security control detected the scenario. | boolean |
| attackiq.result.job_state_name | Job state name as reported by AttackIQ. | keyword |
| attackiq.result.mitre_techniques | Mitre techniques as reported by AttackIQ. | flattened |
| attackiq.result.modified | Modified as reported by AttackIQ. | date |
| attackiq.result.prevented | Whether a security control prevented the scenario. | boolean |
| attackiq.result.project_id | Project id as reported by AttackIQ. | keyword |
| attackiq.result.project_name | Project name as reported by AttackIQ. | keyword |
| attackiq.result.scenario.tags | Tags as reported by AttackIQ. | keyword |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |

