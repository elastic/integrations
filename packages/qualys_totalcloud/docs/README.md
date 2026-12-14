# Qualys TotalCloud CSPM Integration

The Qualys TotalCloud integration collects **cloud security posture (CSPM) control evaluations** from the
[Qualys TotalCloud API](https://docs.qualys.com/en/tc/api/): for each AWS, Azure and GCP resource, which control (for example *S3 bucket
publicly accessible*) passed or failed, with criticality, account, region and the policies (CIS, PCI DSS...) it belongs to. Elastic already
ships Qualys VMDR, WAS and GAV integrations; this package adds the missing cloud posture data. Each run is a snapshot
(`event.kind: state`), ready for posture dashboards and for alerting on new high-criticality failures.

## What you can do with it

- Track failed cloud posture controls across AWS, Azure and GCP.
- Alert on new high-criticality misconfigurations.
- Report compliance per benchmark (CIS, PCI DSS) and per account.

## Data streams

- **`evaluation`**: Snapshot of TotalCloud control evaluations per resource.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Use a Qualys user with the **TotalCloud** module and API access.
2. Find the API gateway URL of your platform in **Help > About** (for example `https://gateway.qg2.apps.qualys.eu`).
3. Select the cloud providers to collect and, optionally, a Qualys filter query (default: failed evaluations only).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Qualys TotalCloud CSPM** and select it.
3. Click **Add Qualys TotalCloud CSPM**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Control evaluations

Snapshot of TotalCloud control evaluations per resource.

An example event for `evaluation` looks as following:

```json
{
    "@timestamp": "2026-12-01T06:10:00.000Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "cloud": {
        "account": {
            "id": "123456789012"
        },
        "provider": "aws",
        "region": "eu-west-3"
    },
    "data_stream": {
        "dataset": "qualys_totalcloud.evaluation",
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
            "configuration"
        ],
        "dataset": "qualys_totalcloud.evaluation",
        "kind": "state",
        "module": "qualys_totalcloud",
        "outcome": "failure",
        "severity": 73,
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "FAIL: Ensure S3 bucket is not publicly accessible",
    "qualys_totalcloud": {
        "evaluation": {
            "account_id": "123456789012",
            "cloud": "aws",
            "cloud_type": "AWS",
            "connector_id": "c0ffee00-1111-4222-8333-444455556666",
            "control_id": "25",
            "control_name": "Ensure S3 bucket is not publicly accessible",
            "criticality": "HIGH",
            "evaluated_on": "2026-12-01T06:10:00.000+0000",
            "policy_names": [
                "CIS AWS Foundations Benchmark"
            ],
            "region": "eu-west-3",
            "remediable": true,
            "resource_id": "arn:aws:s3:::example-public-assets",
            "resource_type": "BUCKET",
            "result": "FAIL"
        }
    },
    "resource": {
        "id": "arn:aws:s3:::example-public-assets",
        "type": "BUCKET"
    },
    "result": {
        "evaluation": "FAIL"
    },
    "rule": {
        "id": "25",
        "name": "Ensure S3 bucket is not publicly accessible"
    },
    "tags": [
        "forwarded",
        "qualys_totalcloud-evaluation"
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
| input.type | Type of filebeat input. | keyword |
| qualys_totalcloud.evaluation.account_id | Account id as reported by Qualys TotalCloud. | keyword |
| qualys_totalcloud.evaluation.cloud | Cloud as reported by Qualys TotalCloud. | keyword |
| qualys_totalcloud.evaluation.cloud_type | Cloud type as reported by Qualys TotalCloud. | keyword |
| qualys_totalcloud.evaluation.connector_id | Connector id as reported by Qualys TotalCloud. | keyword |
| qualys_totalcloud.evaluation.control_id | Control id as reported by Qualys TotalCloud. | keyword |
| qualys_totalcloud.evaluation.control_name | Control name as reported by Qualys TotalCloud. | keyword |
| qualys_totalcloud.evaluation.criticality | Criticality of the control (HIGH, MEDIUM, LOW). | keyword |
| qualys_totalcloud.evaluation.evaluated_on | Evaluated on as reported by Qualys TotalCloud. | date |
| qualys_totalcloud.evaluation.policy_names | Policies (benchmarks) containing the control. | keyword |
| qualys_totalcloud.evaluation.region | Region as reported by Qualys TotalCloud. | keyword |
| qualys_totalcloud.evaluation.remediable | Remediable as reported by Qualys TotalCloud. | boolean |
| qualys_totalcloud.evaluation.resource_id | Resource id as reported by Qualys TotalCloud. | keyword |
| qualys_totalcloud.evaluation.resource_type | Resource type as reported by Qualys TotalCloud. | keyword |
| qualys_totalcloud.evaluation.result | Result of the evaluation (PASS, FAIL). | keyword |
| resource.id | Identifier of the evaluated cloud resource. | keyword |
| resource.type | Type of the evaluated cloud resource. | keyword |
| result.evaluation | Result of the control evaluation (PASS or FAIL). | keyword |

