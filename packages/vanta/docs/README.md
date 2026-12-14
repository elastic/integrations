# Vanta Integration

The Vanta integration collects the current state of Vanta compliance tests (controls monitoring) and the
vulnerabilities Vanta aggregates from connected scanners, through the [Vanta API](https://developer.vanta.com/). Each interval
takes a full snapshot (`event.kind: state`), so dashboards and rules can track failing tests and overdue vulnerabilities.

## What you can do with it

- Follow failing compliance tests and their owners over time.
- Prioritise vulnerabilities that are overdue against their remediation SLA.
- Combine compliance posture with live security telemetry in one place.

## Data streams

- **`test`**: Snapshot of every Vanta test with its status, owner and remediation state.
- **`vulnerability`**: Snapshot of open vulnerabilities aggregated by Vanta.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Vanta go to **Settings > Developer console** and create an application of type **Manage Vanta**.
2. Click **Generate client secret** and copy the **Client ID** and **Client secret**.
3. The integration requests the `vanta-api.all:read` scope only.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Vanta** and select it.
3. Click **Add Vanta**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Tests

Snapshot of every Vanta test with its status, owner and remediation state.

An example event for `test` looks as following:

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
        "dataset": "vanta.test",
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
        "dataset": "vanta.test",
        "kind": "state",
        "module": "vanta",
        "outcome": "failure",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "message": "3 repositories do not have Dependabot alerts enabled.",
    "related": {
        "user": [
            "jane@example.com"
        ]
    },
    "rule": {
        "category": "Engineering",
        "description": "Verifies that vulnerability alerts are enabled on code repositories.",
        "id": "github-repo-dependabot-enabled",
        "name": "Dependabot alerts enabled on repositories"
    },
    "tags": [
        "forwarded",
        "vanta-test"
    ],
    "user": {
        "email": "jane@example.com",
        "name": "Jane Doe"
    },
    "vanta": {
        "test": {
            "category": "Engineering",
            "deactivated_status_info": {
                "is_deactivated": false
            },
            "description": "Verifies that vulnerability alerts are enabled on code repositories.",
            "failure_description": "3 repositories do not have Dependabot alerts enabled.",
            "id": "github-repo-dependabot-enabled",
            "integrations": [
                "github"
            ],
            "last_test_run_date": "2026-12-01T06:00:00.000Z",
            "latest_flip_date": "2026-11-20T06:00:00.000Z",
            "name": "Dependabot alerts enabled on repositories",
            "owner": {
                "display_name": "Jane Doe",
                "email_address": "jane@example.com",
                "id": "64ab1c2d3e4f5a6b7c8d9e0f"
            },
            "remediation_description": "Enable Dependabot alerts in each repository's security settings.",
            "remediation_status_info": {
                "item_count": 3,
                "soonest_remediate_by_date": "2026-12-10T00:00:00.000Z",
                "status": "OVERDUE"
            },
            "status": "NEEDS_ATTENTION"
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
| vanta.test.category | Category as reported by Vanta. | keyword |
| vanta.test.deactivated_status_info.is_deactivated | Is deactivated as reported by Vanta. | boolean |
| vanta.test.description | Description as reported by Vanta. | keyword |
| vanta.test.failure_description | Failure description as reported by Vanta. | keyword |
| vanta.test.id | Id as reported by Vanta. | keyword |
| vanta.test.integrations | Integrations as reported by Vanta. | keyword |
| vanta.test.last_test_run_date | Last test run date as reported by Vanta. | date |
| vanta.test.latest_flip_date | Latest flip date as reported by Vanta. | date |
| vanta.test.name | Name as reported by Vanta. | keyword |
| vanta.test.owner.display_name | Display name as reported by Vanta. | keyword |
| vanta.test.owner.email_address | Email address as reported by Vanta. | keyword |
| vanta.test.owner.id | Id as reported by Vanta. | keyword |
| vanta.test.remediation_description | Remediation description as reported by Vanta. | keyword |
| vanta.test.remediation_status_info.item_count | Item count as reported by Vanta. | long |
| vanta.test.remediation_status_info.soonest_remediate_by_date | Soonest remediate by date as reported by Vanta. | date |
| vanta.test.remediation_status_info.status | Status as reported by Vanta. | keyword |
| vanta.test.status | Test status (OK, NEEDS_ATTENTION, DEACTIVATED, IN_PROGRESS, INVALID, NOT_APPLICABLE). | keyword |


### Vulnerabilities

Snapshot of open vulnerabilities aggregated by Vanta.

An example event for `vulnerability` looks as following:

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
        "dataset": "vanta.vulnerability",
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
            "vulnerability"
        ],
        "dataset": "vanta.vulnerability",
        "id": "6566a1b2c3d4e5f6a7b8c9d0",
        "kind": "state",
        "module": "vanta",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "cel"
    },
    "tags": [
        "forwarded",
        "vanta-vulnerability"
    ],
    "vanta": {
        "vulnerability": {
            "cvss_severity_score": 7.5,
            "description": "Heap overflow in example library.",
            "external_url": "https://scanner.example.com/findings/123",
            "first_detected_date": "2026-11-01T04:00:00.000Z",
            "id": "6566a1b2c3d4e5f6a7b8c9d0",
            "integration_id": "inspector",
            "is_fixable": true,
            "last_detected_date": "2026-12-01T04:00:00.000Z",
            "name": "CVE-2026-12345",
            "package_identifier": "openssl@3.0.2",
            "related_urls": [
                "https://nvd.nist.gov/vuln/detail/CVE-2026-12345"
            ],
            "related_vulns": [
                "GHSA-aaaa-bbbb-cccc"
            ],
            "remediate_by_date": "2026-12-31T00:00:00.000Z",
            "severity": "HIGH",
            "source_detected_date": "2026-10-31T22:00:00.000Z",
            "target_id": "i-0abc12345def67890",
            "vulnerability_type": "COMMON"
        }
    },
    "vulnerability": {
        "category": [
            "{{{vanta.vulnerability.vulnerability_type}}}"
        ],
        "description": "Heap overflow in example library.",
        "id": "CVE-2026-12345",
        "reference": "https://scanner.example.com/findings/123",
        "scanner": {
            "vendor": "Vanta"
        },
        "score": {
            "base": 7.5
        },
        "severity": "HIGH"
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
| vanta.vulnerability.cvss_severity_score | Cvss severity score as reported by Vanta. | double |
| vanta.vulnerability.description | Description as reported by Vanta. | keyword |
| vanta.vulnerability.external_url | External url as reported by Vanta. | keyword |
| vanta.vulnerability.first_detected_date | First detected date as reported by Vanta. | date |
| vanta.vulnerability.id | Id as reported by Vanta. | keyword |
| vanta.vulnerability.integration_id | Integration id as reported by Vanta. | keyword |
| vanta.vulnerability.is_fixable | Is fixable as reported by Vanta. | boolean |
| vanta.vulnerability.last_detected_date | Last detected date as reported by Vanta. | date |
| vanta.vulnerability.name | Name as reported by Vanta. | keyword |
| vanta.vulnerability.package_identifier | Package identifier as reported by Vanta. | keyword |
| vanta.vulnerability.related_urls | Related urls as reported by Vanta. | keyword |
| vanta.vulnerability.related_vulns | Related vulns as reported by Vanta. | keyword |
| vanta.vulnerability.remediate_by_date | Remediate by date as reported by Vanta. | date |
| vanta.vulnerability.severity | Severity as reported by Vanta. | keyword |
| vanta.vulnerability.source_detected_date | Source detected date as reported by Vanta. | date |
| vanta.vulnerability.target_id | Target id as reported by Vanta. | keyword |
| vanta.vulnerability.vulnerability_type | Vulnerability type as reported by Vanta. | keyword |

