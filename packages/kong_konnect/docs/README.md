# Kong Konnect Integration

The Kong Konnect integration pulls the organization **audit log** from the
[Konnect Audit Logs API](https://developer.konghq.com/konnect-platform/audit-logs/) (`GET /v3/audit-logs`):

- **authentication**: sign-ins to Konnect with the authentication type (SSO, PAT, basic…) and the outcome;
- **authorization**: permission decisions on Konnect resources (control planes, portals, services), granted or denied;
- **gateway_access**: API calls made against Konnect with method, URI and status code.

Konnect keeps audit logs for seven days only; collecting them in Elastic gives long-term retention and lets you correlate
control-plane changes with gateway traffic and identity events.

## What you can do with it

- Keep Konnect audit logs beyond the 7-day retention of Konnect.
- Alert on failed sign-ins and denied permission checks on control planes and portals.
- Trace who changed gateway services and routes through the Konnect API.

## Data streams

- **`audit`**: Konnect authentication, authorization and API access audit logs.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Kong Konnect (SaaS), all regions. Kong Gateway Enterprise self-managed audit logs are not covered by this integration.

## Setup

1. In Konnect, create a **system account** (Organization > System Accounts) and assign it the **Audit Logs** admin role, then generate a system access token. A personal access token of an organization admin also works.
2. Use the API URL of your Konnect region.
3. Each event is signed by Konnect (`signature` field), which you can use to verify integrity.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Kong Konnect** and select it.
3. Click **Add Kong Konnect**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Konnect authentication, authorization and API access audit logs.

An example event for `audit` looks as following:

```json
{
    "@timestamp": "2026-12-01T10:00:00.120Z",
    "agent": {
        "ephemeral_id": "0d8f6e2a-5c1f-4b7e-9d2a-3f4e5a6b7c8d",
        "id": "6a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "name": "docker-fleet-agent",
        "type": "filebeat",
        "version": "9.1.0"
    },
    "data_stream": {
        "dataset": "kong_konnect.audit",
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
        "action": "authentication",
        "category": [
            "authentication"
        ],
        "dataset": "kong_konnect.audit",
        "kind": "event",
        "module": "kong_konnect",
        "outcome": "success",
        "reason": "AUTHENTICATION_OUTCOME_SUCCESS",
        "type": [
            "start"
        ]
    },
    "input": {
        "type": "cel"
    },
    "kong_konnect": {
        "audit": {
            "authentication_type": "AUTHENTICATION_TYPE_SSO",
            "client_ip": "203.0.113.10",
            "org_id": "6945c4c4-3e06-4c5c-87e0-726d0cda4e05",
            "outcome": "AUTHENTICATION_OUTCOME_SUCCESS",
            "principal_id": "user_1234567890abcdef",
            "signature": "MEQCIFpL3mN8sR2vT5wO1kJ7fE9xY4cU6bV3dP8qM2nK9sA1",
            "successful": true,
            "trace_id": "11223344",
            "ts": "2026-12-01T10:00:00.120Z",
            "type": "authentication",
            "uri": "/v2/auth/login",
            "user_agent": "Mozilla/5.0"
        }
    },
    "organization": {
        "id": "6945c4c4-3e06-4c5c-87e0-726d0cda4e05"
    },
    "related": {
        "ip": [
            "203.0.113.10"
        ],
        "user": [
            "user_1234567890abcdef"
        ]
    },
    "source": {
        "ip": "203.0.113.10"
    },
    "tags": [
        "forwarded",
        "kong_konnect-audit"
    ],
    "trace": {
        "id": "11223344"
    },
    "url": {
        "path": "/v2/auth/login"
    },
    "user": {
        "id": "user_1234567890abcdef"
    },
    "user_agent": {
        "original": "Mozilla/5.0"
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
| kong_konnect.audit.action | Action as reported by Kong Konnect. | keyword |
| kong_konnect.audit.actor_id | Person acting when an actor JWT is used. | keyword |
| kong_konnect.audit.authentication_type | Authentication method (SSO, PAT, basic…). | keyword |
| kong_konnect.audit.client_ip | Client ip as reported by Kong Konnect. | keyword |
| kong_konnect.audit.granted | Granted as reported by Kong Konnect. | boolean |
| kong_konnect.audit.method | Method as reported by Kong Konnect. | keyword |
| kong_konnect.audit.org_id | Org id as reported by Kong Konnect. | keyword |
| kong_konnect.audit.outcome | Authentication outcome (for example AUTHENTICATION_OUTCOME_SUCCESS). | keyword |
| kong_konnect.audit.principal_id | Principal id as reported by Kong Konnect. | keyword |
| kong_konnect.audit.query | Query as reported by Kong Konnect. | keyword |
| kong_konnect.audit.resource | KRN of the resource the authorization decision applies to. | keyword |
| kong_konnect.audit.service | Service as reported by Kong Konnect. | keyword |
| kong_konnect.audit.signature | Base64 URL encoded signature of the entry, set by Konnect. | keyword |
| kong_konnect.audit.status_code | Status code as reported by Kong Konnect. | long |
| kong_konnect.audit.successful | Successful as reported by Kong Konnect. | boolean |
| kong_konnect.audit.trace_id | Trace id as reported by Kong Konnect. | keyword |
| kong_konnect.audit.ts | Ts as reported by Kong Konnect. | date |
| kong_konnect.audit.type | Audit log type: authentication, authorization or gateway_access. | keyword |
| kong_konnect.audit.uri | Uri as reported by Kong Konnect. | keyword |
| kong_konnect.audit.user_agent | User agent as reported by Kong Konnect. | keyword |

