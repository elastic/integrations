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

{{event "audit"}}

{{fields "audit"}}
