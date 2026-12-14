# Automox Integration

The Automox integration collects the console **audit trail** from the
[Automox Audit Trail API](https://developer.automox.com/openapi/audit-trail/overview): console sign-ins (including MFA failures),
policy and worklet changes, device actions and user and role management. Events are delivered by Automox in the
[OCSF](https://schema.ocsf.io/) schema and mapped to ECS. Patch and endpoint management consoles can push code to every device in the
fleet, so their audit trail deserves the same monitoring as a domain controller.

## What you can do with it

- Audit console sign-ins and MFA failures.
- Track policy and worklet changes that push code to the fleet.
- Detect unexpected user and role changes.

## Data streams

- **`audit`**: Automox console audit events in OCSF format.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the Automox console go to **Settings > Secrets & Keys** and create an API key (a Global API key with access to the organization).
2. Copy the organization UUID (**Settings > Organization**).
3. The integration reads one day at a time with the API cursor, so restarts do not lose or duplicate events.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Automox** and select it.
3. Click **Add Automox**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit trail

Automox console audit events in OCSF format.

{{event "audit"}}

{{fields "audit"}}
