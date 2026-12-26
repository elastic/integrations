# Cisco Catalyst Center Integration

The Cisco Catalyst Center integration collects the platform audit log (who changed what on which device) and Assurance
issues from the [Catalyst Center Intent API](https://developer.cisco.com/docs/dna-center/). Audit logs feed change monitoring and
investigations; issues bring network health problems next to your other observability and security data.

## What you can do with it

- Audit who pushed which CLI or configuration change to network devices.
- Bring Assurance issues (interface down, onboarding failures) next to other telemetry.
- Correlate network changes with outages and security events.

## Data streams

- **`audit`**: Catalyst Center audit log (configuration changes, CLI commands pushed, logins).
- **`issue`**: Assurance issues (device, interface, wireless and client problems).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Catalyst Center go to **System > Users & Roles > User Management** and create a user with the **OBSERVER-ROLE**.
2. Enter the Catalyst Center URL, user name and password in the integration settings.
3. If Catalyst Center uses a private CA, add it under **SSL Configuration** (`certificate_authorities`).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Cisco Catalyst Center** and select it.
3. Click **Add Cisco Catalyst Center**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Catalyst Center audit log (configuration changes, CLI commands pushed, logins).

{{event "audit"}}

{{fields "audit"}}

### Assurance issues

Assurance issues (device, interface, wireless and client problems).

{{event "issue"}}

{{fields "issue"}}
