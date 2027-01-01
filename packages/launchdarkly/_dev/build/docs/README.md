# LaunchDarkly Integration

The LaunchDarkly integration collects the **audit log** of a LaunchDarkly account: changes to feature flags, segments, projects, members, roles and access tokens, from the [LaunchDarkly REST API](https://launchdarkly.com/docs/api/audit-log).

## What you can do with it

- Link a production incident to the flag that changed just before.
- Alert on new access tokens and role changes.
- Keep the change history beyond the retention of your plan.

## Data streams

- **`audit`**: Audit log entries of the LaunchDarkly account.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In LaunchDarkly go to **Settings > Authorization**.
2. Create an access token with the **Reader** role.
3. Use the URL of your LaunchDarkly instance (commercial, EU or federal).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **LaunchDarkly** and select it.
3. Click **Add LaunchDarkly**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit log

Audit log entries of the LaunchDarkly account.

{{event "audit"}}

{{fields "audit"}}
