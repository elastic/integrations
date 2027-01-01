# Pulumi Cloud Integration

The Pulumi Cloud integration collects the **audit logs** of a Pulumi organization: stacks, members, teams, access tokens, policies and failed authentications, from the [audit log API](https://www.pulumi.com/docs/reference/cloud-rest-api/audit-logs/).

## What you can do with it

- See who deleted a production stack, and from which address.
- Alert on new access tokens and new organization administrators.
- Detect failed authentications against the organization.

## Data streams

- **`audit`**: Audit logs of the organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Sign in to Pulumi Cloud as an organization administrator.
2. Open **Settings > Access Tokens** of the organization and create a token that can read the audit logs.
3. Fill in the name of the organization and the token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Pulumi Cloud** and select it.
3. Click **Add Pulumi Cloud**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit logs

Audit logs of the organization.

{{event "audit"}}

{{fields "audit"}}
