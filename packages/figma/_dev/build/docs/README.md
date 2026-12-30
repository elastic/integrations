# Figma Integration

The Figma integration collects the **activity log** of a Figma organization: sign-ins, files, sharing links, members, tokens and settings, from the [Activity Logs API](https://developers.figma.com/docs/rest-api/activity-logs).

## What you can do with it

- Find one person who exports many files in a short time.
- Alert when a public link, the single sign-on or the allowed addresses change.
- Audit new access tokens and new external members.

## Data streams

- **`audit`**: Activity log events of the Figma organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The activity log needs a Figma organization on the **Enterprise** plan.

1. As an organization administrator, create a token with the scope `org:activity_log_read`.
2. Fill in the token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Figma** and select it.
3. Click **Add Figma**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Activity log events of the Figma organization.

{{event "audit"}}

{{fields "audit"}}
