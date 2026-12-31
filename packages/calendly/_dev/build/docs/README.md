# Calendly Integration

The Calendly integration collects the **activity log** of a Calendly organization: users, groups, event types, workflows, API tokens and settings, from the [Calendly API](https://developer.calendly.com/api-docs).

## What you can do with it

- Audit new API tokens, which can read the contact details of the guests.
- See who added or removed a user.
- Keep the activity log beyond the 90 days of Calendly.

## Data streams

- **`audit`**: Activity log entries of the Calendly organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

The activity log needs Calendly on the **Enterprise** plan.

1. As an owner or an administrator, open **Integrations > API and webhooks** and create a personal access token.
2. Find the address of your organization: it is `current_organization` in the answer of `GET /users/me`.
3. Fill in both.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Calendly** and select it.
3. Click **Add Calendly**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Calendly keeps the activity log for 90 days.
- An HTTP 401 or 403 error means that the token is wrong, or that it cannot read the audit events.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit events

Activity log entries of the Calendly organization.

{{event "audit"}}

{{fields "audit"}}
