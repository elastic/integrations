# Cisco Webex Control Hub Integration

The Webex integration collects two feeds from Webex Control Hub:

- **Admin audit events** ([List Admin Audit Events](https://developer.webex.com/docs/api/v1/admin-audit-events)): role assignments,
  user and license changes, policy changes, compliance exports.
- **Security audit events** ([List Security Audit Events](https://developer.webex.com/docs/api/v1/security-audit-events)): user
  sign-ins and sign-outs with client, user agent and IP address.

This gives the SOC the same visibility it has on other collaboration suites: who changed the tenant, and who signed in from where.

## What you can do with it

- Audit admin role and policy changes in Control Hub.
- Monitor user sign-ins with client and IP address.
- Track compliance exports.

## Data streams

- **`admin_audit`**: Administrative actions performed in Control Hub.
- **`security_audit`**: User sign-in and sign-out events.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. Create a **Service App** (or an Integration) on [developer.webex.com](https://developer.webex.com) with the scope `audit:events_read`.
2. Have a **Full Administrator** authorize it in Control Hub, then copy the client ID, client secret and refresh token.
3. Copy your organization ID (Control Hub > Account, or `GET /v1/organizations`).
4. The integration refreshes the access token automatically; refresh tokens are valid for 90 days after their last use. When Webex returns a new refresh token, the integration keeps it in its cursor and uses it from then on, across Agent restarts. If that token is rejected, the integration falls back to the refresh token configured in the policy.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Cisco Webex Control Hub** and select it.
3. Click **Add Cisco Webex Control Hub**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Admin audit events

Administrative actions performed in Control Hub.

{{event "admin_audit"}}

{{fields "admin_audit"}}

### Security audit events

User sign-in and sign-out events.

{{event "security_audit"}}

{{fields "security_audit"}}
