# WorkOS Integration

The WorkOS integration collects the **audit log** of a WorkOS environment: sign-ins of your users, single sign-on connections, sessions, API keys, roles and memberships, from the [WorkOS API](https://workos.com/docs/reference/events/list). WorkOS manages the sign-in of many business applications: the events are those of the users of your application.

## What you can do with it

- Detect password guessing against the users of your application.
- Alert when a single sign-on connection is turned off or deleted.
- Follow new API keys, roles and memberships.

## Data streams

- **`audit`**: Audit log of a WorkOS environment: sign-ins of your users, single sign-on connections, sessions, API keys, roles and memberships.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In the WorkOS dashboard, choose the environment, then open **API Keys** and create a key that can read events.
2. Paste the key in the field below.
3. If needed, change the list of event types to collect.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **WorkOS** and select it.
3. Click **Add WorkOS**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of a WorkOS environment: sign-ins of your users, single sign-on connections, sessions, API keys, roles and memberships.

{{event "audit"}}

{{fields "audit"}}
