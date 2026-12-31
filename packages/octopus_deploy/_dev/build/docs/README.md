# Octopus Deploy Integration

The Octopus Deploy integration collects the **audit log** of an Octopus Deploy server: sign-ins, API keys, users, projects, variables, releases and deployments, from the [Octopus Deploy API](https://octopus.com/docs/api/events).

## What you can do with it

- Detect password guessing against Octopus.
- Alert on new API keys and new users.
- See who changed a variable or deployed to production, and when.

## Data streams

- **`audit`**: Audit log of an Octopus Deploy server: sign-ins, API keys, users, projects, variables, releases and deployments.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

1. In Octopus, create a **service account** and give it a role that contains the permission `EventView`, for all spaces that you want to follow.
2. Create an API key for it with the access level **Read-only**.
3. Fill in the URL of the server and the key.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Octopus Deploy** and select it.
3. Click **Add Octopus Deploy**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- An HTTP 401 or 403 error means that the credential is wrong, or that it cannot read the audit log.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem.

## Reference

### Audit log

Audit log of an Octopus Deploy server: sign-ins, API keys, users, projects, variables, releases and deployments.

{{event "audit"}}

{{fields "audit"}}
