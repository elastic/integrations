# Docker Hub Integration

The Docker Hub integration collects the **audit log** of a Docker organization: image pushes, repository, team, member, single sign-on and access token changes, from the [Docker Hub API](https://docs.docker.com/reference/api/hub/latest/). It is about the registry; the existing Docker integration collects metrics and logs of the Docker engine.

## What you can do with it

- See who pushed which image and tag, and when.
- Detect deleted repositories and new access tokens.
- Audit team and member changes of the organization.

## Data streams

- **`audit`**: Audit log events of the Docker organization.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Setup

Audit logs need a Docker Team or Business subscription.

1. Open **Docker Home > Admin Console > Access tokens**.
2. Create an organization access token that can read the audit logs.
3. Fill in the organization name and the token.

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **Docker Hub** and select it.
3. Click **Add Docker Hub**.
4. Fill in the settings described above.
5. Click **Save and continue**.

### Proxy

If the Elastic Agent reaches the internet through a proxy, set **Proxy URL** under the advanced settings (for example `http://user:password@proxy.example.com:3128`). Every API request of the integration, including token requests, goes through it.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Audit log

Audit log events of the Docker organization.

{{event "audit"}}

{{fields "audit"}}
