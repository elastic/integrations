# JFrog Artifactory Integration

The JFrog Artifactory integration collects the Artifactory request log (every artifact download, upload and API call
with user and status) and the JFrog Router access log. It supports software supply-chain monitoring: unexpected uploads,
anonymous or brute-force access, and token API abuse.

## What you can do with it

- Detect unexpected artifact uploads and anonymous or denied access.
- Monitor token API usage and failed authentications.
- Analyse download volumes per repository, user and client.

## Data streams

- **`request`**: Artifactory service request log (`artifactory-request.log`).
- **`router`**: JFrog Router access log (`router-request.log`, Traefik JSON format).

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html).

## Compatibility

Tested with the log formats of Artifactory 7.x (`artifactory-request.log` and `router-request.log`).

## Setup

1. Install Elastic Agent on the Artifactory host (or mount `$JFROG_HOME/artifactory/var/log` into the agent container).
2. Default paths: `/opt/jfrog/artifactory/var/log/artifactory-request.log` and `/opt/jfrog/artifactory/var/log/router-request.log`.
3. Make sure request logging is enabled (default in 7.x).

### Enable the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. Search for **JFrog Artifactory** and select it.
3. Click **Add JFrog Artifactory**.
4. Fill in the settings described above.
5. Click **Save and continue**.

## Troubleshooting

- Check the Elastic Agent logs for errors from the input.
- If documents have `event.kind: pipeline_error`, the `error.message` field describes the parsing problem; enable **Preserve original event** to keep the raw payload.

## Reference

### Request logs

Artifactory service request log (`artifactory-request.log`).

{{event "request"}}

{{fields "request"}}

### Router access logs

JFrog Router access log (`router-request.log`, Traefik JSON format).

{{event "router"}}

{{fields "router"}}
