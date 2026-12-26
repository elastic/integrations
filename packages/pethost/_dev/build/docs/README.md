# Pethost Integration for Elastic

## Overview

[Pethost](https://pethost.dev/) runs Docker Compose projects on a machine of the plan's size. This integration collects the machine's resource use and each project's health, problems and HTTP errors from the [Pethost API](https://pethost.dev/docs/api/).

Use it to see, beside the rest of your infrastructure, how full a Pethost machine is, which projects have a problem and why, and how many requests and 5xx responses each project served in the last day.

### Compatibility

The integration calls the Pethost API's `GetMachine` method, which every Pethost workspace offers. It requires Kibana 8.19.0 or 9.1.0 and later.

### How it works

Each data stream polls `GetMachine` at its own interval (1 minute by default) with an API token. One call returns the machine and every project on it, so each poll is a single small request.

## What data does this integration collect?

The integration collects metrics in two data streams:

- `machine`: one document per poll for the workspace's machine: CPU, memory and disk used and total (and their share), disk used by images, build cache, container logs and the HTTP request log, open sessions, versions, whether backups and Let's Encrypt are on, and how many projects there are and how many have a problem.
- `project`: one document per project per poll: its services and their states, its problems (kind, service and a sentence for people), operations in progress, CPU, memory and disk used, the last day's requests, 5xx responses and latency, and, for a database, its engine, version and size.

### Supported use cases

- Watch a Pethost machine's CPU, memory and disk over time, and alert before the disk fills.
- Find projects with a failed deploy, a crashing or unhealthy service, or a site that is down.
- Follow each project's requests and 5xx responses next to logs and metrics from other systems.

## What do I need to use this integration?

- A Pethost workspace.
- A Pethost API token (`pth_...`). Make one in the Pethost panel's Settings.
- Elastic Agent with outbound HTTPS access to `console.pethost.dev`.

## How do I deploy this integration?

### Agent-based deployment

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

### Onboard / configure

1. In Kibana, go to **Management > Integrations** and search for **Pethost**.
2. Click **Add Pethost**.
3. Enter the API token. Leave **Workspace** empty when the token reaches one workspace; when it reaches several, enter the workspace's id or name. Add the integration once per workspace to collect from several.
4. Keep **Pethost API URL** at `https://console.pethost.dev`.
5. Save the integration and assign it to an agent policy.

### Validation

1. Open the **[Pethost] Overview** dashboard.
2. Check that the machine's figures and the projects' table show data from the last few minutes.
3. In Discover, the data views `metrics-pethost.machine-*` and `metrics-pethost.project-*` hold the documents.

## Troubleshooting

For help with Elastic ingest tools, check [Common problems](https://www.elastic.co/docs/troubleshoot/ingest/fleet/common-problems).

- **401 Unauthorized**: the token is wrong or was deleted. Make a new one in the panel's Settings.
- **400 Bad Request, `failed_precondition`, listing workspaces**: the token reaches several workspaces and **Workspace** is empty. Set it to one of those listed.
- To see the requests and responses, enable **Enable request tracing** in the data stream's advanced options for a while. The traces are written to the agent's `logs/cel` directory. Turn it off afterwards.

## Performance and scaling

Each data stream makes one request per interval. With the default interval of 1 minute, a workspace costs two requests a minute. Every document is a small snapshot, so the data grows with the number of projects and the interval.

## Reference

### machine

The `machine` data stream collects the machine's resource use, versions and settings.

#### machine fields

{{fields "machine"}}

{{event "machine"}}

### project

The `project` data stream collects one document per project.

#### project fields

{{fields "project"}}

{{event "project"}}

### Inputs used

{{ inputDocs }}

### API usage

These APIs are used with this integration:

- [`GetMachine`](https://pethost.dev/docs/api/#GetMachine): the machine and every project on it.
