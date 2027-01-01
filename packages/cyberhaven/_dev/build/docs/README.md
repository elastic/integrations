{{- generatedHeader }}
# Cyberhaven Integration for Elastic

## Overview

[Cyberhaven](https://www.cyberhaven.com/) is a data security platform that combines data loss prevention (DLP) and insider risk management with data lineage. It follows content from its origin through every copy, move, upload, share, print, and email, and classifies it into datasets with a sensitivity level.

The Cyberhaven integration for Elastic collects incidents, data movement events, and audit logs that the Cyberhaven Streaming API pushes to Elastic Agent, and maps them to the Elastic Common Schema (ECS).

### Compatibility

This integration works with the Cyberhaven Data Security Platform (SaaS) and its Streaming API.

### How it works

The integration uses the HTTP Endpoint (`http_endpoint`) input. Elastic Agent runs an HTTPS listener for each data type, and Cyberhaven POSTs batches of records to it:

1. A Cyberhaven administrator creates one destination and one data export configuration per data type (incidents, events, audit logs). The destination holds the Elastic Agent URL and credentials; the configuration selects the data type and how records are batched.
2. Cyberhaven sends each batch as JSON Lines (one record per line, `Content-Type: application/jsonl+json`), optionally gzip-compressed.
3. The listener checks TLS, the credentials, and the Content-Type, splits the batch into one document per record, and returns HTTP 200.
4. When Cyberhaven gets a non-2xx response or a timeout, it retries. Batches that keep failing move to the configuration's dead-letter queue, where they are kept for up to 7 days and can be re-sent once the problem is fixed.
5. Ingest pipelines map each record to ECS and keep the remaining fields under `cyberhaven.<data_stream>.*`.

## What data does this integration collect?

The Cyberhaven integration collects log messages of the following types:

* `incident`: incidents raised by Cyberhaven policies or Linea AI, including the matched dataset and policy, severity, risk score, whether the action was blocked, the warning shown to the user and their reaction, assignee, status, and resolution. Cyberhaven delivers every update to an incident again with the same ID; each version is stored as its own document. The `latest_incident` transform keeps only the latest version of each incident in the `logs-cyberhaven_latest.incident` index alias, which the incident dashboard uses for the current state of incidents. An incident that has not changed for 90 days is removed from that index; all of its versions stay in the data stream.
* `event`: data movement events from endpoint, browser, and cloud sensors, including the action (for example copy, upload, email, print), user, endpoint, source and destination locations, and file, web, email, cloud application, and removable storage details.
* `audit`: administrative actions in the Cyberhaven console and API, such as logins, user, role, and group management, policy and configuration changes, searches, and exports, with the actor, source IP address, and user agent.

### Supported use cases

- Investigate DLP and insider-risk incidents alongside other security data in Elastic Security, using the full data lineage of the triggering event.
- Search and visualize sensitive data movement across endpoints, browsers, SaaS applications, generative AI tools, email, and removable media.
- Monitor administrative activity in Cyberhaven, such as failed logins, role and API key changes, and policy changes.

## What do I need to use this integration?

- A Cyberhaven tenant with access to the Streaming API, and a Cyberhaven account with the Integration Destination, Integration Configuration, and Integration Connection History permissions.
- An Elastic Agent that Cyberhaven can reach over HTTPS from the internet, either directly or through a reverse proxy or load balancer. Cyberhaven expects a publicly trusted TLS certificate.

## How do I deploy this integration?

### Agent-based deployment

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/guide/en/fleet/current/elastic-agent-installation.html). You can install only one Elastic Agent per host.

Elastic Agent is required to receive the data that Cyberhaven pushes and ship it to Elastic, where the events are processed by the integration's ingest pipelines.

### Set up steps in Cyberhaven

Repeat these steps in the Cyberhaven console for each data type you want to collect (incidents, events, audit logs). Cyberhaven tests the connection when you save a destination, so set up the integration in Kibana first (see [Set up steps in Kibana](#set-up-steps-in-kibana)).

1. Go to **Settings > Data Export > Destinations** and create a destination with:
   - **Name**: a name for the destination, for example `Elastic incidents`.
   - **Type**: **HTTPS**.
   - **URI**: the Elastic Agent listener for that data type, for example `https://<agent-host>:9590/cyberhaven/incident`, `https://<agent-host>:9591/cyberhaven/event`, or `https://<agent-host>:9592/cyberhaven/audit`.
   - **Format**: **JSON Lines**. The integration accepts only JSON Lines and rejects requests in the **JSON** format.
   - **Encoding**: **GZip** (recommended) or no encoding.
   - **Ignore SSL Errors**: leave it cleared. Select it only when testing with a self-signed certificate.
   - Credentials that match the integration settings: a username and password for Basic authentication, a static HTTP header (for example `X-Cyberhaven-Token: <secret>` or `Authorization: Bearer <token>`), or both.

   Select **Save & Test**.
2. Go to **Settings > Data Export > Configurations** and create a configuration with:
   - **Name**: a name for the configuration.
   - **Destination**: the destination you created in step 1.
   - **Source**: the data type to send, for example **Incidents**.
   - **Schedule** and **Max records per request**: how often Cyberhaven sends records and the largest number of records in one request.
   - **Enabled**: selected.
3. For the incident configuration, also select:
   - **Subscribe to new incidents** and **Subscribe to incident updates**. Without updates, changes such as status, assignment, and closure are missed.
   - **Include incident event details**, so the triggering event's host, file, process, URL, email, and removable storage details are available.
   - **Include AI Summary**, so each incident carries the Linea AI summary, severity and risk type.

#### Vendor resources

- [Cyberhaven documentation](https://docs.cyberhaven.io/) (sign-in required)

### Set up steps in Kibana

1. In Kibana, go to **Management > Integrations**, search for **Cyberhaven**, and select **Add Cyberhaven**.
2. Configure the shared settings:
   - **Listen Address**: the address the listeners bind to. Use `0.0.0.0` to listen on all interfaces.
   - **Authentication (strongly recommended)**: configure **Enable Basic Authentication** with **Username** and **Password**, or **Secret Header** with **Secret Value**, or both, matching the Cyberhaven destination's credentials and HTTP headers. If neither is configured, the listeners accept unauthenticated requests from anyone who can reach them, so leave both unset only when a reverse proxy or firewall in front of the Elastic Agent already restricts who can send data.
   - **SSL Configuration**: the certificate and key for the HTTPS listener. Cyberhaven only connects over HTTPS; leave TLS disabled only when a reverse proxy or load balancer terminates HTTPS in front of the agent.
   - **Cyberhaven Console URL** (optional): your console address, for example `https://<tenant>.cyberhaven.io`. It is used to build links into the Cyberhaven console, currently on incidents only. Each incident then gets three links into Cyberhaven: the incident in `event.url`, the user's risk profile in Insider Risk (searched by Cyberhaven user ID) in `cyberhaven.incident.user.insider_risk_url`, and the file lineage between the incident's start and end events in `cyberhaven.incident.lineage_url`. Leave the setting empty to omit the links.
3. For each data stream, set the **Listen Port** and **URL Path** to match the destination URI. The defaults are port `9590` with `/cyberhaven/incident`, port `9591` with `/cyberhaven/event`, and port `9592` with `/cyberhaven/audit`.
4. Optionally adjust the advanced settings: **Preserve original event**, **Tags**, **Processors**, and **Enable request tracing**.
5. Save the integration and add it to the Elastic Agent policy.

### Detection rule

The package includes the prebuilt detection rule **Cyberhaven External Alerts**, which promotes Cyberhaven incidents to Elastic Security alerts. Installing the integration makes it available under **Security > Rules > Detection rules (SIEM) > Add Elastic rules**; install it there and enable it.

- It creates one alert per Cyberhaven incident that is not closed in Cyberhaven. Later updates of the same incident (same `event.id`) are suppressed into that alert for 30 days.
- Alert severity comes from `event.severity` and the alert risk score from `event.risk_score`, the Cyberhaven risk score of the incident. When the incident has no risk score, or one outside 0 to 100, the alert gets the rule's default risk score of 47. The alert is named after the Cyberhaven policy.
- The alert's highlighted fields start with `cyberhaven.incident.ai_summary`, the Linea AI summary of the incident when Cyberhaven sends one, followed by the links into the Cyberhaven console (`event.url`, `cyberhaven.incident.user.insider_risk_url` and `cyberhaven.incident.lineage_url`) when the **Cyberhaven Console URL** setting is filled in.

**Note:** Elastic's generic **External Alerts** rule (rule ID `eb079c62-4481-4d6e-9643-3ca499df7aaa`) also matches Cyberhaven incidents, because they have `event.kind: alert`. If both rules are enabled, Cyberhaven incidents create duplicate alerts: the generic rule does not suppress updates, so it creates a new alert for every update of an incident, including the update that closes it, in addition to the alert from **Cyberhaven External Alerts**. To avoid this, add an exception to the **External Alerts** rule for `data_stream.dataset: cyberhaven.incident`. The rule's description and setup guide give the same advice.

### Validation

1. In Cyberhaven, go to **Settings > Data Export > Configurations** and check that the undelivered count of each configuration stays at 0.
2. In Kibana, go to **Discover** and filter on `data_stream.dataset : "cyberhaven.incident"`, `"cyberhaven.event"`, or `"cyberhaven.audit"` to confirm documents are arriving.

## Troubleshooting

For help with Elastic ingest tools, check [Common problems](https://www.elastic.co/docs/troubleshoot/ingest/fleet/common-problems).

- Cyberhaven reports HTTP 415 errors: the destination format is not **JSON Lines**, or Cyberhaven sends a different Content-Type. Set the destination format to **JSON Lines**, or adjust the advanced **Content Type** setting of the data stream. Then re-send the batches from the dead-letter queue.
- Cyberhaven reports HTTP 401 errors: the Basic authentication credentials or the secret header and value do not match between the destination and the integration.
- Cyberhaven reports TLS or connection errors: make sure the listener is reachable from the internet on the configured port and uses a publicly trusted certificate.
- Incident updates are missing: make sure **Subscribe to incident updates** is selected in the incident configuration.
- Incident documents have no host, file, or process details: select **Include incident event details** in the incident configuration.
- Incident documents and alerts have no AI summary: select **Include AI Summary** in the incident configuration.
- To inspect the exact requests Cyberhaven sends, temporarily enable **Enable request tracing**. The trace contains request bodies, so turn it off again after debugging.

## Performance and scaling

Each data type uses its own listener port, so incidents, events, and audit logs can be scaled and troubleshot independently. Event volume is usually the highest; tune the event configuration's **Schedule** and **Max records per request** to balance latency against the number of requests.

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### Inputs used

{{ inputDocs }}

### Vendor documentation links

- [Cyberhaven](https://www.cyberhaven.com/)
- [Cyberhaven documentation](https://docs.cyberhaven.io/) (sign-in required)

### Data streams

#### incident

The `incident` data stream provides incidents raised by Cyberhaven policies or Linea AI, including updates to existing incidents. The `latest_incident` transform keeps only the latest version of each incident in the `logs-cyberhaven_latest.incident` index alias, which the incident dashboard uses for the current state of incidents. An incident that has not changed for 90 days is removed from that index; all of its versions stay in the data stream.

##### incident fields

{{ fields "incident" }}

##### incident sample event

{{ event "incident" }}

#### event

The `event` data stream provides data movement events from Cyberhaven endpoint, browser, and cloud sensors.

##### event fields

{{ fields "event" }}

##### event sample event

{{ event "event" }}

#### audit

The `audit` data stream provides administrative actions from the Cyberhaven console and API.

##### audit fields

{{ fields "audit" }}

##### audit sample event

{{ event "audit" }}
