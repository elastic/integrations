{{- generatedHeader }}

# AutoOps Integration

## Overview

The AutoOps integration collects [AutoOps](https://www.elastic.co/docs/deploy-manage/monitor/autoops) insights from the [Elastic Cloud Monitoring API](https://www.elastic.co/docs/api/cloud-monitoring). Each insight is an open or closed condition that AutoOps raised for a hosted deployment, a serverless project, or a Cloud Connect cluster. Later polls update the same insight instead of creating a second document.

### Compatibility

This integration requires Kibana 9.2.0 or later. The package has no subscription requirement. AutoOps Insights is available on every Cloud level. AutoOps monitors any version above 7.17.

## What data does this integration collect?

Open and closed AutoOps insights, including severity, rule, impact, and recommended actions. Insights are indexed into `autoops-insights`.

## What do I need to use this integration?

- AutoOps already monitoring the deployment, serverless project, or Cloud Connect cluster. Hosted and Serverless monitoring is automatic in all supported regions. ECE, ECK, and self-managed clusters must be connected with [Cloud Connect](https://www.elastic.co/docs/deploy-manage/monitor/autoops/cc-autoops-as-cloud-connected).
- An Elastic Cloud organization API key. An organization owner key can read every resource. A Viewer key, including one scoped to specific deployments, projects, or connected clusters, reads only what that key can list. A call the key is not allowed to make is skipped.
- Outbound HTTPS on port 443 from the collector to `https://api.elastic-cloud.com`.

Create the key in the Elastic Cloud Console under **Organization → API keys**. The default expiry is three months.

## How do I deploy this integration?

This integration supports both Elastic Managed and Agent-based installations.

### Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

Install the package on the destination cluster before you enable the AutoOps Insights input. The package installs the latest transform that writes each insight into `autoops-insights`.

In Fleet, add **AutoOps** to an agent policy and enable **AutoOps Insights**:

- **Elastic Cloud URL**: `https://api.elastic-cloud.com`
- **Elastic Cloud API Key**: the organization API key
- **Interval**: how often to poll after the first run. The default is `5m`. Since insights refresh about once a minute, values under `1m` are rejected.
- **Initial lookback window**: how far back the first poll of each resource looks. The default is `10d`, which matches closed-insight retention.
- **Deployment IDs**, **Project IDs**, and **Cluster IDs**: leave a list empty to discover that resource type on every poll. A non-empty list collects only those IDs.

Empty **Project IDs** discovers Elasticsearch, Observability, Security, and VectorDB projects. A list the key cannot call returns 403 and is skipped. The other resource types are still collected. A resource AutoOps does not monitor returns 404 and is skipped. Any other error on one resource or list, such as a server error, a timeout, a connection error, or a response that is not valid JSON, is reported and that resource or list is skipped, so the rest of the organization is still collected. A skipped resource loads the initial lookback window again on its next successful poll. An invalid key (401) or rate limiting (429) stops the poll, and the next poll resumes where it stopped. Errors are shown on the integration status in Fleet and in the agent logs.

The first poll of each deployment, project, or cluster loads insights that overlap the initial lookback window, including insights that are still open. This includes resources created after the integration was set up. Later polls request insights modified since the previous poll, including closures. Each poll is appended to `logs-autoops.insights-*`. A transform then keeps one document per `event.id` in `autoops-insights`. Collect each Elastic Cloud organization with a single integration policy. The API always returns the current state of an insight, but a second collector can deliver an older revision after a newer one, and the transform keeps the last one it processes. The transform checks once a minute and waits 120 seconds for the data stream refresh. A closed insight is removed 365 days after `event.end`. An open insight has no `event.end` and stays.

Open **Dashboards** and then find **[AutoOps] Insights overview**. **Resource types** narrows the dashboard to a `service.entity.sub_type` of `deployment`, `project`, or `cluster`, and **Resource** lists only the resources of the selected types. The **Status** control defaults to open insights, which are documents with no `event.end`. **Closed insights** keeps documents where `event.end` exists. **All insights** adds no condition. The counts include every matching insight, including ones raised before the selected time range. The activity chart shows when insights were raised within the selected time range. **Shared resources** matches a node or index name within one cluster, because names such as `instance-0000000001` repeat across deployments. The last panel is the **[AutoOps] Insights** saved search. Expand a row to read the full document. Resource types, Resource, Severity, and Rule filter that table. Status does not, because that control is substituted into the ES|QL charts. The time column is the raise time, limited to the selected time range.

Open the **AI Agent** at the top right of Kibana to ask questions about `autoops-insights` in plain language. For example, ask which clusters have critical open insights, which rules fire most often, or which nodes and indices appear in more than one insight.

To work with insights from your own agent, add the [cloud-insights](https://github.com/elastic/agent-skills/tree/main/skills/cloud/insights) skill. It explains how to query `autoops-insights` and how to interpret each insight.

Open **Discover** and then find **[AutoOps] Insights** for the same saved search. An empty **Closed** column means the insight is still open.

This integration installs:

- The `latest` transform that keeps one AutoOps insight per `event.id` in `autoops-insights`
- The **AutoOps Insights** data view for `autoops-insights`
- The **[AutoOps] Insights overview** dashboard
- The **[AutoOps] Insights** saved search

## Troubleshooting

**No AutoOps insights**

- Confirm AutoOps is monitoring the resource. A resource AutoOps does not know returns 404.
- Confirm the API key can read at least one resource. A denied list is skipped. An invalid key marks the input degraded. Open the agent in Fleet and select **Logs** to read the reason.
- Confirm the agent can reach `https://api.elastic-cloud.com` on port 443.
- Closed insights older than about 10 days are not returned.

## Reference

AutoOps insights are stored in `autoops-insights`. The document `_id` is `event.id`, so a later poll replaces that document. An open insight omits `event.end`. A closed insight is removed 365 days after `event.end`. Whether an insight was open during a window is `event.start` at or before the window end, and `event.end` absent or at or after the window start. Every poll is also appended to `logs-autoops.insights-*`, which keeps documents for 365 days. Resetting the transform or reinstalling the package rebuilds `autoops-insights` from that data stream. A denied call is not stored. A failed poll is not stored either. It is reported on the integration status and in the Elastic Agent logs. A pipeline failure on an insight stays in `logs-autoops.insights-*`. The insights transform ignores it.

Until the API returns `service.entity.type` and `service.entity.sub_type`, the ingest pipeline sets them from the insight URL. A value sent by the API is kept.

The logs data stream uses LogsDB. Arrays under `autoops.insights`, such as actions and node names, are stored there as JSON text, and the latest transform restores them in `autoops-insights`. ECS and collector fields such as `event.category`, `tags`, `related.hosts`, and `host.ip` keep their types. The destination index uses the transform index template, including the AutoOps insight field mappings.

### Exported fields

{{fields "insights"}}

{{/* Keep the sample event commented until system tests generate sample_event.json.
{{event "insights"}}
*/}}

### Inputs used

{{inputDocs}}
