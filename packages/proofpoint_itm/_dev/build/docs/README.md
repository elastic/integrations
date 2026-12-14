# Proofpoint Insider Threat Management (ITM)

[Proofpoint Insider Threat Management (ITM)](https://www.proofpoint.com/us/products/insider-threat-management) is a people-centric SaaS solution that helps you protect sensitive data from insider threats and data loss at the endpoint. It combines context across content, behavior and threats to provide you with deep visibility into user activities. Proofpoint ITM helps security teams tackle the challenges of detecting and preventing insider threats. It can streamline their responses to insider-led incidents and provide insights that help prevent further damage.

Use this integration to collect and parse data from your Proofpoint ITM instance.

## Compatibility

This module has been tested against the Proofpoint ITM On-Prem (ObserveIT) Report API version **v2**.

## Data streams

This integration collects the following logs:

- **Reports** - This data stream collects the data of the ITM On-Prem (ObserveIT) reports that are set in the **Report IDs** option. Each report is collected from the `/v2/apis/report;realm=observeit/reports/{reportId}/data` API endpoint, and has its own collection cursor. By default, the integration collects these reports:

| Report ID | Content |
|-----------|---------|
| `alert_v0` | Alert events from all agents |
| `audit_configuration_v0` | Configuration audit activity |
| `audit_logins_v0` | Login audit activity |
| `system_events_v0` | System events |
| `user_dba_activity_v0` | Database (DBA) activity |
| `user_interface_activity_v0` | User interface activity on Windows and Mac agents |

To find the report IDs that your server supports, send a request to the `/v2/apis/report;realm=observeit/reports` API endpoint. The ID of the report that an event comes from is stored in the `proofpoint_itm.report.report_id` field.

## Requirements

### Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

## Setup

Follow the [ITM On-Prem (ObserveIT) API Portal](https://prod.docs.oit.proofpoint.com/configuration_guide/observeit_api_portal.htm) guide to setup the Proofpoint ITM On-Prem API Portal.

### Enable the integration in Elastic

1. In Kibana navigate to **Management** > **Integrations**.
2. In the search top bar, type **Proofpoint ITM**.
3. Select the **Proofpoint ITM** integration and add it.
4. Add all the required integration configuration parameters: URL, Token URL, Client ID, Client Secret, and Report IDs.
5. Save the integration.

## Logs reference

### Report

This is the `report` dataset.

#### Example

{{event "report"}}

{{fields "report"}}
