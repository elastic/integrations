# Microsoft Office 365 Integration

## Overview

The Microsoft Office 365 integration for Elastic collects activity data using the [Office 365 Management Activity API](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference). This data enables monitoring, searching, and analyzing user and admin actions across Microsoft Office 365, including activity from services like SharePoint and Exchange.

### How it works

The integration works by collecting user, admin, system, and policy actions, as well as events from Office 365 and Azure AD activity logs exposed by the [Office 365 Management Activity API](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference).

### Compatibility

- **API Version**: The Microsoft Office 365 integration is compatible with version 1.0 of Microsoft Office 365 Management API.
- **Supported Workloads**: This integration supports the following Microsoft Office 365 workloads:
  - Audit.AzureActiveDirectory
  - Audit.Exchange
  - Audit.SharePoint
  - Audit.General
  - DLP.All

For detailed information on the supported record types within these workloads, please refer to the [AuditLogRecordType documentation](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema#auditlogrecordtype).

## What data does this integration collect?

This integration collects log messages of the following types:

- `Audit`: Uses the [Office 365 Management Activity API](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference) to retrieve audit messages from Office 365 and Azure AD activity logs. These are the same logs that are available under [Audit Log Search](https://learn.microsoft.com/en-us/purview/audit-search) in the Microsoft Purview portal.

### Supported use cases

Integrating Microsoft Office 365 with Elastic SIEM enables collection of audit logs for monitoring and analysis, which can then be visualized in Kibana.

#### Microsoft 365 Copilot and AI app activity

The integration collects Microsoft 365 Copilot, AI app, Agent 365 and Microsoft Sentinel AI tool activity through the `Audit.General` content type, with no extra API permission. Some third-party AI app records need Microsoft Purview pay-as-you-go auditing. For the record types, see [Audit logs for Copilot and AI applications](https://learn.microsoft.com/en-us/purview/audit-copilot).

These records are mapped under `o365.audit` and to the ECS `gen_ai.*` fields, such as `gen_ai.operation.name`, `gen_ai.provider.name` and `gen_ai.agent.name`. Prompts that Microsoft flags as a jailbreak or prompt injection attempt also get `event.category: intrusion_detection`.

The prompt and response text of Copilot interactions is not in the audit log and is not collected. The text of scheduled prompts and the input of Sentinel AI tool runs are collected and can contain sensitive data, so restrict access to them if needed.

## What do I need to use this integration?

To use this integration you need to [enable `Audit Log`](https://learn.microsoft.com/en-us/purview/audit-log-enable-disable) and register an application in [Microsoft Entra ID (formerly known as Azure Active Directory)](https://www.microsoft.com/en-us/security/business/identity-access/microsoft-entra-id).

Once the Microsoft Entra ID application is registered, you can set up its credentials and permissions, and gather the information needed by the Microsoft Office 365 Elastic integration, as follows:

1. Note the `Application (client) ID` and `Directory (tenant) ID` in the registered application's `Overview` page.
2. Create a new secret to configure the authentication of your application, as follows:
    - Navigate to `Manage -> Certificates & Secrets` section.
    - Click `New client secret`, provide a description and create the new secret.
      ![New Client Secret](../img/new_client_secrets.png)
    - Note the `Value` which is required for setup of the integration.
      ![Value](../img/value.png)
3. Add permissions to your registered application. Please refer to the [Office 365 Management API documentation](https://learn.microsoft.com/en-us/office/office-365-management-api/get-started-with-office-365-management-apis#specify-the-permissions-your-app-requires-to-access-the-office-365-management-apis) for more details.
    - Navigate to `Manage -> API permissions` page. Under Configured permissions click `Add a permission`.
    - Select `Office 365 Management APIs` tile from the listed tiles.
      ![Select management API](../img/select_management_api.png)
    - Click `Application permissions`.
      ![API Permission](../img/permission_type.png)
    - Under `ActivityFeed`, select `ActivityFeed.Read` permission. This is minimum required permissions to read audit logs of your organization as [provided in the documentation](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference). Optionally, select `ActivityFeed.ReadDlp` to read DLP policy events.
    - Click `Add permissions`.
      ![Required Permission](../img/required_permission.png)
    - If `User.Read` permission under `Microsoft.Graph` tile is not added by default, add this permission.
    - After the permissions are added, the admin has to grant consent for these permissions.

The instructions above assume that you wish to collect data from your own tenant. If that is not the case, additional steps are required to obtain tenant admin consent for the required permissions. The API documentation describes [a method of gathering consent via redirect URLs](https://learn.microsoft.com/en-us/office/office-365-management-api/get-started-with-office-365-management-apis#get-office-365-tenant-admin-consent), and other consent flows may be possible.

## How do I deploy this integration?

This integration supports both Elastic Managed and Agent-based installations.

### Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

### Setup

1. In the top search bar in Kibana, search for **Integrations**.
2. In the search bar, type **Microsoft Office 365**.
3. Select the **Microsoft Office 365** integration from the search results.
4. Select **Add Microsoft Office 365** to add the integration.
5. Enable and configure only the collection methods which you will use.
   - To **Collect audit logs**, you'll need to configure **Application (client) ID**, **Client Secret** and **Directory (tenant) ID**.
   - Do not use **DEPRECATED - Collect audit logs** as it's deprecated.
6. Select **Save and continue** to save the integration.

### Validation

#### Dashboards populated

1. In the top search bar in Kibana, search for **Dashboards**.
2. In the search bar, type **Microsoft Office 365**.
3. Select a dashboard for the dataset you are collecting, and verify the dashboard information is populated.

#### Transforms healthy

1. In the top search bar in Kibana, search for **Transforms**.
2. Select the **Data / Transforms** from the search results.
3. In the search bar, type **o365**.
4. All transforms from the search results should indicate **Healthy** under the **Health** column.

### Troubleshooting

Most issues fall into one of the scenarios below. For expected data delays (including the up-to-12-hour wait after first setup) and out-of-order delivery, see [Data latency](#data-latency). To confirm the integration is working, see [Validation](#validation).

#### Enabling request tracing

When debugging a permissions issue or unexpected API responses, it can be useful to enable request tracing and inspect the request trace logs to see the interaction with the server. Token values can be decoded using [https://jwt.ms/](https://jwt.ms/), and should include a `roles` section with the configured permissions.

For the full list of API error codes and their meanings, see the official [Office 365 Management Activity API — Errors](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference#errors).

**Security warning:** request trace files are not redacted. They contain the `Authorization` header and, during OAuth2 token exchange, the client secret in clear text. Only enable request tracing in a controlled debugging session, restrict access to the trace files, disable it as soon as you are finished, and rotate the client secret if a trace file that may contain it was exposed. On Elastic Managed deployments this setting is not user-configurable.

#### Authentication failures

The integration reports a degraded status in Fleet and logs OAuth2 token or subscription errors (for example, `POST /activity/feed/subscriptions/start?contentType=...`). Confirm that the client secret has not expired, that the Directory (tenant) ID and Application (client) ID are correct, and that admin consent is still granted. Generate a new client secret and update the integration if needed. The degraded status clears on the next successful poll.

#### Missing permissions

A single content type returns `401` while the others keep working when a required API permission is missing. Ensure the Azure application has `ActivityFeed.Read` (and `ActivityFeed.ReadDlp` if the `DLP.All` content type is enabled), grant admin consent, and wait for the next poll. The integration logs the error and skips the affected content type until the permission is granted.

#### No data is collected

If the integration is healthy but no data appears: confirm that at least one content type is enabled, that you are past the initial latency window (see [Data latency](#data-latency)), and that there is audit activity in the tenant for the enabled workloads and time window. Check the logs for successful subscription start and content listing. Subscription start runs on every poll and is idempotent, so a `400` (already subscribed) response is expected and is treated as success.

#### Recovering after an outage

On restart, the integration resumes from its saved position and backfills the missed window. Overlapping events are de-duplicated during ingest, so a resume does not create duplicates. The API retains data for a maximum of 7 days: outages shorter than that backfill automatically, but any window older than 7 days is purged by Microsoft and cannot be recovered.

This applies to agent downtime. If the Management API keeps failing a content listing with `401`, `403`, `429` or `5xx`, the integration retries it once per poll. After `transport_failure_threshold` failures in a row (about 15 minutes with the defaults), it logs the error and skips that listing, so its time window is not backfilled.

#### One tenant stops collecting and reports degraded

If one integration policy reports a degraded status and stops collecting while others on the same agent stay healthy, check the logs for a `persistent transport failure fetching` error naming a URL whose host is not the configured **Base URL of Office Management API** — for example `http://localhost/...`. The API has occasionally returned a content URL built on a miscomputed base URL, which can never be fetched, and because it is saved in the integration's cursor, restarting the agent, re-enabling the integration and editing the policy all leave it in place. Version 3.11.1 rebuilds such URLs before use and repairs an affected cursor on the next poll, so upgrading is enough.

#### Rate limiting

Repeated `429` responses indicate that the API's per-tenant rate limit has been reached. This is handled automatically by the built-in retry with exponential backoff. Persistent rate limiting across many tenants that share one Azure application may mean the application is over-subscribed; consider using separate application registrations.

#### Unhealthy transforms

If the o365 transforms do not show **Healthy** (see [Validation](#validation)), open the transform to check its messages for the underlying error (for example, permissions or mapping conflicts). Resolve the error, then stop and restart the transform and confirm that it returns to **Healthy**.

### Migration From the Deprecated o365audit Input

**NOTE:** As Microsoft is no longer supporting Azure Active Directory Authentication Library (ADAL), the existing o365audit input has been deprecated in favor of the [CEL](https://www.elastic.co/guide/en/beats/filebeat/current/filebeat-input-cel.html) input in version `1.18.0`. Hence for versions `>= 1.18.0`, certificate based authentication (provided by earlier o365audit input) is no longer supported.

We request that users upgrading from integration version `< 1.18.0` to `>= 1.18.0` follow these steps:

1. Upgrade the Elastic Stack version to `>= 8.7.1`.
2. Upgrade the integration navigating via `Integrations -> Microsoft Office 365 -> Settings -> Upgrade`
3. Upgrade the integration policy navigating via `Integrations -> Microsoft Office 365 -> integration policies -> Version (Upgrade)`. If `Upgrade` option doesn't appear under the `Version`, that means the policy is already upgraded in the previous step. Please go to the next step.
4. Modify the integration policy:
    * Disable existing configuration (marked as `Deprecated`) and enable `Collect Office 365 audit logs via CEL` configuration.
    * Add the required parameters such as `Directory (tenant) ID`, `Application (client) ID`, `Client Secret` based on the previous configuration.
    * Verify/Update `Initial Interval` configuration parameter to start fetching events from. This defaults to 7 days. Even if there is overlap in times, the events are not duplicated.
    * Update the other configuration parameters as required and hit `Save Integration`.

Please refer [Upgrade an integration](https://www.elastic.co/guide/en/fleet/current/upgrade-integration.html) in case of any issues while performing integration upgrade.

## Data latency

This integration works by creating a subscription for each enabled content type, checking each subscription for available data, and downloading any data that is available.

As discussed in Microsoft's [Working with the Office 365 Management Activity API](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference#working-with-the-office-365-management-activity-api) documentation, when a subscription is first created it can take up to 12 hours for the first data to become available. Users of this integration should expect to see that initial delay.

Data may become available out of order, so the earliest data will not necessarily be downloaded first. Data will be downloaded in the order in which it becomes available.

If a new integration policy is created to fetch data from existing subscriptions, earlier data may be available and the integration will try to fetch it. This can help to fill short gaps in data. The Initial Interval setting controls how far back it will look. By default it will check for data that became available in the last week, which is the maximum time range allowed by the API.

## Reference

### Logs reference

#### Audit
An example event for `audit` looks as following:

```json
{
    "@timestamp": "2020-02-07T16:43:53.000Z",
    "agent": {
        "ephemeral_id": "40311732-2093-4f89-a014-b2e2568c49b3",
        "id": "30d654c1-7cce-4a2a-a705-80abeeaae434",
        "name": "elastic-agent-84523",
        "type": "filebeat",
        "version": "9.5.5"
    },
    "client": {
        "address": "213.97.47.133",
        "ip": "213.97.47.133"
    },
    "data_stream": {
        "dataset": "o365.audit",
        "namespace": "82281",
        "type": "logs"
    },
    "device": {
        "id": "62eedfc0-b73c-206c-a59d-16457c7ebcd8"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "elastic_agent": {
        "id": "30d654c1-7cce-4a2a-a705-80abeeaae434",
        "snapshot": false,
        "version": "9.5.5"
    },
    "event": {
        "action": "PageViewed",
        "agent_id_status": "verified",
        "category": [
            "web"
        ],
        "code": "SharePoint",
        "dataset": "o365.audit",
        "id": "99d005e6-a4c6-46fd-117c-08d7abeceab5",
        "ingested": "2026-12-01T13:29:11Z",
        "kind": "event",
        "module": "o365",
        "original": "{\"Site\":\"d5180cfc-3479-44d6-b410-8c985ac894e3\",\"ObjectId\":\"https://testsiem-my.sharepoint.com/personal/asr_testsiem_onmicrosoft_com/_layouts/15/onedrive.aspx\",\"ItemType\":\"Page\",\"UserKey\":\"i:0h.f|membership|1003200096971f55@live.com\",\"Operation\":\"PageViewed\",\"OrganizationId\":\"b86ab9d4-fcf1-4b11-8a06-7a8f91b47fbd\",\"ClientIP\":\"213.97.47.133\",\"ExtendedProperties\":[{\"Value\":\"{\\\"DeviceId\\\":\\\"62eedfc0-b73c-206c-a59d-16457c7ebcd8\\\",\\\"DeviceOSType\\\":\\\"Linux\\\",\\\"DeviceTrustType\\\":\\\"\\\"}\",\"Name\":\"additionalDetails\"}],\"Workload\":\"OneDrive\",\"EventSource\":\"SharePoint\",\"RecordType\":\"4\",\"Version\":\"1\",\"UserId\":\"asr@testsiem.onmicrosoft.com\",\"WebId\":\"8c5c94bb-8396-470c-87d7-8999f440cd30\",\"CreationTime\":\"2020-02-07T16:43:53\",\"UserAgent\":\"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.14; rv:72.0) Gecko/20100101 Firefox/72.0\",\"CustomUniqueId\":true,\"Id\":\"99d005e6-a4c6-46fd-117c-08d7abeceab5\",\"CorrelationId\":\"622b339f-4000-a000-f25f-92b3478c7a25\",\"UserType\":\"0\",\"ListItemUniqueId\":\"59a8433d-9bb8-cfef-6edc-4c0fc8b86875\"}",
        "outcome": "success",
        "provider": "OneDrive",
        "type": [
            "info"
        ]
    },
    "host": {
        "id": "b86ab9d4-fcf1-4b11-8a06-7a8f91b47fbd",
        "name": "testsiem.onmicrosoft.com"
    },
    "input": {
        "type": "cel"
    },
    "network": {
        "type": "ipv4"
    },
    "o365": {
        "audit": {
            "CorrelationId": "622b339f-4000-a000-f25f-92b3478c7a25",
            "CreationTime": "2020-02-07T16:43:53",
            "CustomUniqueId": true,
            "EventSource": "SharePoint",
            "ExtendedProperties": {
                "additionalDetails": {
                    "DeviceId": "62eedfc0-b73c-206c-a59d-16457c7ebcd8",
                    "DeviceOSType": "Linux"
                }
            },
            "ItemType": "Page",
            "ListItemUniqueId": "59a8433d-9bb8-cfef-6edc-4c0fc8b86875",
            "ObjectId": "https://testsiem-my.sharepoint.com/personal/asr_testsiem_onmicrosoft_com/_layouts/15/onedrive.aspx",
            "RecordType": "4",
            "Site": "d5180cfc-3479-44d6-b410-8c985ac894e3",
            "UserId": "asr@testsiem.onmicrosoft.com",
            "UserKey": "i:0h.f|membership|1003200096971f55@live.com",
            "UserType": "0",
            "Version": "1",
            "WebId": "8c5c94bb-8396-470c-87d7-8999f440cd30"
        }
    },
    "organization": {
        "id": "b86ab9d4-fcf1-4b11-8a06-7a8f91b47fbd"
    },
    "related": {
        "hosts": [
            "testsiem.onmicrosoft.com"
        ],
        "ip": [
            "213.97.47.133"
        ],
        "user": [
            "asr",
            "asr@testsiem.onmicrosoft.com"
        ]
    },
    "source": {
        "ip": "213.97.47.133"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "o365-cel"
    ],
    "user": {
        "domain": "testsiem.onmicrosoft.com",
        "email": "asr@testsiem.onmicrosoft.com",
        "id": "asr@testsiem.onmicrosoft.com",
        "name": "asr"
    },
    "user_agent": {
        "device": {
            "name": "Mac"
        },
        "name": "Firefox",
        "original": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.14; rv:72.0) Gecko/20100101 Firefox/72.0",
        "os": {
            "full": "Mac OS X 10.14",
            "name": "Mac OS X",
            "version": "10.14"
        },
        "version": "72.0"
    }
}
```

### ECS field reference

#### Audit
**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| application.name | Name of the application. | keyword |
| cloud.image.id | Image ID for the cloud instance. | keyword |
| data_stream.dataset | Data stream dataset name. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| email.attachments | A list of objects describing the attachment files sent along with an email message. | nested |
| email.attachments.file.extension | Attachment file extension, excluding the leading dot. | keyword |
| email.attachments.file.name | Name of the attachment file including the file extension. | keyword |
| email.attachments.file.size | Attachment file size in bytes. | long |
| event.dataset | Event dataset | constant_keyword |
| event.module | Event module | constant_keyword |
| file.size | File size in bytes. Only relevant when `file.type` is "file". | long |
| gen_ai.agent.id | The unique identifier of the GenAI agent. | keyword |
| gen_ai.agent.name | Human-readable name of the GenAI agent provided by the application. | keyword |
| gen_ai.input.messages | The chat history provided to the model as an input. | flattened |
| gen_ai.operation.name | The name of the operation being performed. | keyword |
| gen_ai.provider.name | The Generative AI provider as identified by the client or server instrumentation. | keyword |
| gen_ai.response.id | The unique identifier for the completion. | keyword |
| gen_ai.response.model | The name of the model that generated the response. | keyword |
| gen_ai.tool.call.arguments | Parameters passed to the tool call. | flattened |
| gen_ai.tool.call.id | The tool call identifier. | keyword |
| gen_ai.tool.name | Name of the tool utilized by the agent. | keyword |
| gen_ai.tool.type | Type of the tool utilized by the agent | keyword |
| host.containerized | If the host is a container. | boolean |
| host.os.build | OS build information. | keyword |
| host.os.codename | OS codename, if any. | keyword |
| input.type | Type of Filebeat input. | keyword |
| log.flags | Flags for the log file. | keyword |
| log.offset | Offset of the entry in the log file. | long |
| o365.audit.APIsCalled | APIs called by a Microsoft Sentinel AI tool run. | keyword |
| o365.audit.AadAppId |  | keyword |
| o365.audit.Actions |  | flattened |
| o365.audit.Activity |  | keyword |
| o365.audit.Actor.ID |  | keyword |
| o365.audit.Actor.Type |  | keyword |
| o365.audit.ActorContextId |  | keyword |
| o365.audit.ActorInfoString |  | keyword |
| o365.audit.ActorIpAddress |  | keyword |
| o365.audit.ActorUserId |  | keyword |
| o365.audit.ActorYammerUserId |  | keyword |
| o365.audit.AdditionalData.Name |  | keyword |
| o365.audit.AdditionalData.Value |  | keyword |
| o365.audit.AdditionalInfo.\* |  | object |
| o365.audit.AgentBlueprintId | Agent 365 blueprint ID of the agent that performed the operation. On AIInvokeAgent records it is the blueprint of the calling agent, and an all-zeros GUID when a person invoked the agent. | keyword |
| o365.audit.AgentId | ID of the Copilot agent involved in the interaction, such as `CopilotStudio.Declarative.\<id\>`. | keyword |
| o365.audit.AgentName | Name of the Copilot agent involved in the interaction. | keyword |
| o365.audit.AgentVersion | Version of the Copilot agent involved in the interaction. | keyword |
| o365.audit.AirAdminActionSource |  | keyword |
| o365.audit.AirAdminActionType |  | keyword |
| o365.audit.AlertEntityId |  | keyword |
| o365.audit.AlertId |  | keyword |
| o365.audit.AlertLinks |  | flattened |
| o365.audit.AlertType |  | keyword |
| o365.audit.AppAccessContext.\* |  | object |
| o365.audit.AppId |  | keyword |
| o365.audit.AppIdentity | Copilot or AI app involved in the interaction, as `workloadName.appGroup.appName`, such as `Copilot.MicrosoftCopilot.BizChat`. | keyword |
| o365.audit.Application |  | keyword |
| o365.audit.ApplicationDisplayName |  | keyword |
| o365.audit.ApplicationId |  | keyword |
| o365.audit.Approver |  | keyword |
| o365.audit.AttachmentData.FileName |  | keyword |
| o365.audit.AttachmentData.FileType |  | keyword |
| o365.audit.AttachmentData.FileVerdict |  | keyword |
| o365.audit.AttachmentData.MalwareFamily |  | keyword |
| o365.audit.AttachmentData.SHA256 |  | keyword |
| o365.audit.AuthDetails.Name |  | keyword |
| o365.audit.AuthDetails.Value |  | keyword |
| o365.audit.AuthenticationType |  | keyword |
| o365.audit.AutomationId | ID that correlates all the activities of one run of a Copilot scheduled prompt. | keyword |
| o365.audit.AzureActiveDirectoryEventType |  | keyword |
| o365.audit.BCLValue |  | keyword |
| o365.audit.BulkApprovalId |  | keyword |
| o365.audit.Category |  | keyword |
| o365.audit.ChannelName | Surface the Agent 365 agent runs in, such as msteams or outlook. | keyword |
| o365.audit.ClientAppId |  | keyword |
| o365.audit.ClientApplication |  | keyword |
| o365.audit.ClientIP |  | keyword |
| o365.audit.ClientIPAddress |  | keyword |
| o365.audit.ClientInfoString |  | keyword |
| o365.audit.ClientRegion | Region of the user when they performed the operation. | keyword |
| o365.audit.ClientRequestId |  | keyword |
| o365.audit.CmdletVersion |  | keyword |
| o365.audit.Comments |  | text |
| o365.audit.CompletionTime | Time the Agent 365 operation completed. | keyword |
| o365.audit.Connector |  | keyword |
| o365.audit.ConversationId | ID of the conversation the Agent 365 run belongs to. | keyword |
| o365.audit.CopilotEventData.AISystemPlugin.Id | Plugin ID. BingWebSearch means that public web search was used for grounding. | keyword |
| o365.audit.CopilotEventData.AISystemPlugin.Name | Plugin name. | keyword |
| o365.audit.CopilotEventData.AISystemPlugin.Version | Plugin version. | keyword |
| o365.audit.CopilotEventData.AccessedResources.Action | Action taken on the resource, such as Read, create or modify. | keyword |
| o365.audit.CopilotEventData.AccessedResources.Id | Resource ID. | keyword |
| o365.audit.CopilotEventData.AccessedResources.Name | Resource name. | keyword |
| o365.audit.CopilotEventData.AccessedResources.PolicyDetails | Policies, such as DLP policies, evaluated against the resource, with their matched rules. | flattened |
| o365.audit.CopilotEventData.AccessedResources.SensitivityLabelId | GUID of the sensitivity label applied to the resource. | keyword |
| o365.audit.CopilotEventData.AccessedResources.SiteUrl | URL of the accessed resource, either a SharePoint site or the full path of a file. | keyword |
| o365.audit.CopilotEventData.AccessedResources.Status | Status of the access to the resource, success or failure. | keyword |
| o365.audit.CopilotEventData.AccessedResources.Type | Resource type, such as a file extension (docx, pptx) or a non-file type. | keyword |
| o365.audit.CopilotEventData.AccessedResources.XPIADetected | Whether a cross-prompt injection (XPIA) attempt was detected in the resource. | boolean |
| o365.audit.CopilotEventData.AccessedResources.listItemUniqueId | Unique ID of the SharePoint list item that holds the resource. | keyword |
| o365.audit.CopilotEventData.AppHost | Application in which the interaction took place, such as Word, Teams, Bing or BizChat. | keyword |
| o365.audit.CopilotEventData.CompletionTime | Time the Agent 365 inference call (AIInferenceCall) completed. | keyword |
| o365.audit.CopilotEventData.Contexts.ContainerId | ID of the container of the context. | keyword |
| o365.audit.CopilotEventData.Contexts.Id | Context ID. | keyword |
| o365.audit.CopilotEventData.Contexts.Type | Context type, such as docx, TeamsMeeting or TeamsChat. | keyword |
| o365.audit.CopilotEventData.ConversationId | ID of the conversation the interaction belongs to. | keyword |
| o365.audit.CopilotEventData.DLPEvaluationDeferred | Bitmask that indicates whether the DLP evaluation of the interaction was deferred. | long |
| o365.audit.CopilotEventData.DLPEvaluationDeferredReason | Reason the DLP evaluation was deferred. | keyword |
| o365.audit.CopilotEventData.ErrorMessage | Error message of a failed Agent 365 inference call (AIInferenceCall). | keyword |
| o365.audit.CopilotEventData.ErrorType | Error category of a failed Agent 365 inference call (AIInferenceCall). | keyword |
| o365.audit.CopilotEventData.GuardrailDetails | Details of the guardrails applied to the interaction. | flattened |
| o365.audit.CopilotEventData.MessageIds | IDs of the messages in the interaction. | keyword |
| o365.audit.CopilotEventData.Messages.Id | Message ID. | keyword |
| o365.audit.CopilotEventData.Messages.JailbreakDetected | Whether a jailbreak attempt was detected in the message. | boolean |
| o365.audit.CopilotEventData.Messages.Size | Size of the message. | long |
| o365.audit.CopilotEventData.Messages.isPrompt | Whether the message is a prompt (true) or a response (false). | boolean |
| o365.audit.CopilotEventData.ModelTransparencyDetails.ModelName | Model name. | keyword |
| o365.audit.CopilotEventData.ModelTransparencyDetails.ModelProviderName | Model provider name. | keyword |
| o365.audit.CopilotEventData.ModelTransparencyDetails.ModelVersion | Model version. | keyword |
| o365.audit.CopilotEventData.TargetAgentName | Name of the agent the interaction was sent to. | keyword |
| o365.audit.CopilotEventData.TargetPlatformAgentId | Platform ID of the agent the interaction was sent to. | keyword |
| o365.audit.CopilotEventData.ThreadId | ID of the chat thread the interaction belongs to. | keyword |
| o365.audit.CopilotLogVersion | Version of the Copilot audit log format. | keyword |
| o365.audit.CorrelationId |  | keyword |
| o365.audit.CreationTime |  | keyword |
| o365.audit.CustomUniqueId |  | boolean |
| o365.audit.Data.ad |  | keyword |
| o365.audit.Data.af |  | keyword |
| o365.audit.Data.aii |  | keyword |
| o365.audit.Data.ail |  | keyword |
| o365.audit.Data.alk |  | keyword |
| o365.audit.Data.als |  | keyword |
| o365.audit.Data.an |  | keyword |
| o365.audit.Data.at |  | date |
| o365.audit.Data.cid |  | keyword |
| o365.audit.Data.cpid |  | keyword |
| o365.audit.Data.dm |  | keyword |
| o365.audit.Data.dpn |  | keyword |
| o365.audit.Data.eid |  | keyword |
| o365.audit.Data.etps |  | keyword |
| o365.audit.Data.etype |  | keyword |
| o365.audit.Data.f3u |  | keyword |
| o365.audit.Data.flattened | The full Data document. | flattened |
| o365.audit.Data.fvs |  | keyword |
| o365.audit.Data.imsgid |  | keyword |
| o365.audit.Data.lon |  | keyword |
| o365.audit.Data.mat |  | keyword |
| o365.audit.Data.md |  | date |
| o365.audit.Data.ms |  | keyword |
| o365.audit.Data.od |  | keyword |
| o365.audit.Data.op |  | keyword |
| o365.audit.Data.ot |  | keyword |
| o365.audit.Data.plk |  | keyword |
| o365.audit.Data.pud |  | keyword |
| o365.audit.Data.reid |  | keyword |
| o365.audit.Data.rid |  | keyword |
| o365.audit.Data.sev |  | keyword |
| o365.audit.Data.sict |  | keyword |
| o365.audit.Data.sid |  | keyword |
| o365.audit.Data.sip |  | ip |
| o365.audit.Data.sitmi |  | keyword |
| o365.audit.Data.srt |  | keyword |
| o365.audit.Data.ssic |  | keyword |
| o365.audit.Data.suid |  | keyword |
| o365.audit.Data.tdc |  | keyword |
| o365.audit.Data.te |  | date |
| o365.audit.Data.thn |  | keyword |
| o365.audit.Data.tht |  | keyword |
| o365.audit.Data.tid |  | keyword |
| o365.audit.Data.tpid |  | keyword |
| o365.audit.Data.tpt |  | keyword |
| o365.audit.Data.trc |  | keyword |
| o365.audit.Data.ts |  | date |
| o365.audit.Data.tsd |  | keyword |
| o365.audit.Data.ttdt |  | date |
| o365.audit.Data.ttr |  | keyword |
| o365.audit.Data.upfc |  | keyword |
| o365.audit.Data.upfv |  | keyword |
| o365.audit.Data.ut |  | keyword |
| o365.audit.Data.von |  | keyword |
| o365.audit.Data.wl |  | keyword |
| o365.audit.Data.zfh |  | keyword |
| o365.audit.Data.zfn |  | keyword |
| o365.audit.Data.zmfh |  | keyword |
| o365.audit.Data.zmfn |  | keyword |
| o365.audit.Data.zu |  | keyword |
| o365.audit.DataScanned | Data scanned by a Microsoft Sentinel AI tool run, in GB. | double |
| o365.audit.DataType |  | keyword |
| o365.audit.DatabaseType |  | keyword |
| o365.audit.DatabasesRead | Databases read by a Microsoft Sentinel AI tool run. | keyword |
| o365.audit.DeepLinkUrl |  | keyword |
| o365.audit.DeliveryAction |  | keyword |
| o365.audit.Description |  | match_only_text |
| o365.audit.DetectionMethod |  | keyword |
| o365.audit.DetectionType |  | keyword |
| o365.audit.DeviceName |  | keyword |
| o365.audit.Directionality |  | keyword |
| o365.audit.EffectiveOrganization |  | keyword |
| o365.audit.EndTimeUtc |  | date |
| o365.audit.EntityType |  | keyword |
| o365.audit.ErrorMessage | Error message of a failed Agent 365 operation. | keyword |
| o365.audit.ErrorNumber |  | keyword |
| o365.audit.ErrorType | Error category of a failed Agent 365 operation. | keyword |
| o365.audit.EventData |  | keyword |
| o365.audit.EventDeepLink |  | keyword |
| o365.audit.EventOccurenceTime | Time the Microsoft Sentinel AI tool event occurred. | date |
| o365.audit.EventSource |  | keyword |
| o365.audit.ExceptionInfo.\* |  | object |
| o365.audit.ExchangeAggregatedFolders.FolderItems.Id | Item ID | keyword |
| o365.audit.ExchangeAggregatedFolders.FolderItems.ImmutableId | Immutable ID of the item | keyword |
| o365.audit.ExchangeAggregatedFolders.FolderItems.InternetMessageId | Internet message ID | keyword |
| o365.audit.ExchangeAggregatedFolders.FolderItems.SizeInBytes | Size of the item in bytes | long |
| o365.audit.ExchangeAggregatedFolders.Id | Folder ID | keyword |
| o365.audit.ExchangeAggregatedFolders.Path | Path of the folder | keyword |
| o365.audit.ExchangeAggregatedMessages.Id | Message ID | keyword |
| o365.audit.ExchangeAggregatedMessages.MessageItems.Id | Message item ID | keyword |
| o365.audit.ExchangeAggregatedMessages.MessageItems.SizeInBytes | Size of the message item in bytes | long |
| o365.audit.ExchangeAggregatedMessages.Path | Path of the message | keyword |
| o365.audit.ExchangeMetaData.\* |  | long |
| o365.audit.ExchangeMetaData.CC |  | keyword |
| o365.audit.ExchangeMetaData.MessageID |  | keyword |
| o365.audit.ExchangeMetaData.Sent |  | date |
| o365.audit.ExchangeMetaData.Subject |  | keyword |
| o365.audit.ExchangeMetaData.To |  | keyword |
| o365.audit.ExchangeMetaData.UniqueID |  | keyword |
| o365.audit.ExecutionDuration | Duration of a Microsoft Sentinel AI tool run, in milliseconds. | long |
| o365.audit.Experience |  | keyword |
| o365.audit.ExtendedProperties.\* |  | object |
| o365.audit.ExtendedProperties.RequestType |  | keyword |
| o365.audit.ExtendedProperties.additionalDetails |  | object |
| o365.audit.ExternalAccess |  | boolean |
| o365.audit.FailureReason | Reason a Microsoft Sentinel AI tool run failed. | keyword |
| o365.audit.FileExtension |  | keyword |
| o365.audit.FileSize |  | keyword |
| o365.audit.FileSizeBytes |  | long |
| o365.audit.FilteringDate |  | date |
| o365.audit.GroupName |  | keyword |
| o365.audit.Id |  | keyword |
| o365.audit.ImplicitShare |  | keyword |
| o365.audit.IncidentId |  | keyword |
| o365.audit.InputParameters | Input parameters of a Microsoft Sentinel AI tool, as a string. On tool runs, a JSON object value is also decoded into `gen_ai.tool.call.arguments`. | keyword |
| o365.audit.InsightData.Type |  | keyword |
| o365.audit.InsightId |  | keyword |
| o365.audit.InterSystemsId |  | keyword |
| o365.audit.Interface | Interface through which the Microsoft Sentinel AI tool was used. | keyword |
| o365.audit.InternalLogonType |  | keyword |
| o365.audit.InternetMessageId |  | keyword |
| o365.audit.IntraSystemId |  | keyword |
| o365.audit.InvestigationId |  | keyword |
| o365.audit.InvestigationName |  | keyword |
| o365.audit.InvestigationType |  | keyword |
| o365.audit.InvestigationUrn |  | keyword |
| o365.audit.InvokeSource | Identifier of the SDK or service that emitted the Agent 365 telemetry. | keyword |
| o365.audit.Item.\* |  | object |
| o365.audit.Item.\*.\* |  | object |
| o365.audit.ItemName |  | keyword |
| o365.audit.ItemType |  | keyword |
| o365.audit.KesMailId |  | keyword |
| o365.audit.Language |  | keyword |
| o365.audit.LastUpdateTimeUtc |  | date |
| o365.audit.LatestDeliveryLocation |  | keyword |
| o365.audit.ListBaseType |  | keyword |
| o365.audit.ListId |  | keyword |
| o365.audit.ListItemUniqueId |  | keyword |
| o365.audit.LogonError |  | keyword |
| o365.audit.LogonType |  | keyword |
| o365.audit.LogonUserSid |  | keyword |
| o365.audit.MailboxGuid |  | keyword |
| o365.audit.MailboxOwnerMasterAccountSid |  | keyword |
| o365.audit.MailboxOwnerSid |  | keyword |
| o365.audit.MailboxOwnerUPN |  | keyword |
| o365.audit.Members |  | flattened |
| o365.audit.Message |  | keyword |
| o365.audit.MessageDate |  | keyword |
| o365.audit.MessageObject |  | flattened |
| o365.audit.MessageTime |  | keyword |
| o365.audit.ModifiedProperties |  | object |
| o365.audit.ModifiedProperties.\*.\* |  | object |
| o365.audit.ModifiedProperties.Role_DisplayName.NewValue |  | keyword |
| o365.audit.Name |  | keyword |
| o365.audit.NetworkMessageId |  | keyword |
| o365.audit.NewValue |  | keyword |
| o365.audit.NonPIIParameters |  | keyword |
| o365.audit.ObjectDisplayName |  | keyword |
| o365.audit.ObjectId |  | keyword |
| o365.audit.ObjectType |  | keyword |
| o365.audit.Operation |  | keyword |
| o365.audit.OperationCount |  | long |
| o365.audit.OperationId |  | keyword |
| o365.audit.OperationProperties |  | object |
| o365.audit.OrganizationId |  | keyword |
| o365.audit.OrganizationName |  | keyword |
| o365.audit.OriginalDeliveryLocation |  | keyword |
| o365.audit.OriginatingDomain |  | keyword |
| o365.audit.OriginatingServer |  | keyword |
| o365.audit.P1Sender |  | keyword |
| o365.audit.P1SenderDomain |  | keyword |
| o365.audit.P2Sender |  | keyword |
| o365.audit.P2SenderDomain |  | keyword |
| o365.audit.Parameters |  | object |
| o365.audit.Parameters.\* |  | object |
| o365.audit.Parameters.AccessRights |  | keyword |
| o365.audit.Parameters.AllowFederatedUsers |  | keyword |
| o365.audit.Parameters.AllowGuestUser |  | keyword |
| o365.audit.Parameters.Enabled |  | keyword |
| o365.audit.Parameters.ForwardAsAttachmentTo |  | keyword |
| o365.audit.Parameters.ForwardTo |  | keyword |
| o365.audit.Parameters.From |  | keyword |
| o365.audit.Parameters.RedirectTo |  | keyword |
| o365.audit.PhishConfidenceLevel |  | keyword |
| o365.audit.Platform |  | keyword |
| o365.audit.PlatformAgentId | ID, in a non-Entra identity system, of the Agent 365 agent that performed the operation. | keyword |
| o365.audit.PlatformTargetAgentId | ID, in a non-Entra identity system, of the agent invoked by an Agent 365 AIInvokeAgent operation. | keyword |
| o365.audit.Policy |  | keyword |
| o365.audit.PolicyAction |  | keyword |
| o365.audit.PolicyDetails |  | flattened |
| o365.audit.PolicyId |  | keyword |
| o365.audit.PromptText | The Copilot prompt that's run by the LLM in a Copilot scheduled prompt. | keyword |
| o365.audit.Recipients |  | keyword |
| o365.audit.RecordType |  | keyword |
| o365.audit.RelativeUrl |  | keyword |
| o365.audit.RequestId |  | keyword |
| o365.audit.RescanResult.Id |  | keyword |
| o365.audit.RescanResult.RescanVerdict |  | keyword |
| o365.audit.RescanResult.Timestamp |  | keyword |
| o365.audit.ResultCount |  | keyword |
| o365.audit.ResultStatus |  | keyword |
| o365.audit.RunningTime |  | keyword |
| o365.audit.ScenarioType | Name of the automation of a Copilot scheduled prompt. | keyword |
| o365.audit.SecurityComplianceCenterEventType |  | keyword |
| o365.audit.Sender |  | keyword |
| o365.audit.SenderEntity |  | object |
| o365.audit.SenderIP |  | keyword |
| o365.audit.SenderIp |  | keyword |
| o365.audit.SensitiveInfoDetectionIsIncluded |  | boolean |
| o365.audit.SensitivityLabelEventData.ActionSourceDetail |  | long |
| o365.audit.SensitivityLabelEventData.ContentType |  | keyword |
| o365.audit.SensitivityLabelEventData.LabelEventType |  | long |
| o365.audit.SensitivityLabelEventData.SensitivityLabelId |  | keyword |
| o365.audit.ServerAddress | Address of the endpoint that the Agent 365 agent service calls. | keyword |
| o365.audit.ServerPort | Port of the endpoint that the Agent 365 agent service calls. | keyword |
| o365.audit.SessionId |  | keyword |
| o365.audit.SessionIdentity | ID of the session the Agent 365 run belongs to. | keyword |
| o365.audit.Severity |  | keyword |
| o365.audit.Sha1 |  | keyword |
| o365.audit.Sha256 |  | keyword |
| o365.audit.SharePointMetaData.\* |  | object |
| o365.audit.Site |  | keyword |
| o365.audit.SiteUrl |  | keyword |
| o365.audit.Source |  | keyword |
| o365.audit.SourceFileExtension |  | keyword |
| o365.audit.SourceFileName |  | keyword |
| o365.audit.SourceRelativeUrl |  | keyword |
| o365.audit.StartTime |  | keyword |
| o365.audit.StartTimeUtc |  | keyword |
| o365.audit.Status |  | keyword |
| o365.audit.SubAirAdminActionTypeMail |  | keyword |
| o365.audit.Subject |  | keyword |
| o365.audit.SubmissionConfidenceLevel |  | keyword |
| o365.audit.SubmissionContentSubType |  | keyword |
| o365.audit.SubmissionContentType |  | keyword |
| o365.audit.SubmissionId |  | keyword |
| o365.audit.SubmissionState |  | keyword |
| o365.audit.SubmissionType |  | keyword |
| o365.audit.Submitter |  | keyword |
| o365.audit.SubmitterId |  | keyword |
| o365.audit.SupportTicketId |  | keyword |
| o365.audit.SystemOverrides.Details |  | keyword |
| o365.audit.SystemOverrides.FinalOverride |  | keyword |
| o365.audit.SystemOverrides.Result |  | keyword |
| o365.audit.SystemOverrides.Source |  | keyword |
| o365.audit.TablesRead | Tables read by a Microsoft Sentinel AI tool run. | keyword |
| o365.audit.Target.ID |  | keyword |
| o365.audit.Target.Type |  | keyword |
| o365.audit.TargetAgentBlueprintID | Blueprint ID of the agent invoked by an Agent 365 AIInvokeAgent operation. | keyword |
| o365.audit.TargetAgentId | ID of the agent invoked by an Agent 365 AIInvokeAgent operation. | keyword |
| o365.audit.TargetAgentName | Name of the agent invoked by an Agent 365 AIInvokeAgent operation. | keyword |
| o365.audit.TargetAgentUserKey | Microsoft Entra object ID of the user account of the agent invoked by an Agent 365 AIInvokeAgent operation. | keyword |
| o365.audit.TargetContextId |  | keyword |
| o365.audit.TargetFilePath |  | keyword |
| o365.audit.TargetUserOrGroupName |  | keyword |
| o365.audit.TargetUserOrGroupType |  | keyword |
| o365.audit.TeamGuid |  | keyword |
| o365.audit.TeamName |  | keyword |
| o365.audit.ThreatDetectionMethods |  | keyword |
| o365.audit.Timestamp |  | keyword |
| o365.audit.TokenObjectId |  | keyword |
| o365.audit.TokenTenantId |  | keyword |
| o365.audit.ToolDescription | Description of the tool run by an Agent 365 AIExecuteTool operation. | keyword |
| o365.audit.ToolID | ID of the Microsoft Sentinel AI tool. It identifies the tool, not a call. | keyword |
| o365.audit.ToolId | ID of the tool call of an Agent 365 AIExecuteTool operation. | keyword |
| o365.audit.ToolName | Name of the tool, on Agent 365 AIExecuteTool and Microsoft Sentinel AI tool records. | keyword |
| o365.audit.ToolType | Type of the tool run by an Agent 365 AIExecuteTool operation, such as function, extension, datastore, MCP Server or Power Platform Connector. | keyword |
| o365.audit.TotalCpuHours | CPU hours used by a Microsoft Sentinel AI tool run. | double |
| o365.audit.TotalRows | Number of rows returned by a Microsoft Sentinel AI tool run. | long |
| o365.audit.TotalSCUHours | Security Compute Unit (SCU) hours used by a Microsoft Sentinel AI tool run. | double |
| o365.audit.TriggerMode | Schedule of a Copilot scheduled prompt, in cron format. | keyword |
| o365.audit.UniqueSharingId |  | keyword |
| o365.audit.UserAgent |  | keyword |
| o365.audit.UserId |  | keyword |
| o365.audit.UserKey |  | keyword |
| o365.audit.UserType |  | keyword |
| o365.audit.Verdict |  | keyword |
| o365.audit.Version |  | keyword |
| o365.audit.WebId |  | keyword |
| o365.audit.Workload |  | keyword |
| o365.audit.WorkspaceId |  | keyword |
| o365.audit.WorkspaceName |  | keyword |
| o365.audit.YammerNetworkId |  | keyword |
| session.id | The unique identifier for the authentication session. | keyword |
| token.id | The unique token identifier of the API call used to make the audited change. | keyword |


### Inputs used

These inputs are used in this integration:
- [cel](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-cel)
- [o365audit (DEPRECATED)](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-o365audit)

### API usage

This integration dataset uses the following APIs:
- `Audit`: [Office 365 Management Activity API](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference)
