# Microsoft Intune Integration for Elastic

## Overview

[Microsoft Intune](https://www.microsoft.com/en-in/security/business/microsoft-intune) is a cloud-based endpoint management solution that helps organizations manage and secure their devices, applications, and data. It provides comprehensive mobile device management (MDM) and mobile application management (MAM) capabilities for iOS, Android, Windows, and macOS devices.

The Microsoft Intune integration for Elastic allows you to collect audit and managed device logs using [Azure Event Hub](https://docs.microsoft.com/en-us/azure/event-hubs/), then visualize the data in Kibana. This integration provides visibility into device management activities, policy compliance, application deployments, and security events across your Intune-managed environment.

### Compatibility

The Microsoft Intune integration uses Azure Event Hub to collect audit and managed device logs from Microsoft Intune.

### How it works

This integration collects audit and managed device logs from Microsoft Intune by consuming events from an Azure Event Hub. Intune sends all its log categories to the Event Hub, and the Elastic Agent reads the Event Hub once with a single input. The events arrive in the `microsoft_intune.events` data stream, and the ingest pipeline routes each event by its log category:

| Log category | Data stream |
| --- | --- |
| `AuditLogs` | `microsoft_intune.audit` |
| `Devices`, `DeviceComplianceOrg` | `microsoft_intune.managed_device` |
| Any other category | `microsoft_intune.events` (not parsed) |

The `audit` and `managed_device` data streams have no input of their own. They only receive events routed from `microsoft_intune.events`.

### Proxy support

When the Elastic Agent must reach Azure Event Hubs through an HTTP/HTTPS proxy, set the **Event Hubs transport protocol** to **AMQP-over-WebSockets**. This routes Event Hub traffic over HTTPS (port 443) instead of AMQP (port 5671), which allows the proxy to handle it. Selecting AMQP-over-WebSockets automatically sets the processor version to v2.

**Requirements:**

- Elastic Agent 8.19.24, 9.4.9, 9.5.6, or later.
- A proxy, chosen in one of these ways:
  - Set **Proxy URL** to the proxy address, for example `http://proxy.example.com:3128`. This applies to this integration only and takes precedence over the environment variables. Setting a proxy automatically sets the processor version to v2.
  - Leave **Proxy URL** empty and set `HTTPS_PROXY` and, if needed, `NO_PROXY` in the Elastic Agent process environment (for example, a systemd drop-in file or container environment variable). These variables apply to the entire agent process, not just this integration. Use `NO_PROXY` to exclude traffic that should bypass the proxy.
- To make this integration ignore the proxy settings, including `HTTPS_PROXY`, turn on **Disable proxy**. Turning it on also sets the processor version to v2.

With the AMQP transport, the Event Hubs connection on port 5671 does not use the proxy. Blob Storage checkpoint requests and Microsoft Entra ID token requests do use it, so set the transport to AMQP-over-WebSockets for full proxy support.

**Proxy allowlist:** the proxy must allow HTTPS (port 443) connections to:

- `*.servicebus.windows.net` — Event Hub traffic. Sovereign clouds use a different suffix (for example, `*.servicebus.usgovcloudapi.net` for Azure Government).
- `*.blob.core.windows.net` — checkpoint storage. Sovereign clouds use the storage suffix derived from **Authority Host** (for example, `*.blob.core.usgovcloudapi.net` for Azure Government).
- The authority host (default `login.microsoftonline.com`) — required for credential-based authentication.

**TLS-intercepting proxies:** if the proxy performs TLS interception, the corporate CA certificate must be present in the system trust store on the agent host.

**Sovereign clouds:** users on Azure Government, Azure China, or Azure Germany must set the **Authority Host** to the correct login endpoint. Processor v2 derives the storage endpoint suffix from this setting. The **Resource Manager Endpoint** setting is used only by processor v1 and is ignored by v2.

**Note on processor version:** selecting AMQP-over-WebSockets, setting **Proxy URL**, or turning on **Disable proxy** moves the processor from v1 to v2 if the agent was previously running v1. Existing checkpoints are migrated automatically. However, switching back to v1 afterwards resumes from stale v1 checkpoints and may cause duplicate events.

## What data does this integration collect?

This integration collects Microsoft Intune audit and managed device logs.

### Supported use cases

Integrating device inventory data and Microsoft Intune audit logs into SIEM dashboards provides a unified view of endpoint posture and administrative activity. It highlights device attributes like OS, ownership, and compliance status alongside audit insights such as total events, success vs. failure trends, top operations, and active actors. Combined breakdowns by actor type and context, along with detailed inventory and audit records, enable quick assessment, efficient investigation, and improved governance and security monitoring.

## What do I need to use this integration?

### Collect data from Microsoft Azure Event Hub

- Set up an Azure Event Hub and add an Intune diagnostic setting that sends the logs to it. For more detail, refer to [Send Intune log data to Azure Storage, Event Hubs, or Log Analytics](https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/review-logs-using-azure-monitor).
- In the diagnostic setting, select the log categories to collect. All categories can go to the same Event Hub:
   - Audit: Select LOG → AuditLogs.
   - Managed Device: Select LOG → IntuneDevices, and LOG → DeviceComplianceOrg to also collect device compliance records.

### Authentication

The Event Hub input supports two authentication types. The same type is used for the Event Hub and for the storage account that holds the checkpoints.

- **Connection String** (default): the agent uses an Event Hub connection string and a storage account key. Both rely on shared access keys.
- **Client Secret**: the agent uses a Microsoft Entra ID application (service principal) and its client secret. Use this type when shared access keys are disabled on the Event Hub namespace or the storage account, or when you already use a service principal for other Azure integrations.

To use client secret authentication:

1. Register an application in Microsoft Entra ID and create a client secret for it. Note the **Tenant ID**, the **Client ID** (application ID) and the client secret value. For more detail, refer to [Register an application in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app).
2. Assign these Azure roles to the application's service principal:

   | Role | Scope | Purpose |
   | --- | --- | --- |
   | [Azure Event Hubs Data Receiver](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/analytics#azure-event-hubs-data-receiver) | The Event Hub, or its Event Hubs namespace | Read events from the Event Hub. |
   | [Storage Blob Data Contributor](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/storage#storage-blob-data-contributor) | The storage account used for checkpoints | Create the checkpoint container, and read and write the checkpoint and ownership data. |

   For more detail, refer to [Assign Azure roles using the Azure portal](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments-portal).
3. When you add the integration, set **Authentication Type** to **Client Secret** and enter the **Event Hub Namespace** as a fully qualified name, for example `mynamespace.servicebus.windows.net`.

Client secret authentication is only supported by processor v2. When you select **Client Secret**, the integration sets the processor version to v2, whatever the **Processor version** setting is. If the agent ran processor v1 before, its checkpoints are migrated to v2 on the first start. On Azure Government, Azure China or Azure Germany, also set **Authority Host** to the correct login endpoint.

## How do I deploy this integration?

This integration supports Agent-based installations.

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

### configure

1. In Kibana navigate to **Management** > **Integrations**.
2. In the search bar, type **Microsoft Intune**.
3. Select the **Microsoft Intune** integration and add it.
4. While adding the integration, enter the following Event Hub settings. They apply to the whole integration:
   - Azure Event Hub
   - Consumer Group
   - Authentication Type
   - Storage Account
   - For **Connection String** authentication:
     - Connection String
     - Storage Account Key
   - For **Client Secret** authentication:
     - Event Hub Namespace
     - Tenant ID
     - Client ID
     - Client Secret
   - Resource Manager Endpoint (optional)
5. Under **Collect Microsoft Intune logs via Azure Event Hub**, optionally set the **Storage Account Container**.
6. Select **Save and continue** to save the integration.

### Upgrading from version 0.3.x

Version 0.4.0 replaces the two Event Hub inputs (one for `audit` and one for `managed_device`) with a single input, and moves the Event Hub settings from the inputs to the integration settings. Fleet cannot carry the old values over, so existing integration policies are not upgraded automatically. They keep running version 0.3.x until you edit them.

To upgrade an integration policy:

1. In Kibana, go to **Management** → **Integrations** → **Installed integrations** → **Microsoft Intune** → **Integration policies**.
2. Select **Upgrade** for the policy.
3. Enter the **Azure Event Hub**, **Consumer Group**, **Connection String**, **Storage Account** and **Storage Account Key** again, and any advanced Event Hub settings you had changed. **Consumer Group** resets to `$Default`, so enter your own consumer group again if you used one.
4. Under **Collect Microsoft Intune logs via Azure Event Hub**, reapply any options you had changed on the old inputs, such as **Preserve original event**, **Tags** or **Processors**. These options now apply to all log categories. If the old Audit and Managed Device inputs had different custom tags, enter the combined list. Keep the default `forwarded` and `microsoft_intune-events` tags, and do not add `microsoft_intune-audit` or `microsoft_intune-managed_device`. The integration replaces `microsoft_intune-events` with the tag of the data stream that each event is routed to.

   For example, if the old inputs had these tags:

   ```
   Audit:          forwarded, microsoft_intune-audit, team-secops
   Managed Device: forwarded, microsoft_intune-managed_device, cmdb
   ```

   enter this list on the new input:

   ```
   forwarded
   microsoft_intune-events
   team-secops
   cmdb
   ```

   Audit events are then tagged `forwarded`, `microsoft_intune-audit`, `team-secops` and `cmdb`, and managed device events `forwarded`, `microsoft_intune-managed_device`, `team-secops` and `cmdb`.
5. Select **Upgrade integration**.

The default checkpoint container name (`azure-eventhub-input-<eventhub>`) has not changed. If you set a custom **Storage Account Container** on one of the old inputs, set the same value on the new input. With the same consumer group and container, the agent continues from the existing checkpoints.

If the agent finds no checkpoints, for example because the consumer group or container is different, it starts reading from the earliest event still retained in the Event Hub. Events that were already collected are then read again. Both the `audit` and `managed_device` pipelines set a document ID from the event contents, so most of these events are not indexed twice. Events whose earlier copy is in an older backing index of the data stream, after a rollover, are indexed again as duplicates. To avoid reading old events, set **Processor start position** to **latest** before you upgrade the policy. The agent then starts from new events only, and events that arrive while the policy is being upgraded are not collected. **Processor start position** applies only to processor v2.

If the old Audit and Managed Device inputs read from different Event Hubs, the upgraded policy reads only the Event Hub you enter, and the log category sent to the other Event Hub is no longer collected. To keep collecting it, either change the Intune diagnostic settings so that both log categories go to the same Event Hub, or add a second Microsoft Intune integration policy for the second Event Hub. Events are routed by log category, so both policies deliver events to the correct data streams.

Version 0.4.0 also removes the **Preserve duplicate custom fields** setting. Vendor fields that are copied to ECS fields, such as `microsoft_intune.audit.identity` (copied to `user.email`), are now always removed from the event. Update saved searches, visualizations and rules that use these vendor fields to use the ECS fields instead.

### Validation

#### Dashboards populated

1. In the top search bar in Kibana, search for **Dashboards**.
2. In the search bar, type **Microsoft Intune**.
3. Select a dashboard for the dataset you are collecting, and verify the dashboard information is populated.

The **Managed Device** dashboard shows the device inventory (`Devices` log category). Its **Category** control selects `Devices` by default, so that device compliance records are not counted as devices. To look at the compliance records, change the **Category** control to `DeviceComplianceOrg`, or search the `microsoft_intune.managed_device` data stream in Discover.

## Performance and scaling

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Troubleshooting

- **Client secret authentication fails:** check that the client secret has not expired, that the **Tenant ID**, **Client ID** and fully qualified **Event Hub Namespace** are correct, and that the service principal has the Azure Event Hubs Data Receiver role on the Event Hub and the Storage Blob Data Contributor role on the storage account. Role assignments can take several minutes to take effect.
- **Events are missing from `audit` or `managed_device`:** check the `logs-microsoft_intune.events-*` data stream. Events whose log category is not `AuditLogs`, `Devices` or `DeviceComplianceOrg` stay there, with the category in `microsoft_intune.events.category`. Events that are not valid JSON also stay there, with `event.kind` set to `pipeline_error`.

## Reference

### events

The `events` data stream receives all events from the Event Hub and routes them to the other data streams. It keeps the events whose log category is not routed. These events are not parsed: the raw event is in `message`, and also in `event.original` when **Preserve original event** is enabled or when the event is not valid JSON.

{{fields "events"}}

### managed_device

The `managed_device` data stream holds two kinds of records, which you can tell apart by `microsoft_intune.managed_device.category`:

- `Devices`: the device inventory, with fields such as `properties.compliant_state`, `properties.ownership` and `properties.manufacturer`.
- `DeviceComplianceOrg`: device compliance records, with fields such as `properties.compliance_state`, `properties.owner_type` and `properties.device_health_threat_level`.

Both kinds have the common device and user fields, such as `device.id`, `host.name`, `host.os.name` and `user.email`.

{{fields "managed_device"}}

### audit

This is the `audit` dataset.

{{fields "audit"}}

### Inputs used

These inputs can be used in this integration:

- [Azure Event Hub](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-azure-eventhub)
