{{- generatedHeader }}
# Dragos Integration for Elastic

## Overview

The Dragos integration for Elastic collects notifications from the [Dragos Platform](https://www.dragos.com/cybersecurity-platform/), an operational technology (OT) and industrial control system (ICS) network monitoring and threat detection platform.

Notifications are the alerts that a Dragos SiteStore raises. Detections, such as Communication and Network Analytic notifications, are classified by the Dragos detection quadrants (Configuration, Modeling, Indicator, and Threat Behavior) and mapped to MITRE ATT&CK for ICS. The SiteStore also raises Baseline notifications and System notifications about the platform itself.

### Compatibility

- Dragos Platform 2.x, through the Notification Service API v2 and the Dragos Platform syslog integration. Compatibility with Dragos Platform 3.x has not been confirmed.
- On-premises SiteStores and Dragos-hosted SiteStores (`https://<tenant>.cxc.dragos.cloud`). Collection from a CentralStore has not been confirmed.
- Elastic Stack 9.4.0 or later.

### How it works

The integration offers two collection methods. Both write to the `notification` data stream and map to the same Elastic Common Schema (ECS) fields:

- REST API: Elastic Agent polls the Dragos Platform Notification Service API, with HTTP Basic authentication that uses an API key ID and secret, and collects each new notification with all its details. This method is on by default.
- Syslog: the Dragos Platform sends notifications that match a notification rule to Elastic Agent over TLS, TCP, or UDP, in Common Event Format (CEF) or as quoted key-value pairs. Syslog messages carry the fields chosen in the Dragos syslog template. This method is off by default.

Use the REST API method unless the Elastic Agent cannot reach the SiteStore, for example in a segmented OT network. In that case, use syslog.

## What data does this integration collect?

The Dragos integration collects the following data:

- `notification`: Dragos Platform notifications, including severity, detection quadrant, detector, MITRE ATT&CK for ICS tactics and techniques, and the source and destination assets with their IP addresses, MAC addresses, and host names.

The REST API also returns information that syslog cannot send: the notification state, count, first and last seen times, sensors, the asset type, class, vendor, OT flag, and Purdue (PERA) level, and the MITRE ATT&CK IDs and reference links. The field `dragos.notification.format` records how each document arrived: `api` (REST API), `cef` (syslog in CEF), or `kv` (syslog as quoted key-value pairs).

### Supported use cases

Use this integration to:

- Correlate OT and ICS detections from Dragos with IT security data in Elastic Security.
- Investigate Dragos notifications as external alerts in Elastic Security.
- Track Dragos notifications by severity, detection quadrant, MITRE ATT&CK for ICS tactic, and asset in the **[Logs Dragos] Notifications** dashboard.

## What do I need to use this integration?

From Dragos:

- A Dragos Platform SiteStore, on-premises or Dragos-hosted.
- For the REST API method, an API key whose user has the `notification:read` permission (NotificationRead). To also collect System notifications, the user needs the `notification:system:read` permission (NotificationSystemType). Elastic Agent must reach the SiteStore over HTTPS (port 443, unless the URL sets another port).
- For the syslog method, administrator access to the Dragos Platform syslog integration and notification rules. The SiteStore must reach the Elastic Agent host on the listen port (default `9591`).

From Elastic:

- An Elastic Stack deployment at version 9.4.0 or later: Elastic Cloud Hosted, Elastic Cloud Serverless, or self-managed.
- For the syslog method, an Elastic Agent enrolled in Fleet on a host that the SiteStore can reach.

## How do I deploy this integration?

The REST API method supports both Elastic Managed and Agent-based installations. The syslog method supports Agent-based installation only, because the Dragos Platform connects to Elastic Agent.

### Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it. This functionality is in beta and is subject to change. Beta features are not subject to the support SLA of official GA features.

With an Elastic Managed integration, Elastic Cloud connects to the Dragos Platform REST API, so the SiteStore URL must be reachable from the internet. For an on-premises SiteStore inside an OT network, use an Agent-based installation.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/reference/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/reference/managed-integrations/managed-integrations-faq).

### Agent-based installation

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](https://www.elastic.co/docs/reference/fleet/install-elastic-agents). You can install only one Elastic Agent per host.

For the syslog method, install Elastic Agent on a host that the SiteStore can reach. Elastic Agent receives the syslog messages and ships them to Elastic, where the integration's ingest pipeline processes them.

### Set up steps in Dragos

Set up the collection method that you plan to use.

#### Create an API key for the REST API

1. In the Dragos Platform, go to **Admin** → **SiteStore Management** → **Authentication Providers** and turn on **API Key Access**. API key access is turned off by default.
2. Create a user, or use an existing service user, with a role that has the `notification:read` permission, and `notification:system:read` for System notifications. An API key has the permissions of the user it belongs to.
3. Go to **Admin** → **Users**, select the user, and select **+ ADD NEW API KEY**. Enter a name and select **GENERATE KEY**.
4. Copy the **API Key ID** and the **API Key Secret**. The secret is shown only once. If you lose it, delete the API key and generate a new one.

#### Send notifications over syslog

1. In the Dragos Platform, go to **Admin** → **Integrations** and select **LAUNCH** in the **Syslog** section.
2. On the **Servers** tab, add a server and set the following values:
   - **Hostname/IP**: the address of the Elastic Agent host.
   - **Port**: the **Listen Port** set in the integration (default `9591`).
   - **Protocol**: **TLS** (recommended), **TCP**, or **UDP**. UDP can truncate or drop long messages. For TLS, set the TLS options, such as the server common name, to match the certificate configured in the integration.
   - **Message Format**: **RFC 5424 Modern Syslog**.
   - **Message Delimiter**: **Use newline delimiter for TCP and TLS streams**.
3. Select **Next: Set Template** and set **Output Message Format** to **CEF**.
4. In **Message**, enter the CEF template from the Dragos Syslog Integration Guide on the [Dragos customer portal](https://portal.dragos.com), as a single line. It must include at least `id`, `createdAt`, and the source and destination asset variables. The variables that the integration maps are listed in **Syslog template variables** in the Reference section. The following example template, written for this integration, includes all of them:

   ```
   CEF:0|Dragos|Platform|2|notification|${summary}|#{severity}|id=#{id} type=#{type} source=#{source} detection_quad=#{detection_quad} detectorId=#{detectorId} matchedRuleId=#{matchedRuleId} originalSeverity=#{originalSeverity} reviewed=#{reviewed} createdAt=#{createdAt} occurredAt=#{occurredAt} attack_tactic=#{attack_tactic} attack_technique=#{attack_technique} src_asset_id=#{src_asset_id} src_asset_ip=#{src_asset_ip} src_asset_mac=#{src_asset_mac} src_asset_hostname=#{src_asset_hostname} src_asset_domain=#{src_asset_domain} dst_asset_id=#{dst_asset_id} dst_asset_ip=#{dst_asset_ip} dst_asset_mac=#{dst_asset_mac} dst_asset_hostname=#{dst_asset_hostname} dst_asset_domain=#{dst_asset_domain} asset_id=#{asset_id} asset_ip=#{asset_ip} asset_mac=#{asset_mac} asset_hostname=#{asset_hostname} asset_domain=#{asset_domain} content=#{content}
   ```

5. Select **Save**.
6. The Dragos Platform sends syslog only for notifications that match a notification rule with a **Send Syslog** action. Go to **Notification** → **Rules** and create a rule:
   - Add the criteria for the notifications to send, such as a severity or a **Notification Type**.
   - Add the action **Send Syslog** for the server you created.
   - Select **Save**.

The integration accepts any CEF template that uses Dragos variable names or the standard CEF keys, and messages written as quoted key-value pairs (`summary="..." src_asset_ip="..."`). LEEF and JSON templates are not supported.

#### Vendor resources

- [Dragos Platform](https://www.dragos.com/cybersecurity-platform/)
- [Dragos customer portal](https://portal.dragos.com) (Dragos Platform documentation, sign-in required)

### Set up steps in Kibana

1. In Kibana, go to **Management** → **Integrations**, search for **Dragos**, and select **Add Dragos**.
2. Configure the collection methods you use:
   - REST API: in **Collect Dragos notifications via the Dragos Platform API**, enter the SiteStore **URL**, the **API Key ID**, and the **API Key Secret**. If the SiteStore uses a self-signed certificate, add its certificate authority in **SSL Configuration**. If you use only syslog, turn this input off.
   - Syslog over TCP or TLS: turn on **Collect Dragos notifications via syslog (TCP/TLS)**. For TLS, add the server certificate and key in **SSL Configuration**.
   - Syslog over UDP: turn on **Collect Dragos notifications via syslog (UDP)**.
   - For either syslog input, change **Listen Address** from `localhost`, which accepts only connections from the Elastic Agent host itself, to an address that the SiteStore can reach, or to `0.0.0.0` for all interfaces. Set **Listen Port** to the port in the Dragos syslog server settings.
3. Select **Save and continue**.

Each setting shows its default and a description in Kibana. These REST API settings are the ones you are most likely to change:

- **Notification Filter** (default `type!='Baseline';type!='System'`): a FIQL filter added to every request. The default skips Baseline and System notifications. Clear it to collect every notification the API key can read.
- **Initial Interval** (default `24h`): how far back the first run collects.
- **Interval** (default `5m`): how often the API is polled.
- **Lag Time** (default `5s`, under **Advanced options**): each collection window ends this long before the current time, so that notifications the SiteStore is still processing are collected in the next window.
- **Resource Rate Limit** (default `0.5` requests per second, under **Advanced options**): raise it only if your SiteStore can serve more requests.

### Validation

1. For the REST API method, wait for the next poll. The first run collects the notifications created during the **Initial Interval**.
2. For the syslog method, wait for a notification that matches your notification rule.
3. In Kibana, go to **Discover**, select the `logs-*` data view, and filter on `data_stream.dataset : "dragos.notification"`. Confirm that documents appear.
4. Check for documents with `error.message`. They report collection or parsing errors, which are described in the Troubleshooting section.
5. Open the **[Logs Dragos] Notifications** dashboard.

## Troubleshooting

For help with Elastic ingest tools, check [Common problems](https://www.elastic.co/docs/troubleshoot/ingest/fleet/common-problems).

### REST API issues

The REST API input writes request errors as documents with an `error.message` that starts with `GET /notifications/api/v2/notification:`.

- Status `401`: the API Key ID or API Key Secret is wrong, or API key access is turned off in the SiteStore.
- Status `403`: the user that owns the API key lacks the `notification:read` permission.
- Certificate errors: add the SiteStore certificate authority in **SSL Configuration**. On-premises SiteStores often use a self-signed certificate.
- Error `full page without a notification id above <id>`: the SiteStore returned a full page with no notification ID greater than the last one collected, which means that it did not apply the ID condition of the request. Collection stops instead of skipping notifications, and the next run tries the same page again. Contact Dragos support if the error repeats.
- Notifications missing around poll boundaries: increase **Lag Time**, for example to `1m`, and check that the Elastic Agent host and the SiteStore keep accurate time.
- Baseline or System notifications missing: clear **Notification Filter**. For System notifications, also give the API key user the `notification:system:read` permission.
- The integration policy fails to save on Kibana 9.4.3 or 9.4.4: these versions cannot save a setting value that contains a double quote (`"`). Remove the double quote, for example from **Notification Filter**, where FIQL uses single quotes, or upgrade to Kibana 9.4.5 or later.

### Syslog issues

- No documents: check that a notification rule with a **Send Syslog** action matches the notifications, that **Listen Address** is not `localhost`, that the protocol in the Dragos syslog server settings matches the input you turned on, and that the SiteStore can reach the Elastic Agent host and port.
- Documents with an `error.message` that contains `unsupported Dragos notification format` or `not a Dragos API notification`: set **Output Message Format** to **CEF** and use a CEF template as described in the syslog setup steps.
- Long notifications cut off over UDP: use TLS or TCP, or increase `max_message_size` in **Custom UDP Options**.

## Performance and scaling

Each REST API run requests the notifications created since the end of the previous run's window, up to the current time minus **Lag Time**, in order of notification ID and one page at a time. It stores its position after each page, so after a failed request or an Elastic Agent outage the next run continues from the same place. The stored position belongs to the configured **URL**. If you change the URL, for example from an IP address to a host name for the same SiteStore, collection starts again from the **Initial Interval**.

Each notification is collected once, when it is created. Later changes, such as its state, count, or last seen time, are not collected. Syslog also sends a notification once, when it matches a notification rule. Notifications sent while Elastic Agent is unreachable are lost, and UDP can drop messages without notice.

A first run over a long **Initial Interval** can return many notifications. One run requests at most 1,000 pages, which is 200,000 notifications at the default **Batch Size** of 200 and takes about 34 minutes at the default rate limit of 30 requests per minute. The next run continues from where the previous one stopped.

The document ID is derived from the notification ID. Elasticsearch rejects a second copy of a notification only when both copies reach the same backing index. Copies collected by both methods, or after an index rollover, can be stored twice, so turn on only one method for each SiteStore. Because the document ID uses only the notification ID, give each SiteStore its own integration policy with a different namespace, so that notifications from different SiteStores are never rejected as duplicates of each other.

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### Inputs used

{{ inputDocs }}

### API usage

These APIs are used with this integration:

| API | Request | Used by | Required permission |
|---|---|---|---|
| Dragos Platform Notification Service API v2 | `GET /notifications/api/v2/notification` with the `filter`, `sorts`, `pageSize`, and `pageNumber` query parameters | REST API input, `notification` data stream | `notification:read`, and `notification:system:read` for System notifications |

The Notification Service API reference is not public. Dragos customers can find the Dragos Platform documentation on the [Dragos customer portal](https://portal.dragos.com) (sign-in required). The syslog inputs do not use an API. The Dragos Platform sends notifications to Elastic Agent.

### Syslog template variables

With syslog, the Dragos administrator builds the message from template variables such as `#{id}` and `#{src_asset_ip}`, so the fields that arrive depend on the template. The integration maps the following variables, whether they arrive under their Dragos names (`src_asset_ip=`) or under the standard CEF keys that some templates use (`src=`, or `cs3` with `cs3Label=detection_quad`):

| Template variable | Field |
|---|---|
| `id` | `event.id` |
| `summary` (the CEF name) | `rule.name` |
| `content` | `message` |
| `severity` (the CEF severity) | `event.severity` |
| `createdAt` | `@timestamp` |
| `occurredAt` | `event.start` |
| `type` | `dragos.notification.type` |
| `detection_quad` | `rule.category` |
| `detectorId` | `rule.id` |
| `matchedRuleId`, `originalSeverity`, `reviewed`, `source` | `dragos.notification.*` |
| `attack_tactic`, `attack_technique` | `threat.tactic.name`, `threat.technique.*` |
| `src_asset_ip`, `src_asset_mac`, `src_asset_hostname`, `src_asset_id`, `src_asset_zone` | `source.*` and `dragos.notification.source_asset.*` |
| `dst_asset_ip`, `dst_asset_mac`, `dst_asset_hostname`, `dst_asset_id`, `dst_asset_zone` | `destination.*` and `dragos.notification.destination_asset.*` |
| `asset_ip`, `asset_mac`, `asset_hostname`, `asset_id` | `dragos.notification.other_asset.*` |

When a notification involves several assets, syslog sends their IP and MAC addresses as comma-separated lists for each direction, so an address cannot be matched to its asset. The REST API keeps each asset's addresses together.

### Vendor documentation links

- [Dragos Platform](https://www.dragos.com/cybersecurity-platform/)
- [Dragos customer portal](https://portal.dragos.com) (sign-in required)

### Data streams

#### notification

The `notification` data stream provides Dragos Platform notifications collected through the REST API or syslog. Collection through the REST API requires the `notification:read` permission, and `notification:system:read` for System notifications.

##### notification fields

{{ fields "notification" }}

##### notification sample event

{{ event "notification" }}

{{ ilm }}

{{ transform }}
