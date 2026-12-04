# ESET PROTECT

ESET PROTECT enables you to manage ESET products on workstations and servers in a networked environment with up to 50,000 devices from one central location. Using the ESET PROTECT Web Console, you can deploy ESET solutions, manage tasks, enforce security policies, monitor system status, and quickly respond to problems or threats on remote computers.

## Data streams

## Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).


The ESET PROTECT integration collects the following types of logs: Detection, Device, Device Task, Device Vulnerability, Event, Incident and Indicator.

**[Detection](https://help.eset.com/protect_cloud/en-US/admin_ct.html?threats.html)** is used to retrieve detections via the [Incident Management - List detections v1](https://help.eset.com/eset_connect/en-US/incident_management_v1_detections_get.html) endpoint.

**[Device](https://help.eset.com/protect_cloud/en-US/computers.html)** is used to retrieve managed devices via the [Device Management - List managed devices](https://help.eset.com/eset_connect/en-US/device_management_v1_devices_get.html) endpoint.

**[Device Task](https://help.eset.com/protect_cloud/en-US/admin_ct.html?admin_ct.html)** is used to retrieve device tasks via the [Automation - List tasks](https://help.eset.com/eset_connect/en-US/automation_v1_device_tasks_get.html) endpoint.

**[Device Vulnerability](https://help.eset.com/protect_cloud/en-US/vulnerabilities.html)** is used to retrieve device vulnerabilities via the [Vulnerability Management - List device vulnerabilities](https://help.eset.com/eset_connect/en-US/vulnerability_management_v1_device-vulnerabilities_get.html) endpoint. The device names are looked up via the [Device Management - List managed devices](https://help.eset.com/eset_connect/en-US/device_management_v1_devices_get.html) endpoint. The `latest_cdr_vuln` transform keeps only the latest finding of each vulnerability on each device in the `security_solution-eset_protect.vulnerability_latest` index alias.

**[Incident](https://help.eset.com/protect_cloud/en-US/incidents.html)** is used to retrieve incidents via the [Incident Management - List incidents v3](https://help.eset.com/eset_connect/en-US/incident_management_v3_incidents_get.html) endpoint. The details of each listed incident, including its affected devices, indicators and MITRE ATT&CK techniques, are retrieved via the [Incident Management - Get incident v3](https://help.eset.com/eset_connect/en-US/incident_management_v3_incidents_incidentUuid_get.html) endpoint. Each collected version of an incident is stored as a separate document. Several updates between two polls are stored as one document with the latest values. The `latest_incident` transform keeps only the latest version of each incident in the `logs-eset_protect_latest.incident` index alias.

**[Indicator](https://help.eset.com/protect_cloud/en-US/advanced_search.html)** is used to retrieve indicators via the [Incident Management - List indicators v3](https://help.eset.com/eset_connect/en-US/incident_management_v3_indicators_get.html) endpoint.

**Event** is used to retrieve Detection, Firewall, HIPS, Audit, and ESET Inspect logs using the [Syslog Server](https://help.eset.com/protect_cloud/en-US/admin_server_settings_export_to_syslog.html). ESET notifications are also retrieved but in plain text.

## Requirements

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md).

## Setup

### Collect data from ESET Connect

1. [Create API User Account](https://help.eset.com/eset_connect/en-US/create_api_user_account.html)
2. Retrieve the username and password generated during the creation of an API user account.
3. Retrieve the region from the ESET Web Console URL.
4. To collect the Incident and Indicator data streams, give the API user's permission set **Read** access to **Incident Management** in ESET PROTECT, for each tenant to collect. For more details, check the [list of permissions](https://help.eset.com/protect_cloud/en-US/admin_ar_permissions_list.html). Both data streams are disabled by default.

### Collect data from ESET PROTECT via Syslog

Follow these steps to [configure syslog server](https://help.eset.com/protect_cloud/en-US/admin_server_settings_syslog.html):

1. Set the format of the payload to **JSON** (Hint: ESET Notifications are sent as plain text, regardless of the selection made https://help.eset.com/protect_admin/12.0/en-US/events-exported-to-json-format.html).
2. Set the format of the envelope to **Syslog**.
3. Set the minimal log level to **Information** to collect all data.
4. Select all checkboxes to collect logs for all event types.
5. Enter the **IP Address** or **FQDN** of the Elastic Agent that is running the integration in the Destination IP field.

### Enable the integration in Elastic

1. In Kibana navigate to **Management** > **Integrations**.
2. In the search bar, type **ESET PROTECT**.
3. Select the **ESET PROTECT** integration and add it.
4. Configure all required integration parameters, including username, password, and region, to enable data collection from the ESET Connect REST API. For syslog data collection, provide parameters such as listen address, listen port, and SSL settings.
5. Save the integration.

## Logs Reference

### Detection

This is the `Detection` dataset.

#### Example

{{event "detection"}}

{{fields "detection"}}

### Device

This is the `Device` dataset.

#### Example

{{event "device"}}

{{fields "device"}}

### Device Task

This is the `Device Task` dataset.

#### Example

{{event "device_task"}}

{{fields "device_task"}}

### Device Vulnerability

This is the `Device Vulnerability` dataset.

#### Example

{{event "device_vulnerability"}}

{{fields "device_vulnerability"}}

### Event

This is the `Event` dataset.

#### Example

{{event "event"}}

{{fields "event"}}

### Incident

This is the `Incident` dataset.

#### Example

{{event "incident"}}

{{fields "incident"}}

### Indicator

This is the `Indicator` dataset.

#### Example

{{event "indicator"}}

{{fields "indicator"}}
