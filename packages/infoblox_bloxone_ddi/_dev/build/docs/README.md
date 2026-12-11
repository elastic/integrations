# Infoblox BloxOne DDI

The [Infoblox BloxOne DDI](https://www.infoblox.com/products/bloxone-ddi/) integration allows you to monitor DNS, DHCP and IP address management activity. DDI is the foundation of core network services that enables all communications over an IP-based network.

Use the Infoblox BloxOne DDI integration to collects and parses data from the REST APIs and then visualize that data in Kibana.

## Elastic Managed enabled integration

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

## Data streams

The Infoblox BloxOne DDI integration collects audit, DHCP lease, DNS data and DNS config events.

**Audit** collects administrative activity from the [Infoblox Portal Audit Logging API](https://csp.infoblox.com/apidoc/docs/AuditLog). The API key must have permission to read audit logs; availability may depend on the Infoblox subscription. Use a separate data stream namespace for each Infoblox tenant, as audit IDs are used for deduplication. The stream re-reads a five-minute window to accommodate delayed events and uses the audit ID to reduce duplicates within an Elasticsearch backing index. Events delayed by more than five minutes may be missed, and duplicates can occur across backing-index rollovers.

The API is queried with offset pagination ordered by creation time. If records with the same timestamp are reordered between page requests, records can be missed; the overlap does not guarantee their recovery.

Audit records can contain sensitive request and response bodies, session information, and metadata. Restrict access to the data stream and review your retention policy. The **Preserve original event** option can retain additional sensitive data.

The audit dashboard shows activity over time, outcomes, actions, resource types, users, source IPs, and recent events.

**DHCP Lease** is a Infoblox BloxOne DDI service that stores information about leases. See more details about its API [here](https://csp.infoblox.com/apidoc?url=https%3A%2F%2Fcsp.infoblox.com%2Fapidoc%2Fdocs%2FDhcpLeases).

**DNS Config** is a Infoblox BloxOne DDI service that provides cloud-based DNS configuration with on-prem host serving DNS protocol. See more details about its API [here](https://csp.infoblox.com/apidoc?url=https%3A%2F%2Fcsp.infoblox.com%2Fapidoc%2Fdocs%2FDnsConfig).

**DNS Data** is a Infoblox BloxOne DDI service providing primary authoritative zone support. DNS Data is authoritative for all DNS resource records and is acting as a primary DNS server. See more details about its API [here](https://csp.infoblox.com/apidoc?url=https%3A%2F%2Fcsp.infoblox.com%2Fapidoc%2Fdocs%2FDnsData).

## Requirements

You need Elasticsearch for storing and searching your data and Kibana for visualizing and managing it. You can use our hosted Elasticsearch Service on Elastic Cloud, which is recommended, or self-manage the Elastic Stack on your own hardware.

This module has been tested against `Infoblox BloxOne DDI API (v1)`.

## Setup

### To collect data from Infoblox BloxOne DDI APIs, the user must have API Key. To create an API key follow the below steps:

1. Log on to the Cloud Services Portal.
2. Go to **\<User_Name> -> User Profile**.
3. Go to **User API Keys** page.
4. Click **Create** to create a new API key. Specify the following:
    - **Name**: Specify the name of the key.
    - **Expires at**: Specify the expiry.
5. Click **Save & Close**. The API Access Key Generated dialog is shown.
6. Click **Copy**.

### Enabling the integration in Elastic

1. In Kibana go to **Management > Integrations**.
2. In the "Search for integrations" search bar, type **Infoblox BloxOne DDI**.
3. Click on **Infoblox BloxOne DDI** integration from the search results.
4. Click on **Add Infoblox BloxOne DDI** button to add Infoblox BloxOne DDI integration.
5. Enable the Integration to collect logs via API.

## Logs Reference

### dhcp_lease

This is the `dhcp_lease` dataset.

#### Example

{{event "dhcp_lease"}}

{{fields "dhcp_lease"}}

### audit

This is the `audit` dataset.

#### Example

{{event "audit"}}

{{fields "audit"}}

### dns_config

This is the `dns_config` dataset.

#### Example

{{event "dns_config"}}

{{fields "dns_config"}}

### dns_data

This is the `dns_data` dataset.

#### Example

{{event "dns_data"}}

{{fields "dns_data"}}
