{{- generatedHeader }}
# Azure OpenTelemetry Integration

[Azure Monitor](https://learn.microsoft.com/en-us/azure/azure-monitor/) collects platform metrics for Azure resources.

## Overview

This integration collects Azure Monitor platform metrics using the [Azure Monitor Input (OpenTelemetry)](https://www.elastic.co/docs/reference/integrations/azure_monitor_input_otel) package, which runs the [azuremonitorreceiver](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/azuremonitorreceiver) with the [azureauthextension](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/extension/azureauthextension):

- **Azure SQL** (`azure.sql.otel`) — Azure SQL Database and elastic pool metrics from `Microsoft.Sql/servers/databases` and `Microsoft.Sql/servers/elasticpools`

Metrics are stored with native OTel schema — no field renaming or custom mapping is applied.

## Requirements

You need Elasticsearch for storing and searching your data and Kibana for visualizing and managing it. You can use our hosted Elasticsearch Service on Elastic Cloud, which is recommended, or self-manage the Elastic Stack on your own hardware.

## Prerequisites

| Requirement | Details |
|---|---|
| **Azure identity** | Entra app registration, workload identity, or managed identity with the **Monitoring Reader** role on the target subscriptions |
| **Elastic Stack** | 9.5.0+ |
| **Input package** | `azure_monitor_input_otel` (installed automatically as a dependency) |

## Setup

1. **Grant access in Azure**:
   - Create or choose the identity the collector authenticates with
   - Assign it the **Monitoring Reader** role on each subscription to collect from

2. **Add the integration in Kibana**:
   - Go to **Management** → **Integrations** → search for "Azure (OpenTelemetry)"
   - Click **Add Azure (OpenTelemetry)**
   - Fill in:
     - **Tenant ID**: Directory (tenant) ID of the Microsoft Entra tenant
     - **Setup Access**: the authentication method and its credentials. Agentless deployments support **Service principal secret** only.
     - **Subscription Scope**: specific subscription IDs, or discover all subscriptions visible to the identity

### Verify data

In **Discover**:
- Metrics: `data_stream.dataset: "azure.sql.otel"`

## Reference

### Metrics

| Signal | Data stream | Fields |
|--------|-------------|--------|
| Azure SQL | `metrics-azure.sql.otel-*` | [Microsoft.Sql/servers/databases](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-metrics/microsoft-sql-servers-databases-metrics), [Microsoft.Sql/servers/elasticpools](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-metrics/microsoft-sql-servers-elasticpools-metrics) |

Some metrics only apply to specific service tiers. For example, `dtu_*` metrics are reported only for DTU-based databases and `cpu_used`/`cpu_limit` only for vCore-based databases.
