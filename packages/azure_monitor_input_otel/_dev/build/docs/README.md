# Azure Monitor OpenTelemetry Input

## Overview

This input package collects Azure resource metrics with the [Azure Monitor receiver](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/azuremonitorreceiver) (`azure_monitor`). The receiver authenticates through the [Azure authenticator extension](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/extension/azureauthextension) (`azure_auth`).

Both components are included in Elastic Agent. The package can run on an Elastic Agent you operate, or as an Elastic Managed integration where Elastic hosts the collector.

## How it works

On each collection interval the hosted or local collector does the following:

1. `azure_auth` gets an Azure access token.
2. `azure_monitor` lists subscriptions, resources, and metric definitions, then reads metric values from the Azure Monitor API.
3. The metrics pipeline exports the gauges to Elasticsearch.

The app registration needs the Monitoring Reader role on the subscriptions being collected.

## Authentication

Set **Tenant ID** to the Microsoft Entra tenant that owns the subscriptions. It is required for every authentication method: service principals and workload identity use it to sign in, and every metric carries it as `azuremonitor.tenant_id`.

Select one authentication method under **Setup Access**. The template renders the selected method into `azure_auth`.

| Method | When to use |
|---|---|
| Service principal secret | Elastic Managed or Elastic Agent. Uses a client secret on the Entra app registration. |
| Service principal certificate | Elastic Agent only. Upload the public certificate to the Entra app and set **Client certificate path** to the PEM file (containing the certificate and private key) on the collector host. |
| Workload identity | Elastic Agent only. Use when the collector runs on a cluster that projects a service-account token, and set **Federated token file** to that path. |
| Managed identity (system-assigned) | Elastic Agent only. Use the system-assigned managed identity of the Azure compute running the collector. |
| Managed identity (user-assigned) | Elastic Agent only. Use a user-assigned managed identity of the Azure compute running the collector by setting **Managed identity client ID**. |

## Collection

| Setting | Description |
|---|---|
| Subscription Scope | Choose **Specific subscriptions** (required list of subscription IDs) or **Discover all subscriptions** (scrape every subscription visible to the identity). |
| Resource groups | Optional filter. |
| Resource types | Optional filter, for example `Microsoft.Compute/virtualMachines`. Empty collects every resource type the Metrics API exposes. |
| Collection interval | How often the receiver polls. |
| Use batch API | Reads values from the metrics data-plane batch API, which has a higher rate-limit ceiling. The collector is still polling. |

Collection targets Azure Public Cloud (`AzureCloud`).

## Metrics reference

`azure_monitor` emits one gauge per aggregation, named `azure_<metric>_<aggregation>`. The resource id is the datapoint attribute `azuremonitor.resource_id`.

See the [Azure Monitor receiver documentation](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/receiver/azuremonitorreceiver/README.md).
