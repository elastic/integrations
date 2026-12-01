# Azure Monitor (OpenTelemetry)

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

Enable one method. The template renders that method into `azure_auth`.

| Method | When to use |
|---|---|
| Service principal certificate | Elastic Managed, and any collector that is not running on the customer's Azure compute. Upload the public certificate to the Entra app. Set **Client certificate path** to the PEM file on the collector. The PEM contains the certificate and the private key. |
| Service principal secret | A client secret on the app registration. This stores a long-lived password. |
| Workload identity | The collector runs on a cluster that projects a service-account token. Set **Federated token file** to that path. |
| Managed identity | The collector runs on Azure compute that has the identity. Leave **Client ID** empty for the system-assigned identity. |

## Collection

| Setting | Description |
|---|---|
| Subscription IDs | Subscriptions to scrape. |
| Discover subscriptions | Scrape every subscription the app can see. |
| Resource groups | Optional filter. |
| Resource types | Optional filter, for example `Microsoft.Compute/virtualMachines`. Empty collects every resource type the Metrics API exposes. |
| Collection interval | How often the receiver polls. |
| Use batch API | Reads values from the metrics data-plane batch API, which has a higher rate-limit ceiling. The collector is still polling. |
| Azure cloud | `AzureCloud`, `AzureUSGovernment`, or `AzureChinaCloud`. |

## Metrics reference

`azure_monitor` emits one gauge per aggregation, named `azure_<metric>_<aggregation>`. The resource id is the datapoint attribute `azuremonitor.resource_id`.

See the [Azure Monitor receiver documentation](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/receiver/azuremonitorreceiver/README.md).
