# Elastic Managed Hello World

This is a sample integration designed to exercise the Elastic Managed Integration infrastructure. It periodically fetches data from `https://epr.elastic.co` every 20 seconds to demonstrate basic functionality.

## Overview

The Elastic Managed Hello World integration is a minimal example that:
- Fetches data from the Elastic Package Registry (EPR) endpoint, using either the CEL input or the HTTPJSON input
- Runs every 20 seconds
- Requires no user configuration

It also includes an optional **Mock counter metrics** data stream for generating synthetic metric data at a configurable rate, useful for testing rate limiting and ingestion throughput.

## Configuration

This integration requires no configuration from the user. All settings are pre-configured:
- **Endpoint**: `https://epr.elastic.co`
- **Interval**: 20 seconds
- **Deployment mode**: Elastic Managed by default

### Mock counter metrics (turned off by default)

Generates mock counter metrics entirely within the agent. No external endpoint is called. Each event contains an incrementing `counter.value` integer that persists across agent restarts. Two modes are available:

- **Constant** — produces events at a steady rate.
- **Spike** — same as constant, but with periodic bursts. Spike settings are available under advanced options.

## Data Collection

The integration makes HTTP GET requests to `https://epr.elastic.co` and stores:
- **status_code**: HTTP Status Code for the response.
- **cursor.\***: Cursor state that is persisted between collection cycles, used to test cursor persistence across agent restarts. See [Generic](#generic) for the fields each input variant sets.

## Requirements

### Elastic Managed-enabled integration

Elastic Managed integrations allow you to collect data without having to manage Elastic Agent in your cloud. They make manual agent deployment unnecessary, so you can focus on your data instead of the agent that collects it. For more information, refer to [Elastic Managed integrations](https://www.elastic.co/guide/en/serverless/current/security-agentless-integrations.html) and the [Elastic Managed integrations FAQ](https://www.elastic.co/guide/en/serverless/current/agentless-integration-troubleshooting.html).

Elastic Managed deployments are only supported in Elastic Serverless and Elastic Cloud environments. This functionality is in beta and is subject to change. Beta features are not subject to the support SLA of official GA features.

## Logs

### Generic

The generic data stream collects responses from the EPR endpoint. It offers two variants that both request the same URL every 20 seconds and write to the same data stream. They differ in the input that performs the request.

| Variant | Stream title | Input | Enabled by default |
|---|---|---|---|
| CEL | Generic logs (CEL) | `cel` | Yes |
| HTTPJSON | Generic logs (HTTPJSON) | `httpjson` | No |

Both variants have an `EPR URL` setting that defaults to `https://epr.elastic.co`. It is hidden by default (it is not shown to users) and is intended for internal testing only.

To change the variant, turn off **Generic logs (CEL)** and turn on **Generic logs (HTTPJSON)** in the integration policy, or the other way around. The integration policy offers one input entry for each variant: "Collect data from EPR endpoint (CEL)" and "Collect data from EPR endpoint (HTTPJSON)".

#### CEL variant

The CEL program sends a `GET` request to the EPR URL and emits one event per cycle. The event contains:
- `http.response.status_code`: the status code returned by the endpoint.
- `cursor.request_count`: a counter that increases by one on every collection cycle.
- `cursor.last_collected`: the time the cycle ran.

`cursor.request_count` and `cursor.last_collected` are stored in the input cursor. They start at `0` and `1970-01-01T00:00:00Z`, and return to those values if the cursor state is lost.

#### HTTPJSON variant

The HTTPJSON input sends a `GET` request to the EPR URL and adds fields to the response with response transforms:
- `http.response.status_code`: always set to `200`. The value is not read from the response.
- `cursor.last_collected`: the time the cycle ran, in RFC 3339 format.
- `cursor.previous_collected`: the cursor value from the previous cycle. It is `1970-01-01T00:00:00Z` when the cursor was just initialized (first run or after a reset).

The input cursor stores `cursor.last_collected` between cycles. This variant does not set `cursor.request_count`.

**ECS Field Reference**

Please refer to the following document for detailed information on ECS fields:
- [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html)

**Exported fields**

{{fields "generic"}}

## Metrics

### Mock counter

The mock counter data stream generates synthetic counter metrics.

**Exported fields**

{{fields "mock_counter"}}