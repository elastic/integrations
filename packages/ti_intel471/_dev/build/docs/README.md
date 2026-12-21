# Intel 471 Integration for Elastic

## Overview

The Intel 471 integration collects threat indicators from
[Intel 471](https://intel471.com/)'s Indicators API, indexed as ECS
`threat.indicator` documents, ready for Elastic Security indicator match rules
and the Intelligence page.

### Compatibility

- Kibana 9.4 or later.
- The Intel 471 Indicators API (`/integrations/indicators/v1/indicators/stream`).
- Elastic Managed (Elastic Cloud Hosted and Serverless) and Agent-based
  deployments.

### How it works

An Elastic Agent CEL input (or, with Elastic Managed, a collector Elastic runs
for you) follows the Indicators API stream with an opaque cursor. An ingest
pipeline maps each indicator to ECS, and a transform keeps the latest version
of every active indicator in a separate index for detection rules.

- On the first run it starts at *now − Initial Interval*. That start point and the
  filters are stored with the cursor and sent unchanged on every request; only the
  cursor (`cursor_next`) advances.
- Each interval it pages until a page comes back with fewer indicators than the
  page size, then stores the last cursor and waits for the next interval.
- The cursor is saved only after the page's events are published, so a failure
  re-fetches the page (at-least-once delivery). The document ID is a hash of the
  item exactly as received, so a copy re-fetched before the data stream rolls
  over (daily) is rejected as a duplicate, while any change (a revocation, new
  expiry or new sighting) is indexed as a new document. A copy re-fetched after
  a rollover is stored again in the raw data stream; the latest IOC index still
  keeps one copy of each indicator.
- Changing a filter discards the cursor and starts the stream again from
  *now − Initial Interval*. Changing only the Initial Interval has no effect once
  the first run has happened.
- The cursor is kept on the agent (in its Filebeat registry), not in
  Elasticsearch. It survives agent restarts, but **disabling the integration's
  input in Fleet discards it**, as do changing the API URL and removing and
  re-adding the integration. Collection then starts again from
  *now − Initial Interval*, and indicators that changed in between are missed
  (see [Troubleshooting](#troubleshooting)).
- Requests are retried with backoff on HTTP 429 and 5xx. Other errors, or retries
  running out, are reported as `error.message` documents and the cursor is left
  unchanged, so the next interval tries the same request again. If the very
  first request fails (for example with wrong credentials), no start point is
  stored yet: each later attempt starts again from *now − Initial Interval*.
  Indicators that changed only between the first attempt's start point and the
  one that finally succeeds aren't collected; if that matters, raise the
  Initial Interval to cover the delay before fixing the error.
- An indicator with a value the pipeline can't parse (a malformed timestamp or
  IP address) is indexed in the raw data stream with `error.message` set, and
  left out of the latest IOC index. The rest of the page is unaffected.

Requests identify themselves with the `User-Agent` `Intel471-Elastic/<version>`.

## What data does this integration collect?

The **indicator** data stream collects indicators of two threat types:

- **Malware**: domains, email addresses, file hashes (MD5, SHA-1, SHA-256,
  SSDeep), IPv4 addresses, URLs and YARA rules, each linked to a malware family.
- **Bulletproof hosting**: domains and IPv4 addresses belonging to bulletproof
  hosting services, each linked to the hosting provider (no malware family).

Every indicator has a confidence score, first/last seen times and Intel 471
General Intelligence Requirements (GIRs). Most also have a description, an
expiry time and MITRE ATT&CK tactics; YARA rules have none of these three. IPv4
indicators usually include geolocation and autonomous system (ASN) details.

### Supported use cases

- Matching your events against Intel 471 indicators with Elastic Security
  indicator match rules, which should query the latest IOC index
  (`logs-ti_intel471_latest.indicator`) with the indicator index query
  `intel471.indicator.ioc_expired_at > "now"` (see below).
- Browsing and investigating indicators on the Elastic Security Intelligence
  page and the package's dashboards.

### Expiration of indicators of compromise (IOCs)

A transform (`logs-ti_intel471_latest.indicator`) keeps the latest copy of each
indicator, which is what detection rules should query. An indicator is removed
from it when `intel471.indicator.ioc_expired_at` passes:

- revoked indicators (`revocation.revoked: true`) expire at ingest, even if
  nothing else about the indicator changed;
- otherwise the API's `expiration_ts` is used;
- indicators without `expiration_ts` (for example YARA rules) expire **IOC
  Expiration Duration** (default `90d`) after they were last seen.

`intel471.indicator.ioc_expiration_reason` records which rule applied. The
transform runs every 30 seconds and waits 2 minutes for late-arriving data, but
it only removes expired indicators when new data arrives, so an indicator can
stay in the latest index for a while after `ioc_expired_at` when the stream is
quiet. A revoked indicator always arrives as new data, and leaves within about 3
minutes. To ignore expired indicators straight away, filter on
`intel471.indicator.ioc_expired_at > "now"`, as the Indicators dashboard does;
use the same filter as the indicator index query of indicator match rules.

When an indicator is received again, the version the stream sent last wins,
even within the same page and even if the agent has to resend an earlier one:
a revocation always replaces the live copy before it.

### Data retention

The source data stream (`logs-ti_intel471.indicator-*`) keeps raw documents for about 5 days: the
package's ILM policy rolls them over daily and deletes them 4 days later, or
the data stream lifecycle keeps them 5 days where ILM isn't used (Serverless).
The latest index holds the current state.

## What do I need to use this integration?

- Kibana 9.4 or later, and an Elastic Agent unless you use an Elastic Managed
  deployment (see below).
- An Intel 471 **Client ID** and **Client Secret** with access to the Indicators
  API, issued by the
  [Intel 471 Developer Portal](https://developer.intel471.com/).

## How do I deploy this integration?

This integration supports both Elastic Managed and Agent-based installations.

### Elastic Managed deployment

Elastic Managed integrations are only supported on Elastic Cloud Serverless and Elastic Cloud Hosted deployments. An Elastic Managed integration lets you ingest data from a cloud source while avoiding the orchestration, management, and maintenance associated with standard ingest infrastructure. Elastic runs the collector for you, so you can focus on your data instead of the infrastructure that collects it.

For more information, refer to [Elastic Managed integrations](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations) and the [Elastic Managed integrations FAQ](https://www.elastic.co/docs/manage-data/ingest/managed-integrations/managed-integrations-faq).

### Agent-based deployment

Elastic Agent must be installed. For more details, check the Elastic Agent [installation instructions](docs-content://reference/fleet/install-elastic-agents.md). You can install only one Elastic Agent per host.

### Set up steps in Intel 471

Request a Client ID and Client Secret with access to the Indicators API from
the [Intel 471 Developer Portal](https://developer.intel471.com/). No other
setup is needed on the Intel 471 side.

### Set up steps in Kibana

1. In Kibana, go to **Management > Integrations**, search for **Intel 471** and
   click **Add Intel 471**.
2. Enter the **Client ID** and **Client Secret**.
3. Optionally set the **Initial Interval** (how far back the first run starts,
   `24h` by default) and the **Threat Type** filter; **Indicator Type** and
   **Confidence** are under the advanced options.
4. Under **Where to add this integration?**, choose **Elastic Managed** to let
   Elastic run the collector, or an agent policy of your own; then save.

### Validation

Open the **[Logs Intel 471] Overview** dashboard. Within a few minutes of
saving the integration it shows when data last arrived and how many indicators
arrived; collection errors are listed below. Indicators appear on the
**[Logs Intel 471] Indicators** dashboard about 2 minutes after they arrive,
once the latest IOC transform has run.

The package has two dashboards, linked to each other:

- **[Logs Intel 471] Overview**: the health of the integration, as of now: when
  data last arrived, how much arrived in the last hour, 24 hours and 5 days, and
  errors in the last 24 hours; below, the collection errors of the last 5 days.
  Whether the stream is running is shown by the agent's status in Fleet.
- **[Logs Intel 471] Indicators**: active indicators over time and the list of
  them, filtered by type, malware family, confidence or the indicator value.
  Expand a row to see the whole indicator.

The Indicators dashboard reads the latest index, so each indicator is counted
once, in its current version, and leaves out indicators whose `ioc_expired_at`
has passed. It opens on the last 30 days; the time picker
filters on `@timestamp` (last seen, not ingestion time). The Overview always
shows the current state and ignores the time picker.

## Troubleshooting

- `401`/`403` in `error.message`: check the Client ID/Secret and that your
  account has access to the Indicators API.
- Less history than expected: the first run only fetches indicators from the
  last **Initial Interval**, and that start point is fixed once collection has
  begun. To backfill further, remove the integration and add it again with a
  larger Initial Interval; the new integration starts with a fresh cursor.
- Indicators missing after the input was disabled and re-enabled: re-enabling
  starts from *now − Initial Interval*. Before re-enabling, raise the Initial
  Interval to cover the pause. Indicators fetched again are stored once more in
  the raw data stream (duplicates are only rejected within the current daily
  index), but the latest IOC index keeps one copy of each, so only the missed
  indicators change what the dashboards show. To pause collection without
  losing the cursor, stop the agent instead of disabling the input.
- An indicator is in the raw data stream but not in the latest IOC index: check
  its `error.message`. Indicators with a value the pipeline couldn't parse are
  left out of the latest index.
- Nothing in Discover for recent runs: `@timestamp` is the indicator's last seen
  time, not when it was ingested, so a short time range can be empty. Filter on
  `event.ingested` instead.
- Enable **request tracing** temporarily to log requests and responses on the agent.

## Performance and scaling

The input follows one stream with one cursor, so collection can't be spread
over several agents. Every agent in the agent policy runs its own copy with its
own cursor and indexes every indicator again, so add the integration to a
policy with a single agent, or use an Elastic Managed deployment.

- Each interval (default `5m`) fetches pages of up to **Page Size** (default
  `1000`) indicators until the stream is drained, at most **Maximum Pages Per
  Interval** (default `1000`) pages per interval. A large backlog, such as the first run
  with a long Initial Interval, is fetched over several intervals if it exceeds
  that.
- Use the **Threat Type**, **Indicator Type** and **Confidence** filters to
  collect only the indicators you use.
- The raw data stream keeps about 5 days; detection rules and dashboards read
  the latest IOC index, whose size is the number of active indicators.

For more information on architectures that can be used for scaling this integration, check the [Ingest Architectures](https://www.elastic.co/docs/manage-data/ingest/ingest-reference-architectures) documentation.

## Reference

### Inputs used

{{ inputDocs }}

### API usage

This integration uses the Intel 471 Indicators API stream endpoint,
`GET /integrations/indicators/v1/indicators/stream`, documented on the
[Intel 471 Developer Portal](https://developer.intel471.com/).

### Data streams

#### indicator

The `indicator` data stream provides Intel 471 indicators of compromise.

##### indicator fields

{{fields "indicator"}}

##### indicator sample event

{{event "indicator"}}
