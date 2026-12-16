# Chargeback

_Technical preview: This integration is being developed by Elastic's Customer Engineering team. Report any issues to the Elastician who shared this integration with you._

The Chargeback integration provides FinOps visibility into Elastic usage across tenants. Using built-in Elastic Agent CEL collection alongside optional data from the [**Elasticsearch Service Billing**](https://www.elastic.co/docs/reference/integrations/ess_billing/), On-Premises Billing, and [**Elasticsearch**](https://www.elastic.co/docs/reference/integrations/elasticsearch/) integrations, it determines the cost and workload share of each deployment, data tier, and data stream across an organization so Center of Excellence (CoE) teams can allocate costs back to the appropriate tenant.

## What is FinOps?

FinOps is an operational framework and cultural practice aimed at maximizing the business value of cloud usage. It facilitates timely, data-driven decision-making and promotes financial accountability through collaboration among engineering, finance, and business teams.

## Purpose

The Chargeback integration assists organizations in addressing a crucial question:

> **"How is your organization consuming the Elastic solution, and to which tenants can you allocate these costs?"**

The integration provides a breakdown of chargeable units (ECU or `mERU`) per deployment, data tier, data stream, and day.

Chargeback costs are presented based on a configured rate and unit, used to convert raw consumption (ECU for Elastic Cloud or `mERU` for On-Premises Billing) into your preferred currency (for example `EUR` at `0.85` per ECU or `0.00085` per `mERU`).

## Requirements

**Monitoring cluster:**

- Must be on Elasticsearch version **9.2.0+** due to the use of smart [ES|QL LOOKUP JOIN](https://www.elastic.co/docs/reference/query-languages/esql/esql-lookup-join) (conditional joins) in dashboard queries, running on an **Elastic Cloud Hosted (ECH) or self-managed** monitoring cluster.
- Supports **Agentless** deployment mode (default, beta) for Elastic Cloud Hosted estates as well as traditional Fleet-managed **Elastic Agent** (**9.2.0+**) policies (required for self-managed / On-Premises or private-network clusters, or assets-only installations alongside existing billing and monitoring producers). Agentless execution uses Elastic Managed integration infrastructure: this functionality is in beta and is subject to change. Beta features are not subject to the support SLA of official GA features.
- **When to use Chargeback versus Chargeback Serverless:** Use **Chargeback** for ECH and On-Premises estates, including mixed Elastic Cloud organizations where you monitor **Serverless projects** alongside ECH or self-managed clusters from an ECH/self-managed monitoring cluster. For **Serverless-only** estates, or mixed estates where Chargeback itself is deployed onto a **Serverless project**, use the dedicated **Chargeback Serverless** integration instead.
- Nodes that run transforms must have the `remote_cluster_client` role. The `cluster_datastream_contribution`, `cluster_deployment_contribution`, `cluster_tier_and_ds_contribution`, and `cluster_tier_contribution` transforms include Cross-Cluster Search sources (`*:monitoring-indices*`) and require that role to start, even when no remote clusters are configured.

**Self-contained data collection, On-Premises billing prerequisite, and legacy coexistence:**

- Chargeback collects Elastic Cloud billing, index/tier usage, and node utilization telemetry directly via Elastic Agent CEL inputs:
  - `metrics-chargeback.billing-*`: Elastic Cloud Hosted (ECH) and Serverless billing line items across all project types, deployment tags (`chargeback_group:*`), regions, configuration snapshots, and optional organization credit commitments (`collect_ess_credits`).
  - `metrics-chargeback.usage-*`: 10-minute reset-aware per-index and per-tier usage metrics harvested via shard-level `/_stats` (`level=shards`), `/_nodes`, and `/_settings` (`_tier_preference`, `creation_date`, computed `age`) on ECH and self-managed clusters (`primaries.store.total_data_set_size_in_bytes`) and `/_cat/indices` on Cloud Serverless projects, plus optional best-effort harvesting of AI/ML models (`/_ml/trained_models/_stats` and `/_inference`, `doc_type: "ai_model"`) and Synthetics monitors (`.ds-synthetics-*-*` and `synthetics-*`, `doc_type: "synthetics_monitor"`). Attributes timestamped counter intervals across UTC days, skipping indices affected by partial shard failures (`_shards.failures` or reduced responding shard counts) to preserve prior counter baselines while emitting deltas from unaffected indices tagged with `elasticsearch.index.partial_shard_stats: true` (`error.code: "partial_shard_stats"`), and bounding stale cursor hold to 24h with explicit `usage_observation_gap` expiry events.
  - `metrics-chargeback.node_stats-*`: 15-minute `/_nodes/data:true,data_hot:true,data_warm:true,data_cold:true,data_frozen:true,data_content:true/stats/jvm,fs` samples across data-role nodes for realized capacity utilization scoring.
  - `metrics-chargeback.attribution-*` (opt-in, `enabled: false` by default): daily sub-data-stream tenant and service attribution across shared data streams (such as `traces-apm-*` by `service.name` or shared `*-default` streams by `organization.id`) using `_field_caps` auto-resolution, paginated `composite` aggregations with explicit `__unattributed__` and `__overflow__` conservation buckets, and zero-query `ds_namespace` passthrough for dedicated namespaces. When enabled, target API keys require index metadata discovery privileges (`_settings` / `_cat/indices`) across non-system data streams plus `read` and `view_index_metadata` privileges on the queried shared index patterns; when `storage_attribution_mode` is `rolling_hub`, `hub_es_url` and `hub_es_api_key` also require cluster monitor (`GET /`) and `read` access on `chargeback_lookup.cluster_sub_attribution`.
- **Self-managed / On-Premises billing prerequisite**: Because the native `chargeback.billing` stream queries Elastic Cloud Billing APIs, **self-managed / On-Premises** deployments (including Hub-only policies where `organization_id` and `cloud_api_key` are left empty) **require On-Premises Billing** (`metrics-ess_billing.billing-onprem*`) or a compatible billing producer writing `ess.billing.*` (`onprem_node`) records into `metrics-ess_billing.billing-*` so deployment cost and realized-pool dashboards have billing inputs to allocate.
- **Dual data input and zero-double-counting cutover**: **On-Premises Billing** (`metrics-ess_billing.billing-onprem*`), **ESS Billing** (`metrics-ess_billing.billing-*`), **Elasticsearch** (`monitoring-indices*`, `metrics-elasticsearch.stack_monitoring.node_stats*`, `.monitoring-es-*`, and `metricbeat-*`), and Cross-Cluster Search (`*:monitoring-indices*`) are supported side by side. When both native `chargeback.*` and legacy streams report the same deployment and UTC day, Chargeback transforms retain legacy rows until native samples cover the full day across contributing nodes and indices so totals are neither double-counted nor truncated during mid-day cutover.

**Opt-in compatibility aliases for stock ESS Billing and Elasticsearch Consumption dashboards:**

- Chargeback populates compatibility fields on `chargeback_lookup.dest_billing_cluster_cost-1` (aliased as `chargeback_lookup.billing_cluster_cost`), `chargeback_lookup.dest_billing_credits-1` (aliased as `chargeback_lookup.billing_credits`), and `metrics-chargeback.usage-*` (`doc_type: index_usage`, 10-minute per-index samples) without automatically attaching index names owned by `ess_billing` or `elasticsearch` (`index_pivot`).
- On standalone clusters that do not run separate `ess_billing` or `elasticsearch` (`index_pivot`) policies, install the dashboard assets only under **Management -> Integrations -> ESS Billing / Elasticsearch -> Assets -> Install assets**, enable **Collect ESS Credit Commitment Data (for stock ESS Billing Credits dashboard)** (`collect_ess_credits`) if using the Credits dashboard, and attach the opt-in lookup and filtered data-stream aliases in Dev Tools:

  ```json
  POST /_aliases
  {
    "actions": [
      { "add": { "index": "chargeback_lookup.dest_billing_cluster_cost-*", "alias": "metrics-ess_billing.billing-chargeback" } },
      { "add": { "index": "chargeback_lookup.dest_billing_credits-*", "alias": "metrics-ess_billing.credits-chargeback" } },
      { "add": { "index": "metrics-chargeback.usage-*", "alias": "monitoring-indices", "filter": { "term": { "doc_type": "index_usage" } } } }
    ]
  }
  ```

- Attach `metrics-ess_billing.billing-chargeback` and `metrics-ess_billing.credits-chargeback` only when no `metrics-ess_billing.billing-*` (including `metrics-ess_billing.billing-onprem*`) or `metrics-ess_billing.credits-*` backing indices exist on the cluster. Because Chargeback transforms already roll up historical `ess_billing` records into the destination lookup indices using `double` and `long` precision, matching both legacy backing indices and the compatibility alias under `FROM metrics-ess_billing.*` duplicates historical rows and triggers ES|QL numeric type-ambiguity errors (`float`/`integer`/`long` versus `double`/`long`). If decommissioning an earlier `ess_billing` policy, wait for its Chargeback rollup to finish and delete the retired `metrics-ess_billing.*` data streams before attaching the alias.

**Data flow:**

1. Elastic Agent collects billing into `metrics-chargeback.billing-*`, index/tier usage into `metrics-chargeback.usage-*`, node stats into `metrics-chargeback.node_stats-*`, and optional sub-data-stream attribution into `metrics-chargeback.attribution-*` (alongside On-Premises Billing or any existing monitoring streams).
2. Chargeback continuous transforms (`1m` configuration sync, `5m` realized-pool sync, `60m` billing, credit commitment, usage, utilization, and sub-attribution rollups) aggregate and enrich this telemetry into twelve `lookup`-mode indices.
3. Chargeback dashboards (and optional stock dashboards) query the lookup indices via ES|QL and Lens.

## Configuration

Credentials, currency settings, optional credit commitments, and cost/utilization weights are configured in Kibana under **Management -> Fleet -> Agent Policies -> Chargeback** and synced into `chargeback_lookup.dest_chargeback_conf-2` (aliased as `chargeback_lookup.chargeback_conf`, `_id: config` for Elastic Cloud ECU and `_id: config_onprem` for On-Premises `mERU`) by the `chargeback_conf_lookup` continuous transform when `sync_fleet_config` is enabled. Because Fleet installs transforms as cluster-wide package assets rather than per-policy UI settings, you can adjust the `1m` polling `frequency` on an installed cluster under **Stack Management** > **Data** > **Transforms** (this override persists until a future package upgrade bumps `fleet_transform_version`).

### Shared Connection Settings (`Elastic Cloud & Cluster Access`)

- **Organization ID (`organization_id`)**: Optional Elastic Cloud organization ID. Leave empty for On-Premises or local Hub-only collection (requires On-Premises Billing or a compatible billing producer for cost dashboards).
- **Elastic Cloud API Key (`cloud_api_key`)**: Optional API key with **Billing Admin** role and Cloud deployment or Serverless project read access. For Elastic Cloud Serverless projects, the key (or a per-project entry in `deployment_api_keys`) also needs a project-level role with Elasticsearch cluster `monitor` and index `read` / `view_index_metadata` privileges (for example, project **Viewer** or **Admin** access) so `/_cat/indices` (and optional `_ml/trained_models/_stats`, `_inference`, and `synthetics-*` queries) do not return `403`. Leave empty for On-Premises or local Hub-only collection (requires On-Premises Billing or a compatible billing producer for cost dashboards).
- **Local / Hub Elasticsearch URL (`hub_es_url`)** and **Local / Hub Elasticsearch API Key (`hub_es_api_key`)**: Optional direct endpoint and API key for harvesting the local or self-managed Hub cluster.
- **Target Deployment Elasticsearch API Keys (`deployment_api_keys`)**: Optional comma-separated `<deployment_id_or_name>:<encoded_api_key>` entries for direct harvesting of remote ECH deployments or Serverless projects.
- **Configuration Owner ID (Multi-Policy) (`config_owner_id`)**: Optional identifier designating the single Chargeback policy authorized to write global rate and weight settings to `chargeback_lookup.chargeback_conf` when multiple Chargeback policies write to the same cluster (default: `""`). Leave empty in single-policy deployments; when multiple policies share a cluster, enable `sync_fleet_config` on only one policy and assign it a `config_owner_id` so overlapping policies do not overwrite or mix global rate and weight settings.
- **Sync Fleet Rate & Weight Settings to Configuration Lookup (`sync_fleet_config`)**: Emits daily `config_snapshot` events into `chargeback_lookup.chargeback_conf` across whichever streams are enabled (default: `true`). Set to `false` to preserve manual edits or custom multi-period rows in `chargeback_lookup.chargeback_conf`. On assets-only installations without a Chargeback Agent policy, `chargeback_lookup.chargeback_conf` (`chargeback_lookup.dest_chargeback_conf-2`) is created automatically as an empty lookup index once any Chargeback or billing source index exists (or populated from any existing pre-0.6.0 `chargeback_conf_lookup` index) so dashboards apply configured or default rates and weights automatically. To create or update `_id: config` manually via `POST chargeback_lookup.chargeback_conf/_update/config` with `"doc_as_upsert": true`, place `config_join_key: "chargeback_config"`, `conf_start_date`, and `conf_end_date` directly inside `"doc"` using inclusive UTC millisecond bounds (`00:00:00.000Z` to `23:59:59.999Z` so adjacent historical rate periods do not overlap; use `_id: config_onprem` with `config_join_key: "chargeback_config_onprem"` for a separate On-Premises `mERU` rate, or, after installing the Chargeback integration assets so the managed `lookup`-mode index template for `chargeback_lookup.dest_chargeback_conf-2` is in place, run `PUT chargeback_lookup.dest_chargeback_conf-2` and alias it as `chargeback_lookup.chargeback_conf` on an empty cluster before source indices arrive):

  ```json
  POST chargeback_lookup.chargeback_conf/_update/config
  {
    "doc": {
      "config_join_key": "chargeback_config",
      "conf_chargeable_unit_rate": 0.85,
      "conf_chargeable_unit_rate_unit": "EUR",
      "conf_indexing_weight": 20,
      "conf_query_weight": 20,
      "conf_storage_weight": 40,
      "conf_utilization_memory_weight": 70,
      "conf_utilization_storage_weight": 30,
      "conf_utilization_floor": 0.10,
      "conf_start_date": 1262304000000,
      "conf_end_date": 2430518399999
    },
    "doc_as_upsert": true
  }
  ```

### Per-Data-Stream UI Settings

**Elastic Cloud Daily Billing & Rate Settings (`chargeback.billing`):**

- **Billing Lookbehind Days (`lookbehind`)**: Historical days backfilled on initial install (default: `60`).
- **Currency Unit (`currency_unit`)**: Target display currency code, for example `"EUR"`, `"USD"`, `"GBP"`, `"ZAR"` (default: `"EUR"`).
- **Currency Symbol (`currency_symbol`)**: Target display currency symbol, for example `"€"`, `"$"`, `"£"`, `"R"` (default: `""`, derived from `currency_unit` as `€`, `$`, `£`, or `R`), stored in `chargeback_lookup.chargeback_conf` (and optionally customizable manually via `POST chargeback_lookup.chargeback_conf/_update/config` when `sync_fleet_config` is `false`).
- **Chargeable Unit Rate (Elastic Cloud ECU) (`unit_rate`)**: Monetary value per Elastic Cloud Consumption Unit (ECU) (default: `0.85`).
- **On-Premises Unit Rate (per mERU) (`onprem_unit_rate`)**: Optional monetary value per On-Premises milli-ERU (`mERU`) applied to `onprem_node` billing records alongside Elastic Cloud ECU billing (default: `0.00085`, equivalent to `0.85` per full ERU). Leave empty to derive `unit_rate / 1000` per `mERU`.
- **Configuration Effective Start Date (Optional) (`config_effective_from`)**: Optional UTC day-boundary start date (`YYYY-MM-DD` or `YYYY-MM-DDT00:00:00Z`) applied to `_id: config` and `_id: config_onprem` when preserving earlier non-overlapping historical rate windows in `chargeback_lookup.chargeback_conf`.
- **Collect ESS Credit Commitment Data (for stock ESS Billing Credits dashboard) (`collect_ess_credits`)**: Pulls daily organization credit commitment snapshots into `metrics-chargeback.billing-*` for the opt-in stock **[Metrics ESS Billing] Credits dashboard** alias (default: `false`).

**Index & Tier Usage (`chargeback.usage`):**

- **Blended Indexing Weight (`indexing_weight`)**: Non-negative weight for indexing operations in blended cost calculation (default: `20`, active when deployment indexing activity is non-zero).
- **Blended Query Weight (`query_weight`)**: Non-negative weight for query operations in blended cost calculation (default: `20`, active when deployment query activity is non-zero). The sum of `query_weight` and `storage_weight` must be greater than zero.
- **Blended Storage Weight (`storage_weight`)**: Non-negative weight for storage in blended cost calculation (default: `40`, active when deployment storage is non-zero). Blended cost normalizes across the deployment's active non-zero dimensions so tier and data stream shares sum to 100% of the chargeable pool. The sum of `query_weight` and `storage_weight` must be greater than zero.

**Elastic Cloud Data Node Utilization (15m) (`chargeback.node_stats`):**

- **Utilization Memory (Heap p95) Weight (`utilization_memory_weight`)**: Non-negative weight for JVM heap p95 in capacity utilization score (default: `70`). The sum of `utilization_memory_weight` and `utilization_storage_weight` must be greater than zero.
- **Utilization Storage (Disk p95) Weight (`utilization_storage_weight`)**: Non-negative weight for disk p95 in capacity utilization score (default: `30`). The sum of `utilization_memory_weight` and `utilization_storage_weight` must be greater than zero.
- **Utilization Floor (`utilization_floor`)**: Minimum utilization score (`0.0` to `1.0`) applied across realized-cost dashboard calculations (default: `0.10`). Prevents realized cost from reaching zero for idle clusters.

**Sub-Data-Stream Tenant & Service Attribution (`chargeback.attribution`, opt-in, disabled by default):**

Enable this stream when multiple tenants or services share data streams (for example, `traces-apm-default` or shared `logs-*-default` streams) and you want proportional cost attribution without creating per-tenant shards. Every stream resolves to at most one winning rule under a single unified `tenant_id` contract:

- **Default Tenant / Service Field (`default_tenant_field`)**: Default document field used to attribute shared streams (for example, `organization.id`, `service.name`, `tenant.id`, or `labels.team`; default: `"organization.id"`). Optional when `default_scope` is set to `rules_only`. The collector queries `_field_caps` automatically to select `<field>` or `<field>.keyword` and falls back to 100% `__unattributed__` (`attribution_source: "field_unmapped"`) when unmapped.
- **Default Attribution Scope (`default_scope`)**: Controls which non-system streams receive default document-field attribution when no `attribution_rules` entry matches: `shared_namespaces` (default; queries streams in `shared_namespaces` and standalone indices while dedicated Fleet namespaces pass through at 100% with zero queries), `all_streams` (queries every non-system data stream and index using `default_tenant_field`), or `rules_only` (only explicit `attribution_rules` run document-field queries; unmatched data streams in dedicated Fleet namespaces pass through by namespace, while unmatched data streams in `shared_namespaces` and unmatched standalone indices are skipped).
- **Shared Data Stream Namespaces (`shared_namespaces`)**: Data stream `ds_namespace` values that hold multiple tenants (default: `["default"]`). With `default_scope: shared_namespaces` they are queried via paginated `composite` aggregations; with `default_scope: rules_only` their data streams are attributed only by matching `attribution_rules` and are otherwise skipped. Set `default_scope: all_streams` to query all non-system namespaces. Dedicated namespaces outside this list emit zero-query passthrough rows (`tenant_id = ds_namespace`, `share = 1.0`, `attribution_source = "ds_namespace_passthrough"`, with `storage_doc_count` populated from `_cat/indices` `docs.count` on Serverless targets and `ingest_doc_count: 0`).
- **Default Size Field (Optional) (`default_size_field`)**: Optional numeric byte-size field (`_size` when `mapper-size` is enabled, or an ingest-populated field like `event.size`) weighted via `sum`; automatically falls back to `doc_count` when unmapped or unpopulated. Without a `size_field`, ingest share weights strictly by document count (so tenants with larger documents are undercharged relative to tenants with smaller documents); populating a numeric byte-size field at ingest time is recommended for byte-weighted attribution on shared streams.
- **Attribution Rule Overrides (Optional YAML) (`attribution_rules`)**: Optional YAML list of exception rules ranked by most-specific match (`index_pattern`, optional `targets` list, `skip: true`, `field`, `size_field`, `storage_mode`). Example:

  ```yaml
  - index_pattern: "traces-apm*"
    field: "service.name"
  - index_pattern: "logs-legacy-*"
    field: "org_id"
    size_field: "event.size"
  - index_pattern: "logs-internal-*"
    skip: true
  ```

- **Storage Attribution Mode (`storage_attribution_mode`)** and **Rolling Storage Window (`storage_rolling_days`)**: `rolling_hub` (default, 30-day window) computes storage shares from Hub retention history in `chargeback_lookup.cluster_sub_attribution` with zero extra scans on target clusters (requires `hub_es_url` and `hub_es_api_key`); `live_open` runs a paginated `composite` aggregation strictly across open non-frozen backing indices (never touching `data_frozen` or `partial-*` searchable snapshots).
- **Query Share Estimation Mode (`query_attribution_fallback`)**: Per-driver query share proxy (`blend` = 50% ingest + 50% storage by default, `ingest`, or `storage`). Query cost is **estimated**, not measured per query.
- **Maximum Tenant Buckets per Stream (`max_buckets`)**, **Unattributed Fallback Label (`unattributed_label`)**, and **Cardinality Overflow Label (`overflow_label`)**: Paginates `composite` aggregations up to `max_buckets` (1 to 10000, default: `5000`). Missing/blank values land in `__unattributed__` and excess tail cardinality lands in `__overflow__` (`total - emitted`) for 100% cost conservation.
- **Attribution Lookbehind Days (`lookbehind`)**: Completed UTC days backfilled on initial enablement (default: `1`, max: `30`). Runs after `02:00 UTC` per completed UTC day; documents arriving after a completed UTC day has been attributed are not retroactively counted toward any tenant. Because Elastic Agent persists `cursor.last_to` per integration policy input, toggling or restarting an existing `chargeback.attribution` stream does not replay already-collected days. When modifying `default_tenant_field` or `attribution_rules` and replaying historical UTC days, first disable `chargeback.attribution` (or remove the existing integration policy instance) and stop the `logs-chargeback.cluster_sub_attribution-*` transform, then run a scoped `_delete_by_query` (filtered by `@timestamp` UTC day range, cluster/deployment, and data stream) against both the source data stream (`metrics-chargeback.attribution-*`) and the destination lookup index (`chargeback_lookup.dest_cluster_sub_attribution-*`), and finally restart `logs-chargeback.cluster_sub_attribution-*` and create a fresh Chargeback integration policy instance with `lookbehind` set to cover the deleted UTC days (up to `30` days) so `cursor.last_to` starts clean and superseded `tenant_id` rows cannot reappear.

## Realized Cost

Realized cost answers: *of the capacity I purchased, how much am I actually using, and what does that cost?*

### Formula

```
util_score      = GREATEST((mem_w x heap_p95 + disk_w x disk_p95) / (mem_w + disk_w), floor)
chargeable_pool = provisioned_ecu x util_score
realized_cost   = chargeable_pool x conf_chargeable_unit_rate
```

Where:

- `heap_p95` = p95 heap usage across data nodes (0.0 to 1.0), sourced from `cluster_capacity_utilization_lookup`. Defaults to 1.0 (100%) when monitoring data is absent.
- `disk_p95` = p95 disk usage across data nodes (0.0 to 1.0), same source.
- `mem_w` / `disk_w` = `conf_utilization_memory_weight` / `conf_utilization_storage_weight` (default 70 / 30)
- `floor` = `conf_utilization_floor` (default 0.10)

**Why 70% memory / 30% storage?** Elasticsearch is a memory-bound workload; heap exhaustion is the primary failure mode and directly impacts query performance. Disk is more manageable via ILM, compression, and tier movement. The 70/30 default reflects this operational reality.

**Why p95?** p95 captures the "reliably busy" signal: it accounts for peak hours without being distorted by brief maintenance spikes (which p99+ would amplify) or being washed out like daily averages.

**Why a utilization floor?** Without a floor, idle or unmonitored deployments produce zero realized cost; they appear to consume nothing even though they hold provisioned capacity. A floor of 10% (default) ensures every deployment contributes proportionally to the shared cost pool, even during quiet periods.

## Data and Transforms

The integration creates twelve transforms to aggregate cost and usage data (all ten time-series transforms enforce a 365-day `retention_policy` on `@timestamp`):

**Billing transforms:**

1. **`billing_cluster_cost`**: aggregates daily chargeable units (ECU/ERU) per deployment and SKU into `chargeback_lookup.dest_billing_cluster_cost-1` (aliased as `chargeback_lookup.billing_cluster_cost`), adding `cost_type`, `cost_category`, `is_allocatable`, and ESS Billing compatibility fields.
2. **`billing_realized_pool`**: aggregates daily allocatable data-tier capacity, AI/ML and Synthetics chargeable pools (`ai_chargeable_units`, `synthetics_chargeable_units`, `synthetics_pings_units`, `synthetics_executions_units`), and chargeback group replay `group_first_seen` timestamps per deployment across ECH, Serverless, and On-Premises nodes into `chargeback_lookup.dest_billing_realized_pool-2` (aliased as `chargeback_lookup.billing_realized_pool`).
3. **`billing_credits`**: aggregates daily organization credit commitment snapshots into `chargeback_lookup.dest_billing_credits-1` (aliased as `chargeback_lookup.billing_credits`) for the opt-in stock **[Metrics ESS Billing] Credits dashboard** compatibility alias.
4. **`chargeback_conf_lookup`**: syncs `config_snapshot` events (including `conf_currency_symbol` and `conf_currency_unit`) into `chargeback_lookup.dest_chargeback_conf-2` (aliased as `chargeback_lookup.chargeback_conf`, `_id: config` and `_id: config_onprem`) while preserving manual configuration rows when Fleet sync is inactive.

**Utilization transforms:**

5. **`cluster_capacity_utilization`**: computes p95 heap and disk utilization across data-role nodes per deployment/day from `node_stats` using equal-weighted 15-minute node slots.

**Usage transforms** (from `metrics-chargeback.usage-*` and `monitoring-indices*`):

6. **`cluster_deployment_contribution`**: indexing, querying, storage metrics, and deployment metadata (`deployment_name`, `deployment_group`) per deployment/day into `chargeback_lookup.dest_cluster_deployment_contribution-2` (aliased as `chargeback_lookup.cluster_deployment_contribution`).
7. **`cluster_datastream_contribution`**: same metrics split by data stream into `chargeback_lookup.dest_cluster_datastream_contribution-1` (aliased as `chargeback_lookup.cluster_datastream_contribution`). The usage ingest pipeline also sets `ds_type` (first `-` segment) and `ds_namespace` (third and subsequent `-` segments) from the data stream name, or `other` when the name is non-conforming.
8. **`cluster_tier_contribution`**: same metrics split by data tier into `chargeback_lookup.dest_cluster_tier_contribution-1` (aliased as `chargeback_lookup.cluster_tier_contribution`).
9. **`cluster_tier_and_ds_contribution`**: same metrics split by both tier and data stream into `chargeback_lookup.dest_cluster_tier_and_datastream_contribution-1` (aliased as `chargeback_lookup.cluster_tier_and_datastream_contribution`), including `ds_type` and `ds_namespace`.
10. **`cluster_ai_contrib`**: aggregates daily AI/ML trained model and Inference API endpoint metrics (`doc_type: "ai_model"`) per deployment and model into `chargeback_lookup.dest_cluster_ai_model_contribution-1` (aliased as `chargeback_lookup.cluster_ai_model_contribution`).
11. **`cluster_synthetics_contrib`**: aggregates daily Synthetics monitor check executions, availability, observer locations, and duration (`doc_type: "synthetics_monitor"`) per deployment and monitor into `chargeback_lookup.dest_cluster_synthetics_monitor_contribution-1` (aliased as `chargeback_lookup.cluster_synthetics_monitor_contribution`).
12. **`cluster_sub_attribution`**: aggregates daily per-driver sub-data-stream attribution (`doc_type: "sub_attribution"`) per deployment, data stream, and unified `tenant_id` into `chargeback_lookup.dest_cluster_sub_attribution-1` (aliased as `chargeback_lookup.cluster_sub_attribution`), ignoring incomplete paginated runs.

All transform destination documents include ECS `event.ingested` (when the lookup row was written).

These transforms produce lookup indices queried by the dashboards using ES|QL LOOKUP JOINs.

### Transform auto-start

All Chargeback transforms start automatically when the integration is installed.

The `cluster_capacity_utilization` transform reads from broad monitoring source indices covering all deployment types. To avoid a heavy historical backfill that could impact cluster performance on first run, it is configured to process only the current and two preceding UTC calendar days (`now-2d/d`), building utilization from installation forward rather than historically. Utilization data from before installation is not backfilled. The 100% default applies until the transform has run for its first full day.

You can verify the transforms are running by navigating to **Stack Management → Transforms** and filtering for `chargeback`.

### Transform health monitoring

The integration includes a **Transform Health Monitoring** alert rule template that can be installed from the integration page. This rule monitors all Chargeback transforms and alerts when they encounter issues or failures.

## Dashboards

Chargeback ships six focused dashboards with a shared navigation bar linking between them. All visualization panels use standard Kibana Lens and ES|QL visualizations.

### [Chargeback] Billing Components Overview

Answers: *what did we spend and where did it go?*

**Source:** `chargeback_lookup.billing_cluster_cost` (full invoice, all SKUs). Totals in this dashboard equal the full Elastic invoice.

Sections:

- **Deployment group statistics**: total billing spend and trend per chargeback group. Use this for internal chargeback allocation by team or cost center.
- **Component statistics**: cost broken down by billing component (`cost_type`: datahot/datacontent, datawarm, ml, kibana, snapshots, data-transfer, and others) and FinOps category (`cost_category`: data_tier, platform, transfer, snapshot, support, onprem, other).

![Billing Components Overview](../img/chargeback-billing-overview.png)

### [Chargeback] Usage and Cost Allocation

Answers: *which data streams and tiers drive cost, and how efficiently are we using capacity?*

**Source:** `chargeback_lookup.billing_realized_pool` joined with `chargeback_lookup.cluster_tier_contribution`, `chargeback_lookup.cluster_tier_and_datastream_contribution`, and related usage and utilization lookups. Totals reflect the chargeable pool (allocatable data-tier capacity weighted by utilization and clamped to `conf_utilization_floor`) and do not equal the full invoice. ML, Kibana, snapshots, support, and data transfer are excluded. On a fresh installation, **Usage and Cost Allocation** panels remain empty for approximately 24–48 hours because usage `composite_key` days only match once the Elastic Cloud Billing API publishes data for that UTC day.

Sections:

- **Deployment cost allocation (usage-based)**: normalized cost per deployment split by data tier (usage-weighted). Shows which deployments consume the most of their chargeable pool across tiers.
- **Datatiers / utilization**: provisioned capacity versus chargeable pool, utilization p95 per deployment.
- **Data tier and data stream overview**: top-20 data streams by indexing / query / storage cost, blended cost totals, and the **Workload Breakdown by Data Tier** table with columns **Data stream type**, **Namespace**, **Data stream**, **Data tier**, then indexing / querying / storage / blended cost.
- **Data tier and data stream per day**: time-series panels (indexing, querying, storage, blended) broken out by data stream and data tier (usage-based), including absolute cost and percentage share.

#### Namespace-based ownership on shared deployments

When several teams share one deployment, assign each team a unique Fleet **namespace** so their data lands in distinct data streams (`<type>-<dataset>-<namespace>`). Chargeback parses `ds_namespace` and `ds_type` from the full data stream name and shows them on the Workload Breakdown table. Interactive control-bar filters on those fields are not part of this release line. Use the table columns (or a KQL/ES|QL query) until a later package that ships ES|QL variable controls.

![Usage and Cost Allocation](../img/chargeback-usage-allocation.png)

### [Chargeback] AI & Machine Learning

Tracks dedicated ML node, Inference API, EIS, and Agent Builder billing SKUs (`chargeback_lookup.billing_cluster_cost`) alongside trained ML model and Inference API endpoint compute activity (`chargeback_lookup.cluster_ai_model_contribution`).

![AI and Machine Learning](../img/chargeback-ai-ml.png)

### [Chargeback] Synthetics

Tracks Elastic Synthetics SKU billing (`chargeback_lookup.billing_cluster_cost`) alongside per-monitor check volume, up/down availability, observer locations, average duration (`chargeback_lookup.cluster_synthetics_monitor_contribution`), and `synthetics-*` data stream footprint (`chargeback_lookup.cluster_datastream_contribution`).

![Synthetics](../img/chargeback-synthetics.png)

### [Chargeback] Tenant & Service Attribution

Allocates each attributed data stream's weighted indexing, query, and storage cost pools across a unified `tenant_id` contract (`chargeback_lookup.cluster_sub_attribution`) combining shared document-field attribution (`service.name`, `organization.id`, `labels.team`, or custom YAML rules), zero-query dedicated namespace passthrough, and explicit `__unattributed__` and `__overflow__` conservation buckets so tenant costs reconcile 100% with the attributed data streams' blended cost (excluding streams skipped via `skip: true` or days missing realized-pool or usage telemetry). On the **Unified Tenant & Service Bill**, `Ingest Docs (Shared)` and the cost columns are summed over the selected time range, while `Storage Docs` is the average number of documents stored per day (a daily snapshot), so it is not inflated on multi-day ranges.

![Tenant and Service Attribution](../img/chargeback-tenant-attribution.png)

### [Chargeback] Configuration

Fleet Data Stream health and deployment harvest registry showing freshness-based status (`Active` when telemetry arrived within the last 72 hours versus `Stale` or `Missing`) alongside separate historical coverage counts across core `chargeback.billing`, `chargeback.usage`, and `chargeback.node_stats` streams (`chargeback.attribution` is opt-in and monitored via `metrics-chargeback.attribution-*` and `[Chargeback] Tenant & Service Attribution`), per-deployment ECH, Serverless, and On-Premises telemetry status, and a quick-reference Fleet UI setup guide.

![Configuration](../img/chargeback-configuration.png)

### Cost reconciliation

Two distinct totals appear across the dashboards. Both are valid and intentionally different:

| Total | Source | Dashboard |
|---|---|---|
| **Full deployment bill** | `SUM(total_chargeable_units)` over all SKUs in `chargeback_lookup.billing_cluster_cost` | Billing Components Overview |
| **Chargeable pool** | `chargeback_lookup.billing_realized_pool` capacity x utilization score | Usage and Cost Allocation |

Do not expect the chargeable pool to equal the full deployment bill. Non-allocatable SKUs (ML, Kibana, transfer, snapshots) appear in the Billing Components Overview only. The utilization discount is not spread to tiers or data streams by design.

When `node_stats` is missing for a deployment/day, utilization defaults to 100%.

#### Small differences versus the ESS Billing dashboard

Chargeback billing and usage transforms aggregate on a **calendar day** (`calendar_interval: 1d`) with a sync delay (typically about one hour) and a periodic frequency. The ESS Billing dashboard can show near-real-time or partial-day totals for the current UTC day. Small differences for "today" or windows that cross midnight are expected. When you compare Chargeback to ESS Billing, use **completed UTC days** (or extend the billing time range across the day boundary) rather than an incomplete current day.

## Deployment Groups

The integration supports organizing deployments into logical groups using the `chargeback_group` tag on ESS Billing deployments. This enables cost allocation and filtering by team, project, or any organizational structure.

To assign a deployment to a chargeback group, add a tag in the Elastic Cloud console in the format:

```
chargeback_group:<group-name>
```

For example: `chargeback_group:team-search` or `chargeback_group:project-analytics`.

The `billing_cluster_cost` transform automatically extracts these tags from the `deployment_tags` field in ESS Billing data. Each deployment should have only one `chargeback_group` tag. Multiple tags can produce unpredictable cost allocation.

## Observability Alerting

Eight alert rule templates are included and can be installed from the integration page. Alert rule templates require Elastic Stack version 9.2.0 or later.

**[Chargeback] Deployment with chargeback group missing usage data:** alerts when a deployment that has a chargeback group assigned is not sending usage data to the monitoring cluster. This prevents silent gaps in cost allocation.

**[Chargeback] New chargeback group detected:** notifies when a new `chargeback_group` tag appears on a deployment. Use this to ensure new teams or projects are accounted for in your chargeback model.

**[Chargeback] Transform health monitoring:** monitors all Chargeback transforms (including AI/ML, Synthetics, and sub-data-stream attribution transforms) and alerts when they encounter failures or fall behind on processing. Requires all transforms to be running before activation.

**[Chargeback] Rolling 30-day total spend budget exceeded:** evaluates rolling 30-day organization spend and projected 30-day run-rate against a configurable budget and watermark threshold.

**[Chargeback] Deployment daily spend threshold exceeded:** alerts when any deployment's daily normalized spend exceeds a configurable threshold, with breakdown by cost category.

**`[Chargeback] Deployment daily spend spike vs. 7-day baseline`:** detects percentage spend anomalies on the latest completed day relative to each deployment's trailing 7-day baseline average within the same currency (`unit`).

**[Chargeback] Data trust & deployment harvest health issue:** alerts on stale billing ingestion, billed deployments missing usage harvests, or high unallocated spend shares (computed per currency denominator).

**[Chargeback] Attribution collector errors:** checks hourly over the last 36 hours for terminal `metrics-chargeback.attribution-*` collector error documents (`error.message IS NOT NULL`, excluding transient in-progress `error.code == "retrying"` attempts), grouped by `error.code` and `error.id` (deployment/project ID or discovery scope).

All four FinOps spend alert templates aggregate strictly per currency (`unit`) without mixing incompatible currencies and support per-currency threshold overrides (`currency_budgets`, `currency_thresholds`, `currency_min_spends`, `currency_unallocated_thresholds`, for example `"EUR:25000,ZAR:450000"`) when Cloud, On-Premises, or historical periods use different currencies.

For more information, refer to the [Elastic documentation](https://www.elastic.co/docs/reference/fleet/alerting-rule-templates).

## Upgrade Notes

### Upgrading to 0.8.0

1. Upgrade the Fleet package to **0.8.0**. Kibana requirement remains `^9.2.0`.
2. **Stop the three retired `0.7.x` transforms immediately (if upgrading from `0.7.0` or `0.7.1`):** Fleet package upgrades leave transforms omitted from newer package versions installed. In particular, `usage_deployment_metadata` will fail on its next checkpoint until stopped because Fleet deletes its `0.7.x` destination pipeline (`logs-chargeback.lookup-0.7.x-usage_metadata`) during the upgrade, and the updated Transform Health alert template stops monitoring the retired transforms. Stopping keeps the `-1` indices intact on disk for the optional migration in steps 4 and 5. First list the concrete `transforms[].id` values:

   ```json
   GET /_transform/logs-chargeback.chargeback_currency_lookup-*-0.7.*,logs-chargeback.billing_enrichment-*-0.7.*,logs-chargeback.usage_deployment_metadata-*-0.7.*
   ```

   Then stop each returned `<transform_id>` individually (for example, `logs-chargeback.usage_deployment_metadata-default-0.7.1`):

   ```json
   POST /_transform/<transform_id>/_stop?force=true&wait_for_completion=true
   ```

   Keep the `-1` indices intact until after any optional migration in steps 4 and 5 and alerting rule updates in step 6, then delete the stopped transforms and `-1` indices in step 7.
3. **Consolidated transforms (14 → 11):** To reduce synchronous Fleet package installation work and prevent reverse-proxy timeouts on Elastic Cloud Hosted, the three additive `0.7.0` transforms are merged into their matching primary transforms with versioned `dest_*-2` destination indices (`move_on_creation: true`):
   - `billing_enrichment` → `billing_realized_pool` (`chargeback_lookup.dest_billing_realized_pool-2`, aliased as `chargeback_lookup.billing_realized_pool`). Because `billing_realized_pool` now processes all billing SKUs to track AI/ML, Synthetics, and `group_first_seen` alongside data-tier capacity, days with only non-data-tier billing SKUs (for example, AI-only or data-transfer-only days) now produce rows with `data_tier_capacity_ecu: 0` (included at zero cost on the Usage and Cost Allocation dashboard).
   - `chargeback_currency_lookup` → `chargeback_conf_lookup` (`chargeback_lookup.dest_chargeback_conf-2`, aliased as `chargeback_lookup.chargeback_conf`)
   - `usage_deployment_metadata` → `cluster_deployment_contribution` (`chargeback_lookup.dest_cluster_deployment_contribution-2`, aliased as `chargeback_lookup.cluster_deployment_contribution`)
4. **Preserve manual configuration and historical rate periods (`dest_chargeback_conf-1` → `dest_chargeback_conf-2`):** Moving the `chargeback_lookup.chargeback_conf` alias to `chargeback_lookup.dest_chargeback_conf-2` does not copy existing documents from `chargeback_lookup.dest_chargeback_conf-1`. If you manage rates or weights manually (`sync_fleet_config: false`) or maintain historical rate period documents (for example, prior-year rows with custom `conf_start_date` and `conf_end_date` bounds), reindex those rows into `chargeback_lookup.dest_chargeback_conf-2` immediately after upgrade (preserving all document `_id`s and date bounds; if `sync_fleet_config: false` prevented the transform from materializing the `-2` index yet, run `PUT chargeback_lookup.dest_chargeback_conf-2` and move the `chargeback_lookup.chargeback_conf` alias from `chargeback_lookup.dest_chargeback_conf-1` to `chargeback_lookup.dest_chargeback_conf-2` via `POST _aliases` first):

   ```json
   POST _reindex?refresh=true
   {
     "source": {
       "index": "chargeback_lookup.dest_chargeback_conf-1"
     },
     "dest": {
       "index": "chargeback_lookup.dest_chargeback_conf-2",
       "op_type": "create"
     },
     "conflicts": "proceed"
   }
   ```

   If `sync_fleet_config` is `false` and you want your manual `_id: config` / `_id: config_onprem` rows from `-1` to take precedence over any default document written to `-2`, omit `"op_type": "create"` and `"conflicts": "proceed"`. If you also customized `chargeback_lookup.dest_chargeback_currency-1` manually with `sync_fleet_config: false`, re-apply your `conf_currency_unit` and `conf_currency_symbol` values on `chargeback_lookup.chargeback_conf` (`POST chargeback_lookup.chargeback_conf/_update/config` or `_update/config_onprem`).
5. **Carry forward historical usage and realized-pool rows older than raw ILM retention:** The `cluster_deployment_contribution` and `billing_realized_pool` transforms automatically backfill retained history from `metrics-chargeback.*`, `monitoring-indices*`, and `metrics-ess_billing.*` into their `-2` destination indices. If your raw monitoring or billing streams use shorter ILM retention than your lookup indices (including historical rows previously imported during a `0.6.0` upgrade), reindex older daily rows from `-1` into `-2` so historical cost attribution is preserved. Because ILM rarely deletes on a UTC day boundary, the earliest retained raw day is usually partial and produces an undercounted boundary-day row in `-2`. Set the cutoff to `00:00:00Z` UTC of the **first fully retained day** (the UTC midnight immediately following the earliest retained raw timestamp; for example, `2026-01-16T00:00:00Z` if the earliest retained raw document is on `2026-01-15`) and omit `"op_type": "create"` so the complete `-1` row replaces the partial boundary-day row in `-2` (rows before that boundary day do not exist in `-2` yet, so overwriting only touches the boundary day):

   ```json
   POST _reindex?refresh=true
   {
     "source": {
       "index": "chargeback_lookup.dest_cluster_deployment_contribution-1",
       "query": {
         "range": {
           "@timestamp": {
             "lt": "<first-fully-retained-usage-utc-day>T00:00:00Z"
           }
         }
       }
     },
     "dest": {
       "index": "chargeback_lookup.dest_cluster_deployment_contribution-2"
     }
   }
   ```

   Run the same range-filtered `_reindex` from `chargeback_lookup.dest_billing_realized_pool-1` to `chargeback_lookup.dest_billing_realized_pool-2` (filtering `@timestamp` earlier than `<first-fully-retained-billing-utc-day>T00:00:00Z`, omitting `"op_type": "create"`) if raw billing retention is shorter than your lookup history.

   If you are upgrading from **0.7.0** or **0.7.1** with raw history older than your ILM retention, merge the historical `0.7.x` enrichment fields (`ai_chargeable_units`, `synthetics_chargeable_units`, `synthetics_pings_units`, `synthetics_executions_units`, `group_first_seen`) from `chargeback_lookup.dest_billing_enrichment-1` into `chargeback_lookup.dest_billing_realized_pool-2` and the historical usage deployment labels (`deployment_name`, `deployment_group`) from `chargeback_lookup.dest_usage_deployment_metadata-1` into `chargeback_lookup.dest_cluster_deployment_contribution-2` by `composite_key` (using the same first-fully-retained-day cutoffs so the boundary day is enriched as well) before deleting the `-1` indices:

   ```json
   PUT /_enrich/policy/cb-migrate-billing-enrichment
   {
     "match": {
       "indices": "chargeback_lookup.dest_billing_enrichment-1",
       "match_field": "composite_key",
       "enrich_fields": [
         "ai_chargeable_units",
         "synthetics_chargeable_units",
         "synthetics_pings_units",
         "synthetics_executions_units",
         "group_first_seen"
       ]
     }
   }

   POST /_enrich/policy/cb-migrate-billing-enrichment/_execute

   PUT /_ingest/pipeline/cb-migrate-billing-enrichment
   {
     "processors": [
       {
         "enrich": {
           "policy_name": "cb-migrate-billing-enrichment",
           "field": "composite_key",
           "target_field": "_enr",
           "ignore_missing": true
         }
       },
       {
         "script": {
           "lang": "painless",
           "source": "if (ctx._enr instanceof Map) { for (String k : ['ai_chargeable_units', 'synthetics_chargeable_units', 'synthetics_pings_units', 'synthetics_executions_units', 'group_first_seen']) { if (ctx._enr.get(k) != null) { ctx[k] = ctx._enr.get(k); } } ctx.remove('_enr'); }"
         }
       }
     ]
   }

   POST /chargeback_lookup.dest_billing_realized_pool-2/_update_by_query?pipeline=cb-migrate-billing-enrichment&refresh=true
   {
     "query": {
       "range": {
         "@timestamp": {
           "lt": "<first-fully-retained-billing-utc-day>T00:00:00Z"
         }
       }
     }
   }

   PUT /_enrich/policy/cb-migrate-existing-realized-pool
   {
     "match": {
       "indices": "chargeback_lookup.dest_billing_realized_pool-2",
       "match_field": "composite_key",
       "enrich_fields": ["composite_key"]
     }
   }

   POST /_enrich/policy/cb-migrate-existing-realized-pool/_execute

   PUT /_ingest/pipeline/cb-migrate-enrichment-only-rows
   {
     "processors": [
       {
         "enrich": {
           "policy_name": "cb-migrate-existing-realized-pool",
           "field": "composite_key",
           "target_field": "_existing",
           "ignore_missing": true
         }
       },
       {
         "drop": {
           "if": "ctx._existing != null"
         }
       },
       {
         "script": {
           "lang": "painless",
           "source": "if (ctx.data_tier_capacity_ecu == null) { ctx.data_tier_capacity_ecu = 0.0; } if (ctx.realized_chargeable_units == null) { ctx.realized_chargeable_units = 0.0; } if (ctx.total_chargeable_units == null) { ctx.total_chargeable_units = 0.0; } if (ctx.is_onprem == null) { ctx.is_onprem = false; }"
         }
       }
     ]
   }

   POST _reindex?refresh=true
   {
     "source": {
       "index": "chargeback_lookup.dest_billing_enrichment-1",
       "query": {
         "range": {
           "@timestamp": {
             "lt": "<first-fully-retained-billing-utc-day>T00:00:00Z"
           }
         }
       }
     },
     "dest": {
       "index": "chargeback_lookup.dest_billing_realized_pool-2",
       "pipeline": "cb-migrate-enrichment-only-rows"
     }
   }

   PUT /_enrich/policy/cb-migrate-usage-metadata
   {
     "match": {
       "indices": "chargeback_lookup.dest_usage_deployment_metadata-1",
       "match_field": "composite_key",
       "enrich_fields": ["deployment_name", "deployment_group"]
     }
   }

   POST /_enrich/policy/cb-migrate-usage-metadata/_execute

   PUT /_ingest/pipeline/cb-migrate-usage-metadata
   {
     "processors": [
       {
         "enrich": {
           "policy_name": "cb-migrate-usage-metadata",
           "field": "composite_key",
           "target_field": "_enr",
           "ignore_missing": true
         }
       },
       {
         "script": {
           "lang": "painless",
           "source": "if (ctx._enr instanceof Map) { for (String k : ['deployment_name', 'deployment_group']) { if (ctx._enr.get(k) != null) { ctx[k] = ctx._enr.get(k); } } ctx.remove('_enr'); }"
         }
       }
     ]
   }

   POST /chargeback_lookup.dest_cluster_deployment_contribution-2/_update_by_query?pipeline=cb-migrate-usage-metadata&refresh=true
   {
     "query": {
       "range": {
         "@timestamp": {
           "lt": "<first-fully-retained-usage-utc-day>T00:00:00Z"
         }
       }
     }
   }
   ```

   After verifying the merged and backfilled rows in `-2` (including any historical AI/Synthetics-only days that had no `0.7.x` data-tier realized-pool row), remove the temporary migration pipelines and enrich policies (`DELETE /_ingest/pipeline/cb-migrate-billing-enrichment`, `DELETE /_enrich/policy/cb-migrate-billing-enrichment`, `DELETE /_ingest/pipeline/cb-migrate-enrichment-only-rows`, `DELETE /_enrich/policy/cb-migrate-existing-realized-pool`, `DELETE /_ingest/pipeline/cb-migrate-usage-metadata`, `DELETE /_enrich/policy/cb-migrate-usage-metadata`).
6. **Update or recreate alerting rules created from `0.7.x` templates (if upgrading from `0.7.0` or `0.7.1`):** Upgrading to `0.8.0` updates the package alerting rule templates, but rules already created from `0.7.x` templates retain their original ES|QL queries referencing the retired lookup aliases. Those rules read stale data once the retired transforms are stopped in step 2 and fail on every run (`verification_exception: ... Unknown index`) once the `-1` indices are deleted in step 7. Before deleting the `-1` indices, recreate any rules created from these five templates using the updated `0.8.0` templates, or update their ES|QL queries to target the consolidated aliases (`chargeback_lookup.chargeback_conf`, `chargeback_lookup.billing_realized_pool`, and `chargeback_lookup.cluster_deployment_contribution`):
   - `chargeback-alert-data-trust-health` (replace `chargeback_lookup.chargeback_currency` with `chargeback_lookup.chargeback_conf`, and `chargeback_lookup.usage_deployment_metadata` with `chargeback_lookup.cluster_deployment_contribution`)
   - `chargeback-alert-deployment-spend` (replace `chargeback_lookup.chargeback_currency` with `chargeback_lookup.chargeback_conf`)
   - `chargeback-alert-deployment-spend-spike` (replace `chargeback_lookup.chargeback_currency` with `chargeback_lookup.chargeback_conf`)
   - `chargeback-alert-total-monthly-spend` (replace `chargeback_lookup.chargeback_currency` with `chargeback_lookup.chargeback_conf`)
   - `chargeback-new-group-detected` (replace `chargeback_lookup.billing_enrichment` with `chargeback_lookup.billing_realized_pool`)
7. **Post-upgrade cleanup:** After verifying that `chargeback_lookup.chargeback_conf`, `chargeback_lookup.billing_realized_pool`, and `chargeback_lookup.cluster_deployment_contribution` point to their `-2` indices and contain your expected configuration and historical rows, and after updating any `0.7.x` alerting rules in step 6:
   - **Delete the stopped `0.7.x` transforms** (if upgrading from `0.7.0` or `0.7.1`) using each concrete `<transform_id>` returned in step 2 (the Delete Transform API requires a concrete transform ID rather than a wildcard; for example, `logs-chargeback.chargeback_currency_lookup-default-0.7.1`):

     ```json
     DELETE /_transform/<transform_id>
     ```

   - **Delete the retired `-1` indices** (`chargeback_lookup.dest_chargeback_conf-1`, `chargeback_lookup.dest_billing_realized_pool-1`, `chargeback_lookup.dest_cluster_deployment_contribution-1`, and if upgrading from `0.7.x`, `chargeback_lookup.dest_chargeback_currency-1`, `chargeback_lookup.dest_billing_enrichment-1`, and `chargeback_lookup.dest_usage_deployment_metadata-1`) to reclaim cluster shards.

### Upgrading to 0.7.1

1. Upgrade the Fleet package to **0.7.1**. Kibana requirement remains `^9.2.0`.
2. All fourteen transforms advance to `fleet_transform_version: 0.7.1` and `logs-chargeback.lookup-0.7.1-*` destination pipelines while retaining existing `chargeback_lookup.dest_*-1` (`cluster_capacity_utilization_lookup` for utilization) indices, aliases, and manual configuration rows in place.
3. `chargeback_conf_lookup` and `chargeback_currency_lookup` now scope `source.index` strictly to local `metrics-chargeback.*` wildcards (plus `chargeback_conf_lookup*` on `chargeback_conf_lookup`) and poll every `1m`, so these two transforms no longer require the `remote_cluster_client` role or `.monitoring-es-*` read access. The usage contribution transforms still read Cross-Cluster Search sources and still require `remote_cluster_client` (see **Requirements**).

### Upgrading to 0.7.0

1. Upgrade the Fleet package to **0.7.0**. Kibana requirement remains `^9.2.0`.
2. **Agentless deployment mode** is now enabled as the default (`is_default: true`, beta) for new policies while existing Elastic Agent policies continue to work unchanged. Agent-host-only settings (`proxy_url`, `ssl`, `enable_request_tracer`) are hidden in Agentless mode.
3. **Currency Symbol (`currency_symbol`)** is now configurable on `chargeback.billing` (leave empty to derive `€`, `$`, `£`, or `R` automatically from `currency_unit`) and synced to `chargeback_lookup.chargeback_currency` (`chargeback_lookup.dest_chargeback_currency-1`). Existing `chargeback_lookup.chargeback_conf` configurations without a matching `chargeback_lookup.chargeback_currency` row automatically derive a symbol from `conf_chargeable_unit_rate_unit`.
4. All twelve time-series transforms now enforce a 365-day `retention_policy` on `@timestamp` and reference `logs-chargeback.lookup-0.7.0-*` destination pipelines.
5. Five new `0.7.0` transforms (`chargeback_currency_lookup`, `billing_enrichment`, `usage_deployment_metadata`, `cluster_ai_contrib`, and `cluster_synthetics_contrib`), two new standard Lens ES|QL dashboards (`[Chargeback] AI & Machine Learning` and `[Chargeback] Synthetics`), and four FinOps alerting rule templates are installed automatically.
6. **Zero-mutation in-place lookup upgrade:** All nine existing `0.6.0` transforms retain their `chargeback_lookup.dest_*-1` (`cluster_capacity_utilization_lookup` for utilization) destinations and `0.6.0` field schemas in place with no alias renames or destination rebuilds. Existing manual configuration rows in `chargeback_lookup.dest_chargeback_conf-1` and aged-out `0.6.0` historical rows stay intact across the upgrade, while new `0.7.0` fields are materialized independently in the additive `chargeback_lookup.chargeback_currency`, `chargeback_lookup.billing_enrichment`, `chargeback_lookup.usage_deployment_metadata`, `chargeback_lookup.cluster_ai_model_contribution`, and `chargeback_lookup.cluster_synthetics_monitor_contribution` lookup indices.
7. **Elasticsearch 9.2.0 data stream rollover:** Version `0.7.0` adds the `cb_sync_ts` field alias (`path: event.ingested`) to the `metrics-chargeback.billing`, `metrics-chargeback.usage`, and `metrics-chargeback.node_stats` index templates so continuous transforms detect incremental changes past their initial checkpoint on Elasticsearch `9.2.0`. On clusters running Elasticsearch `9.2.0`, roll over existing `0.6.0` Chargeback data streams once after upgrading (`POST /metrics-chargeback.billing-<namespace>/_rollover`, and similarly for `metrics-chargeback.usage-<namespace>` and `metrics-chargeback.node_stats-<namespace>`) so active write indices pick up the updated template immediately instead of waiting for the next ILM rollover.

### Upgrading to 0.6.0

1. Upgrade the Fleet package to **0.6.0**. Kibana requirement remains `^9.2.0`.
2. All eight versioned lookup transforms (`billing_cluster_cost`, `billing_realized_pool`, `billing_credits`, `chargeback_conf_lookup`, `cluster_deployment_contribution`, `cluster_tier_contribution`, `cluster_datastream_contribution`, and `cluster_tier_and_ds_contribution`) now write to `chargeback_lookup.dest_*-1` aliased as `chargeback_lookup.*` (`chargeback_lookup.billing_cluster_cost`, `chargeback_lookup.billing_realized_pool`, `chargeback_lookup.billing_credits`, `chargeback_lookup.chargeback_conf`, `chargeback_lookup.cluster_deployment_contribution`, `chargeback_lookup.cluster_tier_contribution`, `chargeback_lookup.cluster_datastream_contribution`, and `chargeback_lookup.cluster_tier_and_datastream_contribution`) so in-place upgrades do not collide with concrete `0.5.0` lookup mappings or retain stale `group_by` document IDs. They backfill retained history from `metrics-ess_billing.billing-*`, `metrics-ess_billing.credits-*`, `monitoring-indices*`, and `metrics-chargeback.*` automatically. If raw billing or monitoring streams use shorter ILM retention than your `0.5.0` `*_lookup` indices, reindex older daily rows (before the earliest retained source timestamp) from the `0.5.0` lookup indices into `chargeback_lookup.dest_*-1` (routing `billing_cluster_cost_lookup` rows through `"pipeline": "logs-chargeback.lookup-0.6.0-billing"` so `ess.billing.*` and `cloud.provider` are populated, setting `usage_source` to `"legacy"` on migrated usage rows, and setting `is_onprem` to `true` on migrated On-Premises `mERU` billing and realized-pool rows).
3. On upgrade from `0.4.x` or `0.5.0`, `chargeback_conf_lookup` automatically carries over your existing `chargeback_conf_lookup` custom rate, currency, weights, and date bounds into `chargeback_lookup.chargeback_conf` (`_id: config`) when no Fleet `config_snapshot` exists (no manual reindex required for single-row custom configs). **Important post-upgrade cleanup:** after verifying that your carried-over settings appear in `chargeback_lookup.chargeback_conf` (`GET chargeback_lookup.chargeback_conf/_search`), **delete the legacy `chargeback_conf_lookup*` source indices (`DELETE chargeback_conf_lookup*`)**. Otherwise, on assets-only or non-Fleet-synced installations where no `config_snapshot` exists, resetting the transform or reinstalling/upgrading the package recomputes the single bucket and silently overwrites manual `POST chargeback_lookup.chargeback_conf/_update/config` edits with the stale legacy values. When no `chargeback_config_onprem` (`_id: config_onprem`) row matches a billing date, on-premises `mERU` rows default to `0.00085` rather than inheriting the Elastic Cloud ECU rate from `_id: config`; if an assets-only installation previously customized `_id: config` with a non-default on-premises `mERU` rate, upsert `_id: config_onprem` on `chargeback_lookup.chargeback_conf` with `"config_join_key": "chargeback_config_onprem"`. Before enabling `sync_fleet_config: true` on an installation with customized rates or historical rate periods, copy your active rate and weights into the Fleet policy UI and set **Configuration Effective Start Date** (`config_effective_from`) to the start timestamp of your current open-ended period so earlier closed historical rows do not overlap, or set `sync_fleet_config: false` to continue managing `chargeback_lookup.chargeback_conf` manually. Once all `chargeback_lookup.*` aliases are populated, also delete the remaining retired pre-0.6.0 concrete `*_lookup` indices (everything except `cluster_capacity_utilization_lookup`) to reclaim cluster shards.
4. Existing **ESS Billing**, **On-Premises Billing**, and **Elasticsearch** monitoring inputs continue to work alongside native `chargeback.*` CEL streams. When both native and legacy sources exist for the same deployment and UTC day, usage and capacity utilization transforms merge non-overlapping observations per index, node, and interval so totals and p95 utilization are neither double-counted nor truncated during mid-day cutover.
5. Lookup destination ingest pipelines now call dedicated `@custom` hooks (`logs-chargeback.lookup@custom` for all lookup rows, plus `logs-chargeback.lookup-billing@custom`, `logs-chargeback.lookup-usage@custom`, `logs-chargeback.lookup-realized_pool@custom`, `logs-chargeback.lookup-credits@custom`, `logs-chargeback.lookup-capacity_utilization@custom`, and `logs-chargeback.lookup-chargeback_conf@custom`) because Fleet attaches `global@custom`, `metrics@custom`, `metrics-chargeback.integration@custom`, `metrics-chargeback.billing@custom`, `metrics-chargeback.usage@custom`, and `metrics-chargeback.node_stats@custom` to the raw self-collected `metrics-chargeback.*` CEL data streams. If you defined custom lookup processors on `metrics-chargeback.integration@custom`, `metrics-chargeback.billing@custom`, or `metrics-chargeback.usage@custom` in `0.5.0` or earlier, migrate them to `logs-chargeback.lookup@custom`, `logs-chargeback.lookup-billing@custom`, or `logs-chargeback.lookup-usage@custom` and remove lookup-only logic from `metrics-chargeback.*@custom` before enabling native CEL streams.

### Upgrading to 0.4.5

1. Upgrade the Fleet package to **0.4.5**. Kibana requirement remains `^9.2.0`.
2. This release bumps the affected transform asset versions so package upgrade deletes, reinstalls, and restarts the lookup transforms whose `composite_key` mapping changed from `text` to `keyword`.
3. No manual lookup-index deletion or transform reset is required for that mapping fix on upgrade to 0.4.5.

### Upgrading to 0.4.4

1. Upgrade the Fleet package to **0.4.4**. Kibana requirement remains `^9.2.0`.
2. The bootstrap transform now writes the default configuration document with `_id` `config`, so `POST chargeback_conf_lookup/_update/config` works as documented.
3. **If you upgraded from 0.2.10-0.4.3** and already have a hashed-ID bootstrap row: after the package upgrade creates the new `_id` `config` document, copy any customized field values onto it with `POST chargeback_conf_lookup/_update/config`, then delete the hashed-ID document so LOOKUP JOIN does not match two overlapping date windows. Do not index a partial document to ID `config` with the index API (`_doc`); that replaces the whole document and can drop required bootstrap fields such as `config_join_key`. Fresh 0.4.4 installs need no cleanup.

### Upgrading to 0.4.3

1. Upgrade the Fleet package to **0.4.3**. Kibana requirement remains `^9.2.0`.
2. Re-import or replace Chargeback dashboard saved objects if Kibana did not refresh them on upgrade.
3. Delete Chargeback `*_lookup` destination indices, then reset and start the Chargeback transforms so `composite_key` is remapped with a keyword multifield. In-place upgrades that leave dynamically mapped `text` `composite_key` fields cause LOOKUP JOIN errors (`JOIN with right field [composite_key] of type [TEXT] is not supported`).
4. If `chargeback_conf_lookup` documents still contain `@timestamp`, delete that index and reset the conf transform as well. LOOKUP JOIN would otherwise overwrite billing `@timestamp` and create null time buckets on Billing Components Overview.

### Upgrading to 0.4.2

1. Upgrade the Fleet package to **0.4.2**. Kibana requirement remains `^9.2.0`.
2. This release updates managed dashboard ES|QL only. Re-import or replace Chargeback dashboard saved objects if Kibana did not refresh them on upgrade.
3. No transform reset is required for these dashboard fixes.

### Upgrading to 0.4.1

1. Upgrade the Fleet package to **0.4.1**. Kibana requirement remains `^9.2.0`.
2. Usage transforms rewrite lookup documents through the updated `usage` pipeline so new rows include `ds_type`, `ds_namespace`, and `event.ingested`. Reset usage transforms (or wait for incremental runs) if you need historical rows enriched.
3. Confirm ESS Billing (or On-Premises Billing) has produced backing indices before relying on `chargeback_conf_lookup` after a fresh install.

### Upgrading to 0.4.0

1. Upgrade the Fleet package to **0.4.0**.
2. The two new transforms (`billing_realized_pool`, `cluster_capacity_utilization`) are created and auto-started.
3. Reset the `billing_cluster_cost` transform to backfill `cost_type`, `cost_category`, and `is_allocatable` into existing lookup documents. Until backfill completes, the Component statistics panels will show no data.
4. Ensure the Elasticsearch integration collects **`node_stats`** from data nodes. Without this, utilization defaults to 100%.
5. The old `[Chargeback] Cost and Consumption breakdown` dashboard is replaced by three new dashboards. Delete the old dashboard from **Stack Management -> Saved Objects** if it is not removed automatically.

### Upgrading from 0.3.1 to 0.3.2

Lookup mappings were updated to include legacy ECU field aliases (`total_ecu`, `conf_ecu_rate`, `conf_ecu_rate_unit`) pointing to chargeable-unit fields. Existing 0.3.1 lookup indices retain old mappings. After upgrading:

1. Delete each affected lookup index (`billing_cluster_cost_lookup`, `chargeback_conf_lookup`) and reset the corresponding transform so the index is recreated with 0.3.2 mappings.
2. Start or schedule the `billing_cluster_cost` and `chargeback_conf_lookup` transforms.

If the dashboard was not replaced on upgrade, re-import the Chargeback dashboard saved objects.

### Upgrading from 0.2.x to 0.3.0

Field names changed from ECU to chargeable units: `total_ecu` to `total_chargeable_units`, `conf_ecu_rate` to `conf_chargeable_unit_rate`, `conf_ecu_rate_unit` to `conf_chargeable_unit_rate_unit`. Dashboard ES|QL uses the chargeable-unit field names (`total_chargeable_units`, `conf_chargeable_unit_rate`). ES|QL does not resolve mapping aliases, so panels must not reference the legacy names even inside `COALESCE`.
