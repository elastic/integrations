# Columnar: fixes, index sort, `_source` consumers, validation

## Validator findings (`elastic-package check`)

Every fix below changes the mapping or pipeline for LogsDB installs too: say so in the
changelog. Pipeline processors go inline in the stream's pipeline, tagged `columnar_*`
with a `description` starting "columnar:" (a pipeline cannot see the index mode).

**`nested` inside `nested`** (error). Columnar supports one level of nesting. First
check that no dashboard or rule runs a `nested` query on the inner path, then:

1. map the inner level as `type: flattened` and drop its `fields:` children: values stay
   with their outer element; sub-fields become untyped keywords (ES|QL reads them with
   `FIELD_EXTRACT`), and matching within one inner element is lost;
2. or `type: group` to keep the types, only together with the dotted-key pipeline
   change of `nested_object_children` below;
3. or build a single-level `nested` array in the pipeline, one entry per (outer, inner)
   pair;
4. or leave the package undeclared until one of these fits.

On an existing stream the type change applies at the next rollover.

**`copy_to`** (error). Do the copy in the pipeline, after the processors that set the
source and before any that read the target, then delete `copy_to`. A `set` with
`copy_from` is enough when the field is the target's only source:

```yaml
- set:
    tag: columnar_copy_my_source
    description: "columnar: replaces copy_to on my.source"
    field: my.combined
    copy_from: my.source
    ignore_empty_value: true
```

Several sources into one target need a `script` that appends (keep arrays and types,
never overwrite). Regenerate the pipeline test expectations with `-g` and read them.

**Keyword normalizer other than `lowercase`** (error). The validator checks
multi-fields too. Remove the custom normalizer and do the transformation in the
ingest pipeline. If consumers need both values, keep the raw field, write the
normalized value to a separate mapped field and update the relevant queries.
Test both values. With the supported `lowercase` normalizer, check whether the
lowercased value returned in `_source` meets the reader's needs.

**Mapping-level runtime field** (error). Compute a concrete field with a `script`
processor (port `doc[...]`/`emit()` to `ctx` assignments), or move the logic to query
time (ES|QL `EVAL`, a search-request runtime field). `runtime: true` without a script
just becomes the plain type.

**`dynamic: runtime`** (error), **`dynamic: false`, `enabled: false`** (filterable
error `SVR00016`). Columnar indices reject `dynamic: runtime`. They accept
`dynamic: false` and `enabled: false` but ignore them and map the subfields
dynamically, so unlisted children become searchable. Elasticsearch behavior depends on
the build. On 9.7.0-SNAPSHOT `0d1b0577`, an `enabled: false` child was missing from
reconstructed `_source`; on `5782e1f0` it was mapped and returned. Exclude `SVR00016`
only after the checks below pass on the target build.

Check why the object was disabled or restricted. Test an unlisted child on the target
build with an exact query and a source read in each mode. Explicitly map only the
fields intended for search. Check the impact on existing readers before choosing
`flattened` for an open-ended object or `dynamic: strict` to reject unknown fields.
Keep the package undeclared if the required visibility or retention is unresolved.

**`index.sort`** (errors). Sort fields must be defined in the
stream's fields (only `@timestamp` is implicit; a custom sort must map `host.name`),
keep their doc values, not be `text`, `match_only_text`, `wildcard`, `flattened`,
`nested`, `object` or `group`, and `order` needs one entry per field. Fields inside a `nested` object cannot be sort keys. Binary sort fields need
explicit `doc_values: true`. Omitting `@timestamp` produces the filterable package
validation error `SVR00015`.

**`logsdb_columnar` on a non-logs stream, or with `index_mode`** (errors). Remove it
from that stream's manifest.

**`include_in_parent`, `include_in_root` on `nested`** (errors; before readiness is
declared, the script reports them as `nested_include_in`). Elasticsearch 9.7 rejects
them in columnar modes, so turning the integration on fails. They copy each element's
fields into the parent or root document, where queries without a `nested` query
find them. Find the dashboards, rules and queries that read those fields outside a
`nested` query, rewrite them as `nested` queries, then remove the parameter. The
change applies to LogsDB installs too, so name it in the changelog. If a query can't
be rewritten, the package stays undeclared.

**`store: true`** (error; before readiness is declared, the script reports it as
`store_true`). Elasticsearch rejects it in columnar modes, and Fleet installs the mappings
as they are: with a field, turning the integration on fails with Elasticsearch's error;
with a dynamic template, every event with a matching field is rejected. Keep the
integration blocked: don't declare readiness, and say why in the report. Remove
`store: true` only when that is justified for LogsDB as well, and name the reason in the
PR and the changelog.

**`doc_values: false`** needs no change outside sort keys. Elasticsearch 9.7 ignores it in columnar modes
with a deprecation warning, so `event.original` and the other ECS fields that set it, and
the ECS dynamic templates of `import_mappings: true`, are fine as they are.

## Script findings (`scripts/audit.py`)

**`nested_object_children`**: a single-level `nested` field whose elements hold objects.
On columnar, an object sent as JSON inside an element is indexed apart from it: a
`nested` query combining the element's fields with the object's stops matching, and
`_source` splits the element. Values sent as dotted keys inside the element are not
affected. A dotted key that reaches into the `nested` field from outside it (`{"n.k": …}`)
is different: Elasticsearch 9.7 rejects the whole document on columnar, so the pipeline
must write `n` as an array of objects. Pick one and record it: a `script` at the end of the default pipeline (tag
`columnar_nested_dotted_<field>`) that rewrites each element's objects as dotted keys
(regenerate expectations with `-g`); accept it when nothing combines those fields in one
`nested` query or reads that `_source`; or map the objects `flattened`. Otherwise the
package stays undeclared.

**`object_array_multi`**: the stream's test documents (pipeline-test outputs and
`sample_event.json`) hold arrays of two or more objects in a field that isn't `nested`.
Columnar `_source` rebuilds `[{a:1,b:2},{a:3,b:4}]` as `{a:[1,3],b:[2,4]}`; LogsDB keeps
the array as sent. Ordinary object queries already lose element pairing. Verify
query results separately. Discover, the Security flyout and every
other `_source` reader no longer see which values belonged to the same element. When the
elements have different keys, the finding says so: the positions don't line up either. A
`flattened` field holding the array is merged and stringified in the fields API too
(ES-8). Decide per path and record it in the PR:

- accept it when the pairing carries no meaning, or the elements always have the same
  keys and nothing reads that `_source`. ECS fields such as `dns.answers` can't be
  remapped: accept them and say so;
- otherwise map the field `nested` when queries need the pairing too (a query change for
  dashboards and rules), or rewrite it in the pipeline into an object keyed by a stable
  element property (regenerate expectations with `-g`).

**`_source` consumers.** Columnar `_source` has dotted keys, scalar single-element
arrays and parallel object arrays. Readers can silently miss values. Field-based
queries can also change when a field becomes searchable, disappears or changes type.

- `source_consumer_latest_transform` — A `latest` transform copies the newest
  `_source` per key. Compare the source event, transform preview and actual destination
  in both modes, including `data_stream.*` metadata and the lookup filters. If a field
  is already absent in the preview, a destination processor cannot recover it.
  Review the transform and the consumer's requirements with its owner.
  If a value survives under a dotted key but `rename`, `set` or `remove` skips it,
  try a leading `dot_expander` or `field_access_pattern: flexible` in the destination
  pipeline. Simulate both input shapes with `_ingest/pipeline/_simulate` and rerun the
  transform and lookup. Make the change in the package that owns the transform.

  ```yaml
  - dot_expander:
      tag: columnar_expand_dotted_keys
      field: "*"
  ```
- `source_consumer_transform`: a transform script reads `params._source`. Read doc
  values or the aggregated fields instead.
- `source_consumer_kibana`: a scripted or runtime field reading `_source`, or ES|QL
  `METADATA _source` / `JSON_EXTRACT(_source, …)`. Move it to doc values or columns.
- `source_consumer_detection_rule`: a shipped rule reading `_source`.
  `JSON_EXTRACT(_source, "a.b")` returns null on dotted keys, so the rule stops
  matching. Hold the package back until the rule is fixed in `elastic/detection-rules`:
  read the column (`COALESCE(network_traffic.sip.method, sip.method)` when patterns name
  it differently), or `FIELD_EXTRACT(<flattened field>, "sub.key")` for a `flattened`
  field (tech preview). `SET unmapped_fields = "nullify"` only when a field is mapped
  nowhere; `"load"` is never a fix. No `JSON_EXTRACT` path matches both shapes.

## Index sort

Sorting can help Elasticsearch skip unrelated blocks. Verify the gain with real queries. Keep
two fields: the grouping field `asc`, then `@timestamp desc`. Decide from the inputs:

| Inputs | `host.name` is | Sort |
| --- | --- | --- |
| host-local: `filestream`, `logfile`, `winlog`, `journald`, `etw`, container inputs | the subject | default `host.name asc, @timestamp desc`, write nothing (Elasticsearch maps `host.name` itself) |
| receivers: `tcp`, `udp`, `syslog` | whatever the pipeline set | `observer.name` / `observer.hostname` / `observer.serial_number` written by the pipeline; else default if the pipeline sets `host.name` on every event; else human choice |
| collectors and pollers: `httpjson`, `cel`, `aws-s3`, `gcp-pubsub`, `azure-eventhub`, … | the collector, one value | a tenant/account id |

Mixed inputs: any collector input makes it a collector; an unknown input counts as a
collector. Collector candidates, best first:

1. ECS grouping fields: `cloud.account.id`, `organization.id`, `cloud.project.id`,
   `observer.name`, `observer.serial_number`, `service.name`, then
   `cloud.instance.id`, `orchestrator.namespace`, and `agent.id` (only when no poller
   input). Accepted when declared or scalar in `sample_event.json`, and only with event
   evidence: the pipeline writes it, or the package declares it with its own
   description (not in the generated `agent.yml`/`beats.yml`, which describe the
   collector);
2. a vendor tenant id by leaf name (`tenant_id`, `org_id`, `account.id`,
   `subscription_id`, `workspace_id`, `customer_id`, …), at most three levels deep;
3. a field the package's dashboards filter on: a hint for a human, never a proposal.

A sort field must be single-valued (itself and every parent: check ECS `normalize:
array`, `nested` parents, lists in the sample event, `foreach`/`.stream()` in the
pipeline), keep doc values, be a `keyword`/`ip` or an integer named like an
identifier, and not be constant (`data_stream.*`, `event.dataset`, `constant_keyword`)
or a collector artifact (`log.file.path`, `aws.s3.bucket.name`). A weak or multi-valued
key is worse than `@timestamp desc` alone.

**Declare the sort field.** package-spec rejects a sort field the stream does not
define, and Elasticsearch cannot sort on a field unmapped at index creation. For an
ECS field the stream does not declare, add to `fields/ecs.yml` (needs an ECS
dependency in `_dev/build/build.yml`):

```yaml
- name: cloud.account.id
  external: ecs
```

Keep an existing explicit sort unless the dataset says otherwise; changing it rewrites
the segment layout at the next rollover. Verify after install:
`GET .ds-logs-<pkg>.<ds>-*/_settings?filter_path=**.index.mode,**.index.sort` shows
`logsdb_columnar` and the intended sort (the default can fall back to `@timestamp`
alone when `host.name` is mapped as something unsortable).

## Lookup fields (`index: true`)

A filter on a non-sort field becomes a doc-value scan, slowest for a single value over
a long time range. For each lookup candidate, find the query that filters on it by
exact value; if the benchmark shows it too slow and it cannot join the sort key, add
`index: true` to the field and name the query in the PR. Not valid on `wildcard`.

## Validate and benchmark

- **Pipeline tests** never index anything: their output must be identical in both
  modes. A diff is a bug or test nondeterminism.
- **System tests** — Use `elastic-package test system --defer-cleanup 4m` to inspect
  the write index during the deferral. Compare the same raw events using a stable
  identifier such as `event.id` when present. Record the exact build and mapping.
  Inspect dotted keys, single-element arrays, object associations, nested fields,
  normalized values, missing fields, precision and `_ignored`. Confirm each difference
  is acceptable to the reader. Report unexpected changes with the raw input and
  both indexed versions.
- **Reader checks** — Run the same dashboard filters, detection rules, aggregations
  and lookups on both sets of events. Compare matching IDs, field values and buckets.
  Equal document counts can hide different matches. Test `exists` and exact queries
  on changed mappings and check transform destinations. Hold rollout for unexplained
  differences or untested critical readers.
- **Benchmark** the same representative weeks of events on both modes with the same
  build, license, hardware, shard layout, pipeline and refresh interval. Replay the
  dashboard filters, direct rules and exact lookups. Record p95 query latency,
  ingest throughput, time until documents are searchable, CPU and bytes per event.
  Compare results as well as timings.
- **Change one setting at a time.** Measure the proposed sort first. For a slow named
  lookup, check the effective mapping before testing an inverted index. Keep the
  integration's parsing and enrichment intact. Treat refresh, source storage and
  pipeline changes as separate experiments, since they can affect freshness,
  field shape and reader behavior. Do not copy benchmark settings into every package.
