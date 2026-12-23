---
name: columnar-readiness
description: Assess or migrate logs data streams in Elastic integrations for LogsDB columnar mode. Use for columnar readiness, logsdb_columnar, columnar index sorting, or the effects of columnar source reconstruction on dashboards, rules and transforms. Skip unrelated package failures and general index tuning.
license: Apache-2.0
metadata:
  origin: elastic/integrations
  short-description: Assess LogsDB columnar readiness and migrate Elastic integrations on request.
---

# Columnar readiness

- **Assessment** — For questions about readiness, blockers or readers, keep the checkout
  unchanged. Run [the audit](#3-run-the-script-for-what-the-validator-cannot-see) on the
  full checkout first. If validation needs a declaration, try steps 1 and 2 in a
  disposable copy. Report findings and proposed fixes. Stop before changing the package
  or an installed stack.
- **Migration** — Only edit a package when asked to migrate it. Audit the existing package
  first, then follow the procedure below. Treat the declaration as a draft until the
  validator, reader review and stack checks pass.

Run in `elastic/integrations`. The audit needs Python 3.9+ and PyYAML 6+ (`uv run`
installs it). Validation requires `elastic-package` built with a `package-spec` release
containing `elasticsearch.logsdb_columnar` support (`elastic/package-spec#1325`, available
across all `format_version` values). Stack tests of the toggle require Kibana 9.7+ (`elastic/kibana#292285`).
See [fixes and examples](references/columnar.md).

## Current status

Last reviewed 2026-12-22; update these facts here when they change.

- **Elasticsearch:** `logsdb_columnar` is tech preview since 9.5, GA targeted for 9.7.
  Record the exact build when measuring query and ingest performance.
- **package-spec** (`elastic/package-spec#1325`): `elasticsearch.logsdb_columnar` is
  available across all `format_version` values (not yet released) and ignored by Kibana
  versions before 9.7.0. Until `elastic-package` depends on the first `package-spec`
  release that includes it, create a temporary Go workspace with both PR
  checkouts using `go work init /path/to/elastic-package /path/to/package-spec` in an
  empty directory. From the CLI checkout, run
  `GOWORK=/absolute/path/to/go.work go build -o /tmp/elastic-package .` and use that
  binary. Record both revisions. Verify the released CLI before rollout.
- **Fleet** (elastic/kibana#292285) offers **Columnar index mode** under Advanced
  options. Every logs stream without a fixed `index_mode` must be ready. These are
  the eligible streams throughout this guide. Metrics and fixed modes are unaffected.
  Fleet does not check input types. This skill excludes eligible OTel inputs.
- **System tests** (elastic/elastic-package#4349) can request columnar (`true`) or
  ordinary storage (`false`). Omitting the option inherits the installed choice.
- **`doc_values: false`** is accepted and ignored in columnar modes from Elasticsearch
  9.7 (elasticsearch#164157, #165690), with a deprecation warning. This includes the
  `event.original` imported from ECS. Sort keys still require doc values.
  **`store: true`** is still rejected, and from 9.7 so are `include_in_parent` and
  `include_in_root` on `nested` fields (#167177).
- **Objects inside `nested` fields** are split off their element on columnar (9.5.4 up
  to the 9.7 snapshot of 2026-12-04): an Elasticsearch bug, re-check on newer builds.
  Since 9.7 (#167322), a document with a dotted key that reaches into a `nested` field
  from outside it (`{"n.k": …}`) is rejected on columnar; LogsDB indexes it.
- **Open team decisions** the skill follows a default for: OTel and input packages out
  of scope.

## What logsdb_columnar is

Every field is stored once, as doc values. Non-`text` fields lose their inverted index
and BKD tree; queries prune with index sorting and doc-value skippers. `_source` is
never stored: it is rebuilt from the columns, **flat** (dotted keys), with
single-element arrays as plain values and object arrays as parallel arrays. The logs
profile adds the default sort `host.name asc, @timestamp desc` (Elasticsearch maps
`host.name` if absent). Integrations use `logsdb_columnar`, never the base `columnar`.

## Rollout rules — decisions, not preferences

1. **Logs data streams only.** Metrics, traces and synthetics streams, input packages,
   streams with a fixed `index_mode`, and streams fed by an OpenTelemetry input (`otelcol`) are out of scope.
   For `streams[].package`, the audit checks the sibling input package. Resolve missing
   dependencies before declaring readiness.
2. **Per-field inverted indexes are a per-stream human decision** from the queries the
   stream's dashboards and rules run; "none" is valid. Never add `index: true` without
   a named query that needs it.
3. **Index sorting is the first lever.** Measure lookup performance with the proposed sort before adding an index.
4. **Every eligible logs stream, or none.** Declare `opt_in` in the root manifest only when all
   eligible logs streams pass. One stream that has to stay on LogsDB (a blocker you cannot fix
   yet, an OpenTelemetry input) leaves the package undeclared and reported as blocked.
   Readiness, once released, is never withdrawn.
5. **Only for the chosen targets; preserve backward compatibility.** Fleet offers the
   columnar toggle in Kibana 9.7+ and ignores `elasticsearch.logsdb_columnar` on older
   Kibana versions. Keep the package's existing `format_version` and
   `conditions.kibana.version` unless an accompanying mapping/pipeline change itself
   requires raising them; explain any support or breaking changes before editing.

## The setting (`elasticsearch.logsdb_columnar`)

```yaml
# manifest.yml (package)
elasticsearch:
  logsdb_columnar: opt_in
```

A data stream manifest can override it with its own `elasticsearch.logsdb_columnar`.

| Value | Effect |
| --- | --- |
| `opt_in` | Fleet offers the integration's toggle; LogsDB stays the default. Write this for the tech preview. |
| `default` | When every eligible logs stream defaults to it, new installations get columnar; existing streams keep their mode, also on an `opt_in` → `default` upgrade. |
| `unsupported` (stream only) | One unsupported or undeclared eligible stream blocks the whole installation. An incompatible upgrade falls back to LogsDB at rollover and preserves the saved choice. Clear it in Fleet to stay off when readiness returns. |

- `type: logs` streams only: the package value is ignored elsewhere, and a non-logs
  stream that sets it fails validation.
- Never together with `index_mode` on the same stream (validation error); a stream with
  `index_mode` (`time_series`) ignores the package value. There is no
  `index_mode: logsdb_columnar` and no field-level `columnar:` block.
- Mode changes take effect at the next rollover.

## Migration procedure

### 1. Prepare a draft

- Check the package version and support range before editing. Adding
  `elasticsearch.logsdb_columnar: opt_in` alone is backward-compatible (`enhancement` /
  minor bump on 1.x+, patch or minor per 0.x policy); use a major bump only when a
  companion mapping or pipeline fix is breaking for existing users.
- Keep the package's existing `format_version` and `conditions.kibana.version` unless a
  fix you make specifically requires a newer spec or stack feature. Do not bump
  `format_version` just to declare `logsdb_columnar`—unnecessary `format_version` bumps
  hide the package on older Kibana versions (`spec.max`) and trigger unrelated pipeline
  lint churn (`SVR00006`/`SVR00008`/`SVR00009`). Run `elastic-package check` before
  adding the declaration so pre-existing issues are separated cleanly.
- Set `elasticsearch.logsdb_columnar: opt_in` in the root manifest. Merge it into
  the existing `elasticsearch:` key when present.
- All eligible streams must pass. With an eligible OTel-input logs stream, or one that steps 2 or
  3 leave blocked, revert the declaration this change added and report the package
  blocked. Never remove one a released version shipped: every new eligible logs stream of a
  ready package must be ready, so fix the stream or leave it out of the release.
- Add one `enhancement` changelog entry with a placeholder link for the draft.
  Note any explicit index sort or mapping adjustment, which affects ordinary LogsDB
  installs too. Replace the placeholder before release.

### 2. Run `elastic-package check` and fix every columnar finding

With `opt_in` declared, the validator checks every logs stream that ends up ready. Fix
each error and warning it reports; [`references/columnar.md`](references/columnar.md)
says how:

- errors: `copy_to`, a keyword normalizer other than `lowercase`, a mapping-level
  runtime field, `nested` inside `nested`, `include_in_parent` or `include_in_root` on
  `nested`, `dynamic: runtime`, an invalid `index.sort`, `logsdb_columnar` on a non-logs stream or together with `index_mode`.
  These are package-spec errors. Elasticsearch can accept a mapping and still
  change which values are searchable or returned. Check the target build.
- error on `store: true`, also in dynamic templates: the integration stays blocked, so
  don't declare readiness. Sort keys need doc values. Set `doc_values: true` explicitly
  for a binary sort field.
- filterable error `SVR00015` when a custom `index.sort` omits `@timestamp`.
- filterable error `SVR00016` on `enabled: false` or `dynamic: false`. Columnar modes
  ignore both and map the subfields dynamically.

Never exclude a columnar finding in `validation.yml`, except with a comment: `SVR00015`
when the dataset is never queried by time range, and `SVR00016` when a test on the
target build shows the dynamically mapped subfields are acceptable (see the reference).
Prefer mapping the expected subfields or `flattened`. A stream you cannot fix now keeps the
package undeclared: revert the declaration this change added (never a released one) and
report the finding.

### 3. Run the script for what the validator cannot see

From the repository root (`<skill-dir>` is where this file is installed):

```bash
python3 <skill-dir>/scripts/audit.py packages/<pkg>            # markdown
python3 <skill-dir>/scripts/audit.py packages/<pkg> --format json
uv run <skill-dir>/scripts/audit.py packages/<pkg>             # installs PyYAML
```

It reads ECS types from elastic-package's cache (`~/.elastic-package/cache/fields/ecs`,
filled by any `elastic-package build` of a package with an ECS dependency) and warns when
it is missing. Flags: `--no-dashboards`, `--rules DIR` (default
`packages/security_detection_engine/kibana/security_rule`), `--no-rules`. Per logs
stream it reports a status (`READY`, `NEEDS_REVIEW`, `BLOCKED`, `OUT_OF_SCOPE`; `READY`
only means this script found nothing), the effective `logsdb_columnar`, and findings:

- `stream_not_ready`: an `unsupported` eligible logs stream, or, once readiness is declared, one
  left undeclared. Fleet keeps the whole integration off
  (`BLOCKED`);
- `store_true`, `nested_include_in`: the validator's `store` and `include_in_*` errors,
  found before readiness is declared (`BLOCKED`). `store: true` keeps the integration
  blocked; fix `include_in_*` as `references/columnar.md` says;
- `source_consumer_latest_transform`, `source_consumer_transform`,
  `source_consumer_kibana`, `source_consumer_detection_rule`: readers of the rebuilt
  `_source`. Check each reader for silent changes across namespaces.
- `kibana_not_scanned` — Review unreadable, invalid or oversized saved objects manually.
- `nested_object_children`: objects inside a `nested` field (the Elasticsearch bug);
- `object_array_multi`: arrays of two or more objects outside `nested` fields in the
  stream's test documents. `_source` loses which values belonged to the same element;
  decide per path whether that matters.

Before shipping, review each reader and object array. Quote the **Detection rules**
line even when zero. If the scan was skipped or the rules were unavailable, report the
gap. User-authored rules are outside the scan.

### 4. Pick the index sort

The script proposes one per stream from its input types; confirm it, it is static
analysis. Host-local inputs (`filestream`, `winlog`, …) keep the default
`host.name asc, @timestamp desc` and write nothing. Receivers (`tcp`, `udp`, `syslog`)
sort on the `observer.*` device id the pipeline writes; collectors and pollers
(`httpjson`, `cel`, `aws-s3`, …) on a tenant or account id. "No confident candidate;
needs human choice" is a valid outcome. The sort goes in the stream manifest:

```yaml
elasticsearch:
  index_template:
    settings:
      index:
        sort:
          field: ["cloud.account.id", "@timestamp"]
          order: ["asc", "desc"]
```

When the sort field is not declared in the stream's `fields/*.yml`, the script prints
its `external: ecs` declaration for `fields/ecs.yml`: apply both, or the validator
rejects the sort. An explicit sort lands in the `@package` component template, so it
applies to LogsDB installs too: say so in the changelog. Heuristics and constraints:
[`references/columnar.md`](references/columnar.md#index-sort).

### 5. Decide the lookup fields

The script lists **lookup candidates**: `keyword`/`ip` fields the stream's rules and
dashboard filters use outside the sort key, high-risk lookups (`source.ip`,
`user.name`, hashes) first. For each, a human decides whether a named query needs an
inverted index. Check the effective mapping in both modes first. If the field is
unindexed and the measured gain justifies the cost, record the query and the effect
of `index: true` in the PR. "None" is a valid decision.

### 6. Validate on a stack and benchmark

On a compatible Fleet stack, copy an existing logs system test configuration
and set `logsdb_columnar: true` in one copy and `logsdb_columnar: false` in the other.
Use an isolated installation. Confirm the saved choice is restored after teardown.
For each case write an event, inspect `GET _data_stream/<name>`, ensure no rollover
is pending and check the **last** backing index. Older generations can retain their
previous mode. If there is no logs system test, report that gap explicitly.

Run `elastic-package build` to refresh generated docs, then `lint`, `test pipeline`,
`test static` and both `test system` configurations. Compare the same raw events
through both modes. Check matching event IDs, returned values, ignored fields and
transform destinations before comparing query latency. Investigate every unexpected
difference and record any accepted change. See
[validation and benchmarks](references/columnar.md#validate-and-benchmark).

## Reporting back

Lead with each stream's status and the one-line reason, name the field and file for
every finding, quote the Detection rules line and the lookup candidates, and say what
the user still has to decide (sort, lookup fields, `_source` consumers, object arrays).
