---
name: columnar-readiness
description: Audits and migrates Elastic integration packages to the logsdb_columnar Elasticsearch index mode. Use for "columnar readiness", "logsdb_columnar", "migrate to columnar", "columnar audit", "index sorting for columnar", "is this package columnar-ready", or when asked why a package is blocked, what index sort a data stream should use, which fields need an inverted index, or what columnar `_source` does to transforms, detection rules and other `_source` consumers.
compatibility: Designed for packages in elastic/integrations. Needs elastic-package built against package-spec >= 3.8.0 (it runs the columnar checks), Python 3.9+ with PyYAML for scripts/audit.py (`uv run` installs it), and for stack tests a Kibana with the Fleet columnar support.
license: Apache-2.0
metadata:
  origin: elastic/integrations
---

# Columnar readiness

Move an integration's **logs** data streams to `logsdb_columnar`: declare readiness, let
the package-spec validator find the mappings Elasticsearch rejects, review what the
validator cannot see, pick the index sort, and validate on a stack. How to fix each
finding: [`references/columnar.md`](references/columnar.md).

## Current status

Last reviewed 2026-12-22; update these facts here when they change.

- **Elasticsearch:** `logsdb_columnar` is tech preview since 9.5, GA targeted for 9.7.
  Keyword doc-value skippers and bloom filters are still to come, so benchmarks move.
- **package-spec 3.8.0** (elastic/package-spec#1325) is unreleased. The runner in
  elastic/elastic-package#4349 still pins v3.7.2 and rejects these declarations.
  For local checks, create a temporary Go workspace with both PR checkouts using
  `go work init /path/to/elastic-package /path/to/package-spec` in an empty directory.
  From the CLI checkout, run `GOWORK=/absolute/path/to/go.work go build -o /tmp/elastic-package .`
  and use that binary. Record both revisions. Verify the released CLI before rollout.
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
2. **Per-field inverted indexes are a per-stream human decision** from the queries the
   stream's dashboards and rules run; "none" is valid. Never add `index: true` without
   a named query that needs it.
3. **Index sorting is the first lever.** A field in the sort key needs no index.
4. **Every eligible logs stream, or none.** Declare `opt_in` in the root manifest only when all
   eligible logs streams pass. One stream that has to stay on LogsDB (a blocker you cannot fix
   yet, an OpenTelemetry input) leaves the package undeclared and reported as blocked.
   Readiness, once released, is never withdrawn.
5. **Only for the chosen tech-preview targets**, never catalog-wide: declaring raises
   the package's minimum stack to 9.7, so older stacks need a backport line. Tell the
   user before writing the change.

## The setting (package-spec 3.8.0)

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

## Procedure

### 1. Declare readiness

In the root `manifest.yml`:

- `format_version: "3.8.0"`. Run `elastic-package check` right after this bump alone:
  a multi-minor jump surfaces pre-existing findings (`SVR00008`/`SVR00009` `on_failure`
  handlers: fix; `SVR00006` processor tags: fix or exclude with a comment; `JSE00001`
  `message` → `event.original`: fix, prove with `test pipeline` without `-g`). Keep
  them apart from the columnar changes.
- `conditions.kibana.version: "^9.7.0"`, replacing the whole range (every `||` branch
  must be 9.7+), and a **major** version bump.
- `elasticsearch.logsdb_columnar: opt_in`, merged into an existing `elasticsearch:` key.
- All eligible streams must pass. With an eligible OTel-input logs stream, or one that steps 2 or
  3 leave blocked, revert the declaration this change added and report the package
  blocked. Never remove one a released version shipped: every new eligible logs stream of a
  ready package must be ready, so fix the stream or leave it out of the release. A manifest
  has one `elasticsearch:` key: merge, never paste a second one (YAML keeps only one).
- Changelog: one `enhancement` entry with a placeholder link, for example "Add opt-in
  LogsDB columnar support, which requires Kibana 9.7.0." Name the index sort in the same
  entry when step 4 adds one. The major bump stays, to keep the old major free for
  backports, but the entry is not `breaking-change`.

### 2. Run `elastic-package check` and fix every columnar finding

With `opt_in` declared, the validator checks every logs stream that ends up ready. Fix
each error and warning it reports; [`references/columnar.md`](references/columnar.md)
says how:

- errors: `copy_to`, a keyword normalizer other than `lowercase`, a mapping-level
  runtime field, `nested` inside `nested`, `include_in_parent` or `include_in_root` on
  `nested`, `dynamic: false`, `dynamic: runtime`, `enabled: false`, an invalid
  `index.sort`, `logsdb_columnar` on a non-logs stream or together with `index_mode`.
  Elasticsearch rejects them in columnar modes: fix the mapping; one you cannot fix
  leaves the package undeclared;
- error on `store: true`, also in dynamic templates: the integration stays blocked, so
  don't declare readiness. Sort keys need doc values. Set `doc_values: true` explicitly
  for a binary sort field.
- filterable error `SVR00015` when a custom `index.sort` omits `@timestamp`.

Never exclude a columnar finding in `validation.yml`, except `SVR00015` with a comment
when the dataset is never queried by time range. A stream you cannot fix now keeps the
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
  `_source`. Nothing fails; they silently get the flat shape. Review each one;
- `nested_object_children`: objects inside a `nested` field (the Elasticsearch bug);
- `object_array_multi`: arrays of two or more objects outside `nested` fields in the
  stream's test documents. `_source` loses which values belonged to the same element;
  decide per path whether that matters.

Declare readiness only once every stream's `_source` consumers are reviewed. Quote the
**Detection rules** line in the PR even when it is zero; rules users wrote are not
covered.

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
inverted index; if so, add `index: true` to the field (a no-op on LogsDB) and record the
query in the PR. "None" is a valid decision.

### 6. Validate on a stack and benchmark

On a compatible Fleet stack, copy an existing logs system test configuration
and set `logsdb_columnar: true` in one copy and `logsdb_columnar: false` in the other.
Use an isolated installation. Confirm the saved choice is restored after teardown.
For each case write an event, inspect `GET _data_stream/<name>`, ensure no rollover
is pending and check the **last** backing index. Older generations can retain their
previous mode. If there is no logs system test, report that gap explicitly.

Run `elastic-package lint`, `build`, `test pipeline`
(identical in both modes; no `-g` unless a fix moved logic into the pipeline),
`test static`, and `test system` in both modes, diff, then benchmark the dashboard and
rule queries (Query DSL and EQL, not only ES|QL), needle-in-a-haystack lookups first.
Expected differences:
[`references/columnar.md`](references/columnar.md#validate-and-benchmark).

## Reporting back

Lead with each stream's status and the one-line reason, name the field and file for
every finding, quote the Detection rules line and the lookup candidates, and say what
the user still has to decide (sort, lookup fields, `_source` consumers, object arrays).
