# ti_intel471 development notes

Notes for developing and testing the `ti_intel471` package. Run the commands
from the package directory (`packages/ti_intel471`). Nothing under `_dev/` is
part of the built package.

Package layout, for orientation:

```
data_stream/indicator/
  agent/stream/cel.yml.hbs     CEL input: cursor paging, auth, User-Agent
  elasticsearch/ingest_pipeline/default.yml   Intel 471 -> ECS mapping
  _dev/test/pipeline/          pipeline tests (one raw indicator per line)
  _dev/test/system/            system test against a mock API
  _dev/test/scripts/           script tests: cursor resume, HTTP and connection
                               errors, invalid values, IOC expiry/revocation
elasticsearch/transform/latest_ioc/  one doc per indicator, expiry handling
kibana/dashboard/                    overview + indicators dashboards (compiled, see below)
kibana/search/                       the saved search the indicators dashboard embeds
_dev/shared/kibana/                  dashboard sources (kb-yaml-to-lens YAML)
_dev/deploy/docker/                  mock Intel 471 API for the system tests
```

## Tooling

```
go install github.com/elastic/elastic-package@latest
```

The script tests also need `jq` on the `PATH`.

## Tests

```
elastic-package check                         # lint + build
elastic-package stack up -d                   # local Elastic stack (Docker)
elastic-package test                          # all suites: asset, static, pipeline, system, script
elastic-package test script                   # script tests only (ioc_lifecycle takes ~7 min)
elastic-package stack down
```

Each script test (`data_stream/indicator/_dev/test/scripts/*.txt`) is a
self-contained testscript file: the commands, the package policy and its own
mock API are in the one file.

## Dashboards

The dashboards are written as YAML in `_dev/shared/kibana/` and compiled with
[kb-yaml-to-lens](https://github.com/strawgate/kb-yaml-to-lens) into
`kibana/dashboard/`. Edit the YAML, never the JSON, then:

```
uvx kb-dashboard-cli compile --input-dir _dev/shared/kibana \
  --output-dir kibana/dashboard --format elastic-integrations
elastic-package check
```

The saved search `kibana/search/ti_intel471-active-indicators.json` is
maintained by hand.

## Test data

The pipeline tests (`data_stream/indicator/_dev/test/pipeline/*.log`) and the
mock APIs (`_dev/deploy/docker/files/config.yml` and the ones embedded in the
script tests) are maintained by hand, with sensitive values replaced. After
changing a pipeline, regenerate the expected output and review the
`*-expected.json` diffs before committing:

```
elastic-package test pipeline --generate
```

After changing a data stream's `fields/fields.yml`, copy it to its transform's
`fields/`.

## Releasing a new version

Bump `version` in `manifest.yml` and add a `changelog.yml` entry. The
User-Agent takes its version from the package manifest.

## Notes behind the package docs

The cursor handling in "How collection works" and "Troubleshooting"
(`_dev/build/docs/README.md`) was verified on a local 8.19.0 stack:

- Disabling the input, when it is the only CEL input on the agent, stops the
  `cel-default` component and the agent deletes its run directory, registry
  (`<agent data>/run/cel-default/registry/filebeat/`) included. Tested
  2026-11-16: disabled at 15:32 UTC, directory gone within 90s; re-enabled
  16:16, new `from` = 16:11:29 (Initial Interval 5m).
- The registry survives an agent restart (confirmed 2026-11-17 after a stack
  stop/start).
- The registry key is `cel::<input id>::<url>`, so changing the URL starts over.
- **Untested:** whether the registry's 30-minute TTL drops the cursor when the
  input is disabled but another CEL integration keeps `cel-default` running.
