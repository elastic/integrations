#!/usr/bin/env python3
"""Generate a package's semconv imports from the Kibana content it ships.

Scans <package>/kibana/**/*.json for the OTel fields dashboards read
(metrics.*, resource.attributes.*, attributes.*), resolves <package>/semconv with
Weaver, and classifies every field as one of:

  imported   defined by a dependency registry (e.g. upstream OpenTelemetry)
  local      defined by the package's own semconv/model files
  undefined  defined nowhere

Imported entities, metrics and attributes are written to
semconv/model/kibana.generated.yaml. Everything else is reported: dashboards cannot supply the
instrument, unit or type of a metric, so names no registry defines are never given a guessed
definition. Add those by hand in another file under semconv/model/.

If the package has no semconv/manifest.yaml, one is created that depends on upstream OpenTelemetry
semantic conventions.

Usage:
  semconv_from_kibana.py packages/system_otel                # write generated file + report
  semconv_from_kibana.py packages/system_otel --check        # CI: fail if the generated file is stale
  semconv_from_kibana.py packages/system_otel --check --strict   # ...or if a metric is undefined

Requires `weaver` (>= 0.29) on PATH.
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
import textwrap
from collections import defaultdict
from pathlib import Path

GENERATED = "model/kibana.generated.yaml"
UPSTREAM_VERSION = "1.45.0"

# Dashboards reference fields with the OTel-in-Elasticsearch prefixes. The lookbehind
# keeps `scope.attributes.x` and JSON-path-like text from matching.
FIELD_RE = re.compile(
    r"(?<![\w.])(metrics|resource\.attributes|attributes)\.([A-Za-z_]\w*(?:\.\w+)*)"
)
KIND = {"metrics": "metric", "resource.attributes": "resource", "attributes": "datapoint"}
UNDEFINED_LABEL = {"metric": "metrics", "resource": "resource attributes", "datapoint": "data point attributes",
                   "name": "unprefixed names"}

# ES|QL `TS` queries and Lens fields use unprefixed names (metrics.* and attributes.* are passthrough
# aliases). Those are only matched against known definitions, and only in keys that hold fields, so
# prose in titles and descriptions is ignored.
FIELD_KEYS = {"esql", "query", "kql", "sourceField", "field", "fieldName", "formula", "text", "columnId", "key"}
BARE_RE = re.compile(r"(?<![\w.])[A-Za-z_]\w*(?:\.\w+)+")
# Dotted tokens in queries that name no field: data streams (redisreceiver.otel) and prose ("e.g").
NOT_FIELDS = re.compile(r"\.otel$|^\w\.\w$")


def strings(node, key=None):
    """Yield (nearest dict key, string) for every string in a JSON document."""
    if isinstance(node, str):
        yield key, node
    elif isinstance(node, dict):
        for k, value in node.items():
            yield from strings(value, k)
    elif isinstance(node, list):
        for value in node:
            yield from strings(value, key)


def extract_fields(package: Path) -> dict:
    """Return {kind: {field: set(files)}} for everything the Kibana content reads."""
    found = {kind: defaultdict(set) for kind in [*KIND.values(), "bare"]}
    for path in sorted((package / "kibana").rglob("*.json")):
        for key, text in strings(json.loads(path.read_text())):
            for prefix, name in FIELD_RE.findall(text):
                found[KIND[prefix]][name].add(path.name)
            if key in FIELD_KEYS:
                for token in BARE_RE.findall(text):
                    if not token.startswith(tuple(f"{p}." for p in KIND)):
                        found["bare"][token].add(path.name)
    return found


def resolve(registry: Path, weaver: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "resolved.json"
        proc = subprocess.run(
            [weaver, "registry", "resolve", "-r", str(registry), "--v2", "-f", "json", "-o", str(out)],
            capture_output=True, text=True,
        )
        if proc.returncode != 0 or not out.exists():
            sys.exit(f"weaver failed to resolve {registry}:\n{proc.stdout}{proc.stderr}")
        return json.loads(out.read_text())


class Universe:
    """What the dependency registries offer."""

    def __init__(self, resolved: dict):
        deps = [d["registry"] for d in resolved.get("dependencies", {}).values()]
        self.metrics = {m["name"]: m for d in deps for m in d["metrics"]}
        self.entities = {e["type"]: e for d in deps for e in d["entities"]}
        self.attributes = {a["key"]: a.get("deprecated") for d in deps for a in d["attributes"]}
        self.entity_of = defaultdict(list)  # attribute key -> entity types carrying it
        for etype, entity in self.entities.items():
            for attr in entity.get("identity", []) + entity.get("description", []):
                self.entity_of[attr["key"]].append(etype)

    def entity_for(self, key: str):
        """Pick the entity whose type is the longest dotted prefix of the attribute key."""
        candidates = [t for t in self.entity_of.get(key, []) if key.startswith(t + ".")]
        return max(candidates, key=len) if candidates else None


class Local:
    """What the package defines itself (anything not provided by a dependency)."""

    def __init__(self, resolved: dict, universe: Universe):
        reg = resolved["registry"]
        self.metrics = {m["name"] for m in reg["metrics"] if m["name"] not in universe.metrics}
        # Groups only carry attributes, so they must not count as definitions; otherwise the
        # generated group would make its own members look local on the next run.
        self.attributes = {a["key"] for a in reg["attributes"]}
        for m in reg["metrics"]:
            if m["name"] in self.metrics:
                self.attributes |= {a["key"] for a in m.get("attributes", [])}
        for e in reg["entities"]:
            if e["type"] not in universe.entities:
                self.attributes |= {a["key"] for a in e.get("identity", []) + e.get("description", [])}


def deprecation_note(deprecated: dict) -> str:
    target = deprecated.get("renamed_to")
    return f"deprecated upstream, renamed to {target}" if target else "deprecated upstream"


def promote_bare(fields: dict, universe: Universe, local: Local) -> dict:
    """Treat unprefixed tokens that name a known metric or dotted attribute as field references.

    Returns the remaining tokens, which name nothing known, as {token: hints}.
    """
    known_metrics = universe.metrics.keys() | local.metrics
    known_attributes = {k for k, dep in universe.attributes.items() if not dep and "." in k}
    known_attributes |= {k for k in local.attributes if "." in k}
    prefixed = fields["metric"].keys() | fields["resource"].keys() | fields["datapoint"].keys()
    unresolved = {}
    for token, files in fields["bare"].items():
        if token in known_metrics:
            fields["metric"][token] |= files
        elif token in known_attributes:
            fields["resource"][token] |= files
        elif token not in prefixed and not NOT_FIELDS.search(token):
            deprecated = universe.attributes.get(token)
            unresolved[token] = [deprecation_note(deprecated)] if deprecated else []
    return unresolved


def classify(fields: dict, universe: Universe, local: Local) -> dict:
    unresolved = promote_bare(fields, universe, local)
    result = {"entities": set(), "metrics": {}, "group": set(), "local": defaultdict(set),
              "undefined": defaultdict(dict)}
    result["undefined"]["name"] = unresolved

    for name in fields["metric"]:
        if name in local.metrics:
            result["local"]["metric"].add(name)
        elif name in universe.metrics:
            result["metrics"][name] = universe.metrics[name].get("deprecated")
        else:
            result["undefined"]["metric"][name] = []

    imported_attrs = set()
    for name in result["metrics"]:
        imported_attrs |= {a["key"] for a in universe.metrics[name].get("attributes", [])}

    for key in fields["resource"]:
        entity = universe.entity_for(key)
        if key in local.attributes:
            result["local"]["resource"].add(key)
        elif entity:
            result["entities"].add(entity)
        elif universe.attributes.get(key):
            result["undefined"]["resource"][key] = [deprecation_note(universe.attributes[key])]
        elif key in universe.attributes:
            result["group"].add(key)
        else:
            result["undefined"]["resource"][key] = []

    for entity in result["entities"]:
        imported_attrs |= {a["key"] for a in universe.entities[entity].get("identity", []) +
                           universe.entities[entity].get("description", [])}

    for key in fields["datapoint"]:
        if key in local.attributes:
            result["local"]["datapoint"].add(key)
        elif key in imported_attrs:
            continue
        elif key in universe.attributes and not universe.attributes[key]:
            result["group"].add(key)
        else:
            # A bare key such as `state` can match a deprecated upstream attribute by coincidence, so
            # it is reported rather than referenced; suggest namespaced keys the imports already carry.
            tail = "." + key
            carried = sorted(a for a in imported_attrs if a.endswith(tail))
            hints = carried or sorted(a for a, dep in universe.attributes.items() if a.endswith(tail) and not dep)[:5]
            note = [deprecation_note(universe.attributes[key])] if universe.attributes.get(key) else []
            result["undefined"]["datapoint"][key] = note + [f"similar: {', '.join(hints)}"] if hints else note
    return result


def render(package: str, result: dict) -> str:
    lines = ["# Generated from kibana/ by dev/scripts/semconv_from_kibana.py. Do not edit.",
             "file_format: definition/2", ""]
    if result["entities"] or result["metrics"]:
        lines.append("imports:")
        if result["entities"]:
            lines.append("  entities:")
            lines += [f"    - {e}" for e in sorted(result["entities"])]
        if result["metrics"]:
            lines.append("  metrics:")
            for name, dep in sorted(result["metrics"].items()):
                note = f"  # deprecated upstream, use {dep['renamed_to']}" if dep and "renamed_to" in dep else (
                    "  # deprecated upstream" if dep else "")
                lines.append(f"    - {name}{note}")
    if result["group"]:
        lines += ["", "attribute_groups:",
                  f"  - id: {package}.kibana_attributes",
                  "    visibility: public",
                  "    stability: development",
                  "    brief: Attributes read by the Kibana content that no imported entity or metric carries.",
                  "    attributes:"]
        lines += [f"      - ref: {key}" for key in sorted(result["group"])]
    return "\n".join(lines) + "\n"


def report(fields: dict, result: dict, strict: bool) -> int:
    print(f"  Kibana content reads {len(fields['metric'])} metrics, {len(fields['resource'])} resource attributes, "
          f"{len(fields['datapoint'])} data point attributes")
    print(f"  imported: {len(result['metrics'])} metrics, {len(result['entities'])} entities "
          f"({', '.join(sorted(result['entities'])) or '-'}), {len(result['group'])} extra attributes")
    for kind in ("metric", "resource", "datapoint"):
        if result["local"][kind]:
            print(f"  local {kind}: {', '.join(sorted(result['local'][kind]))}")
    errors = 0
    for kind, items in result["undefined"].items():
        if not items:
            continue
        label = "ERROR" if strict and kind == "metric" else "WARN"
        errors += strict and kind == "metric"
        names = ", ".join(f"{name} ({'; '.join(hints)})" if hints else name for name, hints in sorted(items.items()))
        print(textwrap.fill(f"{label} undefined {UNDEFINED_LABEL[kind]} ({len(items)}): {names}",
                            width=110, initial_indent="  ", subsequent_indent="      "))
    return errors


def manifest_value(text: str, key: str) -> str:
    match = re.search(rf"^{key}:\s*(.+?)\s*$", text, re.M)
    return match.group(1).strip("\"'") if match else ""


def write_manifest(package: Path, registry: Path, upstream: str) -> None:
    meta = (package / "manifest.yml").read_text()
    name, version, title = (manifest_value(meta, key) for key in ("name", "version", "title"))
    description = f"Semantic conventions for the telemetry that the {title} content reads."
    registry.mkdir(exist_ok=True)
    (registry / "manifest.yaml").write_text(
        "file_format: definition_manifest/2.0\n"
        f"schema_url: https://schemas.elastic.co/integrations/{name}/{version}\n"
        f"description: {json.dumps(description)}\n"
        "stability: development\n"
        "dependencies:\n"
        f"  - schema_url: https://opentelemetry.io/schemas/{upstream}\n"
        f"    registry_path: https://github.com/open-telemetry/semantic-conventions.git@v{upstream}[model]\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("package", type=Path)
    parser.add_argument("--check", action="store_true", help="do not write; fail if the generated file is stale")
    parser.add_argument("--strict", action="store_true", help="also fail when a metric the content reads is undefined")
    parser.add_argument("--semconv-version", default=UPSTREAM_VERSION,
                        help="upstream semantic conventions version for a new manifest (default: %(default)s)")
    parser.add_argument("--weaver", default="weaver")
    args = parser.parse_args()

    registry = args.package / "semconv"
    if not (registry / "manifest.yaml").exists():
        if args.check:
            sys.exit(f"{registry}/manifest.yaml not found")
        write_manifest(args.package, registry, args.semconv_version)
        print(f"wrote {registry}/manifest.yaml")

    print(args.package)
    fields = extract_fields(args.package)
    resolved = resolve(registry, args.weaver)
    universe = Universe(resolved)
    result = classify(fields, universe, Local(resolved, universe))
    content = render(args.package.name, result)
    errors = report(fields, result, args.strict)

    target = registry / GENERATED
    empty = not (result["entities"] or result["metrics"] or result["group"])
    current = target.read_text() if target.exists() else None
    stale = current != (None if empty else content)
    if args.check:
        if stale:
            print(f"ERROR {target} is out of date; re-run without --check")
        return 1 if errors or stale else 0
    if empty:
        target.unlink(missing_ok=True)
        print("  nothing to import; no generated file")
    else:
        target.parent.mkdir(exist_ok=True)
        target.write_text(content)
        print(f"  wrote {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
