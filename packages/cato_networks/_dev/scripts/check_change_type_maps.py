#!/usr/bin/env python3
"""Drift guard for the audit change-type sanitizers.

The audit ingest pipeline carries hand-maintained copies of the
``cato_networks.audit.change`` field topology (plus related path maps):

* ``strip_scalar_change_group_fields`` -> ``params.types`` (every path under
  ``change.after`` mapped to ``object`` or ``value``), used by the early pass to
  move scalars / mixed lists at object paths and object-shaped values at leaf
  paths to ``change.omitted`` before convert/date processors run;
* ``strip_scalar_change_group_fields`` -> ``params.array_paths`` (leaf paths that
  ``convert_object_to_array`` turns from numeric-key maps into arrays),
  ``params.array_group_paths`` (group paths it turns into arrays of objects), and
  ``params.aliases`` (camelCase After keys whose convert ``target_field`` leaf
  differs from ``camelToSnake(key)``);
* ``sanitize_polymorphic_change_fields`` -> ``params.types`` (same after map) and
  ``params.before_types`` (for ``change.before``), used by the late pass after
  snake_case.

If a field is added, removed, or retyped in ``fields.yml`` but not mirrored in these
maps, the pipeline would silently divert the value to ``change.omitted`` (or let a new
group scalar slip past the early guard) with nothing failing lint. This script derives
the expected maps from ``fields.yml`` and from ``convert_object_to_array`` /
``convert`` processors, diffs them against the pipeline, and exits non-zero on any
drift so the mismatch is caught instead of shipped.

Usage (run from the repo root or anywhere; paths are resolved relative to this file):

    python3 packages/cato_networks/_dev/scripts/check_change_type_maps.py

Run it whenever ``data_stream/audit/fields/fields.yml`` change.after / change.before
fields change, or when ``convert_object_to_array`` / After ``convert`` target fields
change. Requires PyYAML (``pip install pyyaml``). Both sanitizer scripts must
carry the same ``params.types`` map for ``change.after``.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required: pip install pyyaml")

# data_stream/audit directory, resolved relative to this script
AUDIT = Path(__file__).resolve().parents[2] / "data_stream" / "audit"
FIELDS_YML = AUDIT / "fields" / "fields.yml"
PIPELINE_YML = AUDIT / "elasticsearch" / "ingest_pipeline" / "default.yml"

AFTER_PREFIX = "cato_networks.audit.change.After."


def _find(nodes, name):
    for node in nodes:
        if node.get("name") == name:
            return node
    raise KeyError(f"field group {name!r} not found in fields.yml")


def _walk(node, prefix, out):
    for field in node.get("fields", []):
        name = field["name"]
        path = name if not prefix else f"{prefix}.{name}"
        if field.get("type") == "group":
            out[path] = "object"
            _walk(field, path, out)
        else:
            out[path] = "value"


def camel_to_snake(name: str) -> str:
    """Mirror strip_scalar_change_group_fields' camelToSnake."""
    result = []
    last_was_upper = False
    for i, ch in enumerate(name):
        if ch.isupper():
            if i > 0 and not last_was_upper:
                result.append("_")
            result.append(ch.lower())
            last_was_upper = True
        else:
            result.append(ch)
            last_was_upper = False
    return "".join(result)


def snake_path_from_camel_path(path: str) -> str:
    return ".".join(camel_to_snake(part) for part in path.split("."))


def expected_maps():
    fields = yaml.safe_load(FIELDS_YML.read_text())
    root = _find(fields, "cato_networks")
    audit = _find(root["fields"], "audit")
    change = _find(audit["fields"], "change")
    after = _find(change["fields"], "after")
    before = _find(change["fields"], "before")

    types: dict[str, str] = {}
    _walk(after, "", types)
    before_types: dict[str, str] = {}
    _walk(before, "", before_types)
    group_paths = sorted(p for p, t in types.items() if t == "object")
    return group_paths, types, before_types


def load_pipeline():
    return yaml.safe_load(PIPELINE_YML.read_text())


def script_params(pipeline, tag):
    for processor in pipeline["processors"]:
        script = processor.get("script")
        if script and script.get("tag") == tag:
            return script["params"]
    raise KeyError(f"script processor with tag {tag!r} not found in pipeline")


def script_source(pipeline, tag):
    for processor in pipeline["processors"]:
        script = processor.get("script")
        if script and script.get("tag") == tag:
            return script["source"]
    raise KeyError(f"script processor with tag {tag!r} not found in pipeline")


def convert_object_paths(pipeline) -> list[str]:
    """Snake_case paths that convert_object_to_array passes to convert_to_array."""
    source = script_source(pipeline, "convert_object_to_array").replace("?.", ".")
    paths: list[str] = []
    current_parent: str | None = None
    after_assign = re.compile(
        r"ctx\.cato_networks\.audit\.change\.After\.([A-Za-z0-9_.]+)\s*=\s*convert_to_array"
    )
    nested_assign = re.compile(r"\bo\.([A-Za-z0-9_.]+)\s*=\s*convert_to_array")
    for raw in source.splitlines():
        line = raw.strip()
        m = after_assign.search(line)
        if m:
            path = snake_path_from_camel_path(m.group(1))
            paths.append(path)
            current_parent = path
            continue
        m = nested_assign.search(line)
        if m and current_parent is not None:
            child = snake_path_from_camel_path(m.group(1))
            paths.append(f"{current_parent}.{child}")
    return paths


def expected_array_paths(pipeline, types: dict[str, str]) -> list[str]:
    """Leaf (value) paths among convert_object_to_array targets."""
    return sorted({p for p in convert_object_paths(pipeline) if types.get(p) == "value"})


def expected_array_group_paths(pipeline, types: dict[str, str]) -> list[str]:
    """Group (object) paths among convert_object_to_array targets."""
    return sorted({p for p in convert_object_paths(pipeline) if types.get(p) == "object"})


def expected_aliases(pipeline, types: dict[str, str]) -> dict[str, str]:
    """After convert target_field leaves that camelToSnake(source leaf) does not match.

    Only includes targets that exist in ``params.types`` (fields.yml leaf names). Temporary
    convert destinations such as ``socketInterfacesDouble`` are excluded.
    """
    aliases: dict[str, str] = {}
    for processor in pipeline["processors"]:
        conv = processor.get("convert")
        if not conv:
            continue
        field = conv.get("field") or ""
        target = conv.get("target_field") or ""
        if not field.startswith(AFTER_PREFIX) or not target.startswith(AFTER_PREFIX):
            continue
        src_rest = field[len(AFTER_PREFIX) :]
        tgt_rest = target[len(AFTER_PREFIX) :]
        # Only top-level After leaf renames (nested date targets keep the same path).
        if "." in src_rest or "." in tgt_rest:
            continue
        if camel_to_snake(src_rest) != tgt_rest and tgt_rest in types:
            aliases[src_rest] = tgt_rest
    return aliases


def pipeline_maps(pipeline):
    early = script_params(pipeline, "strip_scalar_change_group_fields")
    late = script_params(pipeline, "sanitize_polymorphic_change_fields")
    return (
        dict(early["types"]),
        dict(late["types"]),
        dict(late["before_types"]),
        list(early["array_paths"]),
        list(early["array_group_paths"]),
        list(late["array_group_paths"]),
        dict(early["aliases"]),
    )


def _diff(label, expected, actual):
    problems = []
    if isinstance(expected, dict):
        for key in sorted(set(expected) - set(actual)):
            problems.append(f"  {label}: missing {key!r} (expected {expected[key]!r})")
        for key in sorted(set(actual) - set(expected)):
            problems.append(f"  {label}: unexpected {key!r} (value {actual[key]!r})")
        for key in sorted(set(expected) & set(actual)):
            if expected[key] != actual[key]:
                problems.append(
                    f"  {label}: {key!r} is {actual[key]!r}, expected {expected[key]!r}"
                )
    else:  # list
        for item in sorted(set(expected) - set(actual)):
            problems.append(f"  {label}: missing {item!r}")
        for item in sorted(set(actual) - set(expected)):
            problems.append(f"  {label}: unexpected {item!r}")
    return problems


def main() -> int:
    exp_groups, exp_types, exp_before = expected_maps()
    pipeline = load_pipeline()
    (
        early_types,
        late_types,
        pipe_before,
        early_array_paths,
        early_array_group_paths,
        late_array_group_paths,
        early_aliases,
    ) = pipeline_maps(pipeline)
    exp_array_paths = expected_array_paths(pipeline, exp_types)
    exp_array_group_paths = expected_array_group_paths(pipeline, exp_types)
    exp_aliases = expected_aliases(pipeline, exp_types)

    problems = []
    problems += _diff("strip_scalar_change_group_fields.types", exp_types, early_types)
    problems += _diff("sanitize_polymorphic_change_fields.types", exp_types, late_types)
    problems += _diff("before_types", exp_before, pipe_before)
    problems += _diff(
        "strip_scalar_change_group_fields.array_paths",
        exp_array_paths,
        sorted(early_array_paths),
    )
    problems += _diff(
        "strip_scalar_change_group_fields.array_group_paths",
        exp_array_group_paths,
        sorted(early_array_group_paths),
    )
    problems += _diff(
        "sanitize_polymorphic_change_fields.array_group_paths",
        exp_array_group_paths,
        sorted(late_array_group_paths),
    )
    problems += _diff(
        "strip_scalar_change_group_fields.aliases",
        exp_aliases,
        early_aliases,
    )
    # Keep the derived group-path set available in messaging when object paths drift.
    exp_group_set = set(exp_groups)
    early_group_set = {p for p, t in early_types.items() if t == "object"}
    if early_group_set != exp_group_set:
        problems += _diff(
            "derived object paths (from early types)",
            sorted(exp_group_set),
            sorted(early_group_set),
        )

    if problems:
        print("change-type map drift detected (fields.yml / converters vs ingest pipeline):")
        print("\n".join(problems))
        print(
            "\nUpdate params.types / params.before_types / params.array_paths / "
            "params.aliases on the sanitizer scripts in default.yml to match "
            "fields.yml and convert_object_to_array / convert target fields."
        )
        return 1

    print(
        f"OK: early types ({len(early_types)}), late types ({len(late_types)}), "
        f"before_types ({len(pipe_before)}), array_paths ({len(early_array_paths)}), "
        f"array_group_paths ({len(early_array_group_paths)}), "
        f"aliases ({len(early_aliases)}) match fields.yml / converters."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
