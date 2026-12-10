#!/usr/bin/env python3
"""Drift guard for the audit change-type sanitizers.

The audit ingest pipeline carries two hand-maintained copies of the
``cato_networks.audit.change`` field topology (plus ``before_types``):

* ``strip_scalar_change_group_fields`` -> ``params.types`` (every path under
  ``change.after`` mapped to ``object`` or ``value``), used by the early pass to
  move scalars / mixed lists at object paths and object-shaped values at leaf
  paths to ``change.omitted`` before convert/date processors run;
* ``sanitize_polymorphic_change_fields`` -> ``params.types`` (same after map) and
  ``params.before_types`` (for ``change.before``), used by the late pass after
  snake_case.

If a field is added, removed, or retyped in ``fields.yml`` but not mirrored in these
maps, the pipeline would silently divert the value to ``change.omitted`` (or let a new
group scalar slip past the early guard) with nothing failing lint. This script derives
the expected maps from ``fields.yml`` and diffs them against the pipeline, exiting
non-zero on any drift so the mismatch is caught instead of shipped.

Usage (run from the repo root or anywhere; paths are resolved relative to this file):

    python3 packages/cato_networks/_dev/scripts/check_change_type_maps.py

Run it whenever ``data_stream/audit/fields/fields.yml`` change.after / change.before
fields change. Requires PyYAML (``pip install pyyaml``). Both sanitizer scripts must
carry the same ``params.types`` map for ``change.after``.
"""

from __future__ import annotations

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


def pipeline_maps():
    pipeline = yaml.safe_load(PIPELINE_YML.read_text())

    def script_params(tag):
        for processor in pipeline["processors"]:
            script = processor.get("script")
            if script and script.get("tag") == tag:
                return script["params"]
        raise KeyError(f"script processor with tag {tag!r} not found in pipeline")

    early = script_params("strip_scalar_change_group_fields")
    late = script_params("sanitize_polymorphic_change_fields")
    return (
        dict(early["types"]),
        dict(late["types"]),
        dict(late["before_types"]),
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
    early_types, late_types, pipe_before = pipeline_maps()

    problems = []
    problems += _diff("strip_scalar_change_group_fields.types", exp_types, early_types)
    problems += _diff("sanitize_polymorphic_change_fields.types", exp_types, late_types)
    problems += _diff("before_types", exp_before, pipe_before)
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
        print("change-type map drift detected (fields.yml vs ingest pipeline):")
        print("\n".join(problems))
        print(
            "\nUpdate params.types / params.before_types on both sanitizer scripts in "
            "default.yml to match fields.yml."
        )
        return 1

    print(
        f"OK: early types ({len(early_types)}), late types ({len(late_types)}), "
        f"before_types ({len(pipe_before)}) match fields.yml."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
