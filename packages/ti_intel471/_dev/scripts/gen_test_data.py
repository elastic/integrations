"""Generate ti_intel471 test data from the redacted API fixtures.

Reads indicators_fixtures.json (produced by get_indicators_fixture.py, values
already redacted) and writes:

  * indicator pipeline test inputs, one file per indicator type, plus synthetic
    edge cases (revoked in several shapes; no expiration_ts so the fallback
    expiry applies; every confidence branch and boundary; a URL and an ASN
    string the pipeline can't parse)
  * the mock API config used by the system tests: three pages
    served with cursor_next chaining, the last one short so the stream drains

Usage:  python3 _dev/scripts/gen_test_data.py
Then:   elastic-package test pipeline --generate
"""
import copy
import json
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "indicators_fixtures.json"
PKG = HERE.parent.parent
PIPELINE_DIR = PKG / "data_stream" / "indicator" / "_dev" / "test" / "pipeline"
MOCK_CONFIG = PKG / "_dev" / "deploy" / "docker" / "files" / "config.yml"

SYSTEM_TEST_PAGE_SIZE = 2  # must match _dev/test/system/test-default-config.yml
SYSTEM_TEST_PAGES = 3      # 2 + 2 + 1 items -> hit_count 5

# (API path, response key), as the CEL program requests them.
INDICATORS_API = ("/integrations/indicators/v1/indicators/stream", "indicators")


def write_events(name: str, items: list[dict], directory: Path = PIPELINE_DIR) -> None:
    events = {"events": [{"message": json.dumps(i, sort_keys=True)} for i in items]}
    (directory / f"test-{name}.json").write_text(json.dumps(events, indent=2) + "\n")


def clear_inputs(directory: Path) -> None:
    for old in directory.glob("test-*.json"):
        if not old.name.endswith("-expected.json"):
            old.unlink()


def field_paths(obj, prefix: str = "") -> frozenset[str]:
    """Every leaf path in obj (list items share their list's path), with
    empty values marked, so two records with equal results take the same
    mapping paths through the pipeline."""
    if isinstance(obj, dict) and obj:
        return frozenset().union(*(field_paths(v, f"{prefix}.{k}" if prefix else k) for k, v in obj.items()))
    if isinstance(obj, list) and obj:
        return frozenset().union(*(field_paths(v, prefix + "[]") for v in obj))
    return frozenset({prefix + (":empty" if obj in ("", None, [], {}) else "")})


def distinct(items: list[dict]) -> list[dict]:
    """The first record of each distinct set of field paths: the others add
    expected output without adding coverage."""
    seen, kept = set(), []
    for i in items:
        if (sig := field_paths(i)) not in seen:
            seen.add(sig)
            kept.append(i)
    return kept


def pipeline_tests(indicators: list[dict]) -> None:
    clear_inputs(PIPELINE_DIR)
    by_type = defaultdict(list)
    for i in indicators:
        by_type[f"{i['threat']['type'].replace('_', '-')}-{i['type']}"].append(i)
    # One file per indicator type, trimmed to records that take different
    # mapping paths. (The fixture itself keeps every record: the mock API and
    # the CEL and lifecycle checks use them.)
    for name, items in sorted(by_type.items()):
        write_events(name, distinct(items))

    base = next(i for i in indicators if i["type"] == "domain")
    revoked = copy.deepcopy(base)
    revoked["revocation"] = {"revoked": True}
    write_events("revoked", [revoked])

    # The same indicator arriving live, then revoked with last_seen unchanged:
    # both must be indexed (different _id) and the second must expire at ingest.
    live = copy.deepcopy(base)
    live["revocation"] = {"revoked": False}
    write_events("revoked-update", [live, revoked])

    revoked_str = copy.deepcopy(base)
    revoked_str["revocation"] = {"revoked": "true"}
    write_events("revoked-string", [revoked_str])

    no_expiry = copy.deepcopy(base)
    no_expiry.pop("expiration_ts", None)
    write_events("no-expiration-ts", [no_expiry])

    # Every branch of the confidence mapping, and its boundaries: None (0),
    # Low (1-29), Medium (30-69), High (70-100), and Not Specified when absent.
    scored = []
    for n, confidence in enumerate((0, 1, 29, 30, 69, 70, 100, None)):
        c = copy.deepcopy(base)
        c["id"] = f"malware-indicator--00000000-0000-5000-8000-00000000c0{n:02d}"
        if confidence is None:
            c.pop("confidence", None)
        else:
            c["confidence"] = confidence
        scored.append(c)
    write_events("confidence-range", scored)

    # A URL that uri_parts can't parse: url.original and url.full are still
    # set, and the document is not a pipeline error.
    url = next(i for i in indicators if i["type"] == "url")
    bad_url = copy.deepcopy(url)
    bad_url["id"] = "malware-indicator--00000000-0000-5000-8000-0000000b0001"
    bad_url["data"]["url"] = "tcp://domain-url-bad.example/path with space"
    bad_url["pattern"] = "[url:value = 'tcp://domain-url-bad.example/path with space']"
    write_events("url-unparsed", [bad_url])

    # An ASN string the grok can't parse: tagged, but not an error document,
    # so the indicator still reaches the latest IOC index.
    ipv4 = next(i for i in indicators if i["type"] == "ipv4")
    bad_asn = copy.deepcopy(ipv4)
    bad_asn["data"]["ipv4"]["geo_ip"]["isp"]["autonomous_system"] = "Unknown ASN"
    write_events("asn-unparsed", [bad_asn])


def mock_rules(api: tuple[str, str], items: list[dict], cursor: str = "cursor",
               match: dict[str, str] | None = None) -> list[str]:
    """Rules serving `items` as pages chained by cursor_next (`<cursor>-<n>`).

    `match` holds query parameters every request of the walk must carry, so a
    walk that drops them on any page falls through to other rules.
    """
    path, key = api
    match = match or {}
    sample = items[: SYSTEM_TEST_PAGE_SIZE * (SYSTEM_TEST_PAGES - 1) + 1]
    pages = [sample[n:n + SYSTEM_TEST_PAGE_SIZE] for n in range(0, len(sample), SYSTEM_TEST_PAGE_SIZE)]

    def query(params: dict[str, str]) -> str:
        if not params:
            return ""
        return "\n    query_params:" + "".join(f"\n      {k}: {v}" for k, v in params.items())

    lines = []
    # Rules are matched in order, so the cursor-specific ones come first and the
    # first page (no cursor) comes last.
    lines.append(f"""  - path: {path}
    methods: [GET]{query(match | {"cursor": f"{cursor}-{len(pages)}"})}
    responses:
      - status_code: 200
        headers:
          Content-Type: [application/json]
        body: |-
          {{"count": 0, "cursor_next": "{cursor}-{len(pages)}"}}""")
    for n in range(len(pages), 0, -1):
        body = {"count": len(sample), "cursor_next": f"{cursor}-{n}", key: pages[n - 1]}
        params = match | ({"cursor": f"{cursor}-{n - 1}"} if n > 1 else {})
        lines.append(f"""  - path: {path}
    methods: [GET]{query(params)}
    request_headers:
      Authorization: "Basic dGVzdC1jbGllbnQ6dGVzdC1zZWNyZXQ="
    responses:
      - status_code: 200
        headers:
          Content-Type: [application/json]
        body: |-
          {json.dumps(body, sort_keys=True)}""")
    return lines


# The filters system test (test-filters-config.yml) sets these; its walk only
# matches when every request carries all three, and returns a different set.
SYSTEM_TEST_FILTERS = {"threat_type": "malware", "type": "domain", "confidence": "high"}


def mock_config(indicators: list[dict]) -> None:
    lines = [
        "# Generated by _dev/scripts/gen_test_data.py - do not edit by hand.",
        "# Mock Intel 471 API: pages chained by cursor_next; the",
        "# last page is short, which tells the integration the stream is drained.",
        "# The filtered walk comes first: its rules require the filter parameters.",
        "rules:",
    ]
    filtered = [i for i in indicators if i["threat"]["type"] == "malware" and i["type"] == "domain"
                and i.get("confidence", 0) >= 70]
    lines += mock_rules(INDICATORS_API, filtered, cursor="filtered", match=SYSTEM_TEST_FILTERS)
    lines += mock_rules(INDICATORS_API, indicators)
    MOCK_CONFIG.write_text("\n".join(lines) + "\n")
    print(f"mock API: {len(filtered)} filtered indicators, {min(len(indicators), 5)} unfiltered")


def main() -> None:
    indicators = json.loads(FIXTURE.read_text())
    PIPELINE_DIR.mkdir(parents=True, exist_ok=True)
    pipeline_tests(indicators)
    mock_config(indicators)
    print(f"wrote indicator pipeline tests and {MOCK_CONFIG.relative_to(PKG)}")


if __name__ == "__main__":
    main()
