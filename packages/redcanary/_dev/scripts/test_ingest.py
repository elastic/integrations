"""Run `python3 _dev/scripts/test_ingest.py` against a local Elasticsearch node.

Set ELASTIC_PACKAGE_ELASTICSEARCH_HOST for a non-default local HTTP port.
These inline simulations cover intentional error.message results (which the
pipeline fixture runner rejects) and _id metadata outside the event source.
"""

import json
import os
import unittest
from pathlib import Path
from textwrap import indent
from urllib.request import Request, urlopen


STREAMS = Path(__file__).resolve().parents[2] / "data_stream"
ES = os.environ.get("ELASTIC_PACKAGE_ELASTICSEARCH_HOST", "http://localhost:9200")


def simulate(stream, *events):
    path = STREAMS / stream / "elasticsearch/ingest_pipeline/default.yml"
    pipeline = path.read_text(encoding="utf-8").removeprefix("---\n")
    docs = [{"_id": "unchanged", "_source": event} for event in events]
    body = f"pipeline:\n{indent(pipeline, '  ')}\ndocs: {json.dumps(docs)}\n"
    request = Request(
        ES.rstrip("/") + "/_ingest/pipeline/_simulate",
        data=body.encode(),
        headers={"Content-Type": "application/yaml", "Accept": "application/json"},
    )
    with urlopen(request, timeout=15) as response:
        return [item["doc"] for item in json.load(response)["docs"]]


class TestIngest(unittest.TestCase):
    def test_edr_adds_preserve_tag_only_on_failure(self):
        malformed = '{"event_type_cd":"process_start",'
        failed, valid = simulate(
            "edr",
            {"message": malformed, "tags": ["forwarded"]},
            {"message": '{"event_type_cd":"process_start"}', "tags": ["forwarded"]},
        )
        source = failed["_source"]
        self.assertEqual(source["event"]["kind"], "pipeline_error")
        self.assertEqual(source["event"]["original"], malformed)
        self.assertIn("parse_json_from_event_original", source["error"]["message"][0])
        self.assertIn("preserve_original_event", source["tags"])
        # The package sets the preservation tag. The managed logs pipeline
        # that removes untagged originals is outside this inline simulation.
        self.assertNotIn("preserve_original_event", valid["_source"]["tags"])
        self.assertEqual(valid["_source"]["event"]["kind"], "event")
        self.assertNotIn("error", valid["_source"])

    def test_confirmed_ids_are_scoped_to_the_portal(self):
        def detection(host, identifier, confirmed="2024-06-01T14:00:00Z"):
            return {
                "redcanary": {"detection": {"portal_host": host}},
                "message": json.dumps({
                    "type": "Detection",
                    "id": identifier,
                    "attributes": {"confirmed_at": confirmed},
                }),
            }

        portal = "tenant-a.example.com"
        docs = simulate(
            "detection",
            detection(portal, 101),
            detection(portal, 102, "2024-06-01T14:01:00Z"),
            detection(portal, "101"),
            detection("tenant-b.example.com", 101),
            detection(portal, 101, None),
            detection(portal, 101, ""),
            detection(None, 101),
            detection(portal, None),
        )
        for doc in docs:
            self.assertNotIn("error", doc["_source"])
        first, other, replay, tenant, *incomplete = [d["_id"] for d in docs]
        self.assertEqual(first, replay)
        self.assertEqual(len({first, other, tenant, "unchanged"}), 4)
        self.assertEqual(incomplete, ["unchanged"] * 4)


if __name__ == "__main__":
    unittest.main()
