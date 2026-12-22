"""Regression tests for installation-wide readiness and reader discovery."""
import json
import tempfile
import unittest
from pathlib import Path

import audit


class ColumnarAuditTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.package = Path(tmp.name) / "sample"
        self.package.mkdir()
        (self.package / "manifest.yml").write_text("name: sample\nelasticsearch: {logsdb_columnar: opt_in}\n")
        self.stream("access", "type: logs")

    def stream(self, name, manifest):
        folder = self.package / "data_stream" / name
        folder.mkdir(parents=True)
        (folder / "manifest.yml").write_text(manifest)

    def report(self):
        return audit.audit_package(str(self.package), rules_dir=None)

    def test_fixed_and_metrics_streams_do_not_block(self):
        self.stream("fixed", "type: logs\nelasticsearch: {index_mode: time_series}")
        self.stream("metrics", "type: metrics")
        report = self.report()
        self.assertEqual(report["status"], "READY")
        self.assertEqual([s["status"] for s in report["data_streams"]],
                         ["READY", "OUT_OF_SCOPE", "OUT_OF_SCOPE"])

    def test_unsupported_sibling_blocks(self):
        self.stream("legacy", "type: logs\nelasticsearch: {logsdb_columnar: unsupported}")
        self.assertEqual(self.report()["status"], "BLOCKED")

    def test_otel_stays_outside_rollout(self):
        self.stream("otel", "type: logs\nstreams: [{input: otelcol}]")
        self.assertEqual(self.report()["status"], "BLOCKED")

    def test_reports_all_source_consumers(self):
        folder = self.package / "kibana"
        folder.mkdir()
        for i in range(13):
            (folder / f"{i}.json").write_text('{"script":"params._source.message"}')
        self.assertEqual(len(audit.scan_kibana(str(self.package), False)[2]), 13)

    def test_serialized_kibana_reader_without_dashboard_counts(self):
        folder = self.package / "kibana" / "index_pattern"
        folder.mkdir(parents=True)
        script = 'emit(params["_source"]["message"])'
        fields = {"example": {"type": "keyword", "script": {"source": script}}}
        asset = {"attributes": {"runtimeFieldMap": json.dumps(fields)}}
        (folder / "reader.json").write_text(json.dumps(asset))
        (folder / "control.json").write_text(json.dumps({"script": 'emit(doc["message"].value)'}))
        result = audit.audit_package(str(self.package), dashboards=False, rules_dir=None)
        self.assertEqual(result["status"], "NEEDS_REVIEW")
        findings = result["data_streams"][0]["findings"]
        self.assertEqual([(f["code"], f["file"]) for f in findings],
                         [("source_consumer_kibana", "kibana/index_pattern/reader.json")])

    def test_namespace_specific_readers(self):
        self.stream("access_extra", "type: logs")
        folder = self.package / "elasticsearch" / "transform" / "latest"
        folder.mkdir(parents=True)
        (folder / "transform.yml").write_text(
            "source: {index: logs-sample.access-prod}\nlatest: {unique_key: [host.id], sort: '@timestamp'}\n")
        rules = self.package.parent / "rules"
        rules.mkdir()
        (rules / "rule.json").write_text(json.dumps({
            "rule_id": "example", "type": "esql",
            "query": "FROM remote:logs-sample.access-prod* METADATA _source | KEEP _source"
        }))
        access, other = audit.audit_package(str(self.package), rules_dir=str(rules))["data_streams"]
        self.assertEqual(access["status"], "NEEDS_REVIEW")
        self.assertEqual({f["code"] for f in access["findings"]},
                         {"source_consumer_latest_transform", "source_consumer_detection_rule"})
        self.assertEqual(other["status"], "READY")

    def test_undeclared_sort_respects_pipeline_arrays(self):
        stream = self.package / "data_stream" / "access"
        folder = stream / "elasticsearch" / "ingest_pipeline"
        folder.mkdir(parents=True)
        (stream / "sample_event.json").write_text('{"observer":{"name":"device"}}')
        pipeline = "processors:\n  - rename: {field: raw.device, target_field: observer.name}\n"
        loop = """  - foreach:
      field: observer.name
      if: ctx.observer?.name instanceof List
      processor:
        trim: {field: _ingest._value}
"""
        for inputs in ("[{input: cel}]", "[{input: tcp}, {input: cel}]"):
            with self.subTest(inputs=inputs):
                (stream / "manifest.yml").write_text(f"type: logs\nstreams: {inputs}\n")
                (folder / "default.yml").write_text(pipeline)
                self.assertEqual(self.report()["data_streams"][0]["sort"]["fields"][0], "observer.name")
                (folder / "default.yml").write_text(pipeline + loop)
                sort = self.report()["data_streams"][0]["sort"]
                self.assertEqual(sort["fields"], ["@timestamp"])
                self.assertIsNone(sort["declaration"])

    def test_foreign_transform_uses_overridden_dataset(self):
        manifest = self.package / "data_stream" / "access" / "manifest.yml"
        manifest.write_text("type: logs\ndataset: custom.events\n")
        folder = self.package.parent / "lookup" / "elasticsearch" / "transform" / "recent"
        folder.mkdir(parents=True)
        (folder / "transform.yml").write_text(
            "source: {index: logs-custom.*-prod}\nlatest: {unique_key: [host.id], sort: '@timestamp'}\n")
        finding = self.report()["data_streams"][0]["findings"][0]
        self.assertEqual(finding["file"], "packages/lookup/elasticsearch/transform/recent/transform.yml")

    def test_unscanned_saved_object_requires_review(self):
        folder = self.package / "kibana"
        folder.mkdir()
        (folder / "large.json").write_text(json.dumps({"script": " " * 4_000_000 + "params._source.x"}))
        result = self.report()
        self.assertEqual(result["status"], "NEEDS_REVIEW")
        self.assertEqual(result["data_streams"][0]["findings"][0]["code"], "kibana_not_scanned")
