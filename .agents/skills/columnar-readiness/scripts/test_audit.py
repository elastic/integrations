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

    def test_input_package_controls_scope(self):
        self.stream("inherited", "type: logs\nstreams: [{package: shared}]")
        dep = self.package.parent / "shared"
        dep.mkdir()
        for kind, expected in [("otelcol", "BLOCKED"), ("logfile", "READY")]:
            (dep / "manifest.yml").write_text(
                f"name: shared\ntype: input\npolicy_templates:\n  - input: {kind}\n")
            report = self.report()
            self.assertEqual(report["status"], expected)
            self.assertEqual(report["data_streams"][1]["inputs"], [kind])

    def test_unresolved_input_package_needs_review(self):
        self.stream("mixed", "type: logs\nstreams: [{input: cel}, {package: missing}]")
        report = self.report()
        self.assertEqual(report["status"], "NEEDS_REVIEW")
        stream = report["data_streams"][1]
        self.assertEqual(stream["findings"][0]["code"], "unresolved_input_package")
        self.assertFalse(stream["sort"]["explicit"])
        self.assertEqual(stream["sort"]["fields"], [])
        self.assertEqual(stream["sort"]["orders"], [])

    def test_pipeline_array_targets_are_excluded_from_sort(self):
        folder = self.package / "data_stream" / "access"
        (folder / "manifest.yml").write_text("type: logs\nstreams: [{input: cel}]")
        (folder / "sample_event.json").write_text('{"organization":{"id":"tenant"}}')
        pipelines = folder / "elasticsearch" / "ingest_pipeline"
        pipelines.mkdir(parents=True)
        key = "organization.id"
        for processor, scalar in [
            ("set: {field: organization.id, value: tenant}", True),
            ("append: {field: organization.id, value: tenant, if: ctx.extra != null}", False),
            ("split: {field: message, separator: ',', target_field: organization.id}", False),
            ("set: {field: organization.id, value: [tenant]}", False),
            ("set: {field: organization, value: [{id: tenant}]}", False),
        ]:
            with self.subTest(processor=processor):
                (pipelines / "default.yml").write_text(f"processors:\n  - {processor}\n")
                sort = self.report()["data_streams"][0]["sort"]
                self.assertEqual(key in sort["fields"], scalar)
                self.assertEqual(key in sort["undeclared_fields"], scalar)
                if not scalar:
                    self.assertIsNone(sort["declaration"])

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

    def test_pipeline_array_propagation_and_nested_dict_set(self):
        folder = self.package / "data_stream" / "access"
        (folder / "manifest.yml").write_text("type: logs\nstreams: [{input: cel}]")
        (folder / "sample_event.json").write_text('{"organization":{"id":"tenant"}}')
        pipelines = folder / "elasticsearch" / "ingest_pipeline"
        pipelines.mkdir(parents=True)
        for procs in [
            "  - set: {field: organization, value: {id: [tenant]}}\n",
            "  - split: {field: message, separator: ',', target_field: raw.ids}\n"
            "  - rename: {field: raw.ids, target_field: organization.id}\n",
            "  - append: {field: raw.ids, value: tenant}\n"
            "  - set: {field: organization.id, copy_from: raw.ids}\n",
            "  - set: {field: _temp.org, value: {id: [tenant]}}\n"
            "  - rename: {field: _temp.org, target_field: organization}\n",
        ]:
            with self.subTest(procs=procs):
                (pipelines / "default.yml").write_text(f"processors:\n{procs}")
                sort = self.report()["data_streams"][0]["sort"]
                self.assertNotIn("organization.id", sort["fields"])

    def test_multiline_esql_metadata_source_detected(self):
        rules = self.package.parent / "rules_ml"
        rules.mkdir()
        (rules / "rule.json").write_text(json.dumps({
            "rule_id": "multiline_meta",
            "type": "esql",
            "query": "FROM logs-sample.access-*\nMETADATA _id,\n  _source\n| KEEP _source",
        }))
        result = audit.audit_package(str(self.package), rules_dir=str(rules))
        self.assertEqual(result["status"], "NEEDS_REVIEW")
        findings = result["data_streams"][0]["findings"]
        self.assertEqual([f["code"] for f in findings], ["source_consumer_detection_rule"])

    def test_doc_value_scripted_field_is_not_flagged_as_source_consumer(self):
        folder = self.package / "kibana" / "index_pattern"
        folder.mkdir(parents=True)
        doc_only = {
            "attributes": {
                "scriptedFields": json.dumps([
                    {"name": "kb", "script": "doc['bytes'].value / 1024", "scripted": True}
                ])
            }
        }
        source_script = {
            "attributes": {
                "scriptedFields": json.dumps([
                    {"name": "raw", "script": "params['_source']['message']", "scripted": True}
                ])
            }
        }
        (folder / "doc_only.json").write_text(json.dumps(doc_only))
        self.assertEqual(self.report()["status"], "READY")
        (folder / "reads_source.json").write_text(json.dumps(source_script))
        result = self.report()
        self.assertEqual(result["status"], "NEEDS_REVIEW")
        findings = result["data_streams"][0]["findings"]
        self.assertEqual([(f["code"], f["file"]) for f in findings],
                         [("source_consumer_kibana", "kibana/index_pattern/reads_source.json")])

    def test_transform_escaped_quotes_source_consumer_detected(self):
        folder = self.package / "elasticsearch" / "transform" / "agg"
        folder.mkdir(parents=True)
        (folder / "transform.yml").write_text(
            'source:\n  index: logs-sample.access-*\n'
            'pivot:\n  aggregations:\n    s:\n      scripted_metric:\n'
            '        map_script: "state.v = params[\\"_source\\"][\\"message\\"]"\n'
        )
        result = self.report()
        self.assertEqual(result["status"], "NEEDS_REVIEW")
        findings = result["data_streams"][0]["findings"]
        self.assertEqual([f["code"] for f in findings], ["source_consumer_transform"])
        self.assertEqual(audit.source_transforms(str(self.package))[0]["hits"], ["params._source"])
        self.assertIn("params._source", findings[0]["message"])


if __name__ == "__main__":
    unittest.main()
