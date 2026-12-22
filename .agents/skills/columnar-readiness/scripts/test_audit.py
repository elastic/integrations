"""Regression tests for installation-wide readiness and reader discovery."""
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
