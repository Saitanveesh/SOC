"""Research export tests: bundle shape, SVG, redaction proof.

All identifiers below are fictional and exist only to prove the
redactor removes them.
"""

import csv
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.measurement_engine import measure_all
from soc.research_export import (
    accuracy_plot_svg,
    bar_chart_svg,
    comparative_bar_svg,
    export_bundle,
    latency_plot_svg,
    line_chart_svg,
    redact_obj,
    redact_text,
    write_bundle,
)
from soc.statistics_engine import ablation_comparison

SECRETS = [
    "hunter2-fixture",
    "AKIAIOSFODNN7EXAMPLE",
    "10.24.8.15",
    "fe80::1ff:fe23:4567",
    "victim-pc-07.lab.local",
    "student.fixture@example.edu",
    "STU-2027-0042",
    "DESKTOP-FIXTURE1",
]

RAW = [
    {"record_id": "inc-1", "label": "positive", "detected": True,
     "event_at": "2027-01-01T10:00:00+00:00",
     "detected_at": "2027-01-01T10:02:00+00:00",
     "source_ip": "10.24.8.15", "hostname": "victim-pc-07.lab.local",
     "password": "hunter2-fixture",
     "note": "seen from fe80::1ff:fe23:4567 by "
             "student.fixture@example.edu (STU-2027-0042) on "
             "host: DESKTOP-FIXTURE1, key AKIAIOSFODNN7EXAMPLE"},
    {"record_id": "inc-2", "label": "negative", "detected": False,
     "student_id": "STU-2027-0042"},
]


def make_bundle():
    measured = measure_all(
        {"detection_records": RAW,
         "resource_samples": [{"cpu_percent": 25, "memory_mb": 128}]},
        data_kind="synthetic")
    comparison = ablation_comparison(
        {"recall": [0.8, 0.82, 0.79, 0.81, 0.8]},
        {"no_correlation": {"recall": [0.6, 0.62, 0.59, 0.61, 0.6]}},
        data_kind="synthetic")
    return export_bundle(
        data_kind="synthetic",
        raw_measurements=RAW,
        metrics=measured["metrics"],
        metadata={"experiment": "fictional", "operator_note":
                  "run on victim-pc-07.lab.local"},
        versions={"wazuh": "4.9.0.1"},
        evidence_refs=["ev-1", "ev-2"],
        comparison=comparison,
        statistics={"note": "paired tests in comparison.json"},
        comparative_series={"baseline": [0.8, 0.82, None, 0.81],
                            "no_correlation": [0.6, 0.62, 0.59, 0.61]})


class RedactionTests(unittest.TestCase):
    def test_each_secret_class_redacted(self):
        cases = {
            "password=hunter2-fixture": "credential",
            "api_key: abc123fixture": "credential",
            "Authorization: Bearer abc.def.ghi": "credential",
            "key AKIAIOSFODNN7EXAMPLE here": "credential",
            "from 10.24.8.15:514": "ip",
            "from fe80::1ff:fe23:4567": "ip",
            "host victim-pc-07.lab.local down": "hostname",
            "see https://example.com/path": "hostname",
            "mail student.fixture@example.edu": "email",
            "student id: FIXTURE-99": "student_id",
            "roll no: 21FIXTURE07": "student_id",
            "badge STU-2027-0042": "student_id",
        }
        for text, category in cases.items():
            redacted, counts = redact_text(text)
            self.assertIn(f"[REDACTED:{category}]", redacted, text)
            self.assertGreaterEqual(counts.get(category, 0), 1, text)

    def test_innocent_text_survives(self):
        # Clock times, filenames, role names, versions, ratios.
        for text in ("at 10:02:00 on 2027-01-01",
                     "see measurements.csv and plots/latency.svg",
                     "host: victim, role sensor",
                     "precision 0.5, recall 2/3"):
            redacted, counts = redact_text(text)
            self.assertEqual(redacted, text)
            self.assertEqual(counts, {})

    def test_sensitive_keys_redacted_wholesale_versions_kept(self):
        redacted, counts = redact_obj({
            "password": "hunter2-fixture",
            "student_id": "STU-2027-0042",
            "hostname": "victim-pc-07.lab.local",
            "framework_versions": {"wazuh": "4.9.0.1"},
            "note": "from 10.24.8.15",
        })
        self.assertEqual(redacted["password"], "[REDACTED:credential]")
        self.assertEqual(redacted["student_id"], "[REDACTED:student_id]")
        self.assertEqual(redacted["hostname"], "[REDACTED:hostname]")
        self.assertEqual(redacted["framework_versions"]["wazuh"],
                         "4.9.0.1")
        self.assertNotIn("10.24.8.15", redacted["note"])
        self.assertGreaterEqual(sum(counts.values()), 4)


class SvgTests(unittest.TestCase):
    def test_bar_chart_omits_unavailable_not_zero(self):
        svg = bar_chart_svg({"mttd": 120.0, "mttr": None},
                            title="Latency", y_label="seconds")
        self.assertTrue(svg.startswith("<svg"))
        self.assertIn("120", svg)
        self.assertIn("1 unavailable value(s) omitted", svg)
        empty = bar_chart_svg({"mttd": None}, title="Latency")
        self.assertIn("no available values", empty)

    def test_line_chart_breaks_on_missing_and_escapes_labels(self):
        svg = line_chart_svg(
            {"a<b": [1, None, 3], "b": [(0, 2), (1, 2), (2, 2)]},
            title="Runs", x_label="run", y_label="recall")
        self.assertIn("a&lt;b", svg)
        self.assertNotIn("a<b", svg)
        self.assertEqual(svg.count("<polyline"), 1)  # only series b joins

    def test_metric_plots_from_measurements(self):
        metrics = measure_all({"detection_records": RAW},
                              data_kind="synthetic")["metrics"]
        self.assertIn("synthetic", latency_plot_svg(
            metrics, data_kind="synthetic"))
        self.assertIn("precision", accuracy_plot_svg(
            metrics, data_kind="synthetic"))
        comparison = ablation_comparison(
            {"recall": [0.8, 0.82, 0.79]},
            {"no_correlation": {"recall": [0.6, 0.62, 0.59]}})
        svg = comparative_bar_svg(comparison, metric="recall",
                                  data_kind="synthetic")
        self.assertIn("baseline", svg)
        self.assertIn("no_correlation", svg)


class BundleTests(unittest.TestCase):
    def test_bundle_contents_and_manifest_hashes(self):
        bundle = make_bundle()
        files = bundle["files"]
        for name in ("raw_measurements.json", "raw_measurements.csv",
                     "measurements.json", "measurements.csv",
                     "metric_definitions.json", "metric_definitions.csv",
                     "metadata.json", "comparison.json",
                     "statistics.json", "limitations.txt",
                     "plots/latency.svg", "plots/accuracy.svg",
                     "plots/resources.svg",
                     "plots/comparative_recall.svg",
                     "plots/comparative_line.svg", "manifest.json"):
            self.assertIn(name, files)
        manifest = json.loads(files["manifest.json"])
        self.assertEqual(manifest["data_kind"], "synthetic")
        self.assertIn("soc", manifest["framework_versions"])
        self.assertEqual(manifest["framework_versions"]["wazuh"],
                         "4.9.0.1")
        for name, info in manifest["files"].items():
            digest = hashlib.sha256(files[name].encode()).hexdigest()
            self.assertEqual(info["sha256"], digest, name)
        metadata = json.loads(files["metadata.json"])
        self.assertEqual(metadata["evidence_refs"], ["ev-1", "ev-2"])
        self.assertEqual(metadata["framework_versions"]["wazuh"],
                         "4.9.0.1")
        definitions = json.loads(files["metric_definitions.json"])
        self.assertIn("formula",
                      definitions["definitions"]["precision"])
        self.assertIn("Synthetic data", files["limitations.txt"])

    def test_no_secret_anywhere_in_bundle(self):
        bundle = make_bundle()
        for name, content in bundle["files"].items():
            for secret in SECRETS:
                self.assertNotIn(secret, content, f"{secret} in {name}")
        report = bundle["manifest"]["redaction"]
        self.assertTrue(report["applied"])
        self.assertGreater(report["total"], 0)
        for category in ("credential", "ip", "hostname", "email",
                         "student_id"):
            self.assertGreaterEqual(
                report["counts_by_category"].get(category, 0), 1,
                category)

    def test_csv_unavailable_empty_with_reason_and_label(self):
        bundle = make_bundle()
        rows = {row["metric"]: row for row in csv.DictReader(
            io.StringIO(bundle["files"]["measurements.csv"]))}
        self.assertEqual(rows["precision"]["data_kind"], "synthetic")
        self.assertEqual(rows["precision"]["value"], "1.0")
        self.assertEqual(rows["twin_sync_latency"]["value"], "")
        self.assertEqual(rows["twin_sync_latency"]["status"],
                         "unavailable")
        self.assertTrue(rows["twin_sync_latency"]["undefined_reason"])
        raw_rows = list(csv.DictReader(io.StringIO(
            bundle["files"]["raw_measurements.csv"])))
        self.assertEqual(raw_rows[0]["data_kind"], "synthetic")
        self.assertIn("[REDACTED:ip]", raw_rows[0]["source_ip"])

    def test_redaction_disabled_is_flagged(self):
        bundle = export_bundle(data_kind="lab", raw_measurements=RAW,
                               redact=False)
        self.assertFalse(bundle["manifest"]["redaction"]["applied"])
        self.assertIn("disabled",
                      bundle["manifest"]["redaction"]["warning"])
        with self.assertRaises(ValueError):
            export_bundle(data_kind=None)

    def test_write_bundle_and_traversal_refused(self):
        bundle = make_bundle()
        with tempfile.TemporaryDirectory() as tmp:
            written = write_bundle(bundle, tmp)
            self.assertEqual(written, sorted(bundle["files"]))
            self.assertTrue((Path(tmp) / "plots" / "latency.svg")
                            .exists())
            evil = {"files": {"../escape.txt": "x"}}
            with self.assertRaises(ValueError):
                write_bundle(evil, tmp)


if __name__ == "__main__":
    unittest.main()
