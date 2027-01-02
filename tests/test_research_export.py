"""Research export tests: bundle shape, SVG, redaction proof.

All identifiers below are fictional and exist only to prove the
redactor removes them.
"""

import csv
import hashlib
import io
import json
import subprocess
import sys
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
    reproducible_export_bundle,
    verify_bundle,
    write_bundle,
)
from soc.statistics_engine import (
    ablation_comparison,
    cohen_dz,
    describe,
)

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


def reproducible_fixture():
    records = []
    final_base = [0.80, 0.82, 0.79, 0.81, 0.80]
    final_treat = [0.90, 0.91, 0.89, 0.92, 0.90]
    for i, (base, treat) in enumerate(zip(final_base, final_treat), 1):
        records.append({
            "data_origin": "final", "metric": "recall",
            "condition": "baseline", "pair_id": f"r{i}",
            "status": "completed", "value": base,
            "evidence_refs": ["ev-1"]})
        records.append({
            "data_origin": "final", "metric": "recall",
            "condition": "treatment", "pair_id": f"r{i}",
            "status": "completed", "value": treat,
            "evidence_refs": ["ev-1"]})
    for i, (base, treat) in enumerate(
            zip([0.60, 0.62, 0.61], [0.70, 0.71, 0.69]), 1):
        records.append({
            "data_origin": "pilot", "metric": "recall",
            "condition": "baseline", "pair_id": f"p{i}",
            "status": "completed", "value": base})
        records.append({
            "data_origin": "pilot", "metric": "recall",
            "condition": "treatment", "pair_id": f"p{i}",
            "status": "completed", "value": treat})
    records += [
        {"data_origin": "development", "metric": "recall",
         "condition": "baseline", "pair_id": "d1",
         "status": "completed", "value": 0.50},
        {"data_origin": "development", "metric": "recall",
         "condition": "treatment", "pair_id": "d1",
         "status": "completed", "value": 0.55},
        # Missing value: retained, excluded from statistics.
        {"data_origin": "development", "metric": "recall",
         "condition": "baseline", "pair_id": "d2",
         "status": "completed", "value": None},
        # Failed run: retained and counted, never a zero.
        {"data_origin": "final", "metric": "recall",
         "condition": "treatment", "pair_id": "r6",
         "status": "failed", "value": None,
         "note": "password=hunter2-fixture on "
                 "victim-pc-07.lab.local (10.24.8.15) reported by "
                 "student.fixture@example.edu STU-2027-0042, "
                 "host: DESKTOP-FIXTURE1, key "
                 "AKIAIOSFODNN7EXAMPLE, peer fe80::1ff:fe23:4567"},
        # Valid negative outcome: retained and included.
        {"data_origin": "final", "metric": "recall",
         "condition": "treatment", "pair_id": "r7",
         "status": "negative", "value": 0.10},
    ]
    return records


def make_reproducible_bundle():
    return reproducible_export_bundle(
        data_kind="synthetic",
        dataset=reproducible_fixture(),
        definitions={"recall": {
            "formula": "TP / (TP + FN)", "boundary": "per run",
            "unit": "ratio", "direction": "higher is better",
            "required_records": "detection records",
            "missing_policy": "unavailable, never zero"}},
        experiment={"title": "fictional comparison",
                    "operator_email": "student.fixture@example.edu",
                    "hostname": "victim-pc-07.lab.local"},
        protocol={"steps": ["run baseline", "run treatment",
                            "collect from 10.24.8.15"],
                  "version": "1.2.0"},
        config={"threshold": 0.5, "password": "hunter2-fixture"},
        software_versions={"wazuh": "4.9.0.1", "suricata": "7.0.0"},
        evidence=[
            {"ref": "ev-1", "description": "capture from 10.24.8.15",
             "content": "raw evidence hunter2-fixture"},
            {"ref": "ev-2", "sha256": "a" * 64}],
        limitations=["Fictional fixture; no lab claim."])


class ReproducibleExportTests(unittest.TestCase):
    def assert_deep_almost(self, actual, expected, path="root"):
        if isinstance(expected, dict):
            self.assertEqual(sorted(actual), sorted(expected), path)
            for key in expected:
                self.assert_deep_almost(actual[key], expected[key],
                                        f"{path}.{key}")
        elif isinstance(expected, list):
            self.assertEqual(len(actual), len(expected), path)
            for i, (a, e) in enumerate(zip(actual, expected)):
                self.assert_deep_almost(a, e, f"{path}[{i}]")
        elif isinstance(expected, float):
            self.assertAlmostEqual(actual, expected, places=12,
                                   msg=path)
        else:
            self.assertEqual(actual, expected, path)

    def test_bundle_contents_provenance_and_separation(self):
        bundle = make_reproducible_bundle()
        files = bundle["files"]
        for name in ("dataset.json", "dataset.csv",
                     "dataset_by_origin/development.json",
                     "dataset_by_origin/development.csv",
                     "dataset_by_origin/pilot.json",
                     "dataset_by_origin/pilot.csv",
                     "dataset_by_origin/final.json",
                     "dataset_by_origin/final.csv",
                     "metric_definitions.json",
                     "metric_definitions.csv", "experiment.json",
                     "evidence_manifest.json",
                     "headline_statistics.json", "limitations.txt",
                     "analysis.py", "reproduce.txt", "manifest.json"):
            self.assertIn(name, files)
        manifest = bundle["manifest"]
        self.assertEqual(manifest["records_by_data_origin"],
                         {"development": 3, "pilot": 6, "final": 12})
        self.assertTrue(manifest["data_origins_never_pooled"])
        self.assertEqual(manifest["failed_record_count"], 1)
        self.assertEqual(manifest["negative_record_count"], 1)
        self.assertEqual(manifest["undefined_metrics"], [])
        experiment = json.loads(files["experiment.json"])
        self.assertEqual(experiment["experiment"]["title"],
                         "fictional comparison")
        self.assertEqual(experiment["protocol"]["version"], "1.2.0")
        self.assertEqual(experiment["config"]["threshold"], 0.5)
        self.assertEqual(len(experiment["config_sha256"]), 64)
        self.assertEqual(experiment["software_versions"]["wazuh"],
                         "4.9.0.1")
        self.assertIn("soc", experiment["framework_versions"])
        definitions = json.loads(files["metric_definitions.json"])
        self.assertEqual(
            definitions["definitions"]["recall"]["formula"],
            "TP / (TP + FN)")
        evidence = json.loads(files["evidence_manifest.json"])
        self.assertEqual(evidence["evidence_count"], 2)
        first = evidence["evidence"][0]
        self.assertEqual(first["sha256"], hashlib.sha256(
            b"raw evidence hunter2-fixture").hexdigest())
        self.assertFalse(first["content_exported"])
        self.assertNotIn("content", first)
        # Per-origin files contain only their own phase.
        pilot = json.loads(files["dataset_by_origin/pilot.json"])
        self.assertEqual(pilot["record_count"], 6)
        self.assertTrue(all(r["data_origin"] == "pilot"
                            for r in pilot["records"]))
        # Headline groups are per origin; nothing is pooled.
        headline = bundle["headline_statistics"]
        origins = {g["data_origin"] for g in headline["groups"]}
        self.assertEqual(origins,
                         {"development", "pilot", "final"})
        by_key = {(g["data_origin"], g["condition"]): g
                  for g in headline["groups"]}
        self.assertAlmostEqual(
            by_key[("final", "baseline")]["mean"], 0.804)
        self.assertAlmostEqual(
            by_key[("pilot", "baseline")]["mean"], 0.61)
        # Failed excluded + counted; negative included.
        final_treat = by_key[("final", "treatment")]
        self.assertEqual(final_treat["n"], 6)
        self.assertEqual(final_treat["excluded_count"], 1)
        self.assertEqual(final_treat["failed_count"], 1)
        dev_base = by_key[("development", "baseline")]
        self.assertEqual((dev_base["n"], dev_base["excluded_count"]),
                         (1, 1))
        # Failed and negative records survive in JSON and CSV.
        dataset = json.loads(files["dataset.json"])
        statuses = [r["status"] for r in dataset["records"]]
        self.assertIn("failed", statuses)
        self.assertIn("negative", statuses)
        rows = list(csv.DictReader(io.StringIO(files["dataset.csv"])))
        self.assertEqual(len(rows), 21)
        self.assertEqual({r["data_kind"] for r in rows}, {"synthetic"})
        self.assertEqual({r["data_origin"] for r in rows},
                         {"development", "pilot", "final"})

    def test_headline_matches_framework_statistics(self):
        headline = make_reproducible_bundle()["headline_statistics"]
        group = next(g for g in headline["groups"]
                     if g["data_origin"] == "final"
                     and g["condition"] == "treatment")
        expected = describe([0.90, 0.91, 0.89, 0.92, 0.90, 0.10])
        self.assertAlmostEqual(group["mean"], expected["mean"])
        self.assertAlmostEqual(group["median"], expected["median"])
        self.assertAlmostEqual(group["sample_sd"],
                               expected["sample_sd"])
        self.assertAlmostEqual(group["mean_ci"]["low"],
                               expected["mean_ci"]["low"])
        self.assertAlmostEqual(group["mean_ci"]["high"],
                               expected["mean_ci"]["high"])
        paired = next(p for p in headline["paired"]
                      if p["data_origin"] == "final")
        diffs = [0.10, 0.09, 0.10, 0.11, 0.10]
        self.assertEqual(paired["n_pairs"], 5)
        self.assertEqual(paired["unpaired_count"], 2)
        self.assertAlmostEqual(paired["mean_difference"],
                               describe(diffs)["mean"])
        self.assertAlmostEqual(paired["median_difference"],
                               describe(diffs)["median"])
        self.assertAlmostEqual(paired["sd_difference"],
                               describe(diffs)["sample_sd"])
        self.assertAlmostEqual(paired["cohen_dz"],
                               cohen_dz(diffs)["value"])

    def test_generated_script_recomputes_from_exported_data(self):
        bundle = make_reproducible_bundle()
        script = bundle["files"]["analysis.py"]
        self.assertNotIn("import soc", script)
        self.assertNotIn("from soc", script)
        imported = {line.split()[1].split(".")[0]
                    for line in script.splitlines()
                    if line.startswith(("import ", "from "))}
        self.assertLessEqual(
            imported,
            {"argparse", "csv", "json", "math", "sys", "pathlib"})
        with tempfile.TemporaryDirectory() as tmp:
            write_bundle(bundle, tmp)
            for args in ([], ["dataset.json"], ["dataset.csv"]):
                proc = subprocess.run(
                    [sys.executable, "analysis.py", *args],
                    cwd=tmp, capture_output=True, text=True,
                    timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assert_deep_almost(
                    json.loads(proc.stdout),
                    bundle["headline_statistics"])

    def test_no_secret_anywhere_and_hashes_verify(self):
        bundle = make_reproducible_bundle()
        for name, content in bundle["files"].items():
            for secret in SECRETS:
                self.assertNotIn(secret, content, f"{secret} in {name}")
        self.assertGreater(bundle["manifest"]["redaction"]["total"], 0)
        result = verify_bundle(bundle)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["mismatches"], [])
        manifest = json.loads(bundle["files"]["manifest.json"])
        for name, info in manifest["files"].items():
            self.assertEqual(
                info["sha256"],
                hashlib.sha256(
                    bundle["files"][name].encode()).hexdigest(), name)

    def test_tampered_file_is_detected(self):
        bundle = make_reproducible_bundle()
        with tempfile.TemporaryDirectory() as tmp:
            write_bundle(bundle, tmp)
            self.assertTrue(verify_bundle(tmp)["ok"])
            target = Path(tmp) / "dataset.csv"
            target.write_text(
                target.read_text(encoding="utf-8") + "tampered\n",
                encoding="utf-8")
            result = verify_bundle(tmp)
            self.assertFalse(result["ok"])
            self.assertEqual([m["file"] for m in result["mismatches"]],
                             ["dataset.csv"])
            mismatch = result["mismatches"][0]
            self.assertNotEqual(mismatch["expected_sha256"],
                                mismatch["actual_sha256"])
            (Path(tmp) / "limitations.txt").unlink()
            result = verify_bundle(tmp)
            self.assertFalse(result["ok"])
            self.assertEqual(result["missing"], ["limitations.txt"])
        # In-memory tampering is caught the same way.
        forged = {"files": dict(bundle["files"])}
        forged["files"]["headline_statistics.json"] = "{}"
        self.assertFalse(verify_bundle(forged)["ok"])

    def test_unlabelled_or_invalid_records_refused(self):
        base = {"metric": "recall", "value": 0.5}
        with self.assertRaises(ValueError):
            reproducible_export_bundle(data_kind="synthetic",
                                       dataset=[base])
        with self.assertRaises(ValueError):
            reproducible_export_bundle(
                data_kind="synthetic",
                dataset=[{**base, "data_origin": "production"}])
        with self.assertRaises(ValueError):
            reproducible_export_bundle(
                data_kind="synthetic",
                dataset=[{**base, "data_origin": "final",
                          "value": float("nan")}])
        duplicate = [
            {"data_origin": "final", "metric": "recall",
             "condition": "baseline", "pair_id": "r1", "value": 0.8},
            {"data_origin": "final", "metric": "recall",
             "condition": "baseline", "pair_id": "r1", "value": 0.9}]
        with self.assertRaises(ValueError):
            reproducible_export_bundle(data_kind="synthetic",
                                       dataset=duplicate)
        with self.assertRaises(ValueError):
            reproducible_export_bundle(
                data_kind="synthetic",
                dataset=[{**base, "data_origin": "final"}],
                evidence=[{"ref": "ev", "sha256": "not-a-hash"}])
        with self.assertRaises(ValueError):
            reproducible_export_bundle(
                data_kind="synthetic",
                dataset=[{**base, "data_origin": "final"}],
                evidence=[{"ref": "ev", "content": "x",
                           "sha256": "b" * 64}])

if __name__ == "__main__":
    unittest.main()
