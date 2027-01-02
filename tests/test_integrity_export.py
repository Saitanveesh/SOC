"""Integrity tests for research exports.

Three independent checks on the export bundles:

1. Reproduction with separate tools: the bundled analysis.py is
   copied alone with the exported dataset into an isolated
   directory and run with ``python3 -I`` (no PYTHONPATH, no
   framework import); its output must match the exported
   headline statistics. The test also recomputes headline
   figures itself with the ``statistics`` module and published
   t critical values, parsing the CSV with the ``csv`` module.
2. CSV round-trip: an independent csv-module reader (strict
   mode) reconstructs core fields and typed extras and compares
   them with the JSON records.
3. Manifest verification and redaction re-check: simple and
   resealed tampering (hashes and manifest self-hash recomputed
   by the "attacker") must be detected by cross-file
   consistency, and planted credentials / IPs / hostnames /
   emails / student IDs must be absent from every exported
   file, including analysis.py and manifest.json.

All identifiers below are fictional fixtures.
"""

import ast
import csv
import hashlib
import io
import json
import math
import os
import statistics
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.research_export import (
    analysis_script_text,
    export_bundle,
    headline_statistics,
    redact_obj,
    redact_text,
    reproducible_export_bundle,
    verify_bundle,
    write_bundle,
)

# Published two-sided 95% t critical values (independent source
# for the test's own CI recomputation).
T95 = {1: 12.706204736174696, 2: 4.302652729749461,
       3: 3.182446305283708, 4: 2.7764451051977987,
       5: 2.570581835636314, 9: 2.262157162740992}


def fixture_records():
    records = []
    final_base = [0.80, 0.82, 0.79, 0.81, 0.80]
    final_treat = [0.90, 0.91, 0.89, 0.92, 0.90]
    for i, (base, treat) in enumerate(
            zip(final_base, final_treat), 1):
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
        # Missing value and failed run: retained, excluded, counted.
        {"data_origin": "development", "metric": "recall",
         "condition": "baseline", "pair_id": "d2",
         "status": "completed", "value": None},
        {"data_origin": "final", "metric": "recall",
         "condition": "treatment", "pair_id": "r6",
         "status": "failed", "value": None},
        # Valid negative outcome: retained and included.
        {"data_origin": "final", "metric": "recall",
         "condition": "treatment", "pair_id": "r7",
         "status": "negative", "value": 0.10},
        # Second metric, integer and negative values.
        {"data_origin": "final", "metric": "latency_delta",
         "condition": "baseline", "pair_id": "l1",
         "status": "completed", "value": -3},
        {"data_origin": "final", "metric": "latency_delta",
         "condition": "treatment", "pair_id": "l1",
         "status": "completed", "value": 2},
    ]
    return records


def make_bundle(**overrides):
    kwargs = {
        "data_kind": "synthetic",
        "dataset": fixture_records(),
        "definitions": {"recall": {
            "formula": "TP / (TP + FN)", "boundary": "per run",
            "unit": "ratio", "direction": "higher is better",
            "required_records": "detection records",
            "missing_policy": "unavailable, never zero"}},
        "experiment": {"title": "fictional comparison"},
        "protocol": {"steps": ["run baseline", "run treatment"],
                     "version": "1.2.0"},
        "config": {"threshold": 0.5},
        "software_versions": {"wazuh": "4.9.0.1"},
        "evidence": [{"ref": "ev-1",
                      "content": "raw fictional evidence"}],
        "limitations": ["Fictional fixture; no lab claim."],
    }
    kwargs.update(overrides)
    return reproducible_export_bundle(**kwargs)


def reseal(files):
    """Attacker recomputes every file hash and the manifest
    self-hash after editing, so hash checks alone pass."""
    files = dict(files)
    manifest = json.loads(files["manifest.json"])
    for name in list(manifest["files"]):
        if name not in files:
            del manifest["files"][name]
            continue
        content = files[name].encode("utf-8")
        manifest["files"][name] = {
            "sha256": hashlib.sha256(content).hexdigest(),
            "bytes": len(content)}
    payload = {k: v for k, v in manifest.items()
               if k != "manifest_sha256"}
    manifest["manifest_sha256"] = hashlib.sha256(json.dumps(
        payload, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()
    files["manifest.json"] = json.dumps(
        manifest, indent=2, sort_keys=True) + "\n"
    return {"files": files}


def run_script(files, dataset_name="dataset.csv", extra_args=()):
    """Run analysis.py copied alone with the dataset into an
    isolated directory: no framework, no PYTHONPATH."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "analysis.py").write_text(
            files["analysis.py"], encoding="utf-8", newline="")
        if dataset_name is not None:
            target = Path(tmp, Path(dataset_name).name)
            target.write_text(files[dataset_name],
                              encoding="utf-8", newline="")
            args = [target.name]
        else:
            # Default path: dataset.csv beside the script.
            Path(tmp, "dataset.csv").write_text(
                files["dataset.csv"], encoding="utf-8", newline="")
            args = []
        env = {k: v for k, v in os.environ.items()
               if k not in ("PYTHONPATH", "PYTHONHOME")}
        proc = subprocess.run(
            [sys.executable, "-I", "analysis.py", *args,
             *extra_args],
            cwd=tmp, capture_output=True, text=True, timeout=60,
            env=env)
        return proc


class IntegrityTestCase(unittest.TestCase):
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
            self.assertTrue(
                math.isclose(actual, expected,
                             rel_tol=1e-9, abs_tol=1e-12),
                f"{path}: {actual!r} != {expected!r}")
        else:
            self.assertEqual(actual, expected, path)


class IndependentReproductionTests(IntegrityTestCase):
    def test_script_is_stdlib_only_and_self_contained(self):
        script = make_bundle()["files"]["analysis.py"]
        tree = ast.parse(script)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0]
                                for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                imported.add((node.module or "").split(".")[0])
        self.assertNotIn("soc", imported)
        self.assertLessEqual(imported, sys.stdlib_module_names)
        # No record data embedded: only condition names/confidence.
        for leaked in ("0.80", "0.90", "ev-1", "r1"):
            self.assertNotIn(leaked, script)

    def test_script_recomputes_headline_from_csv_and_json(self):
        bundle = make_bundle()
        for dataset in ("dataset.csv", "dataset.json", None):
            proc = run_script(bundle["files"], dataset)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assert_deep_almost(
                json.loads(proc.stdout),
                bundle["headline_statistics"],
                path=str(dataset))

    def test_script_on_per_origin_dataset(self):
        bundle = make_bundle()
        proc = run_script(bundle["files"],
                          "dataset_by_origin/final.csv")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        got = json.loads(proc.stdout)
        self.assertEqual(
            {g["data_origin"] for g in got["groups"]}, {"final"})
        records = [r for r in json.loads(
            bundle["files"]["dataset.json"])["records"]
            if r["data_origin"] == "final"]
        self.assert_deep_almost(
            got, headline_statistics(records))

    def test_script_overrides_match_framework(self):
        bundle = make_bundle()
        records = json.loads(
            bundle["files"]["dataset.json"])["records"]
        proc = run_script(
            bundle["files"], "dataset.csv",
            extra_args=("--confidence", "0.99",
                        "--baseline", "treatment",
                        "--treatment", "baseline"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assert_deep_almost(
            json.loads(proc.stdout),
            headline_statistics(
                records, baseline_condition="treatment",
                treatment_condition="baseline", confidence=0.99))

    def test_independent_statistics_module_recomputation(self):
        # Separate analysis path in the test itself: csv module
        # parsing + statistics module + published t values.
        bundle = make_bundle()
        rows = list(csv.DictReader(io.StringIO(
            bundle["files"]["dataset.csv"]), strict=True))
        headline = bundle["headline_statistics"]
        groups = {}
        for row in rows:
            key = (row["data_origin"], row["metric"],
                   row["condition"])
            groups.setdefault(key, []).append(row)
        self.assertEqual(len(groups), len(headline["groups"]))
        for group in headline["groups"]:
            key = (group["data_origin"], group["metric"],
                   group["condition"])
            values = [float(r["value"]) for r in groups[key]
                      if r["value"] != ""
                      and r["status"] not in ("failed", "error")]
            self.assertEqual(group["n"], len(values), key)
            self.assertEqual(group["excluded_count"],
                             len(groups[key]) - len(values), key)
            if not values:
                self.assertIsNone(group["mean"], key)
                continue
            self.assertAlmostEqual(
                group["mean"], statistics.mean(values), places=12)
            self.assertAlmostEqual(
                group["median"], statistics.median(values),
                places=12)
            if len(values) >= 2:
                sd = statistics.stdev(values)
                self.assertAlmostEqual(
                    group["sample_sd"], sd, places=12)
                margin = T95[len(values) - 1] * sd / math.sqrt(
                    len(values))
                self.assertAlmostEqual(
                    group["mean_ci"]["low"],
                    group["mean"] - margin, places=9)
                self.assertAlmostEqual(
                    group["mean_ci"]["high"],
                    group["mean"] + margin, places=9)
        # Paired final recall, recomputed from the CSV alone.
        by_pair = {}
        for row in rows:
            if row["data_origin"] == "final" \
                    and row["metric"] == "recall" \
                    and row["value"] != "" \
                    and row["status"] != "failed":
                by_pair.setdefault(row["pair_id"], {})[
                    row["condition"]] = float(row["value"])
        diffs = [v["treatment"] - v["baseline"]
                 for v in by_pair.values()
                 if "treatment" in v and "baseline" in v]
        paired = next(p for p in headline["paired"]
                      if p["data_origin"] == "final"
                      and p["metric"] == "recall")
        self.assertEqual(paired["n_pairs"], len(diffs))
        self.assertAlmostEqual(paired["mean_difference"],
                               statistics.mean(diffs), places=12)
        self.assertAlmostEqual(paired["sd_difference"],
                               statistics.stdev(diffs), places=12)
        self.assertAlmostEqual(
            paired["cohen_dz"],
            statistics.mean(diffs) / statistics.stdev(diffs),
            places=12)

    def test_extreme_confidence_interval_reproduces(self):
        # df=1 at 99.99% confidence: t critical is ~3183, far
        # beyond a fixed +/-1000 bracket; the script must not
        # silently cap the interval.
        records = [
            {"data_origin": "final", "metric": "recall",
             "condition": "baseline", "pair_id": "r1",
             "value": 0.8},
            {"data_origin": "final", "metric": "recall",
             "condition": "baseline", "pair_id": "r2",
             "value": 0.7},
            {"data_origin": "final", "metric": "recall",
             "condition": "treatment", "pair_id": "r1",
             "value": 0.9},
            {"data_origin": "final", "metric": "recall",
             "condition": "treatment", "pair_id": "r2",
             "value": 1.0}]
        bundle = reproducible_export_bundle(
            data_kind="synthetic", dataset=records,
            confidence=0.9999)
        group = bundle["headline_statistics"]["groups"][0]
        self.assertLess(group["mean_ci"]["low"], -100)
        proc = run_script(bundle["files"], "dataset.csv")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assert_deep_almost(
            json.loads(proc.stdout),
            bundle["headline_statistics"])

    def test_guard_character_labels_reproduce(self):
        # Labels starting with =, +, - or @ are formula-guarded
        # in CSV; the script must still group them identically
        # to the JSON path and the exported headline.
        records = []
        for i, (base, treat) in enumerate(
                [(0.8, 0.9), (0.7, 1.0)], 1):
            records.append({
                "data_origin": "final", "metric": "-recall",
                "condition": "=baseline", "pair_id": f"-r{i}",
                "status": "completed", "value": base})
            records.append({
                "data_origin": "final", "metric": "-recall",
                "condition": "@treatment", "pair_id": f"-r{i}",
                "status": "completed", "value": treat})
        bundle = reproducible_export_bundle(
            data_kind="synthetic", dataset=records,
            baseline_condition="=baseline",
            treatment_condition="@treatment")
        for dataset in ("dataset.csv", "dataset.json"):
            proc = run_script(bundle["files"], dataset)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assert_deep_almost(
                json.loads(proc.stdout),
                bundle["headline_statistics"], path=dataset)
        self.assertTrue(verify_bundle(bundle)["ok"])

    def test_ambiguous_and_invalid_pair_conditions_refused(self):
        records = fixture_records()
        for kwargs in (
                {"baseline_condition": "'-baseline"},
                {"baseline_condition": "same",
                 "treatment_condition": "same"},
                {"baseline_condition": "  "},
                {"treatment_condition": ""},
                {"confidence": 1.0},
                {"confidence": True}):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                reproducible_export_bundle(
                    data_kind="synthetic", dataset=records,
                    **kwargs)
        ambiguous = [{**records[0], "metric": "'-recall"}]
        with self.assertRaises(ValueError):
            reproducible_export_bundle(
                data_kind="synthetic", dataset=ambiguous)
        with self.assertRaises(ValueError):
            analysis_script_text(baseline_condition="x",
                                 treatment_condition="x")

    def test_empty_single_and_failed_only_datasets(self):
        for records in (
                [],
                [{"data_origin": "final", "metric": "recall",
                  "condition": "baseline", "pair_id": "r1",
                  "status": "completed", "value": 0.5}],
                [{"data_origin": "pilot", "metric": "recall",
                  "condition": "baseline", "pair_id": "p1",
                  "status": "failed", "value": None},
                 {"data_origin": "pilot", "metric": "recall",
                  "condition": "treatment", "pair_id": "p1",
                  "status": "failed", "value": 0.9}],
                # Zero-variance differences: dz undefined, not inf.
                [{"data_origin": "final", "metric": "recall",
                  "condition": "baseline", "pair_id": "r1",
                  "value": 0.5},
                 {"data_origin": "final", "metric": "recall",
                  "condition": "treatment", "pair_id": "r1",
                  "value": 0.6},
                 {"data_origin": "final", "metric": "recall",
                  "condition": "baseline", "pair_id": "r2",
                  "value": 0.5},
                 {"data_origin": "final", "metric": "recall",
                  "condition": "treatment", "pair_id": "r2",
                  "value": 0.6}]):
            bundle = reproducible_export_bundle(
                data_kind="synthetic", dataset=records)
            proc = run_script(bundle["files"], "dataset.csv")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assert_deep_almost(
                json.loads(proc.stdout),
                bundle["headline_statistics"])
            self.assertTrue(verify_bundle(bundle)["ok"],
                            verify_bundle(bundle))

    def test_script_rejects_malformed_dataset_loudly(self):
        bundle = make_bundle()
        cases = {
            "missing column": "data_origin,metric\nfinal,recall\n",
            "bad origin": (
                "data_origin,metric,condition,status,pair_id,"
                "value\nproduction,recall,baseline,completed,"
                "r1,0.5\n"),
            "empty metric": (
                "data_origin,metric,condition,status,pair_id,"
                "value\nfinal,,baseline,completed,r1,0.5\n"),
            "duplicate pair": (
                "data_origin,metric,condition,status,pair_id,"
                "value\nfinal,recall,baseline,completed,r1,0.5\n"
                "final,recall,baseline,completed,r1,0.6\n"),
            "overflow": (
                "data_origin,metric,condition,status,pair_id,"
                "value\nfinal,recall,baseline,completed,r1,"
                "1e308\nfinal,recall,baseline,completed,r2,"
                "1e308\n"),
        }
        for label, text in cases.items():
            files = dict(bundle["files"])
            files["dataset.csv"] = text
            proc = run_script(files, "dataset.csv")
            self.assertNotEqual(proc.returncode, 0, label)
            self.assertNotIn("Traceback", proc.stderr, label)
        with self.assertRaises(ValueError):
            reproducible_export_bundle(
                data_kind="synthetic",
                dataset=[{"data_origin": "final", "metric": "m",
                          "condition": "baseline",
                          "pair_id": "r1", "value": 1e308},
                         {"data_origin": "final", "metric": "m",
                          "condition": "baseline",
                          "pair_id": "r2", "value": 1e308}])

    def test_unicode_and_punctuation_labels_reproduce(self):
        records = [
            {"data_origin": "final", "metric": "récafé, \"x\"",
             "condition": "base\nline", "pair_id": "r,1",
             "status": "completed", "value": 0.8,
             "note": "comma, quote \" and\r\nCRLF"},
            {"data_origin": "final", "metric": "récafé, \"x\"",
             "condition": "treat\tment", "pair_id": "r,1",
             "status": "completed", "value": 0.9,
             "note": "snowman ☃"}]
        bundle = reproducible_export_bundle(
            data_kind="synthetic", dataset=records,
            baseline_condition="base\nline",
            treatment_condition="treat\tment")
        for dataset in ("dataset.csv", "dataset.json"):
            proc = run_script(bundle["files"], dataset)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assert_deep_almost(
                json.loads(proc.stdout),
                bundle["headline_statistics"], path=dataset)
        self.assertTrue(verify_bundle(bundle)["ok"])


def decode_csv_cell(text):
    """Documented CSV encoding, decoded by the independent
    reader: formula guard, true/false, empty for missing,
    JSON for lists/objects, plain numbers otherwise."""
    if len(text) > 1 and text[0] == "'" and text[1] in "=+-@":
        text = text[1:]
    if text == "":
        return None
    if text in ("true", "false"):
        return text == "true"
    if text[:1] in "[{":
        return json.loads(text)
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


class CsvRoundTripTests(IntegrityTestCase):
    def test_dataset_csv_round_trips_types_and_values(self):
        records = fixture_records()
        records[0] = {**records[0],
                      "count": -5, "flag": True, "other_flag": False,
                      "nothing": None, "empty": "",
                      "ratio": 0.25, "big": 12345678901234567890,
                      "tags": ["a", "b,c"], "nested": {"x": 1},
                      "label": "-hello, \"q\"\nline2",
                      "code": "0123", "version": "4.9.0.1",
                      "tool_versions": {"wazuh": "4.9.0.1"}}
        bundle = make_bundle(dataset=records)
        json_records = json.loads(
            bundle["files"]["dataset.json"])["records"]
        rows = list(csv.DictReader(io.StringIO(
            bundle["files"]["dataset.csv"]), strict=True))
        self.assertEqual(len(rows), len(json_records))
        for row, record in zip(rows, json_records):
            self.assertEqual(row["data_kind"], "synthetic")
            for field in ("data_origin", "record_id", "pair_id",
                          "metric", "condition", "status"):
                expected = record.get(field)
                self.assertEqual(
                    decode_csv_cell(row[field]),
                    expected if expected not in ("",) else None,
                    field)
            if record["value"] is None:
                self.assertEqual(row["value"], "")
            else:
                # Exact binary float round-trip via repr.
                self.assertEqual(float(row["value"]),
                                 float(record["value"]))
            self.assertEqual(
                decode_csv_cell(row["evidence_refs"]),
                record.get("evidence_refs"))
        first = rows[0]
        self.assertEqual(decode_csv_cell(first["count"]), -5)
        self.assertIs(decode_csv_cell(first["flag"]), True)
        self.assertIs(decode_csv_cell(first["other_flag"]), False)
        self.assertIsNone(decode_csv_cell(first["nothing"]))
        # Empty string and missing share the empty CSV cell;
        # JSON remains authoritative for that distinction.
        self.assertEqual(first["empty"], "")
        self.assertEqual(json_records[0]["empty"], "")
        self.assertIsNone(json_records[0]["nothing"])
        self.assertEqual(decode_csv_cell(first["ratio"]), 0.25)
        self.assertEqual(decode_csv_cell(first["big"]),
                         12345678901234567890)
        self.assertEqual(decode_csv_cell(first["tags"]),
                         ["a", "b,c"])
        self.assertEqual(decode_csv_cell(first["nested"]),
                         {"x": 1})
        self.assertEqual(decode_csv_cell(first["label"]),
                         "-hello, \"q\"\nline2")
        # A numeric-looking string stays a string cell.
        self.assertEqual(first["code"], "0123")
        # Version-shaped values agree between CSV and JSON
        # (a blind text sweep used to redact only the CSV).
        self.assertEqual(first["version"], "4.9.0.1")
        self.assertEqual(decode_csv_cell(first["tool_versions"]),
                         {"wazuh": "4.9.0.1"})
        self.assertTrue(verify_bundle(bundle)["ok"])

    def test_negative_zero_and_int_values(self):
        records = [
            {"data_origin": "final", "metric": "delta",
             "condition": "baseline", "pair_id": "r1",
             "value": -0.0},
            {"data_origin": "final", "metric": "delta",
             "condition": "treatment", "pair_id": "r1",
             "value": 3}]
        bundle = reproducible_export_bundle(
            data_kind="synthetic", dataset=records)
        rows = list(csv.DictReader(io.StringIO(
            bundle["files"]["dataset.csv"]), strict=True))
        self.assertEqual(rows[0]["value"], "-0.0")
        self.assertLess(math.copysign(1.0, float(rows[0]["value"])),
                        0)
        self.assertEqual(float(rows[1]["value"]), 3.0)

    def test_definitions_and_measurements_csv_round_trip(self):
        bundle = export_bundle(
            data_kind="synthetic",
            raw_measurements=[{"record_id": "inc-1",
                               "detected": True, "score": -1.5}],
            metrics={
                "precision": {"value": 0.75, "unit": "ratio",
                              "status": "available",
                              "numerator": 3, "denominator": 4,
                              "sample_count": 4,
                              "excluded_count": 0,
                              "evidence_refs": ["ev-1"]},
                "mttd": {"value": None, "unit": "seconds",
                         "status": "unavailable",
                         "undefined_reason": "no detections"}},
            definitions={"=recall": {
                "formula": "=TP/(TP+FN)", "boundary": "per run",
                "unit": "ratio", "direction": "higher",
                "required_records": 3,
                "missing_policy": "unavailable"}})
        rows = {decode_csv_cell(r["metric"]): r
                for r in csv.DictReader(io.StringIO(
                    bundle["files"]["measurements.csv"]),
                    strict=True)}
        self.assertEqual(float(rows["precision"]["value"]), 0.75)
        self.assertEqual(rows["mttd"]["value"], "")
        self.assertEqual(rows["mttd"]["status"], "unavailable")
        self.assertEqual(rows["mttd"]["undefined_reason"],
                         "no detections")
        definitions = list(csv.DictReader(io.StringIO(
            bundle["files"]["metric_definitions.csv"]),
            strict=True))
        self.assertEqual(decode_csv_cell(definitions[0]["metric"]),
                         "=recall")
        self.assertEqual(
            decode_csv_cell(definitions[0]["formula"]),
            "=TP/(TP+FN)")
        self.assertEqual(
            decode_csv_cell(definitions[0]["required_records"]), 3)
        raw_rows = list(csv.DictReader(io.StringIO(
            bundle["files"]["raw_measurements.csv"]), strict=True))
        self.assertIs(decode_csv_cell(raw_rows[0]["detected"]),
                      True)
        self.assertEqual(decode_csv_cell(raw_rows[0]["score"]),
                         -1.5)
        self.assertTrue(verify_bundle(bundle)["ok"],
                        verify_bundle(bundle))

    def test_structural_normalisation_keeps_bundle_valid(self):
        # Non-finite extras, int keys, tuples, lone surrogates
        # and bytes must not produce invalid JSON, a crash, or
        # CSV/JSON disagreement.
        records = [{**fixture_records()[0],
                    7: "seven", "extra_nan": float("nan"),
                    "extra_inf": float("inf"),
                    "pair": (1, 2), "note": "bad \ud800 text",
                    "blob": b"plain bytes"}]
        bundle = make_bundle(dataset=records,
                             config={"threshold": float("nan")})
        for name, content in bundle["files"].items():
            content.encode("utf-8")  # encodable, no surrogates
            if name.endswith(".json"):
                json.loads(
                    content,
                    parse_constant=lambda c: (_ for _ in ()).throw(
                        ValueError(c)))
                self.assertNotIn("NaN", content, name)
                self.assertNotIn("Infinity", content, name)
        record = json.loads(
            bundle["files"]["dataset.json"])["records"][0]
        self.assertEqual(record["7"], "seven")
        self.assertIsNone(record["extra_nan"])
        self.assertIsNone(record["extra_inf"])
        self.assertEqual(record["pair"], [1, 2])
        rows = list(csv.DictReader(io.StringIO(
            bundle["files"]["dataset.csv"]), strict=True))
        self.assertEqual(rows[0]["7"], "seven")
        self.assertEqual(rows[0]["extra_nan"], "")
        self.assertTrue(verify_bundle(bundle)["ok"],
                        verify_bundle(bundle))

    def test_written_bytes_match_manifest_hashes(self):
        bundle = make_bundle()
        with tempfile.TemporaryDirectory() as tmp:
            written = write_bundle(bundle, tmp)
            self.assertEqual(written, sorted(bundle["files"]))
            for name in written:
                self.assertEqual(
                    Path(tmp, name).read_bytes(),
                    bundle["files"][name].encode("utf-8"), name)
            self.assertTrue(verify_bundle(tmp)["ok"])

    def test_svg_xmlns_survives_export(self):
        bundle = export_bundle(data_kind="synthetic")
        self.assertIn('xmlns="http://www.w3.org/2000/svg"',
                      bundle["files"]["plots/latency.svg"])
        self.assertTrue(verify_bundle(bundle)["ok"])


class ManifestTamperTests(IntegrityTestCase):
    def test_untouched_bundles_verify(self):
        for bundle in (make_bundle(),
                       export_bundle(data_kind="lab")):
            result = verify_bundle(bundle)
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["missing"], [])
            self.assertEqual(result["mismatches"], [])
            self.assertEqual(result["extra_files"], [])
            self.assertEqual(result["manifest_errors"], [])

    def test_simple_tamper_of_every_file_detected(self):
        bundle = make_bundle()
        for name in bundle["files"]:
            if name == "manifest.json":
                continue
            files = dict(bundle["files"])
            files[name] = files[name] + "tampered\n"
            result = verify_bundle({"files": files})
            self.assertFalse(result["ok"], name)
            self.assertIn(name,
                          [m["file"] for m in
                           result["mismatches"]], name)

    def test_missing_extra_and_manifest_edits_detected(self):
        bundle = make_bundle()
        files = dict(bundle["files"])
        del files["dataset.csv"]
        self.assertFalse(verify_bundle({"files": files})["ok"])
        files = dict(bundle["files"])
        files["extra.txt"] = "unlisted\n"
        result = verify_bundle({"files": files})
        self.assertFalse(result["ok"])
        self.assertEqual(result["extra_files"], ["extra.txt"])
        # Manifest metadata edit without resealing.
        files = dict(bundle["files"])
        manifest = json.loads(files["manifest.json"])
        manifest["record_count"] = 999
        files["manifest.json"] = json.dumps(manifest)
        self.assertFalse(verify_bundle({"files": files})["ok"])
        # Self-hash removed, then resealed file hashes only.
        files = dict(bundle["files"])
        manifest = json.loads(files["manifest.json"])
        del manifest["manifest_sha256"]
        files["manifest.json"] = json.dumps(manifest)
        result = verify_bundle({"files": files})
        self.assertFalse(result["ok"])
        self.assertTrue(any("manifest_sha256" in e
                            for e in result["manifest_errors"]))

    def test_resealed_tampering_detected_by_consistency(self):
        bundle = make_bundle()
        mutations = {
            "dataset.csv": lambda c: c.replace("0.8", "0.1", 1),
            "dataset_by_origin/final.csv":
                lambda c: c.replace("0.8", "0.1", 1),
            "dataset_by_origin/final.json":
                lambda c: c.replace("0.8", "0.1", 1),
            "dataset.json": lambda c: c.replace("0.8", "0.1", 1),
            "headline_statistics.json":
                lambda c: c.replace("0.804", "0.104", 1),
            "analysis.py": lambda c: c + "# tampered\n",
            "metric_definitions.csv": lambda c: c + "x,y\n",
            "limitations.txt": lambda c: "no limitations\n",
            "reproduce.txt": lambda c: "trust me\n",
            "evidence_manifest.json": lambda c: c.replace(
                '"ref": "ev-1"',
                '"ref": "ev-1", "content": "raw secret"'),
            "experiment.json": lambda c: c.replace(
                '"threshold": 0.5',
                '"threshold": 0.5, "note": '
                '"password=hunter2-fixture"'),
        }
        for name, mutate in mutations.items():
            files = dict(bundle["files"])
            files[name] = mutate(files[name])
            self.assertNotEqual(files[name], bundle["files"][name],
                                name)
            result = verify_bundle(reseal(files))
            self.assertFalse(result["ok"], name)
            self.assertTrue(result["manifest_errors"], name)
        # Deleting a required file with its entry, resealed.
        files = dict(bundle["files"])
        del files["analysis.py"]
        self.assertFalse(verify_bundle(reseal(files))["ok"])
        # Flipping redaction off without the warning, resealed.
        files = dict(bundle["files"])
        manifest = json.loads(files["manifest.json"])
        manifest["redaction"]["applied"] = False
        files["manifest.json"] = json.dumps(manifest)
        self.assertFalse(verify_bundle(reseal(files))["ok"])

    def test_resealed_tampering_of_research_bundle(self):
        bundle = export_bundle(
            data_kind="synthetic",
            raw_measurements=[{"record_id": "inc-1", "score": 1}],
            metrics={"precision": {"value": 0.75, "unit": "ratio",
                                   "status": "available"}},
            comparison={"baseline_metrics": ["precision"],
                        "comparisons": {}},
            statistics={"note": "paired"},
            comparative_series={"baseline": [0.8, 0.82]})
        self.assertTrue(verify_bundle(bundle)["ok"],
                        verify_bundle(bundle))
        for name in ("raw_measurements.csv", "measurements.csv",
                     "metric_definitions.csv",
                     "plots/latency.svg",
                     "plots/comparative_precision.svg"):
            files = dict(bundle["files"])
            files[name] = files[name].replace("0.75", "0.15") \
                if "0.75" in files[name] \
                else files[name] + "tampered\n"
            self.assertFalse(verify_bundle(reseal(files))["ok"],
                             name)
        for name in ("comparison.json", "statistics.json",
                     "plots/comparative_line.svg",
                     "plots/comparative_precision.svg"):
            files = dict(bundle["files"])
            del files[name]
            self.assertFalse(verify_bundle(reseal(files))["ok"],
                             name)

    def test_invalid_json_tokens_and_duplicate_keys_detected(self):
        bundle = make_bundle()
        for payload in ('{"data_kind": "synthetic", '
                        '"records": NaN}',
                        '{"data_kind": "synthetic", '
                        '"data_kind": "lab", "records": []}'):
            files = dict(bundle["files"])
            files["dataset.json"] = payload
            self.assertFalse(verify_bundle(reseal(files))["ok"],
                             payload)

    def test_fully_consistent_reseal_is_documented_limit(self):
        # A self-hash is not a signature: an attacker who edits
        # the dataset, headline, CSVs and manifest consistently
        # cannot be detected from the bundle alone. The defence
        # is keeping the original manifest hash (or signing it)
        # separately -- which does change.
        bundle = make_bundle()
        records = fixture_records()
        records[0] = {**records[0], "value": 0.10}
        forged = make_bundle(dataset=records)
        self.assertTrue(verify_bundle(forged)["ok"])
        self.assertNotEqual(
            forged["manifest"]["manifest_sha256"],
            bundle["manifest"]["manifest_sha256"])


SECRETS = [
    "hunter2-fixture-9x",
    "AKIAIOSFODNN7EXAMPLE",
    "10.24.8.15",
    "fe80::1ff:fe23:4567",
    "victim-pc-07.lab.local",
    "victim.lab",
    "DESKTOP-FIXTURE1",
    "student.fixture@example.edu",
    "STU-2027-0042",
    "dXNlcjpwYXNzd29yZA==",
]
SECRET_FRAGMENTS = ["hunter2", "victim", "student.fixture",
                    "STU-2027", "AKIAIOSF", "10.24.8.15",
                    "fe80::", "DESKTOP-FIXTURE1"]


class RedactionRecheckTests(IntegrityTestCase):
    def assert_no_secrets(self, bundle, categories=(
            "credential", "ip", "hostname", "email",
            "student_id")):
        for name, content in bundle["files"].items():
            for secret in SECRETS + SECRET_FRAGMENTS:
                self.assertNotIn(secret, content,
                                 f"{secret} in {name}")
        report = bundle["manifest"]["redaction"]
        self.assertTrue(report["applied"])
        for category in categories:
            self.assertGreaterEqual(
                report["counts_by_category"].get(category, 0), 1,
                category)

    def test_planted_secrets_absent_from_every_file(self):
        note = (
            "password=hunter2-fixture-9x key "
            "AKIAIOSFODNN7EXAMPLE from 10.24.8.15 and "
            "fe80::1ff:fe23:4567 on victim-pc-07.lab.local "
            "and victim.lab host: DESKTOP-FIXTURE1 reported by "
            "student.fixture@example.edu STU-2027-0042 "
            "student-2027-0042 Authorization: Basic "
            "dXNlcjpwYXNzd29yZA==")
        records = fixture_records()
        records[0] = {
            **records[0], "note": note,
            "auth": "hunter2-fixture-9x",
            "access_key": "hunter2-fixture-9x",
            "session_id": "hunter2-fixture-9x",
            "cookie": "hunter2-fixture-9x",
            "passphrase": "hunter2-fixture-9x",
            "ssh_key": "hunter2-fixture-9x",
            "user": "student.fixture@example.edu",
            "nested": {"deep": [note]},
            "10.24.8.15": "key is an ip",
            "student.fixture@example.edu": "key is an email",
        }
        bundle = make_bundle(
            dataset=records,
            definitions={"recall": {
                "formula": note, "boundary": note,
                "unit": "10.24.8.15", "direction": note,
                "required_records": "detection records",
                "missing_policy": "unavailable, never zero"},
                "victim-pc-07.lab.local": {
                    "formula": "x", "boundary": "y",
                    "unit": "ratio", "direction": "higher",
                    "required_records": "r",
                    "missing_policy": "unavailable"}},
            experiment={"title": note,
                        "operator_email":
                            "student.fixture@example.edu",
                        "hostname": "victim-pc-07.lab.local"},
            protocol={"steps": [note], "version": "1.2.0"},
            config={"threshold": 0.5,
                    "password": "hunter2-fixture-9x",
                    "endpoint": "victim-pc-07.lab.local"},
            software_versions={
                "wazuh": "4.9.0.1",
                "10.24.8.15": "key is an ip",
                "tool": "student.fixture@example.edu",
                "other": "password=hunter2-fixture-9x"},
            evidence=[{"ref": "10.24.8.15",
                       "description": note,
                       "details": {"content":
                                   "hunter2-fixture-9x"}}],
            limitations=[note])
        self.assert_no_secrets(bundle)
        # Redaction did not break reproduction or verification.
        proc = run_script(bundle["files"], "dataset.csv")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assert_deep_almost(json.loads(proc.stdout),
                                bundle["headline_statistics"])
        self.assertTrue(verify_bundle(bundle)["ok"],
                        verify_bundle(bundle))
        # Version-shaped values survive as versions.
        experiment = json.loads(bundle["files"]["experiment.json"])
        self.assertEqual(
            experiment["software_versions"]["wazuh"], "4.9.0.1")

    def test_planted_secrets_in_labels_and_conditions(self):
        # Metric / condition / status / pair_id / record_id are
        # labels, not exempt from redaction: an IP used as a
        # metric name is an address, not a version.
        records = [
            {"data_origin": "final", "metric": "10.24.8.15",
             "condition": "victim-pc-07.lab.local",
             "pair_id": "STU-2027-0042",
             "record_id": "student.fixture@example.edu",
             "status": "10.24.8.15", "value": 0.8},
            {"data_origin": "final", "metric": "10.24.8.15",
             "condition": "treatment",
             "pair_id": "STU-2027-0042",
             "record_id": "inc-2", "status": "completed",
             "value": 0.9}]
        bundle = reproducible_export_bundle(
            data_kind="synthetic", dataset=records,
            baseline_condition="victim-pc-07.lab.local",
            treatment_condition="treatment")
        self.assert_no_secrets(
            bundle, categories=("ip", "hostname", "email",
                                "student_id"))
        proc = run_script(bundle["files"], "dataset.csv")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assert_deep_almost(json.loads(proc.stdout),
                                bundle["headline_statistics"])
        self.assertTrue(verify_bundle(bundle)["ok"],
                        verify_bundle(bundle))

    def test_planted_secrets_in_research_bundle(self):
        note = ("password=hunter2-fixture-9x from 10.24.8.15 "
                "victim-pc-07.lab.local "
                "student.fixture@example.edu STU-2027-0042 "
                "AKIAIOSFODNN7EXAMPLE fe80::1ff:fe23:4567 "
                "DESKTOP-FIXTURE1")
        bundle = export_bundle(
            data_kind="synthetic",
            raw_measurements=[{"record_id": "inc-1",
                               "note": note,
                               "hostname":
                                   "victim-pc-07.lab.local"}],
            metrics={"precision": {
                "value": None, "unit": "ratio",
                "status": "unavailable",
                "undefined_reason": note}},
            metadata={"operator_note": note},
            versions={"wazuh": "4.9.0.1", "tool": note},
            evidence_refs=[note],
            comparison={"baseline_metrics": ["precision"],
                        "comparisons": {}, "note": note},
            statistics={"note": note},
            comparative_series={
                "victim-pc-07.lab.local": [0.8, 0.82]},
            limitations=[note])
        self.assert_no_secrets(bundle)
        self.assertTrue(verify_bundle(bundle)["ok"],
                        verify_bundle(bundle))

    def test_redaction_forms_and_innocent_text(self):
        for text in ("x victim.lab y",
                     "x victim.example.xyz y",
                     "x victim.example.co.uk y",
                     "x DESKTOP-FIXTURE1 y",
                     "x student-2027-0042 y",
                     "x student id 20270042 y",
                     "Basic dXNlcjpwYXNzd29yZA== end",
                     "x fe80::1%eth0 y",
                     "password hunter2-fixture",
                     "auth: hunter2-fixture"):
            redacted, counts = redact_text(text)
            self.assertIn("[REDACTED:", redacted, text)
            self.assertTrue(counts, text)
        for text in ("at 10:02:00 on 2027-01-01",
                     "see measurements.csv, analysis.py, "
                     "headline_statistics.json, limitations.txt",
                     "host: victim, role sensor",
                     "password policy applies; password reset "
                     "required",
                     "basic authentication is used",
                     "precision 0.5, recall 2/3"):
            redacted, counts = redact_text(text)
            self.assertEqual(redacted, text)
            self.assertEqual(counts, {})
        redacted, _ = redact_obj({
            "auth": "hunter2-fixture",
            "access_key": "hunter2-fixture",
            "session_id": "hunter2-fixture",
            "cookie": "hunter2-fixture",
            "passphrase": "hunter2-fixture",
            "user": "analyst-fixture",
            "author": "sai",
            "user_count": 3,
            "session_count": 2,
            "metric": "10.24.8.15",
            "status": "10.24.8.15",
            "version": "4.9.0.1",
            "framework_versions": {"wazuh": "4.9.0.1"}})
        for key in ("auth", "access_key", "session_id", "cookie",
                    "passphrase", "user", "metric", "status"):
            self.assertTrue(
                redacted[key].startswith("[REDACTED:"), key)
        self.assertEqual(redacted["author"], "sai")
        self.assertEqual(redacted["user_count"], 3)
        self.assertEqual(redacted["session_count"], 2)
        self.assertEqual(redacted["version"], "4.9.0.1")
        self.assertEqual(
            redacted["framework_versions"]["wazuh"], "4.9.0.1")

    def test_evidence_content_hashed_never_exported(self):
        bundle = make_bundle(evidence=[
            {"ref": "ev-1",
             "details": {"content": "hunter2-fixture-9x"}},
            {"ref": "ev-2", "content": b"binary\x00evidence"}])
        evidence = json.loads(
            bundle["files"]["evidence_manifest.json"])["evidence"]
        nested = evidence[0]["details"]
        self.assertEqual(nested["sha256"], hashlib.sha256(
            b"hunter2-fixture-9x").hexdigest())
        self.assertFalse(nested["content_exported"])
        self.assertNotIn("content", nested)
        self.assertNotIn("hunter2", json.dumps(evidence))
        with self.assertRaises(ValueError):
            make_bundle(evidence=[{
                "ref": "ev", "details": {
                    "content": "x", "sha256": "b" * 64}}])

    def test_redaction_disabled_is_flagged_not_hidden(self):
        records = [{**fixture_records()[0],
                    "note": "password=hunter2-fixture-9x"}]
        bundle = make_bundle(dataset=records, redact=False)
        report = bundle["manifest"]["redaction"]
        self.assertFalse(report["applied"])
        self.assertIn("disabled", report["warning"])
        # Integrity still verifies; confidentiality does not --
        # that is exactly what the warning records.
        self.assertTrue(verify_bundle(bundle)["ok"])
        self.assertIn("hunter2-fixture-9x",
                      bundle["files"]["dataset.json"])


if __name__ == "__main__":
    unittest.main()
