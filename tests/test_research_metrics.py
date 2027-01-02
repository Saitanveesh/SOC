"""Research metrics tests. All records are fictional/supplied."""

import csv
import io
import json
import unittest

import helpers  # noqa: F401  (path setup)
from soc.research_metrics import (
    compute_research_metrics,
    confusion_metrics,
    control_effectiveness,
    coverage_metrics,
    dataset_hash,
    detection_metrics,
    experiment_config,
    export_dataset,
    mttd,
    mttr,
    rate_metric,
    reconstruction_accuracy,
    recovery_time,
    resource_use_summary,
    scalability_summary,
    twin_sync_accuracy,
)

RECORDS = [
    {"label": "positive", "detected": True,
     "event_at": "2027-01-01T10:00:00+00:00",
     "detected_at": "2027-01-01T10:02:00+00:00",
     "responded_at": "2027-01-01T10:12:00+00:00",
     "recovered_at": "2027-01-01T11:02:00+00:00"},
    {"label": "positive", "detected": False},
    {"label": "negative", "detected": True},
    {"label": "negative", "detected": False},
]


class LabelTests(unittest.TestCase):
    def test_data_kind_mandatory_everywhere(self):
        for call in (
            lambda: rate_metric(1, 2, data_kind=None),
            lambda: confusion_metrics(1, 0, 0, 1, data_kind="real"),
            lambda: detection_metrics(RECORDS, data_kind=""),
            lambda: coverage_metrics(covered=1, total=2,
                                     data_kind="prod"),
            lambda: export_dataset(RECORDS, data_kind=None),
            lambda: compute_research_metrics({}, data_kind="mixed"),
        ):
            with self.assertRaises(ValueError):
                call()

    def test_label_on_result_and_submetrics(self):
        result = detection_metrics(RECORDS, data_kind="synthetic")
        self.assertEqual(result["data_kind"], "synthetic")
        self.assertIn("not a lab measurement", result["data_label"])
        self.assertEqual(result["precision"]["data_kind"], "synthetic")
        self.assertEqual(result["mttd"]["data_kind"], "synthetic")


class ConfusionTests(unittest.TestCase):
    def test_rates_from_records(self):
        result = detection_metrics(RECORDS, data_kind="lab")
        self.assertEqual(result["counts"],
                         {"tp": 1, "fp": 1, "fn": 1, "tn": 1,
                          "total": 4})
        for key in ("precision", "recall", "false_positive_rate",
                    "false_negative_rate", "specificity", "accuracy",
                    "f1"):
            self.assertEqual(result[key]["value"], 0.5, key)
            self.assertIsNone(result[key]["undefined_reason"], key)
        self.assertEqual(result["mttd"]["value"], 120.0)
        self.assertEqual(result["mttr"]["value"], 600.0)
        self.assertEqual(result["recovery_time"]["value"], 3600.0)

    def test_undefined_rates_are_none_with_reason_not_zero(self):
        # No detections claimed, no actual negatives, nothing at all.
        result = confusion_metrics(0, 0, 3, 0, data_kind="synthetic")
        self.assertIsNone(result["precision"]["value"])
        self.assertIn("precision is undefined",
                      result["precision"]["undefined_reason"])
        self.assertEqual(result["recall"]["value"], 0.0)  # measured
        self.assertIsNone(result["false_positive_rate"]["value"])
        self.assertIsNone(result["f1"]["value"])
        empty = confusion_metrics(0, 0, 0, 0, data_kind="lab")
        for key in ("precision", "recall", "accuracy", "f1"):
            self.assertIsNone(empty[key]["value"], key)
            self.assertTrue(empty[key]["undefined_reason"], key)

    def test_bad_records_raise_instead_of_dropping(self):
        with self.assertRaises(ValueError):
            detection_metrics([{"label": "positive"}],
                              data_kind="lab")
        with self.assertRaises(ValueError):
            confusion_metrics(-1, 0, 0, 0, data_kind="lab")
        outcome = detection_metrics(
            [{"outcome": "tp"}, {"outcome": "tn"}], data_kind="lab")
        self.assertEqual(outcome["accuracy"]["value"], 1.0)


class TimeTests(unittest.TestCase):
    def test_excluded_and_empty(self):
        result = mttd([{"detection_seconds": 30},
                       {"detection_seconds": -5},
                       {"event_at": "not-a-time"}], data_kind="lab")
        self.assertEqual(result["value"], 30.0)
        self.assertEqual(result["excluded_count"], 2)
        empty = mttr([], data_kind="synthetic")
        self.assertIsNone(empty["value"])
        self.assertEqual(empty["sample_count"], 0)
        self.assertIn("no usable", empty["undefined_reason"])
        direct = recovery_time([60, 120], data_kind="lab")
        self.assertEqual(direct["mean_seconds"], 90.0)
        self.assertEqual(direct["p95_seconds"], 120.0)


class CoverageReconstructionTwinControlTests(unittest.TestCase):
    def test_coverage_per_technique(self):
        result = coverage_metrics(
            [{"technique": "T1", "covered": True},
             {"technique": "T1", "covered": False},
             {"technique": "T2", "covered": True}],
            data_kind="synthetic")
        self.assertEqual(result["coverage"]["value"], round(2 / 3, 4))
        self.assertEqual(
            result["per_technique"]["T1"]["value"], 0.5)
        empty = coverage_metrics([], data_kind="lab")
        self.assertIsNone(empty["coverage"]["value"])
        self.assertTrue(empty["coverage"]["undefined_reason"])
        with self.assertRaises(ValueError):
            coverage_metrics(covered=3, total=2, data_kind="lab")

    def test_reconstruction_and_twin(self):
        result = reconstruction_accuracy(
            [["a", "b"], ["b", "c"], ["b", "c"], ["x", "y"]],
            [["a", "b"], ["b", "c"], ["c", "d"]],
            data_kind="synthetic")
        # Duplicates count against precision: 2 matched of 4 returned.
        self.assertEqual(result["precision"]["value"], 0.5)
        self.assertEqual(result["recall"]["value"], round(2 / 3, 4))
        self.assertEqual(result["missing"], [["c", "d"]])
        self.assertEqual(result["extra"], [["x", "y"]])
        none_found = reconstruction_accuracy(
            [], [["a", "b"]], data_kind="lab")
        self.assertIsNone(none_found["precision"]["value"])
        self.assertEqual(none_found["recall"]["value"], 0.0)

        twin = twin_sync_accuracy(
            {"roles": ["victim", "sensor"],
             "edges": [["sensor", "victim"]]},
            {"roles": ["victim", "sensor", "monitor"],
             "edges": [["sensor", "victim"]]},
            data_kind="lab")
        self.assertEqual(twin["precision"]["value"], 1.0)
        self.assertEqual(twin["recall"]["value"], round(2 / 3, 4))
        self.assertEqual(twin["edges"]["accuracy"]["value"], 1.0)
        no_edges = twin_sync_accuracy(["victim"], ["victim"],
                                      data_kind="lab")
        self.assertIsNone(no_edges["edges"]["value"])
        self.assertIn("undefined",
                      no_edges["edges"]["undefined_reason"])

    def test_control_effectiveness_untested_is_undefined(self):
        result = control_effectiveness(
            [{"control_id": "C1", "tested": True, "effective": True},
             {"control_id": "C1", "tested": True, "effective": False},
             {"control_id": "C2", "tested": False}],
            data_kind="lab")
        self.assertEqual(result["effectiveness"]["value"], 0.5)
        self.assertIsNone(result["per_control"]["C2"]["value"])
        self.assertIn("not tested",
                      result["per_control"]["C2"]["undefined_reason"])
        with self.assertRaises(ValueError):
            control_effectiveness(
                [{"control_id": "C3", "effective": True}],
                data_kind="lab")


class ResourceScalabilityTests(unittest.TestCase):
    def test_resource_summary_missing_fields(self):
        result = resource_use_summary(
            [{"cpu_percent": 10, "memory_mb": 100,
              "duration_seconds": 2},
             {"cpu_percent": 30, "rss_mb": 300, "latency_ms": 4000}],
            data_kind="synthetic")
        self.assertEqual(result["cpu_percent"]["value"], 20.0)
        self.assertEqual(result["memory_mb"]["value"], 200.0)
        self.assertEqual(result["duration_seconds"]["value"], 3.0)
        empty = resource_use_summary([], data_kind="lab")
        self.assertIsNone(empty["cpu_percent"]["value"])
        self.assertTrue(empty["cpu_percent"]["undefined_reason"])

    def test_scalability(self):
        result = scalability_summary(
            [{"records_processed": 100, "duration_seconds": 1,
              "memory_mb": 50},
             {"records_processed": 1000, "duration_seconds": 20,
              "memory_mb": 80},
             {"records_processed": 10000, "duration_seconds": 0}],
            data_kind="synthetic")
        runs = result["runs"]
        self.assertEqual(runs[0]["throughput"]["value"], 100.0)
        self.assertEqual(runs[1]["throughput"]["value"], 50.0)
        self.assertIsNone(runs[2]["throughput"]["value"])
        self.assertTrue(runs[2]["throughput"]["undefined_reason"])
        self.assertEqual(
            result["ratios"][1]["scaling_efficiency"], 0.5)
        single = scalability_summary(
            [{"dataset_size": 10, "duration_seconds": 1}],
            data_kind="lab")
        self.assertIsNone(single["scaling"]["value"])
        self.assertIn("two or more",
                      single["scaling"]["undefined_reason"])


class ExperimentAndExportTests(unittest.TestCase):
    def test_config_reproducible_and_pinned(self):
        config = experiment_config(
            data_kind="synthetic", name="fictional run",
            rules=[{"rule_id": "R2", "version": 3},
                   {"rule_id": "R1", "version": "1.0"}],
            dataset=RECORDS, parameters={"threshold": 5}, seed=7)
        self.assertEqual(config["dataset_hash"], dataset_hash(RECORDS))
        self.assertEqual([r["rule_id"] for r in config["rules"]],
                         ["R1", "R2"])
        again = experiment_config(
            data_kind="synthetic", name="fictional run",
            rules=[{"rule_id": "R1", "version": "1.0"},
                   {"rule_id": "R2", "version": 3}],
            dataset=RECORDS, parameters={"threshold": 5}, seed=7,
            recorded_at="2027-01-01T00:00:00+00:00")
        self.assertEqual(config["config_id"], again["config_id"])
        changed = experiment_config(
            data_kind="synthetic",
            rules=[{"rule_id": "R1", "version": "2.0"}],
            dataset=RECORDS)
        self.assertNotEqual(config["config_id"], changed["config_id"])

    def test_config_refuses_unpinned_or_unversioned(self):
        with self.assertRaises(ValueError):  # bare rule id
            experiment_config(data_kind="lab", rules=["R1"],
                              dataset=RECORDS)
        with self.assertRaises(ValueError):  # no version
            experiment_config(data_kind="lab",
                              rules=[{"rule_id": "R1"}],
                              dataset=RECORDS)
        with self.assertRaises(ValueError):  # dataset not pinned
            experiment_config(data_kind="lab",
                              rules=[{"rule_id": "R1", "version": 1}])
        with self.assertRaises(ValueError):  # hash mismatch
            experiment_config(
                data_kind="lab",
                rules=[{"rule_id": "R1", "version": 1}],
                dataset=RECORDS, dataset_hash_value="0" * 64)

    def test_export_json_and_csv_carry_label(self):
        payload = json.loads(export_dataset(
            RECORDS, data_kind="synthetic", format="json"))
        self.assertEqual(payload["data_kind"], "synthetic")
        self.assertEqual(payload["record_count"], 4)
        self.assertEqual(payload["dataset_hash"],
                         dataset_hash(RECORDS))
        rows = list(csv.DictReader(io.StringIO(export_dataset(
            [{"label": "=formula", "detected": True}],
            data_kind="lab", format="csv"))))
        self.assertEqual(rows[0]["data_kind"], "lab")
        self.assertEqual(rows[0]["label"], "'=formula")
        with self.assertRaises(ValueError):
            export_dataset(RECORDS, data_kind="lab", format="xml")


class BundleTests(unittest.TestCase):
    def test_bundle_absent_sections_explicit(self):
        config = experiment_config(
            data_kind="synthetic",
            rules=[{"rule_id": "R1", "version": 1}], dataset=RECORDS)
        result = compute_research_metrics(
            {"detection_records": RECORDS,
             "coverage_records": [{"covered": True}]},
            data_kind="synthetic", config=config)
        self.assertEqual(result["data_kind"], "synthetic")
        self.assertEqual(result["detection"]["accuracy"]["value"], 0.5)
        self.assertEqual(result["coverage"]["coverage"]["value"], 1.0)
        for section in ("reconstruction", "twin_sync", "controls",
                        "resources", "scalability"):
            self.assertIsNone(result[section]["value"], section)
            self.assertIn("no ", result[section]["undefined_reason"])
            self.assertEqual(result[section]["data_kind"], "synthetic")
        self.assertEqual(result["recovery_time"]["value"], 3600.0)
        with self.assertRaises(ValueError):  # lab/synthetic mixing
            compute_research_metrics({}, data_kind="lab", config=config)


if __name__ == "__main__":
    unittest.main()
