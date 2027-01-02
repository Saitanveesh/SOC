"""Measurement engine tests. All records are fictional/supplied."""

import math
import unittest

import helpers  # noqa: F401  (path setup)
from soc.measurement_engine import (
    METRIC_DEFINITIONS,
    cpu_use,
    defensive_effectiveness,
    detection_quality,
    evidence_traceability,
    measure_all,
    mean_time_to_investigate,
    memory_use,
    mttd,
    mttr,
    reconstruction_accuracy,
    recovery_time,
    storage_use,
    throughput,
    twin_state_accuracy,
    twin_sync_latency,
)

RECORDS = [
    {"record_id": "inc-1", "label": "positive", "detected": True,
     "event_at": "2027-01-01T10:00:00+00:00",
     "detected_at": "2027-01-01T10:02:00+00:00",
     "investigated_at": "2027-01-01T10:32:00+00:00",
     "responded_at": "2027-01-01T10:12:00+00:00",
     "recovered_at": "2027-01-01T11:02:00+00:00",
     "clock_uncertainty_seconds": 6},
    {"record_id": "inc-2", "label": "positive", "detected": False},
    {"record_id": "inc-3", "label": "negative", "detected": True},
    {"record_id": "inc-4", "label": "negative", "detected": False},
]

EXPECTED_METRICS = {
    "precision", "recall", "f1", "false_positive_rate",
    "false_negative_rate", "mttd", "mean_time_to_investigate", "mttr",
    "recovery_time", "reconstruction_accuracy", "evidence_traceability",
    "twin_sync_latency", "twin_state_accuracy",
    "defensive_effectiveness", "cpu_percent", "memory_mb",
    "throughput", "storage_bytes",
    "time_to_correct_verified_resolution",
}


class DefinitionTests(unittest.TestCase):
    def test_every_metric_defined_with_formula_boundary_unit(self):
        self.assertEqual(set(METRIC_DEFINITIONS), EXPECTED_METRICS)
        for name, definition in METRIC_DEFINITIONS.items():
            for field in ("formula", "boundary", "unit", "direction",
                          "required_records", "missing_policy"):
                self.assertTrue(definition[field], f"{name}.{field}")
            self.assertIn(definition["direction"],
                          ("higher_is_better", "lower_is_better"))


class DetectionQualityTests(unittest.TestCase):
    def test_rates_traceable_to_records(self):
        result = detection_quality(RECORDS, data_kind="synthetic")
        for name in ("precision", "recall", "f1",
                     "false_positive_rate", "false_negative_rate"):
            self.assertEqual(result[name]["value"], 0.5, name)
            self.assertEqual(result[name]["status"], "available")
            self.assertEqual(result[name]["data_kind"], "synthetic")
            self.assertIn("inc-1", result[name]["evidence_refs"])
            self.assertEqual(result[name]["definition"]["unit"], "ratio")

    def test_missing_is_unavailable_never_zero(self):
        result = detection_quality([], data_kind="lab")
        for metric in result.values():
            self.assertIsNone(metric["value"])
            self.assertEqual(metric["status"], "unavailable")
            self.assertTrue(metric["undefined_reason"])
        # A measured zero stays zero and available: tp=0, fp=1.
        measured = detection_quality(
            [{"label": "negative", "detected": True}], data_kind="lab")
        self.assertEqual(measured["precision"]["value"], 0.0)
        self.assertEqual(measured["precision"]["status"], "available")
        self.assertIsNone(measured["recall"]["value"])  # no positives

    def test_data_kind_mandatory(self):
        with self.assertRaises(ValueError):
            detection_quality(RECORDS, data_kind=None)
        with self.assertRaises(ValueError):
            measure_all({}, data_kind="mixed")


class TimeMetricTests(unittest.TestCase):
    def test_mttd_investigate_mttr_recovery(self):
        self.assertEqual(mttd(RECORDS, data_kind="lab")["value"], 120.0)
        self.assertEqual(
            mean_time_to_investigate(RECORDS, data_kind="lab")["value"],
            1800.0)
        self.assertEqual(mttr(RECORDS, data_kind="lab")["value"], 600.0)
        # recovery boundary: detected_at -> recovered_at here (no
        # incident_at supplied) = 3600 s.
        self.assertEqual(
            recovery_time(RECORDS, data_kind="lab")["value"], 3600.0)
        result = mttd(RECORDS, data_kind="lab")
        self.assertEqual(result["evidence_refs"], ["inc-1"])
        self.assertEqual(result["excluded_count"], 3)

    def test_clock_uncertainty_recorded_and_propagated(self):
        records = [
            {"detection_seconds": 100, "clock_uncertainty_seconds": 3},
            {"detection_seconds": 200, "clock_uncertainty_seconds": 4},
        ]
        result = mttd(records, data_kind="synthetic")
        clock = result["clock_uncertainty"]
        self.assertEqual(clock["status"], "recorded")
        # sqrt(3^2 + 4^2) / 2 = 2.5; worst case mean(3, 4) = 3.5.
        self.assertAlmostEqual(clock["mean_uncertainty_seconds"], 2.5)
        self.assertAlmostEqual(
            clock["mean_uncertainty_worst_case_seconds"], 3.5)
        self.assertEqual(clock["value_interval_seconds"], [147.5, 152.5])

    def test_two_clock_uncertainty_combined_in_quadrature(self):
        records = [{"event_at": "2027-01-01T10:00:00+00:00",
                    "detected_at": "2027-01-01T10:01:00+00:00",
                    "start_clock_uncertainty_seconds": 3,
                    "end_clock_uncertainty_seconds": 4}]
        clock = mttd(records, data_kind="lab")["clock_uncertainty"]
        self.assertAlmostEqual(clock["mean_uncertainty_seconds"], 5.0)

    def test_unknown_clock_uncertainty_stated_not_zero(self):
        result = mttd([{"detection_seconds": 60}], data_kind="lab")
        clock = result["clock_uncertainty"]
        self.assertEqual(clock["status"], "unknown")
        self.assertIsNone(clock["mean_uncertainty_seconds"])
        self.assertTrue(any("perfect clock" in w
                            for w in result["warnings"]))
        # A call-level default counts as recorded.
        with_default = mttd([{"detection_seconds": 60}], data_kind="lab",
                            clock_uncertainty_seconds=2)
        self.assertEqual(
            with_default["clock_uncertainty"]["status"], "recorded")

    def test_negative_and_missing_durations_excluded(self):
        result = twin_sync_latency(
            [{"sync_latency_seconds": 10},
             {"sync_latency_seconds": -5},
             {"source_changed_at": "2027-01-01T10:00:00+00:00"}],
            data_kind="synthetic")
        self.assertEqual(result["value"], 10.0)
        self.assertEqual(result["excluded_count"], 2)
        empty = twin_sync_latency([], data_kind="lab")
        self.assertIsNone(empty["value"])
        self.assertEqual(empty["status"], "unavailable")


class AccuracyTraceabilityControlTests(unittest.TestCase):
    def test_reconstruction_and_twin_accuracy(self):
        recon = reconstruction_accuracy(
            [["a", "b"], ["b", "c"], ["x", "y"]],
            [["a", "b"], ["b", "c"], ["c", "d"]], data_kind="synthetic")
        # precision = recall = 2/3, so F1 = 2/3 (research_metrics
        # rounds rates to 4 dp, hence places=4).
        self.assertAlmostEqual(recon["value"], 2 / 3, places=4)
        self.assertEqual(recon["missing"], [["c", "d"]])
        unavailable = reconstruction_accuracy(None, [["a", "b"]],
                                              data_kind="lab")
        self.assertIsNone(unavailable["value"])
        twin = twin_state_accuracy(
            {"roles": ["victim", "sensor"],
             "edges": [["sensor", "victim"]]},
            {"roles": ["victim", "sensor", "monitor"],
             "edges": [["sensor", "victim"]]}, data_kind="lab")
        # role precision 1, recall 2/3 -> F1 0.8; edge F1 = 1.
        self.assertAlmostEqual(twin["value"], 0.8, places=4)
        self.assertEqual(twin["edge_accuracy"], 1.0)
        self.assertEqual(twin["missing_roles"], ["monitor"])

    def test_evidence_traceability_resolvable_vs_present(self):
        claims = [
            {"claim_id": "c1", "evidence_refs": ["ev-1"]},
            {"claim_id": "c2", "evidence_refs": ["ev-gone"]},
            {"claim_id": "c3", "evidence_refs": []},
            {"claim_id": "c4"},
        ]
        checked = evidence_traceability(
            claims, data_kind="lab", known_evidence_ids=["ev-1", "ev-2"])
        self.assertEqual(checked["value"], 0.25)
        self.assertTrue(checked["resolvability_checked"])
        self.assertEqual(checked["broken_references"][0]["claim"], "c2")
        unchecked = evidence_traceability(claims, data_kind="lab")
        self.assertEqual(unchecked["value"], 0.5)  # presence only
        self.assertFalse(unchecked["resolvability_checked"])
        self.assertTrue(unchecked["warnings"])
        empty = evidence_traceability([], data_kind="lab")
        self.assertIsNone(empty["value"])

    def test_defensive_effectiveness_untested_unavailable(self):
        result = defensive_effectiveness(
            [{"control_id": "C1", "tested": True, "effective": True},
             {"control_id": "C1", "tested": True, "effective": False},
             {"control_id": "C2", "tested": False}], data_kind="lab")
        self.assertEqual(result["value"], 0.5)
        self.assertIsNone(result["per_control"]["C2"])
        empty = defensive_effectiveness([], data_kind="lab")
        self.assertIsNone(empty["value"])
        self.assertEqual(empty["status"], "unavailable")


class ResourceTests(unittest.TestCase):
    def test_cpu_memory_missing_fields_unavailable(self):
        samples = [{"cpu_percent": 10, "memory_mb": 100},
                   {"cpu_percent": 30, "rss_mb": 300},
                   {"note": "no numbers"}]
        self.assertEqual(cpu_use(samples, data_kind="synthetic")["value"],
                         20.0)
        memory = memory_use(samples, data_kind="synthetic")
        self.assertEqual(memory["value"], 200.0)
        self.assertEqual(memory["excluded_count"], 1)
        empty = cpu_use([], data_kind="lab")
        self.assertIsNone(empty["value"])
        self.assertTrue(empty["undefined_reason"])

    def test_throughput_duration_weighted(self):
        result = throughput(
            [{"run_id": "r1", "records_processed": 100,
              "duration_seconds": 1},
             {"run_id": "r2", "records_processed": 1000,
              "duration_seconds": 20},
             {"run_id": "r3", "records_processed": 50,
              "duration_seconds": 0}], data_kind="synthetic")
        # (100 + 1000) / (1 + 20), not mean(100, 50).
        self.assertAlmostEqual(result["value"], 1100 / 21)
        self.assertEqual(result["excluded_count"], 1)
        self.assertIsNone(result["per_run"][2]["value"])
        empty = throughput([], data_kind="lab")
        self.assertIsNone(empty["value"])

    def test_storage_total_and_per_record(self):
        result = storage_use(
            [{"storage_bytes": 1000, "record_count": 10},
             {"bytes_used": 3000, "record_count": 30},
             {"note": "missing"}], data_kind="lab")
        self.assertEqual(result["value"], 4000.0)
        self.assertEqual(result["bytes_per_stored_record"], 100.0)
        self.assertEqual(result["excluded_count"], 1)
        no_counts = storage_use([{"storage_bytes": 10}], data_kind="lab")
        self.assertIsNone(no_counts["bytes_per_stored_record"])
        self.assertTrue(
            no_counts["bytes_per_stored_record_undefined_reason"])
        self.assertIsNone(storage_use([], data_kind="lab")["value"])


class MeasureAllTests(unittest.TestCase):
    def test_bundle_available_and_unavailable_split(self):
        result = measure_all(
            {"detection_records": RECORDS,
             "evidence_records": [{"claim_id": "c1",
                                   "evidence_refs": ["ev-1"]}],
             "known_evidence_ids": ["ev-1"],
             "resource_samples": [{"cpu_percent": 25, "memory_mb": 128}],
             "throughput_runs": [{"records_processed": 500,
                                  "duration_seconds": 5}],
             "storage_records": [{"storage_bytes": 2048}]},
            data_kind="synthetic")
        self.assertEqual(set(result["metrics"]), EXPECTED_METRICS)
        self.assertEqual(result["metrics"]["precision"]["value"], 0.5)
        self.assertEqual(result["metrics"]["mttd"]["value"], 120.0)
        self.assertEqual(
            result["metrics"]["evidence_traceability"]["value"], 1.0)
        for name in ("reconstruction_accuracy", "twin_sync_latency",
                     "twin_state_accuracy", "defensive_effectiveness"):
            self.assertIn(name, result["unavailable"])
            self.assertIsNone(result["metrics"][name]["value"])
            self.assertTrue(
                result["metrics"][name]["undefined_reason"], name)
        self.assertEqual(result["available_count"]
                         + len(result["unavailable"]),
                         len(EXPECTED_METRICS))
        self.assertEqual(set(result["definitions"]), EXPECTED_METRICS)


if __name__ == "__main__":
    unittest.main()
