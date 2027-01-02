"""Telemetry resilience: degradation on copies, original preserved."""

import copy
import unittest

try:
    import helpers  # noqa: F401
except ModuleNotFoundError:
    from tests import helpers  # noqa: F401
from soc.telemetry_resilience import (
    DEGRADATION_TYPES,
    dataset_hash,
    default_experiments,
    degrade,
    run_experiment,
    run_experiments,
)


def dataset():
    records = []
    # Six authentication failures inside ten minutes: enough for the
    # built-in repeated-failures rule (threshold 5) at baseline.
    for index in range(6):
        records.append({
            "kind": "endpoint_event", "event_id": f"E{index + 1}",
            "exercise_id": "EX-TEST-001", "instance_id": "PTI-01",
            "timestamp": f"2026-01-01T10:0{index}:00+00:00",
            "role": "victim", "event_type": "authentication_failure",
            "summary": "Failed login for fictional-user",
            "severity": "medium", "source": "wazuh",
            "user": "fictional-user", "synthetic": True,
            "evidence_event_ids": ["nested-original"],
        })
    for index in range(3):
        records.append({
            "kind": "network_event", "event_id": f"N{index + 1}",
            "exercise_id": "EX-TEST-001", "instance_id": "PTI-01",
            "timestamp": f"2026-01-01T10:1{index}:00+00:00",
            "source_role": "attacker", "destination_role": "victim",
            "protocol": "TCP", "destination_port": 443,
            "summary": "Synthetic network event", "severity": "high",
            "source": "suricata", "synthetic": True,
        })
    records.append({
        "kind": "monitoring_health", "event_id": "H1",
        "exercise_id": "EX-TEST-001", "instance_id": "PTI-01",
        "timestamp": "2026-01-01T10:20:00+00:00",
        "component": "monitor", "status": "healthy",
        "summary": "Monitor healthy", "severity": "info",
        "source": "monitoring", "synthetic": True,
    })
    return records


LABELS = {**{f"E{i}": True for i in range(1, 7)},
          **{f"N{i}": False for i in range(1, 4)}, "H1": False}


class OriginalPreservedTests(unittest.TestCase):
    def test_every_degradation_preserves_original_hash_and_content(self):
        for config in default_experiments(seed=7):
            with self.subTest(type=config["type"]):
                records = dataset()
                before = copy.deepcopy(records)
                hash_before = dataset_hash(records)
                result = run_experiment(records, config, labels=LABELS)
                self.assertEqual(records, before)
                self.assertEqual(dataset_hash(records), hash_before)
                self.assertEqual(result["original_hash_before"],
                                 hash_before)
                self.assertEqual(result["original_hash_after"],
                                 hash_before)
                self.assertTrue(result["original_preserved"])
                self.assertIn("none", result["operational_disruption"])
                # Result shape promised by the module.
                for key in ("config", "affected", "metrics",
                            "limitations", "degraded_records"):
                    self.assertIn(key, result)
                self.assertTrue(result["limitations"])

    def test_mutating_degraded_copy_does_not_touch_original(self):
        records = dataset()
        degraded, _ = degrade(
            records, {"type": "duplicates", "fraction": 1.0, "seed": 1})
        degraded[0]["summary"] = "changed"
        degraded[0]["evidence_event_ids"].append("changed")
        self.assertEqual(records[0]["summary"],
                         "Failed login for fictional-user")
        self.assertEqual(records[0]["evidence_event_ids"],
                         ["nested-original"])

    def test_determinism_same_seed_same_copy_and_metrics(self):
        config = {"type": "missing_endpoint_records",
                  "fraction": 0.5, "seed": 42}
        first = run_experiment(dataset(), config, labels=LABELS)
        second = run_experiment(dataset(), config, labels=LABELS)
        self.assertEqual(first["degraded_records"],
                         second["degraded_records"])
        self.assertEqual(first["affected"], second["affected"])
        self.assertEqual(first["metrics"], second["metrics"])


class DegradationTypeTests(unittest.TestCase):
    def test_missing_endpoint_records_only_drops_endpoint(self):
        result = run_experiment(
            dataset(),
            {"type": "missing_endpoint_records", "fraction": 0.5,
             "seed": 3}, labels=LABELS)
        self.assertEqual(result["affected"]["eligible"], 6)
        self.assertEqual(result["affected"]["removed"], 3)
        kinds = [r["kind"] for r in result["degraded_records"]]
        self.assertEqual(kinds.count("endpoint_event"), 3)
        self.assertEqual(kinds.count("network_event"), 3)
        # Three remaining failures are below the threshold of five,
        # so the auth alert is lost and recall falls.
        detection = result["metrics"]["detection"]
        self.assertLess(detection["degraded_alert_count"],
                        detection["baseline_alert_count"])
        self.assertLess(
            detection["labels"]["recall_change"]["value"], 0)
        self.assertLess(
            result["metrics"]["reconstruction"]["completeness"], 1.0)

    def test_missing_network_records_only_drops_network(self):
        degraded, affected = degrade(
            dataset(),
            {"type": "missing_network_records", "count": 2, "seed": 3})
        self.assertEqual(affected["eligible"], 3)
        self.assertEqual(affected["removed"], 2)
        kinds = [r["kind"] for r in degraded]
        self.assertEqual(kinds.count("network_event"), 1)
        self.assertEqual(kinds.count("endpoint_event"), 6)

    def test_delayed_telemetry_shifts_timestamp_and_records_arrival(self):
        records = dataset()
        degraded, affected = degrade(
            records,
            {"type": "delayed_telemetry", "count": 2, "seed": 5,
             "shift_seconds": 600, "arrival_delay_seconds": 900})
        self.assertEqual(affected["modified"], 2)
        delayed = [r for r in degraded if "arrival_timestamp" in r]
        self.assertEqual(len(delayed), 2)
        for record in delayed:
            self.assertEqual(record["arrival_delay_seconds"], 900)
            original = next(r for r in records
                            if r["event_id"] == record["event_id"])
            self.assertNotEqual(record["timestamp"],
                                original["timestamp"])
            self.assertNotIn("arrival_timestamp", original)

    def test_duplicates_are_byte_identical_extra_copies(self):
        result = run_experiment(
            dataset(),
            {"type": "duplicates", "fraction": 1.0, "seed": 2},
            labels=LABELS)
        self.assertEqual(result["affected"]["added"], 10)
        self.assertEqual(len(result["degraded_records"]), 20)
        # Completeness cannot exceed 1 however many copies arrive.
        self.assertEqual(
            result["metrics"]["reconstruction"]["completeness"], 1.0)
        self.assertGreater(
            result["metrics"]["detection"]["degraded_matched_events"],
            result["metrics"]["detection"]["baseline_matched_events"])

    def test_out_of_order_keeps_records_but_changes_order(self):
        records = dataset()
        degraded, affected = degrade(
            records, {"type": "out_of_order", "fraction": 1.0,
                      "seed": 9})
        self.assertGreater(affected["reordered"], 0)
        self.assertEqual(
            sorted(r["event_id"] for r in degraded),
            sorted(r["event_id"] for r in records))
        self.assertNotEqual(
            [r["event_id"] for r in degraded],
            [r["event_id"] for r in records])

    def test_conflicting_observations_same_id_flipped_severity(self):
        degraded, affected = degrade(
            dataset(),
            {"type": "conflicting_observations", "count": 2,
             "seed": 4})
        self.assertEqual(affected["added"], 2)
        conflicts = [r for r in degraded
                     if "conflicting observation"
                     in str(r.get("summary"))]
        self.assertEqual(len(conflicts), 2)
        for conflict in conflicts:
            originals = [r for r in degraded
                         if r["event_id"] == conflict["event_id"]
                         and r is not conflict]
            self.assertTrue(originals)
            self.assertNotEqual(conflict["severity"],
                                originals[0]["severity"])

    def test_disconnect_window_drops_only_window_records(self):
        result = run_experiment(
            dataset(),
            {"type": "monitoring_disconnect_window", "seed": 0,
             "window_start": "2026-01-01T10:10:00+00:00",
             "window_seconds": 180}, labels=LABELS)
        # N1..N3 fall in 10:10-10:13; endpoint and health remain.
        self.assertEqual(result["affected"]["removed"], 3)
        self.assertEqual(result["affected"]["window_start"],
                         "2026-01-01T10:10:00+00:00")
        kinds = [r["kind"] for r in result["degraded_records"]]
        self.assertNotIn("network_event", kinds)
        self.assertEqual(
            result["metrics"]["reconstruction"]["degraded"]
            ["confirmed_edge_count"], 0)

    def test_recovery_restores_records_with_arrival_delay(self):
        result = run_experiment(
            dataset(),
            {"type": "recovery", "seed": 0,
             "window_start": "2026-01-01T10:10:00+00:00",
             "window_seconds": 180}, labels=LABELS)
        self.assertEqual(result["affected"]["recovered"], 3)
        self.assertEqual(result["affected"]["removed"], 0)
        self.assertGreater(
            result["affected"]["mean_arrival_delay_seconds"], 0)
        self.assertEqual(len(result["degraded_records"]), 10)
        self.assertEqual(
            result["metrics"]["reconstruction"]["completeness"], 1.0)
        recovered = [r for r in result["degraded_records"]
                     if "arrival_timestamp" in r]
        self.assertEqual(len(recovered), 3)
        for record in recovered:
            self.assertEqual(record["arrival_timestamp"],
                             "2026-01-01T10:13:00+00:00")

    def test_recovery_replay_duplicates(self):
        degraded, affected = degrade(
            dataset(),
            {"type": "recovery", "seed": 0,
             "window_start": "2026-01-01T10:10:00+00:00",
             "window_seconds": 180, "replay_duplicate_fraction": 1.0})
        self.assertEqual(affected["added"], 3)
        self.assertEqual(len(degraded), 13)


class MetricsTests(unittest.TestCase):
    def test_missing_labels_are_unavailable_not_zero(self):
        result = run_experiment(
            dataset(),
            {"type": "missing_endpoint_records", "fraction": 0.5,
             "seed": 3})
        labels = result["metrics"]["detection"]["labels"]
        self.assertEqual(labels["baseline"]["status"], "unavailable")
        self.assertIsNone(labels["baseline"]["precision"])
        self.assertIsNone(labels["degraded"]["recall"])
        self.assertIsNone(labels["accuracy_change"]["value"])
        self.assertEqual(labels["accuracy_change"]["status"],
                         "unavailable")
        # Baseline-relative measurement still works without labels.
        self.assertIn(
            "predicted_positive_agreement_with_baseline",
            result["metrics"]["detection"])

    def test_labels_as_positive_id_iterable(self):
        result = run_experiment(
            dataset(),
            {"type": "duplicates", "fraction": 0.5, "seed": 1},
            labels=[f"E{i}" for i in range(1, 7)])
        baseline = result["metrics"]["detection"]["labels"]["baseline"]
        self.assertEqual(baseline["recall"]["value"], 1.0)
        self.assertEqual(baseline["true_positives"], 6)

    def test_precision_unavailable_without_predicted_positives(self):
        quiet = [dict(r, severity="info",
                      event_type="process_create",
                      summary="Ordinary activity")
                 for r in dataset() if r["kind"] == "endpoint_event"]
        result = run_experiment(
            quiet,
            {"type": "missing_endpoint_records", "fraction": 0.5,
             "seed": 1},
            labels={r["event_id"]: True for r in quiet})
        degraded = result["metrics"]["detection"]["labels"]["degraded"]
        self.assertIsNone(degraded["precision"]["value"])
        self.assertEqual(degraded["precision"]["status"],
                         "unavailable")
        self.assertEqual(degraded["recall"]["value"], 0.0)

    def test_confidence_change_reported(self):
        result = run_experiment(
            dataset(),
            {"type": "delayed_telemetry", "fraction": 1.0, "seed": 0,
             "shift_seconds": 86400,
             "arrival_delay_seconds": 86400},
            labels=LABELS)
        change = result["metrics"]["reconstruction"][
            "confidence_change"]
        self.assertEqual(change["status"], "ok")
        self.assertLess(change["value"], 0)

    def test_run_experiments_default_suite_covers_all_types(self):
        results = run_experiments(dataset(), labels=LABELS, seed=11)
        self.assertEqual([r["config"]["type"] for r in results],
                         list(DEGRADATION_TYPES))
        self.assertTrue(all(r["original_preserved"] for r in results))

    def test_invalid_config_rejected(self):
        with self.assertRaises(ValueError):
            degrade(dataset(), {"type": "stop_the_monitor"})
        with self.assertRaises(ValueError):
            degrade(dataset(), {"type": "duplicates",
                                "fraction": 1.5})
        with self.assertRaises(ValueError):
            degrade(dataset(), {"type": "duplicates", "seed": "x"})
        with self.assertRaises(ValueError):
            degrade("not records", {"type": "duplicates"})

    def test_empty_dataset_metrics_unavailable_not_crashing(self):
        result = run_experiment(
            [], {"type": "duplicates", "fraction": 0.5, "seed": 0})
        self.assertEqual(result["affected"]["records_after"], 0)
        self.assertIsNone(
            result["metrics"]["reconstruction"]["completeness"])
        self.assertEqual(
            result["metrics"]["detection"]["baseline_alert_count"], 0)


if __name__ == "__main__":
    unittest.main()
