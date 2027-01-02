"""Integrity tests: per-level twin accuracy, time to correct and
independently verified resolution, analyst consistency and
legitimate-service availability. All records are fictional.
"""

import json
import unittest

try:
    import helpers  # noqa: F401
except ModuleNotFoundError:
    from tests import helpers  # noqa: F401

from soc.measurement_engine import (
    METRIC_DEFINITIONS,
    measure_all,
    time_to_correct_verified_resolution,
    twin_state_accuracy,
)
from soc.methodology_metrics import (
    analyst_decision_consistency,
    availability_impact,
)
from soc.twin_analytics import twin_accuracy_by_level

SYNTHETIC = {"data_kind": "synthetic"}


def entity(eid, entity_type="vm", **attrs):
    return {"id": eid, "type": entity_type, "attributes": attrs,
            "provenance": "observed"}


def rel(source, rel_type, target):
    return {"source_id": source, "target_id": target,
            "type": rel_type, "provenance": "observed"}


class TwinAccuracyByLevelTests(unittest.TestCase):
    def twin(self):
        return {
            "entities": [
                entity("vm:app", status="running", segment="victim",
                       services=[{"name": "Web"}]),
                entity("vm:db", status="running"),
                entity("vm:ghost", status="running"),
                entity("svc:agent", "service", name="agent",
                       asset_id="vm:app"),
            ],
            "relationships": [
                rel("vm:app", "depends_on", "vm:db"),
                rel("vm:app", "depends_on", "vm:ghost"),
            ],
        }

    def reference(self):
        return {
            "entities": [
                entity("vm:app", status="running", segment="victim",
                       services=["web", "api"]),
                entity("vm:db", status="stopped"),
                entity("vm:monitor", status="running"),
            ],
            "relationships": [
                rel("vm:app", "depends_on", "vm:db"),
                rel("vm:monitor", "monitors", "vm:app"),
            ],
        }

    def test_each_level_scored_separately_hand_verified(self):
        result = twin_accuracy_by_level(self.twin(), self.reference())
        levels = result["levels"]
        # Asset: twin {app, db, ghost}, ref {app, db, monitor}.
        self.assertEqual(
            (levels["asset"]["precision"],
             levels["asset"]["recall"],
             levels["asset"]["f1"]), (round(2 / 3, 6),) * 3)
        self.assertEqual(levels["asset"]["extra_in_twin"],
                         [["vm:ghost"]])
        self.assertEqual(levels["asset"]["missing_from_twin"],
                         [["vm:monitor"]])
        # Service: twin {(app, web), (app, agent)},
        # ref {(app, web), (app, api)}; case-insensitive name.
        self.assertEqual(levels["service"]["precision"], 0.5)
        self.assertEqual(levels["service"]["recall"], 0.5)
        # Configuration claims: twin app status/segment, db status,
        # ghost status (4); ref app status/segment, db status,
        # monitor status (4); matched app status + segment (2).
        self.assertEqual(levels["configuration"]["precision"], 0.5)
        self.assertEqual(levels["configuration"]["recall"], 0.5)
        self.assertIn(["vm:db", "status", "stopped"],
                      levels["configuration"]["missing_from_twin"])
        # Relationship: 1 of 2 each side.
        self.assertEqual(levels["relationship"]["precision"], 0.5)
        self.assertEqual(levels["relationship"]["recall"], 0.5)
        self.assertEqual(result["available_levels"],
                         ["asset", "service", "configuration",
                          "relationship"])
        json.dumps(result)

    def test_no_reference_is_unavailable_never_zero_or_perfect(self):
        for reference in (None, {"roles": ["victim"]}):
            result = twin_accuracy_by_level(self.twin(), reference)
            self.assertFalse(result["available"])
            for level in result["levels"].values():
                self.assertEqual(level["status"], "unavailable")
                self.assertIsNone(level["precision"])
                self.assertIsNone(level["recall"])
                self.assertIsNone(level["f1"])
                self.assertTrue(level["undefined_reason"])

    def test_unasserted_and_empty_levels_explicit(self):
        # Mapping reference asserts asset/configuration only.
        result = twin_accuracy_by_level(
            self.twin(), {"vm:app": {"status": "running"}})
        self.assertTrue(result["levels"]["asset"]["available"])
        for name in ("service", "relationship"):
            level = result["levels"][name]
            self.assertEqual(level["status"], "unavailable")
            self.assertIsNone(level["precision"])
            self.assertIn("does not assert",
                          level["undefined_reason"])
        # Both sides empty at a level: unavailable, not perfect.
        empty = twin_accuracy_by_level(
            {"entities": [], "relationships": []},
            {"entities": [], "relationships": []})
        self.assertFalse(empty["available"])
        self.assertIsNone(empty["levels"]["asset"]["f1"])

    def test_one_side_empty_measured_zero_other_undefined(self):
        result = twin_accuracy_by_level(
            {"entities": [], "relationships": []}, self.reference())
        asset = result["levels"]["asset"]
        self.assertTrue(asset["available"])
        self.assertEqual(asset["recall"], 0.0)
        self.assertIsNone(asset["precision"])
        self.assertTrue(asset["precision_undefined_reason"])
        self.assertIsNone(asset["f1"])
        # Reference asserts a level empty, twin claims items:
        # precision is a measured 0, recall undefined.
        reverse = twin_accuracy_by_level(
            self.twin(), {"entities": [], "relationships": []})
        self.assertEqual(reverse["levels"]["asset"]["precision"], 0.0)
        self.assertIsNone(reverse["levels"]["asset"]["recall"])

    def test_deleted_and_duplicate_claims_count_once_or_never(self):
        twin = self.twin()
        twin["entities"].append(entity("vm:app", status="running",
                                       segment="victim"))
        twin["entities"].append(
            {**entity("vm:dead", status="running"), "deleted": True})
        twin["relationships"].append(
            {**rel("vm:app", "depends_on", "vm:dead"),
             "deleted": True})
        result = twin_accuracy_by_level(twin, self.reference())
        self.assertEqual(result["levels"]["asset"]["twin_count"], 3)
        self.assertEqual(
            result["levels"]["relationship"]["twin_count"], 2)

    def test_configuration_fields_restriction_and_value_types(self):
        twin = {"entities": [entity("vm:a", status="running",
                                     retries=1, mfa=True)],
                "relationships": []}
        reference = {"entities": [entity("vm:a", status="running",
                                          retries=1.0, mfa=1)],
                     "relationships": []}
        config = twin_accuracy_by_level(
            twin, reference)["levels"]["configuration"]
        # retries 1 == 1.0 matches; mfa True != 1 does not.
        self.assertEqual(config["true_positives"], 2)
        only_status = twin_accuracy_by_level(
            twin, reference, configuration_fields=["status"]
        )["levels"]["configuration"]
        self.assertEqual(only_status["precision"], 1.0)
        self.assertEqual(only_status["recall"], 1.0)

    def test_measurement_engine_carries_levels(self):
        result = twin_state_accuracy(
            self.twin(), self.reference(), **SYNTHETIC)
        # No role sets: headline stays unavailable, levels stand.
        self.assertIsNone(result["value"])
        self.assertIn("levels", result["undefined_reason"])
        self.assertEqual(
            result["levels"]["levels"]["asset"]["recall"],
            round(2 / 3, 6))
        unavailable = twin_state_accuracy(None, None, **SYNTHETIC)
        self.assertFalse(unavailable["levels"]["available"])


class VerifiedResolutionTests(unittest.TestCase):
    def records(self):
        return [
            {"incident_id": "inc-1",
             "detected_at": "2027-01-01T10:00:00+00:00",
             "reference_conclusion": "compromised host isolated",
             "clock_uncertainty_seconds": 6,
             "resolution_attempts": [
                 # Incorrect at +10 min: clock keeps running.
                 {"concluded_at": "2027-01-01T10:10:00+00:00",
                  "conclusion": "false alarm",
                  "concluded_by": "analyst-a"},
                 # Correct at +30 min, verified at +40 min.
                 {"concluded_at": "2027-01-01T10:30:00+00:00",
                  "conclusion": "Compromised host isolated",
                  "concluded_by": "analyst-a",
                  "verified_by": "analyst-b",
                  "verified_at": "2027-01-01T10:40:00+00:00"},
             ]},
            {"incident_id": "inc-2",
             "detected_at": "2027-01-01T10:00:00+00:00",
             "reference_conclusion": "benign backup",
             "resolution_attempts": [
                 {"concluded_at": "2027-01-01T10:20:00+00:00",
                  "conclusion": "benign backup"}]},
        ]

    def test_incorrect_attempt_does_not_stop_clock(self):
        result = time_to_correct_verified_resolution(
            self.records(), **SYNTHETIC)
        # inc-1 stops at verification (+2400 s), not at the
        # incorrect conclusion (+600 s) or correct one (+1800 s);
        # inc-2 reference match stops at its conclusion (+1200 s).
        self.assertEqual(result["value"], 1800.0)
        self.assertEqual(result["resolved_count"], 2)
        self.assertEqual(result["incorrect_attempts"], 1)
        per = {item["incident"]: item
               for item in result["per_incident"]}
        self.assertEqual(per["inc-1"]["duration_seconds"], 2400.0)
        self.assertEqual(per["inc-2"]["duration_seconds"], 1200.0)
        self.assertIn("time_to_correct_verified_resolution",
                      METRIC_DEFINITIONS)
        json.dumps(result)

    def test_unresolved_excluded_never_zero(self):
        records = self.records() + [
            {"incident_id": "inc-3",
             "detected_at": "2027-01-01T10:00:00+00:00",
             "reference_conclusion": "malware",
             "resolution_attempts": [
                 {"concluded_at": "2027-01-01T10:05:00+00:00",
                  "conclusion": "false alarm"}]},
            {"incident_id": "inc-4",
             "detected_at": "2027-01-01T10:00:00+00:00",
             "resolution_attempts": [
                 # Judged correct but only self-verified.
                 {"concluded_at": "2027-01-01T10:05:00+00:00",
                  "correct": True, "concluded_by": "analyst-a",
                  "verified_by": "analyst-a"}]},
        ]
        result = time_to_correct_verified_resolution(
            records, **SYNTHETIC)
        self.assertEqual(result["value"], 1800.0)
        self.assertEqual(result["unresolved_count"], 2)
        self.assertEqual(result["excluded_count"], 2)
        self.assertEqual(result["unverified_correct_attempts"], 1)
        self.assertTrue(any("excluded from the mean" in warning
                            for warning in result["warnings"]))
        only_unresolved = time_to_correct_verified_resolution(
            records[2:], **SYNTHETIC)
        self.assertIsNone(only_unresolved["value"])
        self.assertEqual(only_unresolved["status"], "unavailable")
        self.assertTrue(only_unresolved["undefined_reason"])

    def test_conflict_unjudged_and_invalid_attempts_never_stop(self):
        records = [{
            "incident_id": "inc-1",
            "detected_at": "2027-01-01T10:00:00+00:00",
            "reference_conclusion": "malware",
            "resolution_attempts": [
                # Flag contradicts the reference: conflict.
                {"concluded_at": "2027-01-01T10:05:00+00:00",
                 "conclusion": "false alarm", "correct": True,
                 "independently_verified": True},
                # No conclusion and no judgement: unjudged.
                {"concluded_at": "2027-01-01T10:06:00+00:00"},
                # Before the incident start: invalid.
                {"concluded_at": "2027-01-01T09:00:00+00:00",
                 "conclusion": "malware"},
                {"concluded_at": "2027-01-01T10:15:00+00:00",
                 "conclusion": "malware"},
            ]}]
        result = time_to_correct_verified_resolution(
            records, **SYNTHETIC)
        self.assertEqual(result["value"], 900.0)
        self.assertEqual(result["conflicting_attempts"], 1)
        self.assertEqual(result["unjudged_attempts"], 1)
        self.assertEqual(result["invalid_attempts"], 1)

    def test_flat_record_and_data_kind_guard(self):
        flat = [{"incident_id": "inc-1",
                 "incident_started_at": "2027-01-01T10:00:00+00:00",
                 "resolved_at": "2027-01-01T10:10:00+00:00",
                 "correct": True, "independently_verified": True}]
        result = time_to_correct_verified_resolution(
            flat, **SYNTHETIC)
        self.assertEqual(result["value"], 600.0)
        self.assertEqual(result["clock_uncertainty"]["status"],
                         "unknown")
        with self.assertRaises(ValueError):
            time_to_correct_verified_resolution(
                [{**flat[0], "data_kind": "lab"}], **SYNTHETIC)

    def test_measure_all_includes_metric(self):
        result = measure_all(
            {"resolution_records": self.records()}, **SYNTHETIC)
        metric = result["metrics"][
            "time_to_correct_verified_resolution"]
        self.assertEqual(metric["value"], 1800.0)
        self.assertIn("time_to_correct_verified_resolution",
                      result["definitions"])


class AnalystConsistencyIntegrityTests(unittest.TestCase):
    def test_case_variants_are_one_decision(self):
        result = analyst_decision_consistency([
            {"decision_a": " Escalate ", "decision_b": "escalate"},
            {"decision_a": "close", "decision_b": "CLOSE"},
        ], **SYNTHETIC)
        self.assertEqual(result["value"], 1.0)
        self.assertEqual(result["categories"], ["close", "escalate"])

    def test_conflicting_duplicate_refused_not_overwritten(self):
        grouped = [
            {"case_id": "C-1", "analyst_id": "AN-1",
             "decision": "escalate"},
            {"case_id": "C-1", "analyst_id": "AN-1",
             "decision": "close"},
            {"case_id": "C-1", "analyst_id": "AN-2",
             "decision": "close"},
        ]
        with self.assertRaises(ValueError):
            analyst_decision_consistency(grouped, **SYNTHETIC)
        paired = [
            {"case_id": "C-1", "decision_a": "yes",
             "decision_b": "yes"},
            {"case_id": "C-1", "decision_a": "no",
             "decision_b": "yes"},
        ]
        with self.assertRaises(ValueError):
            analyst_decision_consistency(paired, **SYNTHETIC)

    def test_identical_repeat_counts_once(self):
        records = [
            {"case_id": "C-1", "decision_a": "yes",
             "decision_b": "yes"},
            {"case_id": "C-1", "decision_a": "YES",
             "decision_b": "yes"},
            {"case_id": "C-2", "decision_a": "yes",
             "decision_b": "no"},
        ]
        result = analyst_decision_consistency(records, **SYNTHETIC)
        self.assertEqual(result["case_count"], 2)
        self.assertEqual(result["value"], 0.5)
        self.assertEqual(result["excluded_count"], 1)

    def test_kappa_three_categories_hand_verified(self):
        # Pairs: aa, bb, cc, ab, bc, ca -> agreement 3/6 = 0.5.
        # Each analyst uses each category 2/6, so chance =
        # 3 * (1/3 * 1/3) = 1/3 and kappa = (0.5-1/3)/(2/3) = 0.25.
        pairs = [("a", "a"), ("b", "b"), ("c", "c"),
                 ("a", "b"), ("b", "c"), ("c", "a")]
        result = analyst_decision_consistency(
            [{"decision_a": a, "decision_b": b} for a, b in pairs],
            **SYNTHETIC)
        self.assertEqual(result["value"], 0.5)
        self.assertEqual(result["chance_agreement"], 0.3333)
        self.assertEqual(result["cohen_kappa"], 0.25)


class AvailabilityIntegrityTests(unittest.TestCase):
    def test_excluded_probe_makes_downtime_unavailable(self):
        result = availability_impact([
            {"phase": "before", "available": True, "timestamp": 0},
            {"phase": "during", "available": False, "timestamp": 10},
            {"phase": "during", "timestamp": 15},  # no result
            {"phase": "after", "available": True, "timestamp": 20},
        ], **SYNTHETIC)
        self.assertIsNone(result["downtime_seconds"])
        self.assertFalse(result["downtime_available"])
        self.assertIn("excluded", result["downtime_undefined_reason"])
        self.assertEqual(
            result["observed_minimum_downtime_seconds"], 10.0)
        # Rates from usable probes still stand.
        self.assertEqual(result["value"], -1.0)

    def test_all_success_untimed_is_measured_zero_downtime(self):
        result = availability_impact([
            {"phase": "before", "available": True},
            {"phase": "during", "available": True},
            {"phase": "after", "available": True},
        ], **SYNTHETIC)
        self.assertEqual(result["downtime_seconds"], 0.0)
        self.assertTrue(result["downtime_available"])
        self.assertEqual(result["value"], 0.0)

    def test_duplicate_probe_id(self):
        probe = {"probe_id": "p1", "phase": "before",
                 "available": True, "timestamp": 0}
        result = availability_impact(
            [probe, dict(probe),
             {"probe_id": "p2", "phase": "during",
              "available": True, "timestamp": 10}], **SYNTHETIC)
        self.assertEqual(result["probe_count"], 2)
        self.assertEqual(result["phases"]["before"]["probe_count"], 1)
        with self.assertRaises(ValueError):
            availability_impact(
                [probe, {**probe, "available": False}], **SYNTHETIC)

    def test_no_before_or_during_phase_unavailable(self):
        result = availability_impact([
            {"phase": "after", "available": True, "timestamp": 10},
        ], **SYNTHETIC)
        self.assertIsNone(result["value"])
        self.assertFalse(result["available"])
        self.assertIsNone(result["phases"]["before"]["availability"])
        self.assertTrue(
            result["phases"]["before"]["undefined_reason"])


if __name__ == "__main__":
    unittest.main()
