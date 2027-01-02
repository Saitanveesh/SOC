"""Methodology metrics tests. All records are fictional.

Expected numbers are hand-verified in the comments.
"""

import json
import unittest

from soc.methodology_metrics import (
    analyst_decision_consistency,
    availability_impact,
    benign_activity_record,
    estimate_sample_size,
    evidence_completeness,
    false_alert_metrics,
    investigation_correctness,
    metric_definitions,
    resource_overhead,
    response_effectiveness,
    validate_benign_activity_records,
)

SYNTHETIC = {"data_kind": "synthetic"}


class DefinitionTests(unittest.TestCase):
    def test_definitions_have_formula_boundary_unit(self):
        definitions = metric_definitions()
        for metric_id in (
                "false_alerts_per_benign_window",
                "investigation_correctness",
                "evidence_completeness",
                "analyst_decision_consistency",
                "response_effectiveness",
                "resource_overhead",
                "availability_impact",
                "sample_size_estimate"):
            definition = definitions[metric_id]
            self.assertTrue(definition["formula"], metric_id)
            self.assertTrue(definition["boundary"], metric_id)
            self.assertTrue(definition["unit"], metric_id)
            self.assertTrue(definition["unavailable_when"], metric_id)
        # Definitions are copies, not the module data.
        definitions["evidence_completeness"]["unit"] = "junk"
        self.assertNotEqual(
            metric_definitions()["evidence_completeness"]["unit"],
            "junk")


class BenignActivityTests(unittest.TestCase):
    def windows(self):
        return [
            benign_activity_record(
                activity_id="BA-1", activity_type="scheduled backup",
                actor_role="backup service", duration_seconds=3600,
                false_alert_count=2, **SYNTHETIC),
            benign_activity_record(
                activity_id="BA-2", activity_type="software update",
                actor_role="administrator", duration_seconds=1800,
                false_alert_count=1, **SYNTHETIC),
        ]

    def test_record_type_and_validation(self):
        record = self.windows()[0]
        self.assertEqual(record["record_type"],
                         "legitimate_activity")
        self.assertTrue(record["is_benign"])
        self.assertFalse(record["expected_alert"])
        with self.assertRaises(ValueError):
            benign_activity_record(
                activity_id="BA-3", activity_type="backup",
                alert_ids=["A-1"], false_alert_count=2, **SYNTHETIC)
        with self.assertRaises(ValueError):
            benign_activity_record(
                activity_id="BA-3", activity_type="backup",
                data_kind="guessed")

    def test_false_alert_rate_hand_verified(self):
        # 3 false alerts over 2 windows = 1.5 per window;
        # 3 over 1.5 benign hours = 2 per hour; both windows
        # alerted; precision context 7 TP / (7 + 3) = 0.7.
        result = false_alert_metrics(
            self.windows(), true_positive_alerts=7, **SYNTHETIC)
        self.assertEqual(result["value"], 1.5)
        self.assertEqual(result["unit"], "false alerts/window")
        self.assertTrue(result["available"])
        self.assertEqual(
            result["false_alerts_per_benign_hour"]["value"], 2.0)
        self.assertEqual(
            result["windows_with_false_alert_share"]["value"], 1.0)
        self.assertEqual(result["precision_context"]["value"], 0.7)
        json.dumps(result)

    def test_measured_zero_is_not_unavailable(self):
        windows = [benign_activity_record(
            activity_id="BA-1", activity_type="backup",
            duration_seconds=600, false_alert_count=0, **SYNTHETIC)]
        result = false_alert_metrics(windows, **SYNTHETIC)
        self.assertEqual(result["value"], 0.0)
        self.assertTrue(result["available"])

    def test_missing_is_unavailable_never_zero(self):
        result = false_alert_metrics([], **SYNTHETIC)
        self.assertIsNone(result["value"])
        self.assertFalse(result["available"])
        self.assertIn("unavailable", result["undefined_reason"])
        # Unmeasured windows do not count as zero-alert windows.
        unmeasured = [benign_activity_record(
            activity_id="BA-9", activity_type="backup", **SYNTHETIC)]
        result = false_alert_metrics(unmeasured, **SYNTHETIC)
        self.assertIsNone(result["value"])
        self.assertEqual(result["excluded_unmeasured_count"], 1)
        # Precision without a true-positive count is unavailable.
        result = false_alert_metrics(self.windows(), **SYNTHETIC)
        self.assertIsNone(result["precision_context"]["value"])
        self.assertFalse(result["precision_context"]["available"])

    def test_non_benign_record_refused_and_validate(self):
        with self.assertRaises(ValueError):
            false_alert_metrics(
                [{"activity_id": "X", "is_benign": False,
                  "false_alert_count": 0}], **SYNTHETIC)
        summary = validate_benign_activity_records(
            self.windows(), **SYNTHETIC)
        self.assertEqual(summary["measured_window_count"], 2)


class InvestigationMetricTests(unittest.TestCase):
    def test_investigation_correctness_hand_verified(self):
        # 7 correct, 3 incorrect, 1 undecided: 7/10 = 0.7.
        records = ([{"correct": True}] * 7
                   + [{"outcome": "incorrect"}] * 3
                   + [{"outcome": "undecided"}])
        result = investigation_correctness(records, **SYNTHETIC)
        self.assertEqual(result["value"], 0.7)
        self.assertEqual(result["excluded_unjudged_count"], 1)
        empty = investigation_correctness([], **SYNTHETIC)
        self.assertIsNone(empty["value"])
        self.assertFalse(empty["available"])

    def test_evidence_completeness_hand_verified(self):
        # (3 + 6) present / (4 + 6) required = 0.9;
        # per-investigation mean (0.75 + 1.0) / 2 = 0.875.
        result = evidence_completeness([
            {"required_evidence_count": 4,
             "present_evidence_count": 3},
            {"required_evidence": ["a", "b", "c", "d", "e", "f"],
             "present_evidence": ["a", "b", "c", "d", "e", "f"]},
            {"note": "no requirement recorded"},
        ], **SYNTHETIC)
        self.assertEqual(result["value"], 0.9)
        self.assertEqual(result["mean_per_investigation"], 0.875)
        self.assertEqual(result["excluded_count"], 1)
        with self.assertRaises(ValueError):
            evidence_completeness(
                [{"required_evidence_count": 2,
                  "present_evidence_count": 3}], **SYNTHETIC)
        self.assertIsNone(
            evidence_completeness([], **SYNTHETIC)["value"])

    def test_response_effectiveness_hand_verified(self):
        # 3 effective, 1 ineffective, 1 unjudged: 3/4 = 0.75.
        records = ([{"effective": True}] * 2
                   + [{"retest_outcome": "passed"}]
                   + [{"effective": False}, {}])
        result = response_effectiveness(records, **SYNTHETIC)
        self.assertEqual(result["value"], 0.75)
        self.assertEqual(result["excluded_unjudged_count"], 1)
        self.assertIsNone(
            response_effectiveness([{}], **SYNTHETIC)["value"])


class AnalystConsistencyTests(unittest.TestCase):
    def test_agreement_and_kappa_hand_verified(self):
        # 10 cases: yy x4, nn x3, yn x2, ny x1.
        # Agreement 7/10 = 0.7. Marginals: A yes 6/10, B yes
        # 5/10, so chance = 0.6*0.5 + 0.4*0.5 = 0.5 and
        # kappa = (0.7 - 0.5) / (1 - 0.5) = 0.4.
        pairs = ([("yes", "yes")] * 4 + [("no", "no")] * 3
                 + [("yes", "no")] * 2 + [("no", "yes")])
        records = [{"analyst_a_decision": a,
                    "analyst_b_decision": b} for a, b in pairs]
        records.append({"analyst_a_decision": "yes"})
        result = analyst_decision_consistency(records, **SYNTHETIC)
        self.assertEqual(result["value"], 0.7)
        self.assertEqual(result["cohen_kappa"], 0.4)
        self.assertEqual(result["chance_agreement"], 0.5)
        self.assertEqual(result["excluded_count"], 1)
        json.dumps(result)

    def test_grouped_long_records(self):
        records = [
            {"case_id": "C-1", "analyst_id": "AN-1",
             "decision": "escalate"},
            {"case_id": "C-1", "analyst_id": "AN-2",
             "decision": "escalate"},
            {"case_id": "C-2", "analyst_id": "AN-1",
             "decision": "close"},
            {"case_id": "C-2", "analyst_id": "AN-2",
             "decision": "escalate"},
        ]
        result = analyst_decision_consistency(records, **SYNTHETIC)
        self.assertEqual(result["value"], 0.5)
        # Marginals A: escalate 1/2, close 1/2; B: escalate 2/2.
        # Chance = 0.5*1 + 0.5*0 = 0.5, kappa = 0.
        self.assertEqual(result["cohen_kappa"], 0.0)

    def test_kappa_unavailable_when_chance_agreement_is_one(self):
        records = [{"decision_a": "yes", "decision_b": "yes"}] * 3
        result = analyst_decision_consistency(records, **SYNTHETIC)
        self.assertEqual(result["value"], 1.0)
        self.assertIsNone(result["cohen_kappa"])
        self.assertFalse(result["kappa_available"])
        empty = analyst_decision_consistency([], **SYNTHETIC)
        self.assertIsNone(empty["value"])
        self.assertIsNone(empty["cohen_kappa"])


class ResourceOverheadTests(unittest.TestCase):
    def test_overhead_hand_verified(self):
        # Baseline mean 15, treatment mean 21: +6, +40%.
        result = resource_overhead(
            [10, 20], [18, 24], unit="%", **SYNTHETIC)
        self.assertEqual(result["value"], 6.0)
        self.assertEqual(result["percent_overhead"], 40.0)
        self.assertTrue(result["available"])

    def test_per_resource_samples(self):
        result = resource_overhead(
            [{"cpu_percent": 10, "memory_mb": 100},
             {"cpu_percent": 20, "memory_mb": 100}],
            [{"cpu_percent": 18, "memory_mb": 150},
             {"cpu_percent": 24, "memory_mb": 150}],
            **SYNTHETIC)
        self.assertEqual(
            result["per_resource"]["cpu_percent"]["value"], 6.0)
        self.assertEqual(
            result["per_resource"]["memory_mb"][
                "percent_overhead"], 50.0)
        # No headline value mixing units.
        self.assertIsNone(result["value"])
        self.assertTrue(result["available"])

    def test_missing_and_zero_baseline(self):
        missing = resource_overhead([], [10], **SYNTHETIC)
        self.assertIsNone(missing["value"])
        self.assertFalse(missing["available"])
        zero = resource_overhead([0, 0], [5, 5], **SYNTHETIC)
        self.assertEqual(zero["value"], 5.0)
        self.assertIsNone(zero["percent_overhead"])


class AvailabilityImpactTests(unittest.TestCase):
    def probes(self):
        return [
            {"phase": "before", "available": True,
             "latency_ms": 100, "timestamp": 80},
            {"phase": "before", "available": True,
             "latency_ms": 100, "timestamp": 90},
            {"phase": "during", "available": False,
             "timestamp": 100},
            {"phase": "during", "available": False,
             "timestamp": 110},
            {"phase": "during", "available": True,
             "latency_ms": 300, "timestamp": 120},
            {"phase": "after", "available": True,
             "latency_ms": 110, "timestamp": 130},
        ]

    def test_impact_hand_verified(self):
        # Before 2/2 = 1.0, during 1/3, after 1/1.
        # Degradation 1/3 - 1 = -0.6667. Failed probes at 100
        # and 110, next probes 10s later each: downtime 20s.
        # Latency 100 -> 300 ms: +200 ms, +200%.
        result = availability_impact(self.probes(), **SYNTHETIC)
        self.assertEqual(result["value"], -0.6667)
        self.assertEqual(
            result["phases"]["during"]["availability"], 0.3333)
        self.assertEqual(result["downtime_seconds"], 20.0)
        self.assertEqual(result["recovery_difference"], 0.0)
        self.assertEqual(result["latency_change"]["value"], 200.0)
        self.assertEqual(
            result["latency_change"]["percent_change"], 200.0)
        json.dumps(result)

    def test_phase_derived_from_response_window(self):
        probes = [
            {"available": True, "timestamp": 10},
            {"available": False, "timestamp": 50},
            {"available": True, "timestamp": 90},
        ]
        result = availability_impact(
            probes, response_started_at=40, response_ended_at=60,
            **SYNTHETIC)
        self.assertEqual(result["phases"]["before"]["probe_count"], 1)
        self.assertEqual(result["phases"]["during"]["probe_count"], 1)
        self.assertEqual(result["phases"]["after"]["probe_count"], 1)
        # Failed at 50, next probe at 90: downtime 40s.
        self.assertEqual(result["downtime_seconds"], 40.0)

    def test_unavailable_is_explicit_never_zero(self):
        empty = availability_impact([], **SYNTHETIC)
        self.assertIsNone(empty["value"])
        self.assertIsNone(empty["downtime_seconds"])
        self.assertFalse(empty["phases"]["during"]["available"])
        # No timestamps: rates stand, downtime unavailable.
        untimed = availability_impact([
            {"phase": "before", "available": True},
            {"phase": "during", "available": False},
        ], **SYNTHETIC)
        self.assertEqual(untimed["value"], -1.0)
        self.assertIsNone(untimed["downtime_seconds"])
        self.assertIn("timestamps",
                      untimed["downtime_undefined_reason"])
        # Last probe failed: downtime unbounded, lower bound kept.
        unbounded = availability_impact([
            {"phase": "before", "available": True, "timestamp": 0},
            {"phase": "during", "available": False, "timestamp": 10},
            {"phase": "during", "available": False, "timestamp": 20},
        ], **SYNTHETIC)
        self.assertIsNone(unbounded["downtime_seconds"])
        self.assertEqual(
            unbounded["observed_minimum_downtime_seconds"], 10.0)
        # All probes succeed with timestamps: measured zero.
        clean = availability_impact([
            {"phase": "before", "available": True, "timestamp": 0},
            {"phase": "during", "available": True, "timestamp": 10},
            {"phase": "after", "available": True, "timestamp": 20},
        ], **SYNTHETIC)
        self.assertEqual(clean["downtime_seconds"], 0.0)
        self.assertEqual(clean["value"], 0.0)


class DataKindGuardTests(unittest.TestCase):
    """QA D6: record data_kind must match the declared kind."""

    def test_mismatched_record_kind_refused_everywhere(self):
        lab = {"data_kind": "lab"}
        cases = [
            lambda: validate_benign_activity_records(
                [{"activity_id": "a1", **lab}], **SYNTHETIC),
            lambda: false_alert_metrics(
                [{"activity_id": "a1", "false_alert_count": 1,
                  "duration_seconds": 3600, **lab}], **SYNTHETIC),
            lambda: investigation_correctness(
                [{"correct": True, **lab}], **SYNTHETIC),
            lambda: response_effectiveness(
                [{"effective": True, **lab}], **SYNTHETIC),
            lambda: evidence_completeness(
                [{"required_evidence_count": 1,
                  "present_evidence_count": 1, **lab}],
                **SYNTHETIC),
            lambda: analyst_decision_consistency(
                [{"decision_a": "yes", "decision_b": "yes",
                  **lab}], **SYNTHETIC),
            lambda: resource_overhead(
                [{"cpu_percent": 10, **lab}],
                [{"cpu_percent": 12}], **SYNTHETIC),
            lambda: resource_overhead(
                [{"cpu_percent": 10}],
                [{"cpu_percent": 12, **lab}], **SYNTHETIC),
            lambda: availability_impact(
                [{"phase": "before", "available": True, **lab}],
                **SYNTHETIC),
        ]
        for case in cases:
            with self.assertRaises(ValueError):
                case()
        # And the reverse direction: synthetic stamped as lab.
        with self.assertRaises(ValueError):
            false_alert_metrics(
                [{"activity_id": "a1", "false_alert_count": 0,
                  "data_kind": "synthetic"}], data_kind="lab")

    def test_mixed_kinds_never_pool(self):
        records = [
            {"activity_id": "a1", "false_alert_count": 1,
             "data_kind": "synthetic"},
            {"activity_id": "a2", "false_alert_count": 1,
             "data_kind": "lab"},
        ]
        with self.assertRaises(ValueError) as caught:
            false_alert_metrics(records, **SYNTHETIC)
        self.assertIn("mix data kinds", str(caught.exception))

    def test_matching_and_unlabelled_records_still_compute(self):
        records = [
            {"activity_id": "a1", "false_alert_count": 1,
             "data_kind": "synthetic"},
            {"activity_id": "a2", "false_alert_count": 1},
        ]
        result = false_alert_metrics(records, **SYNTHETIC)
        self.assertEqual(result["value"], 1.0)
        self.assertEqual(result["data_kind"], "synthetic")


class SampleSizeTests(unittest.TestCase):
    def test_paired_estimate_hand_verified(self):
        # z(0.975) = 1.9600, z(0.80) = 0.8416; sum 2.8016.
        # SD 10, effect 5: (2.8016 * 10 / 5)^2 = 31.3955 -> 32.
        result = estimate_sample_size(
            pilot_variance=100, effect_size=5, **SYNTHETIC)
        self.assertEqual(result["value"], 32)
        self.assertEqual(result["required_pairs"], 32)
        self.assertEqual(result["unrounded_n"], 31.3955)
        self.assertTrue(result["estimate"])
        self.assertIn("Estimate only", result["estimate_label"])
        json.dumps(result)

    def test_two_sample_and_pilot_values(self):
        # Pilot values 0, 10, 20: sample variance
        # (100 + 0 + 100) / 2 = 100, same SD as above.
        # Two-sample per group doubles: 62.791 -> 63, total 126.
        result = estimate_sample_size(
            pilot_values=[0, 10, 20], effect_size=5,
            design="two_sample")
        self.assertEqual(result["pilot_variance"], 100.0)
        self.assertEqual(result["required_per_group"], 63)
        self.assertEqual(result["required_total"], 126)
        self.assertTrue(any("pilot sample is small" in warning
                            for warning in result["warnings"]))

    def test_standardized_effect_matches_raw(self):
        result = estimate_sample_size(standardized_effect=0.5)
        self.assertEqual(result["value"], 32)

    def test_unavailable_without_pilot_or_effect(self):
        no_pilot = estimate_sample_size(effect_size=5)
        self.assertIsNone(no_pilot["value"])
        self.assertFalse(no_pilot["available"])
        self.assertTrue(no_pilot["estimate"])
        no_effect = estimate_sample_size(pilot_variance=100)
        self.assertIsNone(no_effect["value"])
        zero_variance = estimate_sample_size(
            pilot_variance=0, effect_size=5)
        self.assertIsNone(zero_variance["value"])
        with self.assertRaises(ValueError):
            estimate_sample_size(pilot_variance=100, effect_size=0)
        with self.assertRaises(ValueError):
            estimate_sample_size(
                pilot_variance=100, effect_size=5, power=1.0)


if __name__ == "__main__":
    unittest.main()
