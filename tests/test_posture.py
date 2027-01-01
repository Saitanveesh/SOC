"""Posture tests: weights, missing data, confidence, trend."""

import unittest

try:
    import helpers  # noqa: F401
except ModuleNotFoundError:
    from tests import helpers  # noqa: F401
from soc.posture import WEIGHTS, assess_posture, posture_trend, trend
from soc.twin import build_twin

NOW = "2026-01-01T10:10:00+00:00"


def asset(asset_id, role):
    return {
        "asset_id": asset_id, "instance_id": "PTI-01", "role": role,
        "name": f"fictional-{role}-host", "host": f"fictional-{role}-host",
        "operating_system": "unknown", "address": "", "status": "planned",
    }


def endpoint(event_id, role="victim", source="wazuh",
             timestamp="2026-01-01T10:05:00+00:00"):
    return {
        "kind": "endpoint_event", "event_id": event_id,
        "exercise_id": "EX-TEST-001", "instance_id": "PTI-01",
        "timestamp": timestamp, "role": role,
        "event_type": "process_create", "summary": "Synthetic process",
        "severity": "low", "source": source, "synthetic": True,
    }


def observed_twin():
    return build_twin(
        [asset("A-VIC", "victim"), asset("A-MON", "monitor")],
        [endpoint("E1"), endpoint("E2", role="monitor", source="linux")],
        now=NOW)


class WeightTests(unittest.TestCase):
    def test_weights_sum_to_100(self):
        self.assertEqual(WEIGHTS, {
            "monitoring": 25, "compliance": 20, "incidents": 20,
            "controls": 15, "coverage": 10, "freshness": 5,
            "recovery": 5})
        self.assertEqual(sum(WEIGHTS.values()), 100)


class MissingDataTests(unittest.TestCase):
    def test_empty_twin_scores_nothing(self):
        result = assess_posture(build_twin(None, None, now=NOW), now=NOW)
        self.assertIsNone(result["range"]["score"])
        self.assertEqual(result["range"]["confidence_percent"], 0)
        self.assertEqual(result["range"]["score_range"], [0, 100])
        for component in result["range"]["components"].values():
            self.assertIsNone(component["score"])
            self.assertTrue(component["unknown_reason"])

    def test_missing_components_reduce_confidence_and_widen_range(self):
        twin = observed_twin()
        partial = assess_posture(twin, now=NOW)
        full = assess_posture(
            twin, coverage=80, incidents=[],
            compliance=[{"name": "isolation", "passed": True},
                        {"name": "snapshot", "passed": True}],
            recovery={"snapshot_verified": True,
                      "restore_verified": True},
            now=NOW)
        partial_range = partial["range"]["score_range"]
        full_range = full["range"]["score_range"]
        self.assertLess(partial["range"]["confidence_percent"],
                        full["range"]["confidence_percent"])
        self.assertGreater(partial_range[1] - partial_range[0],
                           full_range[1] - full_range[0])
        components = partial["range"]["components"]
        self.assertIsNone(components["compliance"]["score"])
        self.assertIsNone(components["incidents"]["score"])
        self.assertIsNone(components["recovery"]["score"])
        # Monitoring/freshness still score from twin evidence.
        self.assertIsNotNone(components["monitoring"]["score"])
        self.assertIsNotNone(components["freshness"]["score"])

    def test_configured_only_is_not_secure(self):
        twin = build_twin([asset("A-VIC", "victim")], None, now=NOW)
        result = assess_posture(twin, now=NOW)
        monitoring = result["range"]["components"]["monitoring"]
        self.assertLess(monitoring["score"], 50)
        self.assertIsNone(
            result["range"]["components"]["freshness"]["score"])


class ScoringTests(unittest.TestCase):
    def test_full_inputs_score_and_shape(self):
        result = assess_posture(
            observed_twin(), coverage=80,
            incidents=[{"incident_id": "INC-1", "status": "open",
                        "severity": "critical", "role": "victim"}],
            compliance=[{"name": "a", "passed": True},
                        {"name": "b", "passed": False}],
            recovery=50, now=NOW)
        range_result = result["range"]
        self.assertIsNotNone(range_result["score"])
        self.assertEqual(range_result["components"]["compliance"]["score"], 50)
        self.assertEqual(range_result["components"]["coverage"]["score"], 80)
        self.assertLess(range_result["components"]["incidents"]["score"], 100)
        low, high = range_result["score_range"]
        self.assertLessEqual(low, range_result["score"])
        self.assertLessEqual(range_result["score"], high)
        self.assertEqual(result["method"]["weights"], WEIGHTS)
        # Assets and segments carry the same shape.
        self.assertEqual(len(result["assets"]), 2)
        victim = next(a for a in result["assets"] if a["role"] == "victim")
        self.assertEqual(victim["asset_id"], "A-VIC")
        self.assertLess(victim["components"]["incidents"]["score"], 100)
        self.assertTrue(result["segments"])
        self.assertEqual(result["networks"], result["segments"])
        for segment in result["segments"]:
            self.assertIn("score_range", segment)
            self.assertIn("components", segment)

    def test_open_incidents_hurt_more_than_closed(self):
        twin = observed_twin()
        open_result = assess_posture(
            twin, incidents=[{"incident_id": "I1", "status": "open",
                              "severity": "high"}], now=NOW)
        closed_result = assess_posture(
            twin, incidents=[{"incident_id": "I1", "status": "closed",
                              "severity": "high"}], now=NOW)
        self.assertLess(
            open_result["range"]["components"]["incidents"]["score"],
            closed_result["range"]["components"]["incidents"]["score"])

    def test_coverage_analysis_shape(self):
        coverage = {"summary": {"total": 10, "validated": 2,
                                "configured": 3, "telemetry_missing": 1,
                                "blind": 4, "configured_percent": 60,
                                "validated_percent": 20}}
        result = assess_posture(observed_twin(), coverage=coverage, now=NOW)
        component = result["range"]["components"]["coverage"]
        self.assertEqual(component["score"], 37.0)  # (200+150+20)/10
        self.assertIn("not counted as validated", component["evidence"][0])

    def test_deterministic(self):
        twin = observed_twin()
        self.assertEqual(assess_posture(twin, now=NOW),
                         assess_posture(twin, now=NOW))

    def test_invalid_twin(self):
        with self.assertRaises(ValueError):
            assess_posture("nope")


class TrendTests(unittest.TestCase):
    def test_trend_from_states_and_snapshots(self):
        weak = build_twin([asset("A-VIC", "victim")], None, now=NOW)
        strong = observed_twin()
        points = trend([
            {"snapshot_id": "TWIN-1", "created_at": NOW, "state": weak},
            {"snapshot_id": "TWIN-2", "created_at": NOW,
             "posture": assess_posture(strong, coverage=90, incidents=[],
                                       compliance=100, recovery=100,
                                       now=NOW)},
        ])
        self.assertEqual(len(points), 2)
        self.assertIsNone(points[0]["delta_from_previous"])
        self.assertIsNotNone(points[1]["delta_from_previous"])
        self.assertGreater(points[1]["score"], points[0]["score"])
        self.assertEqual(posture_trend([weak]), trend([weak]))


if __name__ == "__main__":
    unittest.main()
