"""Research evaluation tests: ground truth, metrics, small smoke run."""

import unittest

import helpers  # noqa: F401  (sets up sys.path)
from soc.monitoring import validate_record
from soc.research_eval import (
    generate_ground_truth,
    generate_scale_records,
    latency_stats,
    recommendation_accuracy,
    reconstruction_accuracy,
    run_evaluation,
    sync_accuracy,
)


class TestGroundTruth(unittest.TestCase):
    def test_records_and_assets_are_valid_and_synthetic(self):
        scenario = generate_ground_truth(seed=7)
        self.assertTrue(scenario["synthetic"])
        for record in scenario["assets"] + scenario["records"] \
                + [scenario["incident"]]:
            self.assertEqual(validate_record(record), [], record)
            self.assertTrue(record["synthetic"])
        kinds = {r["kind"] for r in scenario["records"]}
        self.assertEqual(kinds, {"endpoint_event", "network_event",
                                 "security_alert"})
        roles = {a["role"] for a in scenario["assets"]}
        self.assertEqual(roles, {"attacker", "victim", "monitor",
                                 "blue_team"})

    def test_story_shape_and_ground_truth(self):
        scenario = generate_ground_truth(seed=7)
        truth = scenario["ground_truth"]
        self.assertEqual(truth["affected_roles"], ["victim"])
        self.assertIn({"source_role": "attacker",
                       "target_role": "victim"}, truth["edges"])
        self.assertIn("T1110", truth["techniques"])
        auth = [r for r in scenario["records"]
                if r.get("event_type") == "authentication_failure"]
        self.assertEqual(len(auth), 5)
        self.assertTrue(all(r["role"] == "victim" for r in auth))
        alert = next(r for r in scenario["records"]
                     if r["kind"] == "security_alert")
        self.assertEqual(scenario["incident"]["alert_id"],
                         alert["alert_id"])
        for event_id in alert["evidence_event_ids"]:
            self.assertIn(event_id,
                          {r.get("event_id") for r in scenario["records"]})

    def test_deterministic_per_seed(self):
        self.assertEqual(generate_ground_truth(seed=7),
                         generate_ground_truth(seed=7))
        other = generate_ground_truth(seed=8)
        self.assertNotEqual(generate_ground_truth(seed=7)["records"],
                            other["records"])
        self.assertEqual(other["ground_truth"]["edges"],
                         generate_ground_truth(seed=7)
                         ["ground_truth"]["edges"])
        with self.assertRaises(ValueError):
            generate_ground_truth(seed="7")

    def test_scale_records_valid_and_unique(self):
        records = generate_scale_records(250, seed=3)
        self.assertEqual(len(records), 250)
        ids = [r.get("event_id") or r.get("alert_id") for r in records]
        self.assertEqual(len(set(ids)), 250)
        for record in records:
            self.assertEqual(validate_record(record), [], record)
        self.assertEqual(generate_scale_records(0), [])


class TestMetrics(unittest.TestCase):
    def setUp(self):
        self.truth = generate_ground_truth(seed=7)["ground_truth"]

    def test_sync_accuracy_perfect_and_partial(self):
        perfect = {
            "nodes": [{"role": r} for r in
                      ("attacker", "victim", "monitor", "blue_team")],
            "edges": self.truth["edges"],
            "affected_roles": ["victim"],
        }
        result = sync_accuracy(perfect, self.truth)
        self.assertEqual(result["accuracy"], 1.0)
        self.assertEqual(result["edges"]["f1"], 1.0)
        self.assertEqual(result["affected_role_recall"], 1.0)

        partial = {"assets": [{"role": "victim"}, {"role": "monitor"},
                              {"role": "firewall"}]}
        result = sync_accuracy(partial, self.truth)
        self.assertEqual(result["missing_roles"],
                         ["attacker", "blue_team"])
        self.assertEqual(result["extra_roles"], ["firewall"])
        self.assertAlmostEqual(result["asset_role_precision"], 2 / 3,
                               places=3)
        self.assertEqual(result["asset_role_recall"], 0.5)
        self.assertIsNone(result["edges"])  # not reported, not zero

    def test_reconstruction_accuracy_and_labelling(self):
        reconstruction = {
            "edges": [
                {"source_role": "attacker", "target_role": "victim",
                 "provenance": "observed"},
                {"source_role": "victim", "target_role": "monitor",
                 "provenance": "inferred"},
                {"source_role": "attacker", "target_role": "monitor",
                 "provenance": "inferred"},
            ],
            "techniques": ["T1110"],
            "affected_roles": ["victim"],
        }
        result = reconstruction_accuracy(reconstruction, self.truth)
        self.assertAlmostEqual(result["precision"], 2 / 3, places=3)
        self.assertAlmostEqual(result["recall"], 2 / 3, places=3)
        self.assertTrue(result["labelling_ok"])
        self.assertEqual(result["inferred_edges"], 2)
        self.assertEqual(result["technique_recall"], 0.5)

        dishonest = {"edges": [
            {"source_role": "attacker", "target_role": "victim",
             "provenance": "confirmed"},
        ]}
        result = reconstruction_accuracy(dishonest, self.truth)
        self.assertFalse(result["labelling_ok"])
        self.assertEqual(result["confirmed_claims"], 1)

    def test_recommendation_accuracy(self):
        recommendations = [
            {"category": "detection_coverage"},
            {"category": "detection_coverage"},
            {"title": "Request incident response snapshot"},
            {"category": "unrelated_thing"},
        ]
        result = recommendation_accuracy(
            recommendations,
            self.truth["expected_recommendation_categories"],
        )
        self.assertEqual(result["matched_categories"],
                         ["detection_coverage", "incident_response"])
        self.assertAlmostEqual(result["recall"], 2 / 3, places=3)
        self.assertEqual(result["recommendation_count"], 4)
        self.assertAlmostEqual(result["precision"], 2 / 3, places=3)
        empty = recommendation_accuracy([], ["a"])
        self.assertIsNone(empty["precision"])
        self.assertEqual(empty["recall"], 0.0)

    def test_latency_stats(self):
        stats = latency_stats([10, 20, 30, 40, 100])
        self.assertEqual(stats["count"], 5)
        self.assertEqual(stats["median"], 30)
        self.assertEqual(stats["p95"], 100)
        self.assertEqual(stats["min"], 10)
        empty = latency_stats([])
        self.assertEqual(empty["count"], 0)
        self.assertIsNone(empty["median"])


class TestRunEvaluation(unittest.TestCase):
    def test_small_scale_smoke_with_supplied_builders(self):
        # Supplied builders keep this test independent of which
        # parallel modules have landed in the checkout.
        def twin_builder(store=None, platform=None, instance_id=None,
                         exercise_id=None):
            return {
                "nodes": [{"role": r} for r in
                          ("attacker", "victim", "monitor",
                           "blue_team")],
                "edges": [
                    {"source_role": "attacker",
                     "target_role": "victim", "provenance": "observed"},
                    {"source_role": "victim", "target_role": "monitor",
                     "provenance": "observed"},
                    {"source_role": "blue_team",
                     "target_role": "monitor", "provenance": "observed"},
                ],
            }

        def reconstruction_builder(incident_id=None, store=None):
            return {"edges": [
                {"source_role": "attacker", "target_role": "victim",
                 "provenance": "inferred"},
            ]}

        def adaptive_builder(twin=None, coverage=None, posture=None):
            return [{"category": "detection_coverage"},
                    {"category": "telemetry"}]

        report = run_evaluation(
            seed=7,
            scales=(50,),
            twin_builder=twin_builder,
            reconstruction_builder=reconstruction_builder,
            adaptive_builder=adaptive_builder,
            coverage_builder=lambda store=None: {"summary": {"total": 1}},
            posture_builder=lambda twin=None: {"score": 50},
            rule_validator=lambda rules=None, seed=None: {
                "totals": {"tp": 1, "fp": 0, "fn": 0, "tn": 1},
            },
        )
        self.assertTrue(report["synthetic"])
        sections = report["sections"]
        self.assertEqual(sections["twin_sync"]["status"], "measured")
        self.assertEqual(sections["twin_sync"]["sync"]["accuracy"], 1.0)
        self.assertTrue(
            sections["reconstruction"]["reconstruction"]["labelling_ok"]
        )
        self.assertEqual(
            sections["adaptive_recommendations"]["recommendations"]
            ["recall"],
            0.6667,
        )
        self.assertTrue(sections["replay"]["hash_equal_on_rebuild"])
        self.assertGreater(sections["replay"]["frame_count"], 0)
        self.assertEqual(
            sections["event_to_state_latency"]["stats"]["count"], 5)
        scaling = sections["scaling"]
        self.assertEqual(len(scaling), 1)
        self.assertEqual(scaling[0]["records"], 50)
        self.assertEqual(scaling[0]["replay_frame_count"], 50)
        self.assertIsNotNone(scaling[0]["twin_build_ms"])
        self.assertTrue(report["methodology"])
        self.assertTrue(report["limits"])
        self.assertEqual(len(report["scenario_hash"]), 64)

    def test_builder_error_is_reported_not_hidden(self):
        def broken(store=None):
            raise RuntimeError("synthetic failure")

        report = run_evaluation(
            seed=7, scales=(10,), twin_builder=broken,
            reconstruction_builder=broken, adaptive_builder=broken,
            coverage_builder=broken, posture_builder=broken,
            rule_validator=broken,
        )
        self.assertEqual(report["sections"]["twin_sync"]["status"],
                         "error")
        self.assertIn("synthetic failure",
                      report["sections"]["twin_sync"]["error"])
        # Replay still measures honestly without the other modules.
        self.assertTrue(
            report["sections"]["replay"]["hash_equal_on_rebuild"])
        self.assertIn("proxy",
                      report["sections"]["event_to_state_latency"]
                      ["method"])


if __name__ == "__main__":
    unittest.main()
