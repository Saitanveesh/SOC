"""Adaptive tests: criticality, priority, recommendations, approval store."""

import copy
import tempfile
import unittest
from pathlib import Path

try:
    import helpers  # noqa: F401  (sets up sys.path)
except ModuleNotFoundError:  # run as tests.test_* from the repo root
    from tests import helpers  # noqa: F401
from soc.adaptive import (
    EXECUTION_NOTE,
    AdaptiveService,
    assess_criticality,
    evaluate_remediation,
    prioritize_incidents,
    recommend,
)
from soc.coverage import analyze_coverage
from soc.detection import BUILTIN_RULES


def coverage_with_blind_and_missing():
    twin = {
        "records": [{
            "kind": "endpoint_event",
            "event_id": "EVT-1",
            "exercise_id": "EX-TEST-001",
            "instance_id": "PTI-01",
            "timestamp": "2026-01-01T10:00:00+00:00",
            "role": "victim",
            "event_type": "authentication_failure",
            "summary": "Synthetic failed login",
            "severity": "medium",
            "source": "wazuh",
            "synthetic": True,
        }],
    }
    return analyze_coverage(
        rules=copy.deepcopy(BUILTIN_RULES), twin=twin
    )


class CriticalityTests(unittest.TestCase):
    def test_role_levels(self):
        monitor = assess_criticality(
            {"role": "monitor", "status": "active",
             "operating_system": "Linux"}
        )
        blue = assess_criticality(
            {"role": "blue_team", "status": "active",
             "operating_system": "Linux"}
        )
        victim = assess_criticality(
            {"role": "victim", "status": "active",
             "operating_system": "Windows"}
        )
        attacker = assess_criticality(
            {"role": "attacker", "status": "active",
             "operating_system": "Linux"}
        )
        self.assertEqual(monitor["level"], "critical")
        self.assertEqual(blue["level"], "high")
        self.assertEqual(victim["level"], "high")
        self.assertEqual(attacker["level"], "low")
        self.assertGreater(monitor["score"], blue["score"])
        self.assertGreater(blue["score"], victim["score"])
        self.assertGreater(victim["score"], attacker["score"])
        for result in (monitor, blue, victim, attacker):
            self.assertTrue(result["reasons"])
            self.assertIn("inferred", result["basis"])

    def test_unknown_role_and_os_handled(self):
        result = assess_criticality({"role": "mystery"})
        self.assertEqual(result["level"], "medium")
        self.assertTrue(
            any("unknown" in reason for reason in result["reasons"])
        )
        retired = assess_criticality(
            {"role": "victim", "status": "retired",
             "operating_system": "Windows"}
        )
        self.assertEqual(retired["level"], "low")
        with self.assertRaises(ValueError):
            assess_criticality("not a dict")


class PrioritizeTests(unittest.TestCase):
    def test_order_factors_and_no_mutation(self):
        incidents = [
            {
                "incident_id": "INC-LOW", "status": "open",
                "severity": "low",
                "created_at": "2026-01-02T09:00:00+00:00",
                "assigned_to": "alice",
            },
            {
                "incident_id": "INC-HIGH", "status": "open",
                "severity": "critical",
                "created_at": "2026-01-01T09:00:00+00:00",
            },
            {
                "incident_id": "INC-DONE", "status": "closed",
                "severity": "critical",
                "created_at": "2026-01-01T08:00:00+00:00",
            },
        ]
        snapshot = copy.deepcopy(incidents)
        ranked = prioritize_incidents(
            incidents, now="2026-01-02T10:00:00+00:00"
        )
        self.assertEqual(incidents, snapshot)
        self.assertEqual(
            [item["incident_id"] for item in ranked],
            ["INC-HIGH", "INC-LOW", "INC-DONE"],
        )
        self.assertEqual(ranked[0]["priority"], "critical")
        self.assertTrue(ranked[0]["factors"])
        self.assertTrue(
            any("nobody is assigned" in factor
                for factor in ranked[0]["factors"])
        )
        self.assertTrue(
            any("over a day" in factor for factor in ranked[0]["factors"])
        )
        self.assertEqual(
            ranked[0]["priority_score"],
            sum(d["points"] for d in ranked[0]["factor_details"]),
        )

    def test_severity_from_linked_alert_and_asset_criticality(self):
        incidents = [{
            "incident_id": "INC-1", "status": "investigating",
            "alert_id": "ALERT-1", "role": "monitor",
            "created_at": "2026-01-01T09:00:00+00:00",
            "assigned_to": "alice",
        }]
        alerts = [{
            "alert_id": "ALERT-1", "severity": "high",
            "evidence_event_ids": ["E1", "E2", "E3"],
            "timestamp": "2026-01-01T09:00:00+00:00",
        }]
        assets = [{
            "asset_id": "ASSET-monitor", "role": "monitor",
            "status": "active", "operating_system": "Linux",
        }]
        ranked = prioritize_incidents(
            incidents, alerts=alerts, assets=assets,
            now="2026-01-01T10:00:00+00:00",
        )
        factors = " ".join(ranked[0]["factors"])
        self.assertIn("severity high", factors)
        self.assertIn("linked alert", factors)
        self.assertIn("critical criticality", factors)
        self.assertIn("evidence events", factors)


class RecommendTests(unittest.TestCase):
    def assert_well_formed(self, recommendations):
        self.assertTrue(recommendations)
        ids = [r["recommendation_id"] for r in recommendations]
        self.assertEqual(len(ids), len(set(ids)))
        for recommendation in recommendations:
            self.assertTrue(recommendation["evidence"], recommendation)
            self.assertTrue(recommendation["approval_required"])
            self.assertEqual(recommendation["execution"], EXECUTION_NOTE)
            self.assertTrue(recommendation["rollback_plan"])
            self.assertTrue(recommendation["recovery_plan"])
            self.assertIn(
                recommendation["confidence"], ("high", "medium", "low")
            )
            self.assertTrue(recommendation["confidence_basis"])
            self.assertTrue(recommendation["provenance"])
            self.assertTrue(recommendation["expected_impact"])

    def test_no_evidence_no_recommendations(self):
        self.assertEqual(recommend(), [])
        self.assertEqual(recommend(settings={}), [])
        # Absent keys are unknown, not gaps.
        self.assertEqual(recommend(settings={"theme": "dark"}), [])
        self.assertEqual(
            recommend(posture={"components": {"telemetry": 90}}), []
        )
        self.assertEqual(
            recommend(incidents=[{
                "incident_id": "INC-1", "status": "closed",
                "severity": "critical",
            }]),
            [],
        )

    def test_coverage_blind_and_telemetry_missing(self):
        recommendations = recommend(
            coverage=coverage_with_blind_and_missing()
        )
        self.assert_well_formed(recommendations)
        categories = {r["category"] for r in recommendations}
        self.assertIn("detection_coverage", categories)
        self.assertIn("telemetry", categories)
        blind = [
            r for r in recommendations
            if r["category"] == "detection_coverage"
        ]
        self.assertTrue(
            all(r["target"]["type"] == "technique" for r in blind)
        )
        self.assertTrue(
            any("blind" in " ".join(r["evidence"]) for r in blind)
        )
        telemetry = [
            r for r in recommendations if r["category"] == "telemetry"
        ]
        self.assertTrue(
            any(r["target"].get("technique") == "T1071.004"
                for r in telemetry)
        )

    def test_deterministic_ids(self):
        first = recommend(coverage=coverage_with_blind_and_missing())
        second = recommend(coverage=coverage_with_blind_and_missing())
        self.assertEqual(
            [r["recommendation_id"] for r in first],
            [r["recommendation_id"] for r in second],
        )

    def test_incident_requests_only(self):
        recommendations = recommend(incidents=[{
            "incident_id": "INC-9", "status": "open",
            "severity": "critical", "summary": "Synthetic incident",
        }])
        self.assert_well_formed(recommendations)
        titles = " ".join(r["title"].lower() for r in recommendations)
        self.assertIn("request isolation", titles)
        self.assertIn("request a snapshot", titles)
        self.assertTrue(
            all("request only" in r["provenance"]
                for r in recommendations)
        )
        self.assertTrue(
            all(r["priority"] == "critical" for r in recommendations)
        )

    def test_settings_compliance_posture_and_twin_assets(self):
        recommendations = recommend(
            twin={"assets": [{
                "asset_id": "ASSET-victim", "role": "victim",
                "status": "offline", "operating_system": "unknown",
            }]},
            settings={
                "mfa_enabled": False,
                "tls_enabled": False,
                "retention_days": 0,
                "backup_enabled": False,
            },
            compliance=[{
                "name": "snapshot_required", "passed": False,
                "detail": "clean victim snapshot is required",
            }, {
                "name": "offline_ai", "passed": True, "detail": "ok",
            }],
            posture={"components": {"telemetry": 25, "rules": 80}},
        )
        self.assert_well_formed(recommendations)
        titles = [r["title"] for r in recommendations]
        for fragment in (
            "multi-factor", "TLS", "retention", "backups",
            "snapshot_required", "telemetry posture",
            "Check the victim asset", "Inventory the operating system",
        ):
            self.assertTrue(
                any(fragment in title for title in titles),
                (fragment, titles),
            )
        self.assertFalse(any("offline_ai" in t for t in titles))
        self.assertFalse(any("rules posture" in t for t in titles))
        # Sorted most urgent first.
        ranks = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        priorities = [ranks[r["priority"]] for r in recommendations]
        self.assertEqual(priorities, sorted(priorities))


class EvaluateRemediationTests(unittest.TestCase):
    def test_improved_posture_and_coverage(self):
        before_coverage = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES)
        )
        from soc.rule_validation import validate_rules
        after_coverage = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES),
            validation_run=validate_rules(copy.deepcopy(BUILTIN_RULES)),
        )
        result = evaluate_remediation(
            {"posture": {"overall_score": 40,
                         "components": {"telemetry": 30}},
             "coverage": before_coverage},
            {"posture": {"overall_score": 70,
                         "components": {"telemetry": 65}},
             "coverage": after_coverage},
        )
        self.assertTrue(result["improved"])
        self.assertEqual(result["posture"]["delta"], 30.0)
        self.assertEqual(
            result["posture"]["components"]["telemetry"]["delta"], 35.0
        )
        self.assertEqual(len(result["coverage"]["gained"]), 20)
        self.assertEqual(result["coverage"]["lost"], [])

    def test_unknown_when_no_comparable_data(self):
        result = evaluate_remediation({}, {})
        self.assertIsNone(result["improved"])
        self.assertIsNone(result["posture"]["delta"])
        self.assertIn("unknown", result["summary"])

    def test_posture_range_shape_unwrapped(self):
        # Shape produced by the posture module: range holds the
        # score and components; unknown components score None.
        before = {"range": {"score": 40, "components": {
            "telemetry": {"score": 30}, "rules": {"score": None}}}}
        after = {"range": {"score": 70, "components": {
            "telemetry": {"score": 65}, "rules": {"score": None}}}}
        result = evaluate_remediation(before, after)
        self.assertEqual(result["posture"]["delta"], 30.0)
        self.assertEqual(
            result["posture"]["components"]["telemetry"]["delta"], 35.0
        )
        recommendations = recommend(posture=before)
        self.assertTrue(
            any("telemetry posture" in r["title"]
                for r in recommendations)
        )

    def test_not_improved_when_score_falls(self):
        result = evaluate_remediation(
            {"overall_score": 70}, {"overall_score": 40}
        )
        self.assertFalse(result["improved"])


class AdaptiveServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.service = AdaptiveService(Path(self.tmp.name) / "soc.db")
        self.recommendations = recommend(settings={"mfa_enabled": False})

    def tearDown(self):
        self.service.close()
        self.tmp.cleanup()

    def test_full_lifecycle_with_two_person_approval(self):
        created = self.service.create_from_recommendations(
            self.recommendations, requested_by="alice"
        )
        self.assertEqual(len(created), 1)
        record = created[0]
        self.assertEqual(record["status"], "pending")
        self.assertEqual(record["requested_by"], "alice")
        self.assertEqual(record["execution"], EXECUTION_NOTE)
        self.assertTrue(record["history"])

        # Self-approval is rejected, case-insensitively.
        with self.assertRaises(ValueError):
            self.service.approve(record["id"], "alice")
        with self.assertRaises(ValueError):
            self.service.approve(record["id"], "ALICE")
        # Cannot remediate before approval.
        with self.assertRaises(ValueError):
            self.service.mark_remediated(record["id"], "alice", "done")

        approved = self.service.approve(record["id"], "bob")
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["approved_by"], "bob")
        self.assertTrue(approved["decided_at"])
        with self.assertRaises(ValueError):
            self.service.approve(record["id"], "carol")
        with self.assertRaises(ValueError):
            self.service.mark_remediated(record["id"], "alice", "")

        remediated = self.service.mark_remediated(
            record["id"], "alice", "MFA enabled by hand for all users"
        )
        self.assertEqual(remediated["status"], "remediated")
        self.assertIn("by hand", remediated["remediation_note"])

        evaluated = self.service.evaluate(
            record["id"],
            {"overall_score": 40},
            {"overall_score": 70},
        )
        self.assertEqual(evaluated["status"], "evaluated")
        self.assertTrue(evaluated["evaluation"]["improved"])
        self.assertEqual(evaluated["evaluation"]["posture"]["delta"], 30.0)
        actions = [entry["action"] for entry in evaluated["history"]]
        self.assertEqual(
            actions, ["created", "approved", "remediated", "evaluated"]
        )
        self.assertEqual(
            evaluated["audit_entry"]["action"], "adaptive_evaluated"
        )
        self.assertEqual(
            [r["id"] for r in self.service.list(status="evaluated")],
            [record["id"]],
        )

    def test_reject_and_dedupe_and_validation(self):
        created = self.service.create_from_recommendations(
            self.recommendations, requested_by="alice"
        )
        # Re-running the catalogue does not duplicate open work.
        again = self.service.create_from_recommendations(
            self.recommendations, requested_by="alice"
        )
        self.assertEqual(again, [])
        with self.assertRaises(ValueError):
            self.service.reject(created[0]["id"], "alice")
        rejected = self.service.reject(
            created[0]["id"], "bob", note="not this exercise"
        )
        self.assertEqual(rejected["status"], "rejected")
        self.assertEqual(rejected["approved_by"], "bob")
        with self.assertRaises(ValueError):
            self.service.list(status="bogus")
        self.assertIsNone(self.service.get(9999))
        with self.assertRaises(ValueError):
            self.service.create_from_recommendations(
                [{"title": "No evidence", "evidence": [],
                  "approval_required": True,
                  "execution": EXECUTION_NOTE}],
                requested_by="alice",
            )
        with self.assertRaises(ValueError):
            self.service.create_from_recommendations(
                [{"title": "Auto", "evidence": ["x"],
                  "approval_required": True,
                  "execution": "automatic"}],
                requested_by="alice",
            )
        with self.assertRaises(ValueError):
            self.service.create_from_recommendations(
                self.recommendations, requested_by=""
            )


if __name__ == "__main__":
    unittest.main()
