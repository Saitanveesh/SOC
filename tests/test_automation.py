"""Automation tests: triage, recommendations, compliance, approvals."""

import copy
import tempfile
import unittest
from pathlib import Path

import helpers
from soc.automation import (
    ResponseWorkflow,
    classify_alert,
    compliance_checks,
    prioritize,
    recommendations_for,
    recovery_runbook,
)


class ClassifyTests(unittest.TestCase):
    def test_categories_with_basis(self):
        cases = [
            ({"title": "Repeated authentication failures"}, "authentication"),
            ({"title": "Suricata network IDS alert"}, "network"),
            ({"summary": "File integrity check: document changed"},
             "file_integrity"),
            ({"title": "Sudo privilege elevation"}, "privilege"),
            ({"title": "Something odd happened"}, "unknown"),
        ]
        for alert, expected in cases:
            result = classify_alert(alert)
            self.assertEqual(result["category"], expected, alert)
            self.assertTrue(result["confidence_basis"])
        with self.assertRaises(ValueError):
            classify_alert("not a dict")


class PrioritizeTests(unittest.TestCase):
    def test_scoring_order_factors_and_no_mutation(self):
        items = [
            {"alert_id": "A-LOW", "kind": "security_alert",
             "severity": "low", "status": "closed",
             "timestamp": "2026-01-01T09:00:00+00:00"},
            {"alert_id": "A-CRIT", "kind": "security_alert",
             "severity": "critical", "status": "open",
             "evidence_event_ids": ["E1", "E2", "E3"],
             "timestamp": "2026-01-01T10:00:00+00:00"},
            {"alert_id": "A-MED", "kind": "security_alert",
             "severity": "medium", "status": "acknowledged",
             "timestamp": "2026-01-01T09:30:00+00:00"},
        ]
        original = copy.deepcopy(items)
        ranked = prioritize(items)
        self.assertEqual(items, original)
        self.assertEqual(
            [item["alert_id"] for item in ranked],
            ["A-CRIT", "A-MED", "A-LOW"],
        )
        top = ranked[0]
        self.assertEqual(top["priority"], "critical")
        self.assertTrue(top["factors"])
        self.assertTrue(any("severity critical" in f for f in top["factors"]))
        self.assertEqual(
            top["score"],
            sum(d["points"] for d in top["factor_details"]),
        )
        self.assertEqual(prioritize([]), [])


class RecommendationTests(unittest.TestCase):
    def test_defensive_only_recommendations(self):
        for source in (
            {"title": "Repeated authentication failures"},
            "authentication",
            "network",
            "unknown",
        ):
            recommendations = recommendations_for(source)
            self.assertTrue(recommendations)
            for item in recommendations:
                self.assertTrue(item["defensive"])
                self.assertTrue(item["requires_approval"])
                text = f"{item['title']} {item['action']}".lower()
                for banned in ("exploit", "brute force", "malware deploy",
                               "dump credential"):
                    self.assertNotIn(banned, text)
        auth = recommendations_for("authentication")
        self.assertTrue(
            any("successful login" in item["title"] for item in auth)
        )
        with self.assertRaises(ValueError):
            recommendations_for(42)


class ComplianceTests(unittest.TestCase):
    def test_fictional_config_checks(self):
        config = helpers.fictional_config()
        checks = compliance_checks(config)
        by_name = {check["name"]: check for check in checks}
        for name in (
            "external_connectivity_disabled",
            "networks_separate",
            "monitoring_tools_present",
            "snapshot_required",
            "offline_ai",
            "ai_live_actions_disabled",
            "human_approval_required",
            "roles_assigned",
            "no_secrets_in_config",
        ):
            self.assertTrue(by_name[name]["passed"], by_name[name])
        # The fictional example honestly records these as not done.
        self.assertFalse(by_name["faculty_approval"]["passed"])
        self.assertFalse(by_name["isolation_verified"]["passed"])

    def test_unsafe_config_fails_checks(self):
        config = helpers.mutated_config(lambda c: (
            c["network"].update(external_connectivity_allowed=True),
            c["ai"].update(external_api_allowed=True,
                           live_actions_allowed=True,
                           require_human_approval=False),
            c["monitoring"].update(tools=["zeek"]),
        ))
        by_name = {c["name"]: c for c in compliance_checks(config)}
        self.assertFalse(
            by_name["external_connectivity_disabled"]["passed"])
        self.assertFalse(by_name["offline_ai"]["passed"])
        self.assertFalse(by_name["ai_live_actions_disabled"]["passed"])
        self.assertFalse(by_name["human_approval_required"]["passed"])
        self.assertFalse(by_name["monitoring_tools_present"]["passed"])
        with self.assertRaises(ValueError):
            compliance_checks("nope")


class RunbookTests(unittest.TestCase):
    def test_runbooks(self):
        for name in ("victim-restore", "monitor-down", "isolation-breach"):
            steps = recovery_runbook(name)
            self.assertGreaterEqual(len(steps), 5)
            self.assertTrue(all(isinstance(step, str) for step in steps))
        self.assertEqual(
            recovery_runbook("victim_restore"),
            recovery_runbook("victim-restore"),
        )
        with self.assertRaises(ValueError):
            recovery_runbook("rebuild-everything")


class ResponseWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "platform.db"
        self.workflow = ResponseWorkflow(self.db_path)

    def tearDown(self):
        self.workflow.close()
        self.tmp.cleanup()

    def test_approval_separation_and_result(self):
        request = self.workflow.request(
            {"action": "Restore victim from clean snapshot",
             "description": "After evidence export",
             "exercise_id": "EX-1"},
            requester="analyst",
        )
        self.assertEqual(request["status"], "pending")
        self.assertFalse(request["executes"])
        with self.assertRaises(ValueError):
            self.workflow.approve(request["request_id"], "analyst")
        with self.assertRaises(ValueError):
            self.workflow.record_result(
                request["request_id"], "analyst", "done early"
            )
        approved = self.workflow.approve(
            request["request_id"], "admin", note="evidence preserved"
        )
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["approver"], "admin")
        with self.assertRaises(ValueError):
            self.workflow.reject(request["request_id"], "admin")

        completed = self.workflow.record_result(
            request["request_id"], "analyst",
            "Victim restored and monitoring verified",
        )
        self.assertEqual(completed["status"], "completed")
        self.assertIn("restored", completed["result"])
        self.assertEqual(
            len(self.workflow.list_requests(status="completed")), 1
        )
        self.assertEqual(self.workflow.list_requests(status="pending"), [])
        with self.assertRaises(ValueError):
            self.workflow.list_requests(status="running")

        audit_actions = [e["action"] for e in self.workflow.audit_log()]
        self.assertIn("response_requested", audit_actions)
        self.assertIn("response_approved", audit_actions)
        self.assertIn("response_result", audit_actions)

    def test_reject_and_offensive_refusal(self):
        request = self.workflow.request(
            {"action": "Block exercise segment"}, requester="analyst"
        )
        rejected = self.workflow.reject(request["request_id"], "admin")
        self.assertEqual(rejected["status"], "rejected")
        with self.assertRaises(ValueError):
            self.workflow.record_result(
                request["request_id"], "analyst", "did it anyway"
            )
        with self.assertRaises(ValueError):
            self.workflow.request(
                {"action": "Run exploit against the victim"},
                requester="analyst",
            )
        with self.assertRaises(ValueError):
            self.workflow.request({"action": ""}, requester="analyst")
        with self.assertRaises(ValueError):
            self.workflow.approve("REQ-MISSING", "admin")


if __name__ == "__main__":
    unittest.main()
