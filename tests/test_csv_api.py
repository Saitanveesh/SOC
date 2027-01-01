"""API + authorization tests for continuous security validation.

Campaigns, controls, gaps, simulations, comparison, assessment,
rule lifecycle and approval-gated autonomous validation through
SOCApplication.handle on labelled synthetic demo data only.
"""

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.demo import seed_demo
from soc.server import SOCApplication

PASSWORDS = {
    "admin": "demo-admin-change-me",
    "analyst": "demo-analyst-change-me",
    "viewer": "demo-viewer-change-me",
    "faculty1": "faculty-demo-change-me",
    "student1": "student-demo-change-me",
}


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = ""

    def call(self, method, path, body=None):
        headers = {"Content-Type": "application/json"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        data = json.dumps(body).encode() if body is not None else b""
        status, response_headers, payload = self.app.handle(
            method, path, headers, data)
        if "Set-Cookie" in response_headers:
            self.cookie = response_headers["Set-Cookie"].split(";")[0]
        try:
            parsed = json.loads(payload) if payload else {}
        except json.JSONDecodeError:
            parsed = payload.decode(errors="replace")
        return status, parsed

    def login(self, username):
        return self.call("POST", "/api/login", {
            "username": username, "password": PASSWORDS[username]})


class CsvApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "soc.db")
        seed_demo(self.db)
        self.app = SOCApplication(self.db)
        platform = self.app.domain.platform
        platform.create_user("faculty1", PASSWORDS["faculty1"], "faculty")
        platform.create_user("student1", PASSWORDS["student1"], "student")
        self.clients = {}
        for name in PASSWORDS:
            client = Client(self.app)
            status, body = client.login(name)
            self.assertEqual(status, 200, body)
            self.clients[name] = client
        victims = [a for a in platform.list_assets()
                   if a.get("role") == "victim"]
        self.assertTrue(victims)
        self.victim_id = victims[0]["asset_id"]

    def tearDown(self):
        self.tmp.cleanup()

    def test_anonymous_and_student_refused(self):
        anon = Client(self.app)
        for path in ("/api/validation/controls", "/api/validation/gaps",
                     "/api/validation/campaigns",
                     "/api/autonomous/catalogue",
                     "/api/autonomous/requests",
                     "/api/detection/lifecycle"):
            status, _ = anon.call("GET", path)
            self.assertEqual(status, 401, path)
            status, _ = self.clients["student1"].call("GET", path)
            self.assertEqual(status, 403, path)

    def test_controls_gaps_assessment_read_only_roles(self):
        viewer = self.clients["viewer"]
        status, controls = viewer.call("GET", "/api/validation/controls")
        self.assertEqual(status, 200, controls)
        self.assertIn("summary", controls)
        self.assertTrue(controls["checks"])
        for check in controls["checks"]:
            self.assertIn(check["status"], ("pass", "fail", "unknown"))
            self.assertIn("expected", check)
            self.assertIn("observed", check)
        status, gaps = viewer.call("GET", "/api/validation/gaps")
        self.assertEqual(status, 200, gaps)
        self.assertIn("gaps", gaps)
        status, report = viewer.call(
            "GET", "/api/validation/assessment?scope=range")
        self.assertEqual(status, 200, report)
        self.assertIn("markdown", report)
        self.assertIn("evidence", report)
        # Viewer cannot mutate.
        status, _ = viewer.call("POST", "/api/validation/campaigns",
                                {"name": "x", "checks": []})
        self.assertEqual(status, 403)
        status, _ = viewer.call(
            "POST", "/api/validation/simulations/run",
            {"simulation_id": "BAS-T1110"})
        self.assertEqual(status, 403)

    def test_campaign_lifecycle_and_incremental_cache(self):
        analyst = self.clients["analyst"]
        status, campaign = analyst.call("POST", "/api/validation/campaigns", {
            "name": "api campaign",
            "checks": ["rule_validation_clean", "simulations_pass"],
            "simulations": ["BAS-T1110"],
        })
        self.assertEqual(status, 201, campaign)
        campaign_id = campaign["id"]
        # rule_validation_clean needs a validation run first.
        status, run = analyst.call("POST", "/api/detection/validate", {})
        self.assertEqual(status, 200, run)
        status, first = analyst.call(
            "POST", f"/api/validation/campaigns/{campaign_id}/run", {})
        self.assertEqual(status, 200, first)
        self.assertEqual(first["result"]["outcome"], "pass", first)
        status, second = analyst.call(
            "POST", f"/api/validation/campaigns/{campaign_id}/run", {})
        self.assertEqual(status, 200, second)
        self.assertTrue(second["cached"], second)
        status, history = analyst.call(
            "GET", f"/api/validation/campaigns/{campaign_id}/runs")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(history["total"], 1)
        status, due = analyst.call(
            "POST", "/api/validation/campaigns/run-due", {})
        self.assertEqual(status, 200, due)
        self.assertIn("due", due)

    def test_simulation_and_comparison(self):
        analyst = self.clients["analyst"]
        status, catalogue = analyst.call(
            "GET", "/api/validation/simulations")
        self.assertEqual(status, 200, catalogue)
        self.assertGreaterEqual(len(catalogue["items"]), 20)
        status, result = analyst.call(
            "POST", "/api/validation/simulations/run",
            {"simulation_id": "BAS-T1110"})
        self.assertEqual(status, 200, result)
        self.assertEqual(result["status"], "pass", result)
        self.assertTrue(result["synthetic"])
        status, before = analyst.call("GET", "/api/validation/state")
        self.assertEqual(status, 200, before)
        status, after = analyst.call("GET", "/api/validation/state")
        self.assertEqual(status, 200, after)
        status, diff = analyst.call("POST", "/api/validation/compare",
                                    {"before": before, "after": after})
        self.assertEqual(status, 200, diff)
        self.assertIn("summary", diff)

    def test_rule_lifecycle_gates(self):
        analyst = self.clients["analyst"]
        admin = self.clients["admin"]
        status, listing = analyst.call("GET", "/api/detection/lifecycle")
        self.assertEqual(status, 200, listing)
        self.assertGreaterEqual(listing["total"], 20)
        # Register a draft rule (disabled), approve before validation
        # must fail, self-approval must fail.
        rule = {
            "rule_id": "DET-CUSTOM-001", "title": "Custom marker",
            "description": "Custom marker rule for lifecycle tests.",
            "mitre_technique": "T1083", "severity": "low",
            "match": "any",
            "conditions": [{"field": "summary", "operator": "contains",
                            "value": "custom marker"}],
            "kinds": ["endpoint_event"], "sources": [],
            "enabled": True,
        }
        status, record = analyst.call(
            "POST", "/api/detection/lifecycle/register", {"rule": rule})
        self.assertEqual(status, 201, record)
        self.assertEqual(record["state"], "draft")
        status, body = admin.call(
            "POST", "/api/detection/lifecycle/DET-CUSTOM-001/approve", {})
        self.assertIn(status, (400, 409), body)

    def _autonomous_request(self, client, **overrides):
        now = datetime.now(timezone.utc)
        body = {
            "test_ids": ["BAS-T1110"],
            "victim_asset_id": self.victim_id,
            "exercise_id": "EX-DEMO-001",
            "instance_id": "PTI-01",
            "window_start": (now - timedelta(hours=1)).isoformat(),
            "window_end": (now + timedelta(hours=2)).isoformat(),
        }
        body.update(overrides)
        return client.call("POST", "/api/autonomous/requests", body)

    def test_autonomous_approval_flow(self):
        analyst = self.clients["analyst"]
        admin = self.clients["admin"]
        status, catalogue = analyst.call("GET", "/api/autonomous/catalogue")
        self.assertEqual(status, 200, catalogue)
        self.assertGreaterEqual(len(catalogue["items"]), 20)
        self.assertTrue(catalogue["authorized_victims"])
        # Non-catalogue test refused.
        status, body = self._autonomous_request(
            analyst, test_ids=["NOT-A-TEST"])
        self.assertIn(status, (400, 409), body)
        # Non-victim target refused.
        status, body = self._autonomous_request(
            analyst, victim_asset_id="no-such-asset")
        self.assertIn(status, (400, 409), body)
        status, request = self._autonomous_request(analyst)
        self.assertEqual(status, 201, request)
        request_id = request["id"]
        # Run before approval refused.
        status, body = analyst.call(
            "POST", f"/api/autonomous/requests/{request_id}/run", {})
        self.assertIn(status, (400, 409), body)
        # Analyst cannot approve (admin only at route level).
        status, _ = analyst.call(
            "POST", f"/api/autonomous/requests/{request_id}/approve", {})
        self.assertEqual(status, 403)
        status, approved = admin.call(
            "POST", f"/api/autonomous/requests/{request_id}/approve", {})
        self.assertEqual(status, 200, approved)
        self.assertEqual(approved["status"], "approved")
        status, run = analyst.call(
            "POST", f"/api/autonomous/requests/{request_id}/run", {})
        self.assertEqual(status, 200, run)
        self.assertIn(run["status"], ("completed", "failed"), run)
        status, report = analyst.call(
            "GET", f"/api/autonomous/requests/{request_id}/report")
        self.assertEqual(status, 200, report)
        self.assertIn("markdown", report)
        self.assertTrue(report["audit_trail"])
        self.assertIn("predefined non-destructive", report["title"])

    def test_autonomous_self_approval_and_stop_roles(self):
        admin = self.clients["admin"]
        faculty = self.clients["faculty1"]
        analyst = self.clients["analyst"]
        status, request = self._autonomous_request(admin)
        self.assertEqual(status, 201, request)
        request_id = request["id"]
        # Requester cannot approve own request even as admin.
        status, body = admin.call(
            "POST", f"/api/autonomous/requests/{request_id}/approve", {})
        self.assertIn(status, (400, 409), body)
        # Analyst cannot emergency-stop; faculty can.
        status, _ = analyst.call(
            "POST", f"/api/autonomous/requests/{request_id}/stop", {})
        self.assertEqual(status, 403)
        status, stopped = faculty.call(
            "POST", f"/api/autonomous/requests/{request_id}/stop", {})
        self.assertEqual(status, 200, stopped)
        self.assertEqual(stopped["status"], "stopped")
        self.assertTrue(stopped["recovery_steps"])


if __name__ == "__main__":
    unittest.main()
