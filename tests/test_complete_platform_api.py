"""End-to-end API tests for Red/Blue/Training/Research/Run pages."""

import json
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401
from soc.demo import seed_demo
from soc.server import SOCApplication


class CompletePlatformApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = str(Path(cls.tmp.name) / "soc.db")
        seed_demo(cls.db)
        cls.app = SOCApplication(cls.db)
        cls.cookies = {}
        # Demo users from seed_demo (documented development only).
        for username, password in (
                ("admin", "demo-admin-change-me"),
                ("analyst", "demo-analyst-change-me")):
            status, headers, body = cls.call(
                None, "POST", "/api/login",
                {"username": username, "password": password})
            assert status == 200, (username, body)
            cls.cookies[username] = headers["Set-Cookie"].split(";")[0]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def call(cls, username, method, path, body=None):
        headers = {"Content-Type": "application/json"}
        if username:
            headers["Cookie"] = cls.cookies[username]
        data = json.dumps(body).encode() if body is not None else b""
        status, response_headers, payload = cls.app.handle(
            method, path, headers, data)
        parsed = json.loads(payload) if payload else {}
        return status, response_headers, parsed

    def test_redteam_overview_and_target_flow(self):
        status, _, body = self.call("admin", "GET", "/api/redteam")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["scenarios"]), 12)
        assets = self.app.domain.platform.list_assets()
        victim = [a for a in assets if a["role"] == "victim"][0]
        status, _, target = self.call(
            "admin", "POST", "/api/redteam/targets",
            {"name": victim["name"], "asset_id": victim["asset_id"],
             "scope": "isolated exercise network only"})
        self.assertEqual(status, 201, target)
        status, _, assessment = self.call(
            "analyst", "POST", "/api/redteam/assessments",
            {"title": "Failed login check",
             "target_id": target["target_id"],
             "scenario_id": "RT-AUTH-01",
             "objective": "prove detection"})
        self.assertEqual(status, 201, assessment)
        # Requester cannot approve own assessment via admin either
        # when same person; analyst requested, admin approves.
        status, _, approved = self.call(
            "admin", "POST",
            f"/api/redteam/assessments/{assessment['assessment_id']}"
            "/approve", {})
        self.assertEqual(status, 200, approved)
        self.assertEqual(approved["status"], "approved")
        status, _, stopped = self.call(
            "admin", "POST",
            f"/api/redteam/assessments/{assessment['assessment_id']}"
            "/stop", {"reason": "test complete"})
        self.assertEqual(status, 200, stopped)
        self.assertEqual(stopped["status"], "stopped")

    def test_blueteam_queue_triage_hunt(self):
        status, _, body = self.call("analyst", "GET", "/api/blueteam")
        self.assertEqual(status, 200)
        self.assertIn("queue", body)
        status, _, hunt = self.call(
            "analyst", "POST", "/api/blueteam/hunts",
            {"title": "Failed logins", "hypothesis": "failed login"})
        self.assertEqual(status, 201, hunt)
        if body["queue"]:
            case_id = body["queue"][0]["case_id"]
            status, _, triaged = self.call(
                "analyst", "POST", "/api/blueteam/triage",
                {"queue_id": case_id, "decision": "acknowledged",
                 "assigned_to": "analyst", "note": "looking"})
            self.assertEqual(status, 200, triaged)

    def test_training_and_research(self):
        status, _, body = self.call("analyst", "GET", "/api/training")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["tracks"]), 7)
        status, _, body = self.call("analyst", "GET", "/api/research")
        self.assertEqual(status, 200)
        self.assertEqual(body["data_kind"], "synthetic")

    def test_exercise_run_workflow(self):
        status, _, run = self.call(
            "analyst", "POST", "/api/exercise-runs",
            {"name": "Pilot run", "exercise_id": "ex-pilot",
             "instance_id": "PTI-01"})
        self.assertEqual(status, 201, run)
        run_id = run["run_id"]
        # Advance before authorization is refused.
        status, _, _ = self.call(
            "analyst", "POST", f"/api/exercise-runs/{run_id}/advance",
            {})
        self.assertEqual(status, 400)
        status, _, run = self.call(
            "admin", "POST", f"/api/exercise-runs/{run_id}/authorize",
            {})
        self.assertEqual(status, 200, run)
        for _ in range(11):
            status, _, run = self.call(
                "analyst", "POST",
                f"/api/exercise-runs/{run_id}/advance",
                {"note": "stage done",
                 "evidence_refs": ["evidence-1"]})
            self.assertEqual(status, 200, run)
        self.assertTrue(run["complete"])
        status, _, report = self.call(
            "analyst", "GET", f"/api/exercise-runs/{run_id}/report")
        self.assertEqual(status, 200)
        self.assertTrue(report["complete"])
        self.assertEqual(len(report["integrity_sha256"]), 64)

    def test_emergency_stop_all(self):
        status, _, body = self.call(
            "admin", "POST", "/api/emergency-stop", {})
        self.assertEqual(status, 200, body)
        self.assertIn("exercise_runs", body)


if __name__ == "__main__":
    unittest.main()
