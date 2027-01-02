"""Methodology wiring tests (QA defect D9 closure).

Collector, protocol freeze, blinded evaluation, consent/approval,
negative results and legitimate-activity records are recordable
through the product with faculty/admin RBAC and durable
persistence; workspace status comes from real records.
"""

import json
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401
from soc.demo import seed_demo
from soc.server import SOCApplication


class MethodologyApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = str(Path(cls.tmp.name) / "soc.db")
        seed_demo(cls.db)
        cls.app = SOCApplication(cls.db)
        cls.cookies = {}
        for username in ("admin", "analyst", "viewer"):
            status, headers, body = cls.raw(
                None, "POST", "/api/login",
                {"username": username,
                 "password": f"demo-{username}-change-me"})
            assert status == 200, (username, body)
            cls.cookies[username] = headers["Set-Cookie"].split(";")[0]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def raw(cls, username, method, path, body=None, app=None):
        headers = {"Content-Type": "application/json"}
        if username:
            headers["Cookie"] = cls.cookies[username]
        data = json.dumps(body).encode() if body is not None else b""
        return (app or cls.app).handle(method, path, headers, data)

    @classmethod
    def call(cls, username, method, path, body=None, app=None):
        status, _, payload = cls.raw(username, method, path, body, app)
        return status, json.loads(payload) if payload else {}

    def test_writes_require_faculty_or_admin(self):
        for username in ("analyst", "viewer"):
            status, _ = self.call(
                username, "POST", "/api/research/protocol",
                {"protocol_id": "p-denied", "title": "Denied"})
            self.assertEqual(status, 403, username)
            status, _ = self.call(
                username, "POST", "/api/research/collector/records",
                {"raw": "event", "source": "monitor"})
            self.assertEqual(status, 403, username)
            status, _ = self.call(
                username, "GET", "/api/research/protocol")
            self.assertEqual(status, 403, username)

    def test_collector_append_list_verify(self):
        status, body = self.call(
            "admin", "POST", "/api/research/collector/records",
            {"raw": "original telemetry line", "source": "monitor",
             "record_id": "col-1"})
        self.assertEqual(status, 201, body)
        self.assertEqual(len(body["content_hash"]), 64)
        status, body = self.call(
            "admin", "GET", "/api/research/collector/records")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["records"]), 1)
        self.assertNotIn("raw", body["records"][0])
        status, body = self.call(
            "admin", "GET", "/api/research/collector/verify")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "connected")
        self.assertTrue(body["chain"]["valid"], body["chain"])
        # Write-once: same id refused.
        status, _ = self.call(
            "admin", "POST", "/api/research/collector/records",
            {"raw": "overwrite attempt", "source": "monitor",
             "record_id": "col-1"})
        self.assertEqual(status, 400)

    def test_protocol_blinded_and_records_flow(self):
        status, body = self.call(
            "admin", "POST", "/api/research/protocol",
            {"protocol_id": "proto-1", "title": "Evaluation protocol",
             "content": {"primary_outcome": {
                 "outcome_id": "detection_recall",
                 "label": "Detection recall",
                 "measure": "recall"},
                 "secondary_outcomes": []}})
        self.assertEqual(status, 201, body)
        self.assertEqual(body["status"], "draft")
        status, body = self.call(
            "admin", "POST", "/api/research/protocol/proto-1/freeze",
            {})
        self.assertEqual(status, 200, body)
        self.assertIn("freeze_hash", body)
        # Blinded evaluation: mapping sealed until scores lock.
        status, body = self.call(
            "admin", "POST",
            "/api/research/protocol/proto-1/blinded-evaluations",
            {"evaluation_id": "eval-1",
             "config_ids": ["conventional_siem", "complete_framework"],
             "seed": 7})
        self.assertEqual(status, 201, body)
        self.assertNotIn("mapping", body)
        self.assertEqual(len(body["blinded_labels"]), 2)
        labels = body["blinded_labels"]
        status, _ = self.call(
            "admin", "POST",
            "/api/research/protocol/proto-1/blinded-evaluations"
            "/eval-1/unblind", {})
        self.assertEqual(status, 400)  # scores not locked
        for label in labels:
            status, body = self.call(
                "admin", "POST",
                "/api/research/protocol/proto-1/blinded-evaluations"
                "/eval-1/scores",
                {"blinded_label": label, "analyst_id": "analyst-1",
                 "score": 4})
            self.assertEqual(status, 201, body)
        status, _ = self.call(
            "admin", "POST",
            "/api/research/protocol/proto-1/blinded-evaluations"
            "/eval-1/lock", {})
        self.assertEqual(status, 200)
        status, body = self.call(
            "admin", "POST",
            "/api/research/protocol/proto-1/blinded-evaluations"
            "/eval-1/unblind", {})
        self.assertEqual(status, 200, body)
        self.assertEqual(
            sorted(body["mapping"].values()),
            ["complete_framework", "conventional_siem"])
        # Human-subject + negative-result records.
        for path, payload in (
                ("/analyst-experience",
                 {"analyst_id": "analyst-1", "years_experience": 2,
                  "role": "student"}),
                ("/institutional-approvals",
                 {"approval_id": "appr-1", "institution": "College",
                  "scope": "analyst tasks"}),
                ("/consents",
                 {"participant_id": "participant-1",
                  "consent_given": True, "method": "written",
                  "approval_id": "appr-1"}),
                ("/outcomes",
                 {"id": "neg-1", "record_type": "negative_result",
                  "experiment_ref": "exp-1",
                  "description": "No improvement observed",
                  "data_origin": "pilot"})):
            status, body = self.call(
                "admin", "POST",
                f"/api/research/protocol/proto-1{path}", payload)
            self.assertEqual(status, 201, (path, body))
        # Post-freeze amend creates a new version pending re-approval.
        status, body = self.call(
            "admin", "POST", "/api/research/protocol/proto-1/amend",
            {"changes": {"note": "clarified"},
             "reason": "wording"})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["post_freeze"])
        status, body = self.call(
            "admin", "GET", "/api/research/protocol/proto-1")
        self.assertEqual(body["status"], "pending_reapproval")
        self.assertEqual(body["version"], 2)

    def test_legitimate_activity_and_availability(self):
        status, _ = self.call(
            "admin", "POST", "/api/research/legitimate-activity",
            {"id": "benign-1", "description": "Normal browsing window",
             "data_origin": "pilot"})
        self.assertEqual(status, 201)
        status, _ = self.call(
            "admin", "POST", "/api/research/legitimate-activity",
            {"id": "benign-1", "description": "overwrite"})
        self.assertEqual(status, 400)  # retained, never overwritten
        status, _ = self.call(
            "admin", "POST", "/api/research/availability-probes",
            {"id": "probe-1", "service": "internal web",
             "phase": "during_response", "available": True})
        self.assertEqual(status, 201)

    def test_workspace_status_from_real_records_and_persistence(self):
        status, body = self.call(
            "viewer", "GET", "/api/research/workspace")
        self.assertEqual(status, 200)
        methodology = body["methodology"]
        self.assertEqual(
            methodology["evidence_collector"]["records"], 1)
        self.assertEqual(methodology["protocol"]["protocols"], 1)
        self.assertEqual(
            methodology["negative_results"]["count"], 1)
        self.assertEqual(
            methodology["legitimate_activity"]["count"], 1)
        self.assertEqual(
            methodology["availability_impact"]["count"], 1)
        # Persistence: a fresh application on the same database
        # sees the same protocol and collector records.
        app2 = SOCApplication(self.db)
        status, body = self.call(
            "admin", "GET", "/api/research/protocol/proto-1",
            app=app2)
        self.assertEqual(status, 200)
        self.assertEqual(body["version"], 2)
        self.assertEqual(len(body["consents"]), 1)
        status, body = self.call(
            "admin", "GET", "/api/research/collector/verify", app=app2)
        self.assertEqual(body["records"], 1)
        self.assertTrue(body["chain"]["valid"])


if __name__ == "__main__":
    unittest.main()
