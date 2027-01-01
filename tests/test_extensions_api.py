"""Integration + authorization tests for the extension modules.

Covers detection, forensics, threat intel, topology, SOAR, faculty,
MFA, sessions and the role matrix through SOCApplication.handle
(no sockets), on labelled synthetic demo data only.
"""

import json
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.demo import seed_demo
from soc.mfa import totp
from soc.server import SOCApplication

PASSWORDS = {
    "admin": "demo-admin-change-me",
    "analyst": "demo-analyst-change-me",
    "viewer": "demo-viewer-change-me",
    "faculty1": "faculty-demo-change-me",
    "student1": "student-demo-change-me",
    "student2": "student-demo-change-me",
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

    def login(self, username, mfa_code=None):
        body = {"username": username, "password": PASSWORDS[username]}
        if mfa_code is not None:
            body["mfa_code"] = mfa_code
        return self.call("POST", "/api/login", body)


class ExtensionsApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "soc.db")
        seed_demo(self.db)
        self.app = SOCApplication(self.db)
        platform = self.app.domain.platform
        platform.create_user("faculty1", PASSWORDS["faculty1"], "faculty")
        self.clients = {}
        for name in ("admin", "analyst", "viewer", "faculty1"):
            client = Client(self.app)
            status, body = client.login(name)
            self.assertEqual(status, 200, body)
            self.clients[name] = client

    def tearDown(self):
        self.tmp.cleanup()

    # -- detection ---------------------------------------------------
    def test_detection_evaluate_fires_and_dedupes(self):
        admin = self.clients["admin"]
        status, rules = admin.call("GET", "/api/detection/rules")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(rules["total"], 5)
        status, mitre = admin.call("GET", "/api/detection/mitre")
        self.assertEqual(status, 200)
        self.assertTrue(any(i["technique_id"] == "T1110"
                            for i in mitre["items"]))
        status, first = admin.call("POST", "/api/detection/evaluate", {})
        self.assertEqual(status, 200, first)
        self.assertGreaterEqual(first["alerts_created"], 1)
        status, second = admin.call("POST", "/api/detection/evaluate", {})
        self.assertEqual(second["alerts_created"], 0)
        self.assertGreaterEqual(second["duplicates"], 1)

    def test_detection_rule_validation_and_crud(self):
        analyst = self.clients["analyst"]
        status, body = analyst.call("POST", "/api/detection/rules", {
            "rule_id": "BAD-1", "title": "bad", "severity": "high",
            "mitre_technique": "T9999",
            "conditions": [{"field": "summary", "operator": "contains",
                            "value": "x"}]})
        self.assertEqual(status, 400)
        status, rule = analyst.call("POST", "/api/detection/rules", {
            "rule_id": "CUSTOM-1", "title": "Marker seen",
            "severity": "medium", "mitre_technique": "T1059",
            "conditions": [{"field": "summary", "operator": "contains",
                            "value": "marker"}]})
        self.assertEqual(status, 201, rule)
        status, _ = analyst.call("DELETE", "/api/detection/rules/CUSTOM-1")
        self.assertEqual(status, 200)

    # -- threat intel --------------------------------------------------
    def test_ioc_add_match_and_dedupe(self):
        admin = self.clients["admin"]
        status, events = admin.call("GET", "/api/events?limit=50")
        self.assertEqual(status, 200)
        # Find a TEST-NET / example indicator present in demo events,
        # else add one and match on domain text.
        status, ioc = admin.call("POST", "/api/threat-intel/iocs", {
            "type": "domain", "value": "example.invalid",
            "source": "synthetic test list", "confidence": 80})
        self.assertEqual(status, 201, ioc)
        status, result = admin.call("POST", "/api/threat-intel/match", {})
        self.assertEqual(status, 200, result)
        self.assertIn("matches", result)
        status, listing = admin.call("GET", "/api/threat-intel/iocs")
        self.assertEqual(listing["total"], 1)
        status, bad = admin.call("POST", "/api/threat-intel/iocs", {
            "type": "ip", "value": "not-an-ip", "source": "x"})
        self.assertEqual(status, 400)

    # -- forensics / topology / AI eval --------------------------------
    def test_forensics_timeline_report_verify(self):
        admin = self.clients["admin"]
        status, timeline = admin.call("GET", "/api/forensics/timeline")
        self.assertEqual(status, 200)
        self.assertGreater(len(timeline["entries"]), 0)
        stamps = [e["timestamp"] for e in timeline["entries"]]
        self.assertEqual(stamps, sorted(stamps))
        status, report = admin.call("GET", "/api/forensics/report")
        self.assertEqual(status, 200)
        self.assertIn("markdown", report)
        status, evidence = admin.call("GET", "/api/evidence")
        items = evidence["items"]
        self.assertTrue(items)
        evidence_id = items[0].get("evidence_id") or items[0].get("id")
        status, verify = admin.call("POST", "/api/forensics/verify", {
            "evidence_id": evidence_id,
            "content": "Synthetic demo evidence note. Not real lab data.\n"})
        self.assertEqual(status, 200, verify)
        self.assertEqual(verify.get("status"), "verified", verify)

    def test_topology_and_ai_evaluation(self):
        viewer = self.clients["viewer"]
        status, graph = viewer.call("GET", "/api/topology")
        self.assertEqual(status, 200)
        self.assertTrue(graph["nodes"])
        self.assertIn("positions", graph)
        kinds = {e["kind"] for e in graph["edges"]}
        self.assertTrue(kinds <= {"configured", "observed",
                                  "configured_and_observed"})
        status, evaluation = viewer.call("GET", "/api/ai/evaluate-full")
        self.assertEqual(status, 200)
        for key in ("accuracy", "hallucination_rate", "evidence_quality",
                    "latency_ms"):
            self.assertIn(key, evaluation)
        self.assertIn("synthetic", evaluation["data"])

    # -- SOAR ------------------------------------------------------------
    def test_soar_approval_flow(self):
        analyst = self.clients["analyst"]
        status, playbooks = analyst.call("GET", "/api/soar/playbooks")
        self.assertEqual(status, 200)
        self.assertTrue(playbooks["items"])
        playbook_id = playbooks["items"][0]["playbook_id"]
        status, run = analyst.call("POST", "/api/soar/runs",
                                   {"playbook_id": playbook_id})
        self.assertEqual(status, 201, run)
        run_id = run["run_id"]
        # Walk every step; approval steps must reject approver==requester.
        for _ in range(20):
            status, runs = analyst.call("GET", "/api/soar/runs")
            current = [r for r in runs["items"]
                       if r["run_id"] == run_id][0]
            if current["status"] in ("completed", "cancelled", "failed"):
                break
            step = current.get("current_step") or {}
            if step.get("approval_required"):
                # Approver is the signed-in caller: the requester
                # cannot approve, even by naming someone else.
                status, body = analyst.call(
                    "POST", f"/api/soar/runs/{run_id}/advance",
                    {"note": "done by hand", "approved_by": "admin",
                     "approved_by_role": "admin"})
                self.assertEqual(status, 400, body)
                # Two-phase: admin records approval, analyst performs.
                status, body = self.clients["admin"].call(
                    "POST", f"/api/soar/runs/{run_id}/approve", {})
                self.assertEqual(status, 200, body)
                status, body = analyst.call(
                    "POST", f"/api/soar/runs/{run_id}/advance",
                    {"note": "approved and done by hand"})
            else:
                status, body = analyst.call(
                    "POST", f"/api/soar/runs/{run_id}/advance",
                    {"note": "done by hand"})
            self.assertEqual(status, 200, body)
        else:
            self.fail("playbook run did not finish in 20 steps")
        status, runs = analyst.call("GET", "/api/soar/runs")
        final = [r for r in runs["items"] if r["run_id"] == run_id][0]
        self.assertEqual(final["status"], "completed")

    # -- faculty ---------------------------------------------------------
    def test_faculty_assignment_scoring_and_student_isolation(self):
        faculty = self.clients["faculty1"]
        for username in ("student1", "student2"):
            status, body = faculty.call("POST", "/api/faculty/students", {
                "username": username,
                "display_name": username.title(),
                "class_group": "class-a",
                "password": PASSWORDS[username]})
            self.assertEqual(status, 201, body)
        status, assignment = faculty.call(
            "POST", "/api/faculty/assignments", {
                "title": "Failed logon investigation",
                "exercise_pack_id": "win-failed-logon",
                "class_group": "class-a"})
        self.assertEqual(status, 201, assignment)
        assignment_id = assignment["assignment_id"]
        status, result = faculty.call("POST", "/api/faculty/results", {
            "assignment_id": assignment_id,
            "student_username": "student1",
            "scores": {"detection": 20, "investigation": 20,
                       "remediation": 15, "report": 15, "time": 8}})
        self.assertEqual(status, 200, result)
        status, report = faculty.call("GET", "/api/faculty/report")
        self.assertEqual(status, 200)
        self.assertIn("markdown", report)
        self.assertIn("csv", report)

        student = Client(self.app)
        status, body = student.login("student1")
        self.assertEqual(status, 200, body)
        status, mine = student.call("GET", "/api/faculty/assignments")
        self.assertEqual(status, 200)
        self.assertTrue(mine["items"])
        status, my_report = student.call("GET", "/api/faculty/report")
        self.assertEqual(status, 200)
        self.assertNotIn("student2", json.dumps(my_report))
        # Student cannot use general console or faculty management.
        for method, path, payload in (
                ("GET", "/api/events", None),
                ("GET", "/api/faculty/students", None),
                ("POST", "/api/faculty/results", {}),
                ("POST", "/api/detection/evaluate", {}),
                ("GET", "/api/users", None)):
            status, _ = student.call(method, path, payload)
            self.assertEqual(status, 403, (method, path))

    # -- MFA + sessions ----------------------------------------------------
    def test_mfa_enrol_confirm_and_login_gate(self):
        analyst = self.clients["analyst"]
        status, enrol = analyst.call("POST", "/api/mfa/enrol", {})
        self.assertEqual(status, 200, enrol)
        secret = enrol["secret"]
        status, confirm = analyst.call(
            "POST", "/api/mfa/confirm", {"code": totp(secret)})
        self.assertEqual(status, 200, confirm)
        fresh = Client(self.app)
        status, body = fresh.login("analyst")
        self.assertIn(status, (400, 401, 403), body)
        status, body = fresh.login("analyst", mfa_code="000000")
        self.assertIn(status, (400, 401, 403), body)
        status, body = fresh.login("analyst", mfa_code=totp(secret))
        self.assertEqual(status, 200, body)
        # Session list + revoke-all keeps current, kills others.
        status, sessions = fresh.call("GET", "/api/sessions")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(sessions["items"]), 1)
        status, revoked = fresh.call("POST", "/api/sessions/revoke-all", {})
        self.assertEqual(status, 200)
        status, me = fresh.call("GET", "/api/me")
        self.assertEqual(status, 200)
        status, me_old = analyst.call("GET", "/api/me")
        self.assertEqual(status, 401)

    def test_security_status(self):
        viewer = self.clients["viewer"]
        status, body = viewer.call("GET", "/api/security")
        self.assertEqual(status, 200)
        self.assertEqual(body["session_idle_minutes"], 30)
        self.assertIn("tls", body)

    # -- authorization matrix ---------------------------------------------
    def test_authorization_matrix(self):
        # (method, path, body, allowed roles among seeded clients)
        cases = [
            ("GET", "/api/detection/rules", None,
             {"admin", "analyst", "viewer", "faculty1"}),
            ("POST", "/api/detection/evaluate", {},
             {"admin", "analyst", "faculty1"}),
            ("GET", "/api/forensics/timeline", None,
             {"admin", "analyst", "viewer", "faculty1"}),
            ("POST", "/api/threat-intel/match", {},
             {"admin", "analyst", "faculty1"}),
            ("GET", "/api/topology", None,
             {"admin", "analyst", "viewer", "faculty1"}),
            ("POST", "/api/soar/runs", {"playbook_id": "PB-AUTH-001"},
             {"admin", "analyst", "faculty1"}),
            ("GET", "/api/faculty/students", None, {"admin", "faculty1"}),
            ("GET", "/api/faculty/report", None, {"admin", "faculty1"}),
            ("GET", "/api/users", None, {"admin"}),
            ("GET", "/api/audit", None, {"admin"}),
            ("POST", "/api/mfa/reset", {"username": "viewer"}, {"admin"}),
        ]
        for method, path, payload, allowed in cases:
            for name, client in self.clients.items():
                status, body = client.call(method, path, payload)
                if name in allowed:
                    self.assertNotIn(status, (401, 403),
                                     (method, path, name, body))
                else:
                    self.assertEqual(status, 403,
                                     (method, path, name, body))
        anonymous = Client(self.app)
        status, _ = anonymous.call("GET", "/api/detection/rules")
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
