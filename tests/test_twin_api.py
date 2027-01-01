"""End-to-end + authorization tests for the digital twin cycle.

Twin, reconstruction, coverage, rule validation, posture, adaptive
recommendations and replay through SOCApplication.handle on labelled
synthetic demo data only. Inferred activity must stay labelled, and
students may replay only their own assigned exercises.
"""

import json
import tempfile
import unittest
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


class TwinApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "soc.db")
        seed_demo(self.db)
        self.app = SOCApplication(self.db)
        platform = self.app.domain.platform
        platform.create_user("faculty1", PASSWORDS["faculty1"], "faculty")
        platform.create_user("student1", PASSWORDS["student1"], "student")
        self.app.domain.faculty.create_student(
            "student1", "Student One", "class-a")
        self.clients = {}
        for name in PASSWORDS:
            client = Client(self.app)
            status, body = client.login(name)
            self.assertEqual(status, 200, body)
            self.clients[name] = client

    def tearDown(self):
        self.tmp.cleanup()

    def test_twin_provenance_and_snapshot_diff(self):
        analyst = self.clients["analyst"]
        status, twin = analyst.call("GET", "/api/twin")
        self.assertEqual(status, 200, twin)
        self.assertTrue(twin["nodes"])
        for node in twin["nodes"]:
            self.assertIn(node["provenance"],
                          ("observed", "configured", "inferred",
                           "stale", "unknown"))
        for edge in twin["edges"]:
            if edge["provenance"] == "inferred":
                self.assertFalse(edge["confirmed"])
                self.assertTrue(edge["basis"])
        status, first = analyst.call("POST", "/api/twin/snapshots", {})
        self.assertEqual(status, 201, first)
        status, second = analyst.call("POST", "/api/twin/snapshots", {})
        self.assertEqual(status, 201, second)
        status, diff = analyst.call(
            "GET", "/api/twin/snapshots/diff?a="
            + first["snapshot_id"] + "&b=" + second["snapshot_id"])
        self.assertEqual(status, 200, diff)
        self.assertIn("summary", diff)
        status, listing = analyst.call("GET", "/api/twin/snapshots")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(listing["total"], 2)

    def test_reconstruction_coverage_posture(self):
        analyst = self.clients["analyst"]
        status, report = analyst.call(
            "GET", "/api/reconstruction?exercise_id=EX-DEMO-001")
        self.assertEqual(status, 200, report)
        self.assertIn("missing_telemetry", report)
        self.assertIn("uncertain_relationships", report)
        for edge in report["edges"]:
            if edge["provenance"] == "inferred":
                self.assertFalse(edge["confirmed"])
        status, coverage = analyst.call("GET", "/api/coverage")
        self.assertEqual(status, 200, coverage)
        self.assertEqual(coverage["summary"]["total"],
                         len(coverage["matrix"]))
        # Validate rules on the synthetic labelled set, then coverage
        # must distinguish validated from merely configured.
        status, run = analyst.call("POST", "/api/detection/validate", {})
        self.assertEqual(status, 200, run)
        self.assertIn("synthetic", run["data"])
        self.assertGreater(run["totals"]["tp"], 0)
        status, coverage = analyst.call("GET", "/api/coverage")
        self.assertEqual(status, 200)
        self.assertGreater(coverage["summary"]["validated"], 0)
        self.assertGreater(coverage["summary"]["blind"], 0)
        status, posture = analyst.call("GET", "/api/posture")
        self.assertEqual(status, 200, posture)
        self.assertIn("confidence_percent", posture["range"])
        self.assertIn("score_range", posture["range"])
        for component in posture["range"]["components"].values():
            self.assertIn("evidence", component)

    def test_adaptive_approval_workflow(self):
        analyst, admin = self.clients["analyst"], self.clients["admin"]
        status, data = analyst.call(
            "GET", "/api/adaptive/recommendations")
        self.assertEqual(status, 200, data)
        self.assertEqual(data["execution"], "manual/recorded only")
        self.assertTrue(data["recommendations"])
        for rec in data["recommendations"]:
            self.assertTrue(rec["approval_required"])
            self.assertTrue(rec["evidence"])
            self.assertTrue(rec["rollback_plan"])
        status, created = analyst.call(
            "POST", "/api/adaptive/recommendations", {})
        self.assertEqual(status, 201, created)
        self.assertGreater(created["created"], 0)
        record_id = created["items"][0]["id"]
        # Self-approval is refused; a second person approves.
        status, body = analyst.call(
            "POST",
            f"/api/adaptive/recommendations/{record_id}/approve",
            {"note": "mine"})
        self.assertEqual(status, 400, body)
        status, body = admin.call(
            "POST",
            f"/api/adaptive/recommendations/{record_id}/approve",
            {"note": "reviewed"})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "approved")
        status, body = analyst.call(
            "POST",
            f"/api/adaptive/recommendations/{record_id}/remediate",
            {"note": "done by hand in the lab"})
        self.assertEqual(status, 200, body)
        status, posture = analyst.call("GET", "/api/posture")
        self.assertEqual(status, 200)
        status, body = analyst.call(
            "POST",
            f"/api/adaptive/recommendations/{record_id}/evaluate",
            {"before_posture": posture})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "evaluated")

    def test_replay_frames_annotations_and_student_isolation(self):
        analyst = self.clients["analyst"]
        faculty = self.clients["faculty1"]
        student = self.clients["student1"]
        status, replay = analyst.call(
            "GET", "/api/replay?exercise_id=EX-DEMO-001")
        self.assertEqual(status, 200, replay)
        self.assertGreater(replay["frame_count"], 0)
        self.assertIn("read-only", replay["executes"])
        self.assertTrue(replay["consistency_hash"])
        # Deterministic: same input, same hash.
        status, again = analyst.call(
            "GET", "/api/replay?exercise_id=EX-DEMO-001")
        self.assertEqual(replay["consistency_hash"],
                         again["consistency_hash"])
        # Student has no assignment for this exercise yet.
        status, body = student.call(
            "GET", "/api/replay?exercise_id=EX-DEMO-001")
        self.assertEqual(status, 403, body)
        # Faculty annotation is recorded on the frame.
        status, annotation = faculty.call(
            "POST", "/api/replay/annotations", {
                "replay_id": replay["replay_id"], "frame_index": 0,
                "note": "Discuss detection timing here.",
                "exercise_id": "EX-DEMO-001",
                "student_username": "student1"})
        self.assertEqual(status, 201, annotation)
        # Assign + record a result for the demo exercise, then the
        # student may replay their own exercise only.
        packs_status, packs = faculty.call("GET", "/api/exercise-packs")
        self.assertEqual(packs_status, 200, packs)
        pack = packs["items"][0]
        pack_id = (pack.get("pack_id") or pack.get("scenario_id")
                   or pack.get("id"))
        status, assignment = faculty.call(
            "POST", "/api/faculty/assignments", {
                "title": "Demo replay review",
                "exercise_pack_id": pack_id,
                "student_usernames": ["student1"]})
        self.assertEqual(status, 201, assignment)
        status, result = faculty.call("POST", "/api/faculty/results", {
            "assignment_id": assignment["assignment_id"],
            "student_username": "student1",
            "scores": {"detection": 20, "investigation": 20,
                       "remediation": 15, "report": 15, "time": 8},
            "exercise_id": "EX-DEMO-001"})
        self.assertEqual(status, 200, result)
        status, own = student.call(
            "GET", "/api/replay?exercise_id=EX-DEMO-001")
        self.assertEqual(status, 200, own)
        self.assertTrue(own["annotations"])
        status, body = student.call(
            "GET", "/api/replay?exercise_id=EX-OTHER-999")
        self.assertEqual(status, 403, body)

    def test_authorization_matrix(self):
        anon = Client(self.app)
        for path in ("/api/twin", "/api/coverage", "/api/posture",
                     "/api/reconstruction", "/api/replay",
                     "/api/adaptive/recommendations"):
            status, _ = anon.call("GET", path)
            self.assertEqual(status, 401, path)
        student = self.clients["student1"]
        for path in ("/api/twin", "/api/coverage", "/api/posture",
                     "/api/reconstruction",
                     "/api/adaptive/recommendations",
                     "/api/research/evaluate"):
            status, _ = student.call("GET", path)
            self.assertEqual(status, 403, path)
        viewer = self.clients["viewer"]
        for method, path, body in (
                ("POST", "/api/twin/snapshots", {}),
                ("POST", "/api/detection/validate", {}),
                ("POST", "/api/adaptive/recommendations", {}),
                ("POST", "/api/adaptive/recommendations/1/approve", {}),
                ("POST", "/api/replay/annotations",
                 {"replay_id": "RPL-x", "frame_index": 0,
                  "note": "no"})):
            status, _ = viewer.call(method, path, body)
            self.assertEqual(status, 403, (method, path))
        status, body = student.call("POST", "/api/replay/annotations", {
            "replay_id": "RPL-x", "frame_index": 0, "note": "no"})
        self.assertEqual(status, 403, body)

    def test_research_evaluate_labelled_synthetic(self):
        analyst = self.clients["analyst"]
        status, result = analyst.call("GET", "/api/research/evaluate")
        self.assertEqual(status, 200, result)
        self.assertIn("synthetic", result["data"])


if __name__ == "__main__":
    unittest.main()
