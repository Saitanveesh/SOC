"""Independent end-to-end QA (Agent 10): real HTTP server, real sockets.

Unlike most of the suite (SOCApplication.handle in-process), this
drives ThreadingHTTPServer over loopback HTTP with cookie sessions,
covering the complete-platform surface: redteam, blueteam, training,
research, exercise-runs, emergency-stop, profiles, RBAC, student
isolation, ingestion -> alert -> blue queue, report integrity hash,
concurrency and restart persistence.

Known gaps found by this QA pass are encoded as expectedFailure so
they flip to unexpected-success when the lead fixes them. See
docs/qa-complete-report.md.
"""

import concurrent.futures
import hashlib
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import helpers  # noqa: F401
from soc.demo import seed_demo
from soc.server import SOCApplication, make_server


class Client:
    def __init__(self, base):
        self.base = base
        self.cookie = None

    def call(self, method, path, body=None, cookie="SELF"):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data,
                                     method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        use = self.cookie if cookie == "SELF" else cookie
        if use:
            req.add_header("Cookie", use)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                return resp.status, dict(resp.headers), \
                    json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {}
            return exc.code, dict(exc.headers), parsed

    def login(self, username, password):
        status, headers, _ = self.call(
            "POST", "/api/login",
            {"username": username, "password": password}, cookie=None)
        if status == 200:
            self.cookie = headers["Set-Cookie"].split(";")[0]
        return status


class CompletePlatformE2ETests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = str(Path(cls.tmp.name) / "soc.db")
        seed_demo(cls.db)
        cls._serve()
        cls.admin = cls._user("admin", "demo-admin-change-me")
        cls.analyst = cls._user("analyst", "demo-analyst-change-me")
        cls.viewer = cls._user("viewer", "demo-viewer-change-me")
        cls.admin.call("POST", "/api/users",
                       {"username": "qa-faculty",
                        "password": "Qa-Test-Pass-2027!",
                        "role": "faculty"})
        cls.faculty = cls._user("qa-faculty", "Qa-Test-Pass-2027!")

    @classmethod
    def _serve(cls):
        cls.server = make_server("127.0.0.1", 0,
                                 app=SOCApplication(cls.db))
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def _user(cls, username, password):
        client = Client(cls.base)
        assert client.login(username, password) == 200, username
        return client

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    # -- RBAC ---------------------------------------------------------
    def test_anonymous_denied_everywhere_new(self):
        anon = Client(self.base)
        for path in ("/api/redteam", "/api/blueteam", "/api/training",
                     "/api/research", "/api/exercise-runs",
                     "/api/profiles", "/api/twin/sync"):
            status, _, _ = anon.call("GET", path, cookie=None)
            self.assertEqual(status, 401, path)

    def test_viewer_reads_but_cannot_mutate(self):
        for path in ("/api/redteam", "/api/blueteam", "/api/training",
                     "/api/research", "/api/exercise-runs",
                     "/api/profiles"):
            status, _, _ = self.viewer.call("GET", path)
            self.assertEqual(status, 200, path)
        for path, body in (
                ("/api/redteam/assessments", {"title": "x"}),
                ("/api/blueteam/hunts", {"title": "x"}),
                ("/api/exercise-runs", {"name": "x"}),
                ("/api/emergency-stop", {}),
                ("/api/training/evidence", {"assignment_id": "x"})):
            status, _, _ = self.viewer.call("POST", path, body)
            self.assertEqual(status, 403, path)

    def test_student_restrictions_and_isolation(self):
        for name in ("qa-student", "qa-student2"):
            self.admin.call(
                "POST", "/api/faculty/students",
                {"username": name, "display_name": name,
                 "class_group": "QA", "password": "Qa-Student-Pass-2027!"})
        student = self._user("qa-student", "Qa-Student-Pass-2027!")
        other = self._user("qa-student2", "Qa-Student-Pass-2027!")
        status, _, body = student.call("GET", "/api/training")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["tracks"]), 7)
        for path in ("/api/redteam", "/api/blueteam", "/api/research",
                     "/api/exercise-runs", "/api/profiles",
                     "/api/health", "/api/alerts"):
            status, _, _ = student.call("GET", path)
            self.assertEqual(status, 403, path)
        status, _, _ = student.call("POST", "/api/emergency-stop", {})
        self.assertEqual(status, 403)
        # Faculty assignment isolation + evidence ownership.
        _, _, packs = self.admin.call("GET", "/api/exercise-packs")
        pack_id = packs["items"][0]["scenario_id"]
        status, _, asg = self.faculty.call(
            "POST", "/api/faculty/assignments",
            {"title": "QA assignment", "exercise_pack_id": pack_id,
             "student_usernames": ["qa-student"]})
        self.assertEqual(status, 201, asg)
        _, _, mine = student.call("GET", "/api/faculty/assignments")
        _, _, theirs = other.call("GET", "/api/faculty/assignments")
        self.assertIn("QA assignment",
                      [a["title"] for a in mine["items"]])
        self.assertNotIn("QA assignment",
                         [a["title"] for a in theirs["items"]])
        # Spoofed student_username is forced back to the caller.
        status, _, evd = student.call(
            "POST", "/api/training/evidence",
            {"assignment_id": asg["assignment_id"], "title": "QA ev",
             "student_username": "qa-student2"})
        self.assertEqual(status, 201, evd)
        self.assertEqual(evd["student_username"], "qa-student")
        status, _, _ = other.call(
            "POST", "/api/training/evidence",
            {"assignment_id": asg["assignment_id"], "title": "QA ev"})
        self.assertEqual(status, 400)

    # -- exercise lifecycle -------------------------------------------
    def test_exercise_run_lifecycle_and_report_hash(self):
        status, _, run = self.analyst.call(
            "POST", "/api/exercise-runs",
            {"name": "QA run", "exercise_id": "EX-QA-E2E",
             "instance_id": "PTI-01"})
        self.assertEqual(status, 201, run)
        run_id = run["run_id"]
        status, _, _ = self.analyst.call(
            "POST", f"/api/exercise-runs/{run_id}/advance", {})
        self.assertEqual(status, 400)  # before authorization
        status, _, _ = self.analyst.call(
            "POST", f"/api/exercise-runs/{run_id}/authorize", {})
        self.assertEqual(status, 403)  # analyst role cannot authorize
        status, _, run = self.faculty.call(
            "POST", f"/api/exercise-runs/{run_id}/authorize", {})
        self.assertEqual((status, run["stage"]), (200, "authorized"))
        status, _, body = self.analyst.call(
            "POST", f"/api/exercise-runs/{run_id}/advance",
            {"stage": "alerts_raised"})
        self.assertEqual(status, 400)  # out of order
        self.assertIn("in order", body["error"])
        for i in range(11):
            status, _, run = self.analyst.call(
                "POST", f"/api/exercise-runs/{run_id}/advance",
                {"note": f"stage {i}", "evidence_refs": [f"ev-{i}"]})
            self.assertEqual(status, 200, run)
        self.assertEqual(run["stage"], "report_ready")
        status, _, report = self.viewer.call(
            "GET", f"/api/exercise-runs/{run_id}/report")
        self.assertEqual(status, 200)
        self.assertTrue(report["simulated"])
        body = {k: v for k, v in report.items()
                if k not in ("generated_at", "integrity_sha256")}
        recomputed = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode()).hexdigest()
        self.assertEqual(recomputed, report["integrity_sha256"])

    def test_exercise_self_authorize_refused(self):
        _, _, run = self.admin.call(
            "POST", "/api/exercise-runs",
            {"name": "QA self", "exercise_id": "EX-QA-SELF",
             "instance_id": "PTI-01"})
        status, _, body = self.admin.call(
            "POST", f"/api/exercise-runs/{run['run_id']}/authorize", {})
        self.assertEqual(status, 400)
        self.assertIn("different person", body["error"])

    # -- red team approvals -------------------------------------------
    def test_redteam_self_approval_refused(self):
        _, _, assets = self.admin.call("GET", "/api/assets")
        victim = [a for a in assets["items"]
                  if a["role"] == "victim"][0]
        status, _, target = self.admin.call(
            "POST", "/api/redteam/targets",
            {"name": victim["name"], "asset_id": victim["asset_id"],
             "scope": "isolated exercise network only"})
        self.assertEqual(status, 201, target)
        _, _, own = self.admin.call(
            "POST", "/api/redteam/assessments",
            {"title": "QA own", "target_id": target["target_id"],
             "scenario_id": "RT-AUTH-01", "objective": "probe"})
        status, _, body = self.admin.call(
            "POST",
            f"/api/redteam/assessments/{own['assessment_id']}/approve",
            {})
        self.assertEqual(status, 400)
        self.assertIn("cannot approve their own", body["error"])
        _, _, assess = self.analyst.call(
            "POST", "/api/redteam/assessments",
            {"title": "QA assess", "target_id": target["target_id"],
             "scenario_id": "RT-AUTH-01", "objective": "probe"})
        status, _, approved = self.faculty.call(
            "POST",
            f"/api/redteam/assessments/{assess['assessment_id']}"
            "/approve", {})
        self.assertEqual((status, approved["status"]),
                         (200, "approved"))

    # -- ingestion -> alert -> blue queue ------------------------------
    def test_import_alert_incident_blue_queue(self):
        sample = (helpers.ROOT / "monitoring/samples"
                  / "wazuh.synthetic.jsonl").read_text(
                      encoding="utf-8").replace("T10:", "T14:")
        status, _, imp = self.analyst.call(
            "POST", "/api/import",
            {"format": "wazuh", "instance_id": "PTI-01",
             "exercise_id": "EX-QA-E2E-IMPORT", "text": sample,
             "synthetic": True})
        self.assertEqual(status, 200, imp)
        self.assertGreater(imp["imported"], 0)
        self.assertIn("correlation", imp)
        _, _, alerts = self.analyst.call(
            "GET", "/api/alerts?exercise=EX-QA-E2E-IMPORT")
        self.assertGreater(alerts["total"], 0)
        alert_id = alerts["items"][0]["alert_id"]
        status, _, _ = self.analyst.call(
            "POST", "/api/incidents",
            {"exercise_id": "EX-QA-E2E-IMPORT", "instance_id": "PTI-01",
             "alert_id": alert_id, "summary": "QA incident",
             "synthetic": True})
        self.assertEqual(status, 201)
        _, _, blue = self.analyst.call("GET", "/api/blueteam")
        queued = [a for case in blue["queue"]
                  for a in case.get("alert_ids", [])]
        self.assertIn(alert_id, queued)

    def test_alert_reaches_blue_queue_without_manual_incident(self):
        """QA gap D2: sync_queue only enqueues incidents, so a fresh
        correlated alert never appears in the Blue Team queue until a
        human manually creates an incident for it."""
        sample = (helpers.ROOT / "monitoring/samples"
                  / "wazuh.synthetic.jsonl").read_text(
                      encoding="utf-8").replace("T10:", "T15:")
        self.analyst.call(
            "POST", "/api/import",
            {"format": "wazuh", "instance_id": "PTI-01",
             "exercise_id": "EX-QA-E2E-NOINC", "text": sample,
             "synthetic": True})
        _, _, alerts = self.analyst.call(
            "GET", "/api/alerts?exercise=EX-QA-E2E-NOINC")
        alert_id = alerts["items"][0]["alert_id"]
        _, _, blue = self.analyst.call("GET", "/api/blueteam")
        queued = [a for case in blue["queue"]
                  for a in case.get("alert_ids", [])]
        self.assertIn(alert_id, queued)

    def test_training_assignment_can_be_created_via_api(self):
        """QA gap D3: faculty.create_training_assignment exists but no
        API route or UI form exposes it, so the Training page
        assignments table can never be populated in deployment."""
        status, _, _ = self.faculty.call(
            "POST", "/api/training/assignments",
            {"title": "QA track work", "track_id": "soc-analyst",
             "module_id": "soc-foundation",
             "exercise_pack_id": "win-failed-logon",
             "student_usernames": ["qa-student"]})
        self.assertIn(status, (200, 201))

    # -- twin / research / health labelling ----------------------------
    def test_twin_sync_provenance_and_health_not_connected(self):
        status, _, sync = self.admin.call("GET", "/api/twin/sync")
        self.assertEqual(status, 200)
        blob = json.dumps(sync).lower()
        self.assertIn("provenance", blob)
        status, _, health = self.admin.call("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["mode"], "development")
        self.assertTrue(health["demo_data"])
        for adapter in health["adapters"].values():
            if isinstance(adapter, dict) and "connected" in adapter:
                self.assertFalse(adapter["connected"], adapter)
        status, _, research = self.admin.call("GET", "/api/research")
        self.assertEqual(research["data_kind"], "synthetic")

    # -- emergency stop -------------------------------------------------
    def test_emergency_stop_stops_runs_and_assessments(self):
        _, _, run = self.analyst.call(
            "POST", "/api/exercise-runs",
            {"name": "QA estop", "exercise_id": "EX-QA-ESTOP",
             "instance_id": "PTI-01"})
        self.faculty.call(
            "POST", f"/api/exercise-runs/{run['run_id']}/authorize", {})
        status, _, stopped = self.faculty.call(
            "POST", "/api/emergency-stop", {})
        self.assertEqual(status, 200)
        self.assertIn(run["run_id"], stopped["exercise_runs"])

    # -- concurrency ----------------------------------------------------
    def test_concurrent_requests_no_500(self):
        clients = [self.admin, self.analyst, self.viewer, self.faculty]
        paths = ["/api/overview", "/api/redteam", "/api/blueteam",
                 "/api/training", "/api/research", "/api/exercise-runs",
                 "/api/profiles", "/api/health", "/api/twin/sync",
                 "/api/alerts"]

        def hit(i):
            return clients[i % 4].call("GET", paths[i % len(paths)])[0]

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            codes = list(ex.map(hit, range(80)))
        self.assertTrue(all(c == 200 for c in codes), codes)

    # -- restart persistence (runs last alphabetically is not relied on;
    #    it restarts the shared server and re-logs-in) ------------------
    def test_zz_restart_persistence(self):
        _, _, run = self.analyst.call(
            "POST", "/api/exercise-runs",
            {"name": "QA persist", "exercise_id": "EX-QA-PERSIST",
             "instance_id": "PTI-01"})
        run_id = run["run_id"]
        type(self).server.shutdown()
        type(self).server.server_close()
        type(self)._serve()
        admin = self._user("admin", "demo-admin-change-me")
        status, _, runs = admin.call("GET", "/api/exercise-runs")
        self.assertEqual(status, 200)
        self.assertIn(run_id, [r["run_id"] for r in runs["runs"]])
        # Refresh shared clients against the new port.
        cls = type(self)
        cls.admin = admin
        cls.analyst = cls._user("analyst", "demo-analyst-change-me")
        cls.viewer = cls._user("viewer", "demo-viewer-change-me")
        cls.faculty = cls._user("qa-faculty", "Qa-Test-Pass-2027!")


if __name__ == "__main__":
    unittest.main()
