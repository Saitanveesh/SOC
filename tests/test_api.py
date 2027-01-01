"""API tests through SOCApplication.handle (no sockets).

Runs against the real part A modules when present, otherwise the
labelled fallback domain in soc.server; either way only the public
REST contract is exercised.
"""

import json
import tempfile
import unittest
from pathlib import Path

import helpers
from soc.demo import seed_demo
from soc.server import SOCApplication

PASSWORDS = {
    "admin": "demo-admin-change-me",
    "analyst": "demo-analyst-change-me",
    "viewer": "demo-viewer-change-me",
}


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = ""

    def call(self, method, path, body=None, headers=None, raw=None):
        all_headers = {"Content-Type": "application/json"}
        if self.cookie:
            all_headers["Cookie"] = self.cookie
        if headers:
            all_headers.update(headers)
        data = raw if raw is not None else (
            json.dumps(body).encode() if body is not None else b""
        )
        status, response_headers, payload = self.app.handle(
            method, path, all_headers, data
        )
        if "Set-Cookie" in response_headers:
            self.cookie = response_headers["Set-Cookie"].split(";")[0]
        try:
            parsed = json.loads(payload) if payload else {}
        except json.JSONDecodeError:
            parsed = payload.decode(errors="replace")
        return status, response_headers, parsed

    def login(self, username):
        status, _, body = self.call(
            "POST", "/api/login",
            {"username": username, "password": PASSWORDS[username]},
        )
        assert status == 200, body
        return body


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "soc.db")
        seed_demo(self.db)
        self.app = SOCApplication(self.db)
        self.client = Client(self.app)

    def tearDown(self):
        self.tmp.cleanup()

    def test_login_failure_and_success(self):
        status, _, body = self.client.call(
            "POST", "/api/login", {"username": "admin", "password": "wrong"}
        )
        self.assertEqual(status, 401)
        self.assertIn("error", body)
        status, headers, body = self.client.call(
            "POST", "/api/login",
            {"username": "admin", "password": PASSWORDS["admin"]},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["role"], "admin")
        cookie = headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        status, _, body = self.client.call("GET", "/api/me")
        self.assertEqual((status, body["username"]), (200, "admin"))
        status, _, _ = self.client.call("POST", "/api/logout", {})
        self.assertEqual(status, 200)
        status, _, _ = self.client.call("GET", "/api/me")
        self.assertEqual(status, 401)

    def test_unauthenticated_api_is_401(self):
        for path in ("/api/overview", "/api/health", "/api/events",
                     "/api/assets", "/api/exercises"):
            status, _, body = self.client.call("GET", path)
            self.assertEqual(status, 401, path)
            self.assertIn("error", body)

    def test_viewer_is_read_only(self):
        self.client.login("viewer")
        status, _, _ = self.client.call("GET", "/api/overview")
        self.assertEqual(status, 200)
        status, _, body = self.client.call(
            "POST", "/api/assets", {"name": "x", "role": "victim"}
        )
        self.assertEqual(status, 403)
        self.assertIn("error", body)

    def test_analyst_cannot_touch_settings_or_users(self):
        self.client.login("analyst")
        status, _, _ = self.client.call("GET", "/api/settings")
        self.assertEqual(status, 403)
        status, _, _ = self.client.call(
            "PUT", "/api/settings", {"ai_enabled": False}
        )
        self.assertEqual(status, 403)
        status, _, _ = self.client.call("GET", "/api/users")
        self.assertEqual(status, 403)
        status, _, _ = self.client.call(
            "POST", "/api/backup", {"path": "/tmp/nope.db"}
        )
        self.assertEqual(status, 403)

    def test_admin_settings_and_users(self):
        self.client.login("admin")
        status, _, body = self.client.call(
            "PUT", "/api/settings", {"ai_enabled": True}
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["settings"]["demo_data"])
        status, _, body = self.client.call(
            "POST", "/api/users",
            {"username": "newbie", "password": "secret-pass", "role": "viewer"},
        )
        self.assertEqual(status, 201)
        status, _, body = self.client.call("GET", "/api/users")
        self.assertIn("newbie", [u["username"] for u in body["items"]])

    def test_asset_crud_and_assign_roles(self):
        self.client.login("analyst")
        status, _, asset = self.client.call(
            "POST", "/api/assets",
            {"name": "extra-victim", "role": "victim",
             "instance_id": "PTI-01", "address": "192.0.2.21",
             "operating_system": "Windows"},
        )
        self.assertEqual(status, 201)
        asset_id = asset.get("id") or asset.get("asset_id")
        self.assertTrue(asset_id)
        status, _, updated = self.client.call(
            "PUT", f"/api/assets/{asset_id}", {"address": "192.0.2.22"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(updated["address"], "192.0.2.22")
        status, _, body = self.client.call(
            "POST", "/api/assets/assign-roles",
            {"config": helpers.fictional_config()},
        )
        self.assertEqual(status, 200)
        self.assertIn("role_map", body)
        status, _, _ = self.client.call("DELETE", f"/api/assets/{asset_id}")
        self.assertEqual(status, 200)

    def test_vm_lifecycle(self):
        self.client.login("analyst")
        status, _, body = self.client.call("GET", "/api/vm-templates")
        self.assertEqual(status, 200)
        self.assertTrue(body["items"])
        status, _, vm = self.client.call(
            "POST", "/api/vms",
            {"name": "test-vm", "template": "linux-victim", "role": "victim",
             "instance_id": "PTI-01"},
        )
        self.assertEqual(status, 201)
        vm_id = vm.get("id") or vm.get("vm_id")
        status, _, body = self.client.call("POST", f"/api/vms/{vm_id}/start", {})
        self.assertEqual(status, 200)
        status, _, snap = self.client.call(
            "POST", f"/api/vms/{vm_id}/snapshot", {"name": "base"}
        )
        self.assertEqual(status, 200)
        snap_id = snap.get("id") or snap.get("snapshot_id")
        status, _, _ = self.client.call(
            "POST", f"/api/vms/{vm_id}/restore", {"snapshot_id": snap_id}
        )
        self.assertEqual(status, 200)
        status, _, body = self.client.call("GET", f"/api/vms/{vm_id}/isolation")
        self.assertEqual(status, 200)
        self.assertIn("isolated", body)
        status, _, _ = self.client.call("POST", f"/api/vms/{vm_id}/delete", {})
        self.assertEqual(status, 200)
        status, _, _ = self.client.call("GET", f"/api/vms/{vm_id}")
        self.assertEqual(status, 404)

    def test_exercise_lifecycle_and_report(self):
        self.client.login("analyst")
        status, _, exercise = self.client.call(
            "POST", "/api/exercises",
            {"exercise_id": "EX-TEST-001", "name": "Test exercise",
             "instance_id": "PTI-01", "scenario_id": "SIM-001",
             "synthetic": True},
        )
        self.assertEqual(status, 201)
        # Starting without a confirmed snapshot must be refused.
        status, _, body = self.client.call(
            "POST", "/api/exercises/EX-TEST-001/start",
            {"snapshot_confirmed": False},
        )
        self.assertEqual(status, 400)
        self.assertIn("error", body)
        status, _, _ = self.client.call(
            "POST", "/api/exercises/EX-TEST-001/start",
            {"snapshot_confirmed": True},
        )
        self.assertEqual(status, 200)
        status, _, _ = self.client.call(
            "POST", "/api/exercises/EX-TEST-001/responses",
            {"summary": "Analyst spotted the failures", "synthetic": True},
        )
        self.assertEqual(status, 201)
        status, _, body = self.client.call(
            "GET", "/api/exercises/EX-TEST-001/responses"
        )
        self.assertEqual(body["total"], 1)
        status, _, _ = self.client.call(
            "POST", "/api/exercises/EX-TEST-001/complete", {}
        )
        self.assertEqual(status, 200)
        status, _, report = self.client.call("GET", "/api/reports/EX-TEST-001")
        self.assertEqual(status, 200)
        self.assertEqual(report["event_count"], 0)
        status, headers, markdown = self.client.call(
            "GET", "/api/reports/EX-TEST-001?format=markdown"
        )
        self.assertEqual(status, 200)
        self.assertIn("EX-TEST-001", markdown)

    def test_import_alerts_ack_and_incident(self):
        self.client.login("analyst")
        # Shift timestamps so these are new events, not duplicates of
        # the demo seed's copy of the same sample.
        sample = (
            helpers.ROOT / "monitoring/samples/wazuh.synthetic.jsonl"
        ).read_text(encoding="utf-8").replace("T10:", "T12:")
        status, _, report = self.client.call(
            "POST", "/api/import",
            {"format": "wazuh", "instance_id": "PTI-01",
             "exercise_id": "EX-IMPORT-001", "text": sample,
             "synthetic": True},
        )
        self.assertEqual(status, 200)
        self.assertGreater(report["imported"], 0)
        self.assertIn("correlation", report)
        # Re-import is duplicates, not double storage.
        status, _, report2 = self.client.call(
            "POST", "/api/import",
            {"format": "wazuh", "instance_id": "PTI-01",
             "exercise_id": "EX-IMPORT-001", "text": sample,
             "synthetic": True},
        )
        self.assertEqual(report2["imported"], 0)
        self.assertGreater(report2["duplicates"], 0)

        status, _, alerts = self.client.call(
            "GET", "/api/alerts?exercise=EX-IMPORT-001"
        )
        self.assertGreater(alerts["total"], 0)
        alert_id = alerts["items"][0]["alert_id"]
        status, _, body = self.client.call(
            "POST", f"/api/alerts/{alert_id}/ack", {}
        )
        self.assertEqual(status, 200)
        status, _, alerts = self.client.call(
            "GET", "/api/alerts?exercise=EX-IMPORT-001"
        )
        acked = [a for a in alerts["items"] if a["alert_id"] == alert_id]
        self.assertEqual(acked[0]["status"], "acknowledged")

        status, _, incident = self.client.call(
            "POST", "/api/incidents",
            {"incident_id": "INC-TEST-001", "exercise_id": "EX-IMPORT-001",
             "instance_id": "PTI-01", "alert_id": alert_id,
             "summary": "Investigating synthetic failures",
             "synthetic": True},
        )
        self.assertEqual(status, 201)
        status, _, updated = self.client.call(
            "PUT", "/api/incidents/INC-TEST-001",
            {"status": "resolved", "resolution": "Confirmed exercise traffic"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(updated["status"], "resolved")

    def test_events_separated_by_exercise(self):
        self.client.login("viewer")
        status, _, demo = self.client.call(
            "GET", "/api/events?exercise=EX-DEMO-001&limit=1000"
        )
        self.assertGreater(len(demo["items"]), 0)
        self.assertTrue(
            all(e["exercise_id"] == "EX-DEMO-001" for e in demo["items"])
        )
        status, _, other = self.client.call(
            "GET", "/api/events?exercise=EX-NOPE-001"
        )
        self.assertEqual(other["items"], [])
        status, _, filtered = self.client.call(
            "GET", "/api/events?kind=security_alert&severity=high"
        )
        self.assertTrue(
            all(e["kind"] == "security_alert" for e in filtered["items"])
        )

    def test_validation_errors_have_consistent_shape(self):
        self.client.login("analyst")
        status, _, body = self.client.call("POST", "/api/assets", {"name": "x"})
        self.assertEqual(status, 400)
        self.assertEqual(set(body), {"error"})
        status, _, body = self.client.call(
            "POST", "/api/import", {"format": "nope", "text": "x",
                                   "exercise_id": "EX-1"}
        )
        self.assertEqual(status, 400)
        self.assertIn("error", body)
        status, _, body = self.client.call("GET", "/api/does-not-exist")
        self.assertEqual(status, 404)
        self.assertIn("error", body)
        status, _, body = self.client.call(
            "POST", "/api/assets", raw=b"{not json"
        )
        self.assertEqual(status, 400)
        status, _, body = self.client.call(
            "POST", "/api/assets", raw=b"{}",
            headers={"Content-Type": "text/plain"},
        )
        self.assertEqual(status, 415)

    def test_oversized_body_rejected(self):
        self.client.login("analyst")
        status, _, body = self.client.call(
            "POST", "/api/import", raw=b"x" * 1_000_001
        )
        self.assertEqual(status, 413)
        self.assertIn("error", body)

    def test_path_traversal_refused(self):
        self.client.login("admin")
        for path in ("/../pyproject.toml", "/api/../pyproject.toml",
                     "/%2e%2e/pyproject.toml"):
            status, _, body = self.client.call("GET", path)
            self.assertIn(status, (400, 404), path)

    def test_audit_written_for_login_and_mutations(self):
        self.client.call(
            "POST", "/api/login", {"username": "admin", "password": "wrong"}
        )
        self.client.login("analyst")
        self.client.call(
            "POST", "/api/assets",
            {"name": "audit-asset", "role": "monitor",
             "instance_id": "PTI-01", "operating_system": "Linux"},
        )
        # Audit log is admin-only (security review 2027-01-01).
        status, _, _ = self.client.call("GET", "/api/audit?limit=100")
        self.assertEqual(status, 403)
        self.client.login("admin")
        status, _, body = self.client.call("GET", "/api/audit?limit=100")
        self.assertEqual(status, 200)
        actions = {(entry["actor"], entry["action"], entry["result"])
                   for entry in body["items"]}
        self.assertIn(("admin", "login", "failure"), actions)
        self.assertIn(("analyst", "login", "success"), actions)
        self.assertIn(("analyst", "create_asset", "success"), actions)

    def test_demo_labelling_in_overview_and_health(self):
        self.client.login("viewer")
        status, _, overview = self.client.call("GET", "/api/overview")
        self.assertTrue(overview["demo_data"])
        self.assertIn("mock_services", overview)
        self.assertGreater(overview["counts"]["events"], 0)
        status, _, health = self.client.call("GET", "/api/health")
        self.assertTrue(health["demo_data"])
        self.assertIn("mock_services", health)
        self.assertIn("integrity", health)

    def test_automation_and_ai_endpoints(self):
        self.client.login("analyst")
        status, _, body = self.client.call("GET", "/api/automation")
        self.assertEqual(status, 200)
        self.assertIn("recommendations", body)
        status, _, request = self.client.call(
            "POST", "/api/automation/responses",
            {"action": "isolate_victim", "reason": "demo",
             "exercise_id": "EX-DEMO-001"},
        )
        self.assertEqual(status, 201)
        request_id = request.get("id") or request.get("request_id")
        # The requester cannot approve their own request.
        status, _, body = self.client.call(
            "POST", f"/api/automation/responses/{request_id}/approve", {}
        )
        self.assertIn(status, (400, 403))
        other = Client(self.app)
        other.login("admin")
        status, _, body = other.call(
            "POST", f"/api/automation/responses/{request_id}/approve", {}
        )
        self.assertEqual(status, 200)

        status, _, analysis = self.client.call(
            "POST", "/api/ai/analyse",
            {"instance_id": "PTI-01", "exercise_id": "EX-DEMO-001"},
        )
        self.assertEqual(status, 200)
        self.assertIn(analysis["source"], ("rule_based", "model"))
        status, _, metrics = self.client.call("GET", "/api/ai/evaluate")
        self.assertEqual(status, 200)
        self.assertIn("precision", metrics)
        status, _, sims = self.client.call("GET", "/api/ai/simulations")
        self.assertTrue(all(not s["live_allowed"] for s in sims["items"]))

    def test_network_sandbox_scenarios_evidence(self):
        self.client.login("analyst")
        status, _, network = self.client.call("GET", "/api/network")
        self.assertEqual(status, 200)
        self.assertIn("victim", network["assets_by_role"])
        status, _, sandbox = self.client.call("GET", "/api/sandbox")
        self.assertGreaterEqual(len(sandbox["vms"]), 2)
        status, _, scenarios = self.client.call("GET", "/api/scenarios")
        self.assertTrue(scenarios["items"])
        status, _, evidence = self.client.call(
            "GET", "/api/evidence?exercise_id=EX-DEMO-001"
        )
        self.assertGreater(evidence["total"], 0)
        status, _, created = self.client.call(
            "POST", "/api/evidence",
            {"name": "note.txt", "exercise_id": "EX-DEMO-001",
             "sha256": "0" * 64, "synthetic": True},
        )
        self.assertEqual(status, 201)


if __name__ == "__main__":
    unittest.main()
