"""Independent security-review probes + doctor/offline checks.

Written for the perf/security pass over main 5895f42. Probes run
through SOCApplication.handle (no sockets) and the adapter clients
with fake transports. Known remaining findings that live in files
this pass does not own (server.py/soar.py) are marked
@unittest.expectedFailure with the finding named, so they turn into
unexpected successes -- and demand attention -- once fixed.
"""

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc import doctor, mfa
from soc.demo import seed_demo
from soc.mfa import MfaStore
from soc.platform import Platform
from soc.proxmox import (
    ProxmoxClient,
    ProxmoxOperations,
    parse_lab_https_url,
    sanitize_secret_text,
)
from soc.server import SOCApplication
from soc.tls_config import tls_errors
from soc.wazuh import WazuhClient

ROOT = Path(__file__).resolve().parents[1]
PASSWORDS = {
    "admin": "demo-admin-change-me",
    "analyst": "demo-analyst-change-me",
    "viewer": "demo-viewer-change-me",
    "faculty1": "Faculty-Pass-123!",
    "student1": "Student-Pass-123!",
    "student2": "Student-Pass-456!",
}


def unique(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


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

    def login(self, username, password=None, mfa_code=None):
        body = {"username": username,
                "password": password or PASSWORDS[username]}
        if mfa_code is not None:
            body["mfa_code"] = mfa_code
        return self.call("POST", "/api/login", body)


class AppFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = str(Path(cls.tmp.name) / "soc.db")
        seed_demo(cls.db)
        cls.app = SOCApplication(cls.db)
        platform = cls.app.domain.platform
        for username, role in (("faculty1", "faculty"),
                               ("student1", "student"),
                               ("student2", "student")):
            platform.create_user(username, PASSWORDS[username], role)
        # Faculty records linked to the student logins.
        faculty = cls.app.domain.faculty
        faculty.create_student("student1", "Student One", "class-a")
        faculty.create_student("student2", "Student Two", "class-a")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def client(self, username=None):
        client = Client(self.app)
        if username:
            status, _, body = client.login(username)
            self.assertEqual(status, 200, body)
        return client


class AuthTests(AppFixture):
    def test_unknown_user_and_wrong_password_look_the_same(self):
        client = Client(self.app)
        s1, _, b1 = client.login("no-such-user", "whatever-123")
        s2, _, b2 = client.login("admin", "wrong-password")
        self.assertEqual((s1, b1["error"]), (s2, b2["error"]))

    def test_login_throttle_after_ten_failures(self):
        platform = self.app.domain.platform
        username = unique("throttle")
        platform.create_user(username, "Throttle-Pass-1!", "viewer")
        client = Client(self.app)
        statuses = [
            client.login(username, "wrong")[0] for _ in range(11)
        ]
        self.assertEqual(statuses[:10], [401] * 10)
        self.assertEqual(statuses[10], 429)
        # Even the right password is refused while throttled.
        status, _, _ = client.login(username, "Throttle-Pass-1!")
        self.assertEqual(status, 429)

    def test_session_cookie_flags_and_no_cors(self):
        client = Client(self.app)
        status, headers, _ = client.login("viewer")
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertNotIn("Access-Control-Allow-Origin", headers)
        status, headers, _ = client.call(
            "GET", "/api/me", headers={"Origin": "https://evil.example"}
        )
        self.assertEqual(status, 200)
        self.assertNotIn("Access-Control-Allow-Origin", headers)

    def test_security_headers_present(self):
        # REMAINING (server.py): no CSP / X-Content-Type-Options /
        # Referrer-Policy on static or API responses.
        client = self.client("viewer")
        _, headers, _ = client.call("GET", "/")
        self.assertIn("Content-Security-Policy", headers)
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")

    def test_password_and_session_token_not_stored_in_plaintext(self):
        raw = Path(self.db).read_bytes()
        self.assertNotIn(PASSWORDS["faculty1"].encode(), raw)
        client = self.client("faculty1")
        token = client.cookie.split("=", 1)[1]
        self.assertNotIn(token.encode(), Path(self.db).read_bytes())
        digest = hashlib.sha256(token.encode()).hexdigest()
        connection = sqlite3.connect(self.db)
        stored = [row[0] for row in connection.execute(
            "SELECT token_hash FROM platform_sessions")]
        connection.close()
        self.assertIn(digest, stored)

    def test_strong_password_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            platform = Platform(Path(tmp) / "p.db")
            for weak in ("short", "alllowercase123!", "NoDigitsHere!!",
                         "demo-admin-change-me"):
                with self.assertRaises(ValueError, msg=weak):
                    platform.create_user(
                        unique("u"), weak, "viewer", strong_password=True
                    )
            platform.create_user(
                "strong.user", "Strong-Pass-123!", "viewer",
                strong_password=True,
            )
            platform.close()


class MfaReplayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = MfaStore(Path(self.tmp.name) / "mfa.db")
        self.at = 1_700_000_100  # aligned inside a 30 s step

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def enrol(self, username="user.one"):
        enrolment = self.store.enrol(username)
        code = mfa.totp(enrolment["secret"], self.at)
        outcome = self.store.confirm_enrolment(username, code, self.at)
        self.assertTrue(outcome["confirmed"], outcome)
        return enrolment

    def test_totp_code_cannot_be_replayed(self):
        enrolment = self.enrol()
        code = mfa.totp(enrolment["secret"], self.at)
        first = self.store.verify("user.one", code, self.at)
        self.assertTrue(first["verified"], first)
        replay = self.store.verify("user.one", code, self.at)
        self.assertFalse(replay["verified"])
        self.assertEqual(replay["detail"], "replayed_code")
        # Still refused in the next step (inside the skew window).
        replay = self.store.verify("user.one", code, self.at + 30)
        self.assertFalse(replay["verified"])
        # The next counter's code works, then older codes stay dead.
        next_code = mfa.totp(enrolment["secret"], self.at + 30)
        self.assertTrue(
            self.store.verify("user.one", next_code, self.at + 30)["verified"]
        )
        self.assertFalse(
            self.store.verify("user.one", code, self.at + 30)["verified"]
        )

    def test_replay_state_survives_reopen_and_reset_clears_it(self):
        enrolment = self.enrol()
        code = mfa.totp(enrolment["secret"], self.at)
        self.assertTrue(self.store.verify("user.one", code, self.at)["verified"])
        self.store.close()
        self.store = MfaStore(Path(self.tmp.name) / "mfa.db")
        self.assertFalse(self.store.verify("user.one", code, self.at)["verified"])
        self.store.admin_reset("user.one")
        enrolment = self.enrol()
        code = mfa.totp(enrolment["secret"], self.at)
        self.assertTrue(self.store.verify("user.one", code, self.at)["verified"])


class MfaLoginReplayTests(AppFixture):
    def test_login_code_replay_refused(self):
        platform = self.app.domain.platform
        username = unique("mfauser")
        platform.create_user(username, "Mfa-Pass-12345!", "viewer")
        enrolment = self.app.domain.mfa.enrol(username)
        code = mfa.totp(enrolment["secret"], time.time())
        outcome = self.app.domain.mfa.confirm_enrolment(
            username, code, time.time()
        )
        self.assertTrue(outcome["confirmed"], outcome)
        client = Client(self.app)
        status, _, body = client.login(
            username, "Mfa-Pass-12345!", mfa_code=code
        )
        self.assertEqual(status, 200, body)
        client.call("POST", "/api/logout", {})
        status, _, body = Client(self.app).login(
            username, "Mfa-Pass-12345!", mfa_code=code
        )
        self.assertEqual(status, 401, body)


class AuthzTests(AppFixture):
    def test_student_isolation(self):
        student = self.client("student1")
        for path in ("/api/overview", "/api/assets", "/api/events",
                     "/api/settings", "/api/users", "/api/audit",
                     "/api/faculty/students", "/api/health",
                     "/api/security"):
            status, _, _ = student.call("GET", path)
            self.assertEqual(status, 403, path)
        status, _, body = student.call("GET", "/api/faculty/assignments")
        self.assertEqual(status, 200)
        status, _, body = student.call(
            "GET", "/api/faculty/report?class_group=class-a"
        )
        self.assertEqual(status, 200)
        # Own report only: no other student's record leaks.
        self.assertEqual(body["student"]["username"], "student1")
        self.assertNotIn("student2", json.dumps(body))

    def test_student_cannot_see_other_students_assignment(self):
        faculty = self.client("faculty1")
        title = unique("assignment")
        status, _, assignment = faculty.call(
            "POST", "/api/faculty/assignments",
            {"title": title, "exercise_pack_id": "win-failed-logon",
             "student_usernames": ["student2"]},
        )
        self.assertEqual(status, 201, assignment)
        student = self.client("student1")
        status, _, body = student.call("GET", "/api/faculty/assignments")
        titles = [item["title"] for item in body["items"]]
        self.assertNotIn(title, titles)
        # Nor record a result for themselves or anyone else.
        status, _, _ = student.call(
            "POST", "/api/faculty/results",
            {"assignment_id": assignment["assignment_id"],
             "student_username": "student1", "scores": {"detection": 25}},
        )
        self.assertEqual(status, 403)

    def test_faculty_and_analyst_limits(self):
        for username in ("faculty1", "analyst"):
            client = self.client(username)
            for method, path, body in (
                ("GET", "/api/settings", None),
                ("GET", "/api/users", None),
                ("GET", "/api/audit", None),
                ("POST", "/api/backup", {"path": "x.db"}),
                ("POST", "/api/mfa/reset", {"username": "admin"}),
                ("POST", "/api/proxmox/operations/PX-1/approve", {}),
            ):
                status, _, _ = client.call(method, path, body)
                self.assertEqual(status, 403, (username, method, path))

    def test_viewer_read_only_everywhere(self):
        viewer = self.client("viewer")
        for method, path in (
            ("POST", "/api/assets"), ("POST", "/api/vms"),
            ("POST", "/api/exercises"), ("POST", "/api/incidents"),
            ("POST", "/api/import"), ("POST", "/api/evidence"),
            ("POST", "/api/detection/rules"),
            ("POST", "/api/threat-intel/iocs"),
            ("POST", "/api/soar/runs"),
            ("POST", "/api/automation/responses"),
            ("POST", "/api/ai/analyse"),
        ):
            status, _, _ = viewer.call(method, path, {})
            self.assertEqual(status, 403, (method, path))


class ApprovalTests(AppFixture):
    def test_automation_self_approval_refused(self):
        analyst = self.client("analyst")
        status, _, request = analyst.call(
            "POST", "/api/automation/responses",
            {"title": unique("isolate victim"), "description": "test"},
        )
        self.assertEqual(status, 201, request)
        request_id = request["id"]
        status, _, body = analyst.call(
            "POST", f"/api/automation/responses/{request_id}/approve", {}
        )
        self.assertEqual(status, 400, body)
        # Result cannot be recorded before approval either.
        status, _, _ = analyst.call(
            "POST", f"/api/automation/responses/{request_id}/result",
            {"result": "done"},
        )
        self.assertEqual(status, 400)
        # A second person can approve.
        admin = self.client("admin")
        status, _, body = admin.call(
            "POST", f"/api/automation/responses/{request_id}/approve", {}
        )
        self.assertEqual(status, 200, body)

    def test_soar_approver_cannot_be_forged_in_body(self):
        # REMAINING (server.py/soar.py): _soar_advance trusts
        # approved_by / approved_by_role from the request body, so
        # the requester can invent a second person. The approver
        # must be the authenticated caller (or a separate approval
        # action by that person).
        analyst = self.client("analyst")
        status, _, run = analyst.call(
            "POST", "/api/soar/runs", {"playbook_id": "PB-AUTH-001"}
        )
        self.assertEqual(status, 201, run)
        run_id = run["run_id"]
        # Advance to the first approval-required step (4th step).
        for _ in range(3):
            status, _, run = analyst.call(
                "POST", f"/api/soar/runs/{run_id}/advance",
                {"note": "done by hand"},
            )
            self.assertEqual(status, 200, run)
        status, _, body = analyst.call(
            "POST", f"/api/soar/runs/{run_id}/advance",
            {"note": "snapshot requested",
             "approved_by": "invented-person",
             "approved_by_role": "admin"},
        )
        self.assertIn(status, (400, 403), body)

    def test_proxmox_self_approval_and_secret_params_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []

            def transport(method, url, headers, body):
                calls.append((method, url))
                return 200, {}, b'{"data": "UPID:fake"}'

            client = ProxmoxClient(
                "https://192.168.10.5:8006", "user@pam!id=secretvalue",
                node="node1", transport=transport,
            )
            ops = ProxmoxOperations(Path(tmp) / "ops.db", client)
            request = ops.request(
                "start_vm", {"vmid": 101}, requester="analyst"
            )
            with self.assertRaises(ValueError):
                ops.approve(request["request_id"], "analyst")
            self.assertEqual(calls, [])  # nothing executed
            with self.assertRaises(ValueError):
                ops.request(
                    "start_vm",
                    {"vmid": 101, "token": "should-not-be-stored"},
                    requester="analyst",
                )
            with self.assertRaises(ValueError):
                ops.request(
                    "shutdown_vm", {"vmid": 101, "timeout": True},
                    requester="analyst",
                )
            ops.close()


class InputValidationTests(AppFixture):
    def test_malformed_bodies(self):
        client = self.client("analyst")
        status, _, _ = client.call(
            "POST", "/api/assets", raw=b"{not json"
        )
        self.assertEqual(status, 400)
        status, _, _ = client.call("POST", "/api/assets", raw=b"[1,2]")
        self.assertEqual(status, 400)
        status, _, _ = client.call(
            "POST", "/api/assets", raw=b'{"name":"x","role":"victim"}',
            headers={"Content-Type": "text/plain"},
        )
        self.assertEqual(status, 415)
        status, _, _ = client.call(
            "POST", "/api/assets", raw=b"x" * 1_000_001
        )
        self.assertEqual(status, 413)

    def test_sql_injection_is_inert(self):
        client = Client(self.app)
        status, _, _ = client.login("admin' OR '1'='1", "x")
        self.assertEqual(status, 401)
        analyst = self.client("analyst")
        name = unique("x'); DROP TABLE platform_users;--")
        status, _, asset = analyst.call(
            "POST", "/api/assets", {"name": name, "role": "victim"}
        )
        self.assertEqual(status, 201, asset)
        self.assertEqual(asset["name"], name)
        admin = self.client("admin")
        status, _, users = admin.call("GET", "/api/users")
        self.assertEqual(status, 200)
        self.assertIn("admin", [u["username"] for u in users["items"]])
        status, _, events = analyst.call(
            "GET", "/api/events?q=%27%20OR%201%3D1--"
        )
        self.assertEqual(status, 200)

    def test_xss_payload_round_trips_as_data(self):
        analyst = self.client("analyst")
        payload = "<script>alert(1)</script>"
        status, headers, asset = analyst.call(
            "POST", "/api/assets",
            {"name": unique(payload), "role": "victim"},
        )
        self.assertEqual(status, 201, asset)
        self.assertIn("application/json", headers["Content-Type"])
        # Rendering safety is pinned in test_ui_contract_perf.py
        # (escapeHtml on every API value).

    def test_path_traversal_and_backup_names(self):
        client = self.client("admin")
        for path in ("/../src/soc/server.py", "/%2e%2e/config/lab.json",
                     "/api/../api/users"):
            status, _, body = client.call("GET", path)
            self.assertIn(status, (400, 404), path)
            self.assertNotIn("SOCApplication", json.dumps(body))
        status, _, body = client.call(
            "POST", "/api/backup", {"path": "../../escape.db"}
        )
        self.assertEqual(status, 200, body)
        backup_path = Path(body["backup"] if "backup" in body
                           else body["path"])
        self.assertEqual(backup_path.name, "escape.db")
        self.assertEqual(backup_path.parent.name, "backups")
        status, _, _ = client.call(
            "POST", "/api/backup", {"path": "not-a-db.txt"}
        )
        self.assertEqual(status, 400)

    def test_settings_allowlist_and_secret_keys(self):
        admin = self.client("admin")
        for settings in ({"api_token": "x"}, {"unknown_key": 1},
                         {"ai_endpoint": "x", "password": "y"}):
            status, _, _ = admin.call("PUT", "/api/settings", settings)
            self.assertEqual(status, 400, settings)

    def test_errors_do_not_leak_internals(self):
        client = self.client("viewer")
        for method, path, body in (
            ("GET", "/api/nope", None),
            ("GET", "/api/vms/VM-MISSING", None),
            ("GET", "/api/reports/EX-MISSING", None),
            ("GET", "/api/events?limit=abc", None),
        ):
            status, _, parsed = client.call(method, path, body)
            self.assertIn(status, (400, 404), path)
            text = json.dumps(parsed)
            self.assertNotIn("Traceback", text)
            self.assertNotIn(str(ROOT), text)


class AdapterSecurityTests(unittest.TestCase):
    def test_ssrf_guard(self):
        for url in (
            "http://192.168.1.5:8006",            # plain http
            "https://8.8.8.8:8006",               # public
            "https://user:pass@192.168.1.5:8006",  # userinfo
            "https://169.254.169.254/latest",     # link-local/metadata
            "https://192.0.2.10:8006",            # documentation range
            "https://198.51.100.7:8006",          # documentation range
            "https://100.64.0.1:8006",            # CGNAT shared space
            "https://240.0.0.1:8006",             # reserved
            "https://example.com:8006",           # public name
            "https://192.168.1.5:8006?x=1",       # query
        ):
            with self.assertRaises(ValueError, msg=url):
                parse_lab_https_url(url, service="proxmox")
        for url in (
            "https://192.168.1.5:8006",
            "https://10.0.0.5",
            "https://172.16.0.5",
            "https://127.0.0.1:55000",
            "https://proxmox.lab.local:8006",
            "https://[fd00::5]:8006",
        ):
            host, port, _ = parse_lab_https_url(url, service="proxmox")
            self.assertTrue(host)

    def test_proxmox_token_never_leaks(self):
        token = "svc@pve!soc=supersecretvalue"

        def transport(method, url, headers, body):
            return 500, {}, json.dumps(
                {"message": f"bad token {token} supersecretvalue"}
            ).encode()

        client = ProxmoxClient(
            "https://192.168.1.5:8006", token, node="n1",
            transport=transport,
        )
        self.assertNotIn("supersecretvalue", repr(client))
        with self.assertRaises(Exception) as caught:
            client.version()
        self.assertNotIn("supersecretvalue", str(caught.exception))
        self.assertNotIn(
            "supersecretvalue",
            sanitize_secret_text("x svc%40pve%21soc%3Dsupersecretvalue", (token,)),
        )

    def test_wazuh_credentials_never_leak_and_are_validated(self):
        def transport(method, url, headers, body):
            return 500, {}, b'{"detail": "pw hunter2secret token abc123secret"}'

        client = WazuhClient(
            "https://192.168.1.6:55000", username="svc",
            password="hunter2secret", transport=transport,
        )
        self.assertNotIn("hunter2secret", repr(client))
        with self.assertRaises(Exception) as caught:
            client.manager_status()
        self.assertNotIn("hunter2secret", str(caught.exception))
        with self.assertRaises(ValueError):
            WazuhClient("https://192.168.1.6:55000", token="has space")
        with self.assertRaises(ValueError):
            WazuhClient(
                "https://192.168.1.6:55000",
                username="bad:user", password="x",
            )

    def test_tls_verification_cannot_be_disabled_silently(self):
        with self.assertRaises(ValueError):
            ProxmoxClient(
                "https://192.168.1.5:8006", "u@pve!i=s",
                verify_tls=False,
            )
        with self.assertRaises(ValueError):
            WazuhClient(
                "https://192.168.1.6:55000", token="t",
                verify_tls=False,
            )

    def test_tls_errors_catch_unloadable_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert = Path(tmp) / "cert.pem"
            key = Path(tmp) / "key.pem"
            cert.write_text("not a certificate")
            key.write_text("not a key")
            errors = tls_errors(
                {"cert_path": str(cert), "key_path": str(key)},
                host="127.0.0.1", laboratory=False,
            )
            self.assertTrue(errors)
            errors = tls_errors(
                {}, host="192.168.1.5", laboratory=True
            )
            self.assertTrue(any("requires TLS" in e for e in errors))


class DoctorTests(unittest.TestCase):
    def statuses(self, result):
        return {check["name"]: check["status"]
                for check in result["checks"]}

    def test_doctor_on_repository_development(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "soc.db"
            platform = Platform(db)
            platform.create_user("admin", "Strong-Pass-123!", "admin")
            platform.close()
            result = doctor.run_doctor(
                ROOT, db_path=db, check_port_available=False,
                environ={},
            )
        statuses = self.statuses(result)
        self.assertEqual(statuses["python"], "pass")
        self.assertEqual(statuses["stdlib-only"], "pass")
        self.assertEqual(statuses["dependency-manifest"], "pass")
        self.assertEqual(statuses["web-console"], "pass")
        self.assertEqual(statuses["database"], "pass")
        report = doctor.format_report(result)
        self.assertIn("[PASS] python", report)
        self.assertIn("Result:", report)

    def test_doctor_flags_lab_example_configure_slots(self):
        result = doctor.run_doctor(
            ROOT,
            config_path=ROOT / "config" / "lab-laboratory.example.json",
            check_port_available=False, environ={},
        )
        statuses = self.statuses(result)
        self.assertEqual(result["mode"], "laboratory")
        self.assertEqual(statuses["config-slots"], "fail")
        self.assertEqual(statuses["isolation-attestation"], "fail")
        self.assertFalse(result["ok"])

    def test_doctor_lab_gates_demo_user_and_mfa_roles(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "soc.db"
            seed_demo(str(db))
            config = {
                "mode": "laboratory",
                "bind_host": "127.0.0.1",
                "isolation": {
                    "verified_by": "faculty",
                    "verified_at": "2027-01-01",
                    "checks": {
                        "exercise_network_isolated": True,
                        "no_internet_route": True,
                        "no_campus_route": True,
                        "management_restricted": True,
                        "firewall_rules_checked": True,
                    },
                },
                "security": {"mfa_required_roles": ["admin"]},
            }
            result = doctor.run_doctor(
                ROOT, config=config, db_path=db,
                check_port_available=False, environ={},
            )
        statuses = self.statuses(result)
        self.assertEqual(statuses["isolation-attestation"], "pass")
        self.assertEqual(statuses["demo-users"], "fail")
        self.assertEqual(statuses["mfa-roles"], "fail")
        self.assertEqual(statuses["demo-data"], "fail")

    def test_doctor_manifest_hashes_and_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("hello")
            digest = hashlib.sha256(b"hello").hexdigest()
            manifest = root / "checksums.sha256"
            manifest.write_text(f"{digest}  a.txt\n")
            check = doctor.check_manifest_hashes(root, manifest)
            self.assertEqual(check["status"], "pass")
            (root / "a.txt").write_text("tampered")
            check = doctor.check_manifest_hashes(root, manifest)
            self.assertEqual(check["status"], "fail")
            manifest.write_text(f"{digest}  ../outside.txt\n")
            check = doctor.check_manifest_hashes(root, manifest)
            self.assertEqual(check["status"], "fail")
            self.assertIn("escapes", check["detail"])

    def test_doctor_port_and_disk(self):
        import socket

        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        try:
            check = doctor.check_port("127.0.0.1", port)
            self.assertEqual(check["status"], "warn")
        finally:
            sock.close()
        check = doctor.check_disk_space(ROOT, 1)
        self.assertEqual(check["status"], "pass")


class OfflineInstallTests(unittest.TestCase):
    def test_verify_packages_generate_verify_idempotent(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "verify_packages", ROOT / "deployment" / "verify-packages.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sub").mkdir()
            (root / "a.txt").write_text("one")
            (root / "sub" / "b.txt").write_text("two")
            manifest = root / "checksums.sha256"
            self.assertEqual(module.generate(root, manifest), 0)
            first = manifest.read_text()
            self.assertEqual(module.generate(root, manifest), 0)
            self.assertEqual(manifest.read_text(), first)  # idempotent
            self.assertEqual(module.verify(root, manifest), 0)
            self.assertEqual(module.verify(root, manifest), 0)
            (root / "a.txt").write_text("tampered")
            self.assertEqual(module.verify(root, manifest), 1)

    @unittest.skipUnless(shutil.which("bash"), "bash not available")
    @unittest.skipIf(sys.platform.startswith("win"), "POSIX script")
    def test_install_linux_check_is_dry_run_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            env = dict(os.environ, SOC_DATA_DIR=str(data_dir))
            outputs = []
            for _ in range(2):
                completed = subprocess.run(
                    ["bash", str(ROOT / "deployment" / "install-linux.sh"),
                     "--check"],
                    capture_output=True, text=True, env=env, timeout=60,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                outputs.append(completed.stdout)
            self.assertEqual(outputs[0], outputs[1])
            self.assertFalse(data_dir.exists())  # dry run created nothing

    def test_dependency_manifest_matches_imports(self):
        # dependencies=[] in pyproject + stdlib-only scan + the
        # deployment manifest must all tell the same story.
        self.assertEqual(
            doctor.check_stdlib_only(ROOT)["status"], "pass"
        )
        self.assertEqual(
            doctor.check_dependency_manifest(ROOT)["status"], "pass"
        )



class DoctorAndOfflineFailClosedTests(unittest.TestCase):
    def test_env_laboratory_forces_gates_and_fails_mismatch(self):
        # SOC_MODE=laboratory with a development config must not
        # skip isolation/config gates or pass with a stored secret.
        result = doctor.run_doctor(
            config={"mode": "development",
                    "security": {"password": "stored-secret"}},
            environ={"SOC_MODE": "laboratory"},
            check_port_available=False)
        statuses = {c["name"]: c["status"] for c in result["checks"]}
        self.assertFalse(result["ok"])
        self.assertEqual(statuses["mode"], "fail")
        self.assertEqual(statuses["config-slots"], "fail")
        self.assertEqual(statuses["isolation-attestation"], "fail")
        self.assertEqual(statuses["database"], "fail")

    def test_doctor_db_path_with_uri_characters(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "a?mode=rwc.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE t (a INTEGER)")
            conn.commit(); conn.close()
            facts = doctor._db_rows(db)
            self.assertTrue(facts["integrity_ok"])

    def test_config_duplicate_keys_and_deep_nesting_refused(self):
        from soc.config import ConfigError, load_config
        with tempfile.TemporaryDirectory() as tmp:
            dup = Path(tmp) / "dup.json"
            dup.write_text('{"instance_id": "PTI-01", '
                           '"instance_id": "PTI-02"}')
            with self.assertRaises(ConfigError):
                load_config(dup)
            deep = Path(tmp) / "deep.json"
            deep.write_text('{"a":' * 200 + '1' + '}' * 200)
            with self.assertRaises(ConfigError):
                load_config(deep)

if __name__ == "__main__":
    unittest.main()
