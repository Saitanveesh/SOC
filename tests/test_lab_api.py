"""Laboratory-mode API wiring and security-review regression tests."""

import json
import tempfile
import unittest
from pathlib import Path

import helpers
from soc.cli import main
from soc.demo import seed_demo
from soc.mode import REQUIRED_ISOLATION_CHECKS, resolve_config
from soc.platform import Platform
from soc.server import SOCApplication

STRONG = "Lab-Admin-Passphrase-2027!"


def lab_config(**overrides):
    data = {
        "mode": "laboratory",
        "instance_id": "PTI-01",
        "isolation": {
            "verified_by": "Lab administrator",
            "verified_at": "2027-01-01T10:00:00+00:00",
            "checks": {name: True for name in REQUIRED_ISOLATION_CHECKS},
        },
    }
    data.update(overrides)
    return resolve_config(config_data=data)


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
            method, path, headers, data
        )
        if "Set-Cookie" in response_headers:
            self.cookie = response_headers["Set-Cookie"].split(";")[0]
        return status, json.loads(payload) if payload else {}

    def login(self, username, password):
        status, body = self.call(
            "POST", "/api/login",
            {"username": username, "password": password},
        )
        assert status == 200, body
        return body


class LabApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "soc.db")

    def tearDown(self):
        self.tmp.cleanup()

    def make_lab_app(self):
        platform = Platform(self.db)
        platform.create_user(
            "lead", STRONG, "admin", strong_password=True
        )
        platform.create_user(
            "analyst1", "Analyst-Passphrase-2027!", "analyst",
            strong_password=True,
        )
        platform.close()
        return SOCApplication(self.db, config=lab_config())

    def test_lab_refuses_demo_credentials_at_start(self):
        seed_demo(self.db)
        with self.assertRaises(ValueError) as ctx:
            SOCApplication(self.db, config=lab_config())
        self.assertIn("demo", str(ctx.exception).lower())

    def test_lab_refuses_without_isolation_attestation(self):
        platform = Platform(self.db)
        platform.create_user("lead", STRONG, "admin",
                             strong_password=True)
        platform.close()
        config = resolve_config(config_data={"mode": "laboratory"})
        with self.assertRaises(ValueError) as ctx:
            SOCApplication(self.db, config=config)
        self.assertIn("isolation", str(ctx.exception).lower())

    def test_lab_mode_info_and_unavailable_adapters(self):
        app = self.make_lab_app()
        client = Client(app)
        client.login("lead", STRONG)
        status, body = client.call("GET", "/api/mode")
        self.assertEqual(status, 200)
        self.assertEqual(body["mode"], "laboratory")
        self.assertTrue(body["laboratory"])
        self.assertFalse(body["demo_data"])
        self.assertTrue(body["mock_services"])  # truthful, not masked
        self.assertFalse(body["verified_laboratory"])
        status, body = client.call("GET", "/api/proxmox/health")
        self.assertEqual(status, 200)
        self.assertIn(body["status"], ("down", "unavailable"))
        self.assertFalse(body["mock"])
        status, body = client.call("GET", "/api/wazuh/health")
        self.assertIn(body["status"], ("down", "unavailable"))
        self.assertFalse(body["mock"])
        status, body = client.call("GET", "/api/ingestion")
        self.assertEqual(body["status"], "unavailable")
        self.assertFalse(body["mock"])

    def test_lab_vm_action_unavailable_never_mock(self):
        app = self.make_lab_app()
        client = Client(app)
        client.login("analyst1", "Analyst-Passphrase-2027!")
        status, body = client.call("POST", "/api/vms/101/start", {})
        self.assertEqual(status, 503)
        self.assertIn("unavailable", body["error"].lower())

    def test_lab_rejects_synthetic_import_and_incident(self):
        app = self.make_lab_app()
        client = Client(app)
        client.login("analyst1", "Analyst-Passphrase-2027!")
        status, body = client.call("POST", "/api/import", {
            "format": "wazuh", "text": "{}", "exercise_id": "EX-1",
            "synthetic": True,
        })
        self.assertEqual(status, 403)
        status, body = client.call("POST", "/api/incidents", {
            "exercise_id": "EX-1", "instance_id": "PTI-01",
            "alert_id": "A1", "summary": "x", "synthetic": True,
        })
        self.assertEqual(status, 403)

    def test_audit_requires_admin_and_settings_guards(self):
        app = self.make_lab_app()
        client = Client(app)
        client.login("analyst1", "Analyst-Passphrase-2027!")
        status, _ = client.call("GET", "/api/audit")
        self.assertEqual(status, 403)
        admin = Client(app)
        admin.login("lead", STRONG)
        status, _ = admin.call("GET", "/api/audit")
        self.assertEqual(status, 200)
        status, body = admin.call(
            "PUT", "/api/settings", {"api_token": "x"}
        )
        self.assertEqual(status, 400)
        status, body = admin.call(
            "PUT", "/api/settings", {"demo_data": True}
        )
        self.assertEqual(status, 403)
        status, body = admin.call(
            "PUT", "/api/settings", {"unknown_key": 1}
        )
        self.assertEqual(status, 400)

    def test_backup_path_restricted_to_backups_folder(self):
        app = self.make_lab_app()
        client = Client(app)
        client.login("lead", STRONG)
        status, body = client.call(
            "POST", "/api/backup", {"path": "../../etc/evil.db"}
        )
        self.assertEqual(status, 200)
        backups = Path(self.tmp.name) / "backups"
        self.assertTrue((backups / "evil.db").is_file())
        self.assertFalse((Path(self.tmp.name) / "etc").exists())

    def test_login_throttle(self):
        app = self.make_lab_app()
        client = Client(app)
        for _ in range(10):
            status, _ = client.call("POST", "/api/login", {
                "username": "lead", "password": "wrong",
            })
            self.assertEqual(status, 401)
        status, body = client.call("POST", "/api/login", {
            "username": "lead", "password": STRONG,
        })
        self.assertEqual(status, 429)

    def test_cli_seed_demo_refused_in_lab(self):
        code = main(["seed-demo", "--db", self.db,
                     "--mode", "laboratory"])
        self.assertEqual(code, 1)

    def test_cli_create_admin_strong_password(self):
        import os
        from unittest import mock

        with mock.patch.dict(
            os.environ, {"SOC_USER_PASSWORD": "weak"}
        ):
            code = main([
                "create-admin", "--db", self.db, "--username", "lead",
                "--mode", "laboratory",
            ])
        self.assertEqual(code, 1)
        with mock.patch.dict(
            os.environ, {"SOC_USER_PASSWORD": STRONG}
        ):
            code = main([
                "create-admin", "--db", self.db, "--username", "lead",
                "--mode", "laboratory",
            ])
        self.assertEqual(code, 0)

    def test_dev_mode_still_allows_demo(self):
        seed_demo(self.db)
        app = SOCApplication(self.db)
        client = Client(app)
        client.login("admin", "demo-admin-change-me")
        status, body = client.call("GET", "/api/mode")
        self.assertEqual(body["mode"], "development")
        self.assertTrue(body["demo_data"])


if __name__ == "__main__":
    unittest.main()
