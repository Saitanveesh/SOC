"""Platform domain tests: users, assets, services, evidence, backup."""

import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.platform import Platform

CONFIG = {
    "instance_id": "PTI-01",
    "roles": {
        "attacker": {"host": "fictional-attacker-host",
                     "address": "192.0.2.10"},
        "victim": {"host": "fictional-victim-host",
                   "address": "192.0.2.20",
                   "vm_name": "fictional-windows-victim"},
        "monitor": {"host": "fictional-monitor-host",
                    "management_address": "198.51.100.30",
                    "capture_interface": "fictional-capture"},
        "blue_team": {"host": "fictional-blue-team-host",
                      "address": "198.51.100.40"},
    },
    "training_target": {"platform": "Windows VM",
                        "os_version": "fictional-version"},
}


class PlatformTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "platform.db"
        self.platform = Platform(self.db_path)

    def tearDown(self):
        self.platform.close()
        self.tmp.cleanup()


class UserTests(PlatformTestCase):
    def test_password_not_stored_plain_and_auth_session_logout(self):
        user = self.platform.create_user(
            "analyst.one", "correct horse battery", "analyst"
        )
        self.assertEqual(user["role"], "analyst")
        self.assertNotIn("password", user)
        raw = sqlite3.connect(self.db_path)
        row = raw.execute(
            "SELECT password_hash, salt FROM platform_users"
        ).fetchone()
        raw.close()
        self.assertNotIn("correct horse", row[0])
        self.assertNotIn("correct horse", row[1])
        self.assertEqual(len(row[0]), 64)

        self.assertIsNone(
            self.platform.authenticate("analyst.one", "wrong password")
        )
        self.assertIsNone(
            self.platform.authenticate("nobody", "correct horse battery")
        )
        token = self.platform.authenticate(
            "analyst.one", "correct horse battery"
        )
        self.assertTrue(token)
        self.assertEqual(
            self.platform.user_for_token(token),
            {"username": "analyst.one", "role": "analyst"},
        )
        # Only the token hash is stored.
        raw = sqlite3.connect(self.db_path)
        stored = raw.execute(
            "SELECT token_hash FROM platform_sessions"
        ).fetchone()[0]
        raw.close()
        self.assertNotEqual(stored, token)
        self.assertTrue(self.platform.logout(token))
        self.assertIsNone(self.platform.user_for_token(token))
        self.assertFalse(self.platform.logout(token))

    def test_rbac_roles_and_validation(self):
        for role in ("admin", "analyst", "viewer"):
            self.platform.create_user(f"user-{role}", "password-123", role)
        users = self.platform.list_users()
        self.assertEqual(
            {u["role"] for u in users}, {"admin", "analyst", "viewer"}
        )
        for user in users:
            self.assertNotIn("password_hash", user)
            self.assertNotIn("salt", user)
        with self.assertRaises(ValueError):
            self.platform.create_user("x", "password-123", "principal")
        with self.assertRaises(ValueError):
            self.platform.create_user("user-admin", "password-123", "viewer")
        with self.assertRaises(ValueError):
            self.platform.create_user("bad name!", "password-123", "viewer")
        with self.assertRaises(ValueError):
            self.platform.create_user("empty-pw", "", "viewer")


class AuditTests(PlatformTestCase):
    def test_audit_written_newest_first(self):
        self.platform.audit("analyst", "login", "analyst", "success")
        self.platform.audit(
            "admin", "create_user", "viewer.one", "success", "role viewer"
        )
        entries = self.platform.list_audit()
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["action"], "create_user")
        self.assertEqual(entries[1]["action"], "login")
        self.assertEqual(len(self.platform.list_audit(limit=1)), 1)
        with self.assertRaises(ValueError):
            self.platform.list_audit(limit=0)


class AssetTests(PlatformTestCase):
    def test_asset_crud(self):
        asset = self.platform.create_asset({
            "instance_id": "PTI-01",
            "role": "victim",
            "name": "fictional-windows-victim",
            "operating_system": "Windows (fictional)",
            "address": "192.0.2.20",
            "status": "planned",
            "synthetic": True,
        })
        self.assertTrue(asset["asset_id"])
        self.assertEqual(asset["id"], asset["asset_id"])
        self.assertEqual(len(self.platform.list_assets("PTI-01")), 1)
        self.assertEqual(self.platform.list_assets("PTI-99"), [])

        updated = self.platform.update_asset(
            asset["asset_id"], {"status": "active", "address": "192.0.2.21"}
        )
        self.assertEqual(updated["status"], "active")
        self.assertEqual(updated["address"], "192.0.2.21")
        self.assertEqual(updated["name"], "fictional-windows-victim")

        self.assertTrue(self.platform.delete_asset(asset["asset_id"]))
        self.assertFalse(self.platform.delete_asset(asset["asset_id"]))
        self.assertEqual(self.platform.list_assets(), [])

    def test_asset_validation(self):
        with self.assertRaises(ValueError):
            self.platform.create_asset({"role": "principal", "name": "x"})
        with self.assertRaises(ValueError):
            self.platform.create_asset({"role": "victim", "name": ""})
        with self.assertRaises(ValueError):
            self.platform.create_asset(
                {"role": "victim", "name": "x", "status": "flying"}
            )
        with self.assertRaises(ValueError):
            self.platform.update_asset("ASSET-MISSING", {"status": "active"})

    def test_assign_roles_idempotent_and_role_map(self):
        first = self.platform.assign_roles_from_config(CONFIG)
        self.assertEqual(len(first["assets"]), 4)
        second = self.platform.assign_roles_from_config(CONFIG)
        self.assertEqual(len(self.platform.list_assets("PTI-01")), 4)
        self.assertEqual(
            [a["asset_id"] for a in first["assets"]],
            [a["asset_id"] for a in second["assets"]],
        )
        role_map = self.platform.role_map("PTI-01")
        self.assertEqual(role_map["192.0.2.10"], "attacker")
        self.assertEqual(role_map["192.0.2.20"], "victim")
        self.assertEqual(role_map["fictional-windows-victim"], "victim")
        self.assertEqual(role_map["fictional-victim-host"], "victim")
        self.assertEqual(role_map["198.51.100.30"], "monitor")
        self.assertEqual(role_map["198.51.100.40"], "blue_team")
        self.assertEqual(first["role_map"], role_map)

    def test_assign_roles_rejects_empty_config(self):
        with self.assertRaises(ValueError):
            self.platform.assign_roles_from_config({"instance_id": "PTI-01"})
        with self.assertRaises(ValueError):
            self.platform.assign_roles_from_config(
                {"instance_id": "PTI-01",
                 "roles": {"victim": {"host": "", "address": ""}}}
            )


class ServiceAndSettingsTests(PlatformTestCase):
    def test_health_mock_labelling(self):
        services = self.platform.list_services()
        names = [s["name"] for s in services]
        self.assertEqual(names, [
            "wazuh-manager", "wazuh-indexer", "wazuh-dashboard",
            "suricata", "zeek", "proxmox", "database", "ai-model",
        ])
        for service in services:
            self.assertIn("last_checked", service)
            if service["name"] == "database":
                self.assertFalse(service["mock"])
                self.assertEqual(service["status"], "healthy")
            else:
                self.assertTrue(service["mock"], service)
                self.assertEqual(service["status"], "not_connected")
        checked = self.platform.check_health()
        for service in checked:
            self.assertTrue(service["last_checked"])
            if service["name"] != "database":
                self.assertTrue(service["mock"])
                self.assertEqual(service["status"], "not_connected")

    def test_settings_roundtrip(self):
        self.assertIsNone(self.platform.get_setting("missing"))
        self.assertEqual(self.platform.get_setting("missing", 7), 7)
        self.platform.set_setting("demo_data", True)
        self.platform.set_setting("lab_config", {"instance_id": "PTI-01"})
        self.assertTrue(self.platform.get_setting("demo_data"))
        self.assertEqual(
            self.platform.list_settings(),
            {"demo_data": True, "lab_config": {"instance_id": "PTI-01"}},
        )
        with self.assertRaises(ValueError):
            self.platform.set_setting("bad", object())

    def test_alert_status_lifecycle_and_audit(self):
        self.assertEqual(self.platform.alert_status("ALERT-1"), "open")
        result = self.platform.set_alert_status(
            "ALERT-1", "acknowledged", "analyst"
        )
        self.assertEqual(result["status"], "acknowledged")
        self.assertEqual(self.platform.alert_status("ALERT-1"), "acknowledged")
        self.platform.set_alert_status("ALERT-1", "closed", "analyst")
        self.assertEqual(self.platform.alert_status("ALERT-1"), "closed")
        with self.assertRaises(ValueError):
            self.platform.set_alert_status("ALERT-1", "investigating", "a")
        actions = [e["action"] for e in self.platform.list_audit()]
        self.assertIn("alert_status", actions)


class EvidenceTests(PlatformTestCase):
    def test_evidence_hash_verify_and_custody(self):
        content = b"Synthetic evidence note.\n"
        digest = hashlib.sha256(content).hexdigest()
        evidence = self.platform.register_evidence({
            "instance_id": "PTI-01",
            "exercise_id": "EX-1",
            "incident_id": "INC-1",
            "name": "note.txt",
            "sha256": digest,
            "description": "Synthetic note",
            "synthetic": True,
            "registered_by": "analyst",
        })
        self.assertTrue(evidence["evidence_id"])
        self.assertEqual(
            len(self.platform.list_evidence(exercise_id="EX-1")), 1
        )
        self.assertEqual(
            self.platform.list_evidence(exercise_id="EX-OTHER"), []
        )
        self.assertEqual(
            len(self.platform.list_evidence(incident_id="INC-1")), 1
        )
        self.assertTrue(
            self.platform.verify_evidence(
                evidence["evidence_id"], content, actor="analyst"
            )
        )
        self.assertFalse(
            self.platform.verify_evidence(
                evidence["evidence_id"], b"tampered", actor="analyst"
            )
        )
        custody = self.platform.evidence_custody(evidence["evidence_id"])
        self.assertEqual(
            [entry["action"] for entry in custody],
            ["registered", "verified", "verify_failed"],
        )
        self.assertTrue(all(e["actor"] == "analyst" for e in custody))

    def test_evidence_validation(self):
        with self.assertRaises(ValueError):
            self.platform.register_evidence(
                {"name": "x", "sha256": "not-a-hash"}
            )
        with self.assertRaises(ValueError):
            self.platform.register_evidence({"name": "x"})
        with self.assertRaises(ValueError):
            self.platform.verify_evidence("EVD-MISSING", b"data")


class BackupTests(PlatformTestCase):
    def test_backup_restore_roundtrip(self):
        self.platform.create_user("admin", "password-123", "admin")
        backup_path = Path(self.tmp.name) / "backup.db"
        result = self.platform.backup(backup_path)
        self.assertTrue(result["ok"])
        self.assertTrue(backup_path.is_file())

        self.platform.create_user("later", "password-123", "viewer")
        self.assertEqual(len(self.platform.list_users()), 2)
        restored = self.platform.restore(backup_path)
        self.assertTrue(restored["ok"])
        self.assertEqual(
            [u["username"] for u in self.platform.list_users()], ["admin"]
        )
        self.assertEqual(
            self.platform.integrity_check(), {"ok": True, "detail": "ok"}
        )

    def test_corrupt_restore_refused_and_original_kept(self):
        self.platform.create_user("admin", "password-123", "admin")
        corrupt = Path(self.tmp.name) / "corrupt.db"
        corrupt.write_bytes(b"this is not a sqlite database" * 10)
        with self.assertRaises(ValueError):
            self.platform.restore(corrupt)
        self.assertEqual(
            [u["username"] for u in self.platform.list_users()], ["admin"]
        )
        with self.assertRaises(ValueError):
            self.platform.restore(Path(self.tmp.name) / "missing.db")
        with self.assertRaises(ValueError):
            self.platform.backup(self.db_path)


if __name__ == "__main__":
    unittest.main()
