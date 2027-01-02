"""Enterprise templates and TLS configuration tests."""

import json
import unittest
from pathlib import Path

import helpers
from soc.tls_config import tls_errors, tls_settings, tls_status

ROOT = helpers.ROOT
ENTERPRISE = ROOT / "automation" / "templates" / "enterprise"


class EnterpriseTemplateTests(unittest.TestCase):
    def test_profiles_are_valid_json_with_configure_slots(self):
        names = [
            "active-directory.json",
            "windows-server-roles.json",
            "dns-zone.example.json",
            "file-server.json",
            "linux-services.json",
        ]
        for name in names:
            data = json.loads((ENTERPRISE / name).read_text())
            self.assertEqual(data["status"], "template-not-deployed", name)
            text = json.dumps(data)
            self.assertNotIn("product_key", text.lower(), name)
            self.assertNotIn("password\":", text.lower(), name)

    def test_ad_template_fictional_users_and_monitoring(self):
        data = json.loads((ENTERPRISE / "active-directory.json").read_text())
        self.assertTrue(data["domain"].endswith(".example"))
        for user in data["fictional_users"]:
            self.assertTrue(user["username"].startswith("fictional."))
        self.assertTrue(data["monitoring"]["sysmon"])
        self.assertFalse(data["isolation"]["external_network"])

    def test_scripts_dry_run_default(self):
        ps = (ENTERPRISE / "setup-active-directory.example.ps1").read_text()
        sh = (ENTERPRISE / "setup-linux-services.example.sh").read_text()
        self.assertIn("DRY-RUN", ps)
        self.assertIn("DRY-RUN", sh)
        self.assertIn("CONFIGURE", ps)
        self.assertIn("CONFIGURE", sh)


class TlsConfigTests(unittest.TestCase):
    def test_loopback_lab_without_tls_is_allowed(self):
        settings = tls_settings({})
        self.assertEqual(
            tls_errors(settings, host="127.0.0.1", laboratory=True), []
        )
        status = tls_status(settings, host="127.0.0.1", laboratory=True)
        self.assertFalse(status["tls_enabled"])
        self.assertTrue(status["loopback_only"])

    def test_remote_lab_without_tls_refused(self):
        settings = tls_settings({})
        errors = tls_errors(
            settings, host="192.0.2.10", laboratory=True
        )
        self.assertTrue(any("requires TLS" in e for e in errors))

    def test_cert_without_key_and_missing_files(self):
        settings = {
            "cert_path": "/nonexistent/console.crt",
            "key_path": "",
            "ca_path": "",
            "require_tls": False,
        }
        errors = tls_errors(settings, host="127.0.0.1", laboratory=False)
        self.assertTrue(any("set together" in e for e in errors))
        self.assertTrue(any("not found" in e for e in errors))

    def test_require_tls_without_cert(self):
        settings = tls_settings({"tls": {"require_tls": True}})
        errors = tls_errors(settings, host="127.0.0.1", laboratory=False)
        self.assertTrue(any("require_tls" in e for e in errors))



class TlsKeyPermissionTests(unittest.TestCase):
    @unittest.skipUnless(__import__("os").name == "posix", "POSIX modes")
    def test_group_readable_private_key_is_an_error(self):
        import os
        import stat
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            cert = Path(tmp) / "console.crt"
            key = Path(tmp) / "console.key"
            cert.write_text("not a cert")
            key.write_text("not a key")
            os.chmod(key, 0o644)
            settings = {"cert_path": str(cert), "key_path": str(key),
                        "ca_path": "", "require_tls": False}
            errors = tls_errors(settings, host="127.0.0.1",
                                laboratory=False)
            self.assertTrue(any("chmod 600" in e for e in errors), errors)
            os.chmod(key, 0o600)
            errors = tls_errors(settings, host="127.0.0.1",
                                laboratory=False)
            self.assertFalse(any("chmod 600" in e for e in errors), errors)

if __name__ == "__main__":
    unittest.main()
