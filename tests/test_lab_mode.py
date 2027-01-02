"""Mode resolution, lab config validation, lab start gates, adapters."""

import json
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.adapters import build_adapters
from soc.mode import (
    DEMO_CREDENTIALS,
    LabConfig,
    LabConfigError,
    assert_lab_allows_synthetic,
    is_loopback_host,
    lab_start_errors,
    password_policy_errors,
    resolve_config,
)

ISOLATION = {
    "verified_by": "lab lead",
    "verified_at": "2027-01-01T09:00:00+05:30",
    "checks": {
        "exercise_network_isolated": True,
        "no_internet_route": True,
        "no_campus_route": True,
        "management_restricted": True,
        "firewall_rules_checked": True,
    },
}


def lab_config(**overrides):
    data = {
        "mode": "laboratory",
        "instance_id": "PTI-01",
        "exercise_id": "EX-001",
        "isolation": json.loads(json.dumps(ISOLATION)),
    }
    data.update(overrides)
    return LabConfig.from_dict(data)


class FakePlatform:
    def __init__(self, users=None, settings=None):
        self._users = users if users is not None else [
            {"username": "lead", "role": "admin"}
        ]
        self._settings = settings or {}

    def list_users(self):
        return list(self._users)

    def get_setting(self, key, default=None):
        return self._settings.get(key, default)


class ModeResolutionTests(unittest.TestCase):
    def test_default_is_development(self):
        config = resolve_config(environ={})
        self.assertEqual(config.mode, "development")
        self.assertEqual(config.mode_source, "default")
        self.assertEqual(config.bind_host, "127.0.0.1")

    def test_precedence_cli_over_env_over_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lab.json"
            path.write_text(json.dumps({"mode": "development"}))
            config = resolve_config(
                config_path=path, environ={"SOC_MODE": "laboratory"}
            )
            self.assertEqual(config.mode, "laboratory")
            config = resolve_config(
                cli_mode="development",
                config_path=path,
                environ={"SOC_MODE": "laboratory"},
            )
            self.assertEqual(config.mode, "development")
            self.assertEqual(config.mode_source, "command line")

    def test_file_mode_and_soc_config_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lab.json"
            path.write_text(json.dumps({
                "mode": "laboratory",
                "instance_id": "PTI-02",
                "proxmox": {"base_url": "https://192.168.50.10:8006",
                            "node": "pve1"},
            }))
            config = resolve_config(environ={"SOC_CONFIG": str(path)})
            self.assertEqual(config.mode, "laboratory")
            self.assertEqual(config.instance_id, "PTI-02")
            self.assertTrue(config.proxmox.configured)
            self.assertEqual(config.proxmox.token_env, "SOC_PROXMOX_TOKEN")

    def test_missing_named_config_file_is_an_error(self):
        with self.assertRaises(LabConfigError):
            resolve_config(config_path="/nope/lab.json", environ={})
        with self.assertRaises(LabConfigError):
            resolve_config(environ={"SOC_CONFIG": "/nope/lab.json"})

    def test_invalid_mode_rejected(self):
        with self.assertRaises(LabConfigError):
            resolve_config(cli_mode="production", environ={})
        with self.assertRaises(LabConfigError):
            resolve_config(environ={"SOC_MODE": "lab"})

    def test_unknown_keys_rejected(self):
        with self.assertRaises(LabConfigError) as caught:
            LabConfig.from_dict({"mode": "development", "surprise": 1})
        self.assertIn("surprise", str(caught.exception))
        with self.assertRaises(LabConfigError):
            LabConfig.from_dict({"proxmox": {"host": "x"}})

    def test_secret_values_in_config_rejected(self):
        for data in (
            {"proxmox": {"token": "root@pam!x=secret"}},
            {"wazuh": {"password": "hunter2"}},
            {"wazuh": {"api_token": "abc"}},
            {"password": "hunter2"},
        ):
            with self.assertRaises(LabConfigError, msg=str(data)):
                LabConfig.from_dict(data)
        # Env names are the accepted way to reference secrets.
        config = LabConfig.from_dict({
            "proxmox": {"token_env": "MY_TOKEN"},
            "wazuh": {"password_env": "MY_PASSWORD"},
        })
        self.assertEqual(config.proxmox.token_env, "MY_TOKEN")

    def test_http_base_url_rejected(self):
        with self.assertRaises(LabConfigError):
            LabConfig.from_dict(
                {"proxmox": {"base_url": "http://192.0.2.10:8006"}}
            )

    def test_ingestion_source_validation(self):
        with self.assertRaises(LabConfigError):
            LabConfig.from_dict({"ingestion": {"sources": [
                {"name": "a", "format": "nope", "path": "/x"},
            ]}})
        with self.assertRaises(LabConfigError):
            LabConfig.from_dict({"ingestion": {"sources": [
                {"name": "a", "format": "wazuh", "path": "/x"},
                {"name": "a", "format": "zeek", "path": "/y"},
            ]}})

    def test_to_dict_has_no_secret_values(self):
        text = json.dumps(lab_config().to_dict())
        self.assertIn("SOC_PROXMOX_TOKEN", text)
        for password in DEMO_CREDENTIALS.values():
            self.assertNotIn(password, text)


class PasswordPolicyTests(unittest.TestCase):
    def test_strong_password_passes(self):
        self.assertEqual(password_policy_errors("Correct-Horse9!Battery"), [])

    def test_weak_and_demo_passwords_fail(self):
        self.assertTrue(password_policy_errors("short"))
        self.assertTrue(password_policy_errors("alllowercaseletters"))
        errors = password_policy_errors(DEMO_CREDENTIALS["admin"])
        self.assertTrue(any("demo" in error for error in errors))

    def test_username_in_password_fails(self):
        errors = password_policy_errors("LeadUser-12345!", username="leaduser")
        self.assertTrue(any("username" in error for error in errors))


class LoopbackTests(unittest.TestCase):
    def test_loopback_hosts(self):
        for host in ("127.0.0.1", "127.5.0.9", "localhost", "::1", "[::1]"):
            self.assertTrue(is_loopback_host(host), host)
        for host in ("0.0.0.0", "192.0.2.10", "example.local", "", None):
            self.assertFalse(is_loopback_host(host), host)

    def test_synthetic_refused_in_laboratory(self):
        assert_lab_allows_synthetic("development")
        with self.assertRaises(ValueError):
            assert_lab_allows_synthetic("laboratory")
        with self.assertRaises(ValueError):
            assert_lab_allows_synthetic(lab_config())


class LabStartGateTests(unittest.TestCase):
    def test_development_always_passes(self):
        config = LabConfig.from_dict({"mode": "development"})
        self.assertEqual(lab_start_errors(FakePlatform(users=[]), config), [])

    def test_complete_lab_passes(self):
        self.assertEqual(lab_start_errors(FakePlatform(), lab_config()), [])

    def test_no_admin_user_blocks(self):
        platform = FakePlatform(users=[{"username": "a", "role": "viewer"}])
        errors = lab_start_errors(platform, lab_config())
        self.assertTrue(any("no admin" in e for e in errors))

    def test_demo_credentials_via_verify_password(self):
        class Platform(FakePlatform):
            def verify_password(self, username, password):
                return DEMO_CREDENTIALS.get(username) == password

        platform = Platform(users=[
            {"username": "admin", "role": "admin"},
            {"username": "lead", "role": "admin"},
        ])
        errors = lab_start_errors(platform, lab_config())
        self.assertTrue(any("demo" in e for e in errors))

    def test_demo_credentials_via_has_demo_credentials(self):
        class Platform(FakePlatform):
            def has_demo_credentials(self):
                return ["analyst"]

        errors = lab_start_errors(Platform(), lab_config())
        self.assertTrue(any("analyst" in e for e in errors))

    def test_demo_users_with_demo_data_setting_block(self):
        platform = FakePlatform(
            users=[{"username": "admin", "role": "admin"}],
            settings={"demo_data": True},
        )
        errors = lab_start_errors(platform, lab_config())
        self.assertTrue(any("demo" in e for e in errors))

    def test_changed_demo_passwords_pass(self):
        class Platform(FakePlatform):
            def verify_password(self, username, password):
                return False

        platform = Platform(users=[{"username": "admin", "role": "admin"}])
        self.assertEqual(lab_start_errors(platform, lab_config()), [])

    def test_incomplete_isolation_blocks(self):
        config = lab_config(isolation={"verified_by": "", "checks": {}})
        errors = lab_start_errors(FakePlatform(), config)
        self.assertTrue(any("verified_by" in e for e in errors))
        self.assertTrue(any("no_internet_route" in e for e in errors))

    def test_non_loopback_needs_remote_management_and_isolation(self):
        config = lab_config(bind_host="192.0.2.20")
        errors = lab_start_errors(FakePlatform(), config)
        self.assertTrue(any("allow_remote_management" in e for e in errors))
        config = lab_config(
            bind_host="192.0.2.20", allow_remote_management=True
        )
        # Remote management also requires TLS (no clear-text
        # passwords or cookies on the management network).
        errors = lab_start_errors(FakePlatform(), config)
        self.assertTrue(any("TLS" in e for e in errors))
        config = lab_config(
            bind_host="192.0.2.20", allow_remote_management=True,
            security={
                "tls_cert_path": "/private/lab.crt",
                "tls_key_path": "/private/lab.key",
                "require_tls": True,
            },
        )
        self.assertEqual(lab_start_errors(FakePlatform(), config), [])
        # Host argument overrides the configured bind host.
        errors = lab_start_errors(
            FakePlatform(), lab_config(), host="0.0.0.0"
        )
        self.assertTrue(errors)

    def test_insecure_tls_blocks(self):
        config = lab_config(proxmox={"verify_tls": False})
        errors = lab_start_errors(FakePlatform(), config)
        self.assertTrue(any("proxmox.verify_tls" in e for e in errors))
        config = lab_config(wazuh={"verify_tls": False})
        errors = lab_start_errors(FakePlatform(), config)
        self.assertTrue(any("wazuh.verify_tls" in e for e in errors))

    def test_synthetic_source_blocks(self):
        config = lab_config(ingestion={"sources": [
            {"name": "s", "format": "wazuh", "path": "/x",
             "synthetic": True},
        ]})
        errors = lab_start_errors(FakePlatform(), config)
        self.assertTrue(any("synthetic" in e for e in errors))


class AdapterLabellingTests(unittest.TestCase):
    def test_development_unconfigured_is_labelled_mock(self):
        with tempfile.TemporaryDirectory() as tmp:
            adapters = build_adapters(
                LabConfig(), Path(tmp) / "db.sqlite", environ={}
            )
            try:
                health = adapters.health()
                self.assertEqual(health["mode"], "development")
                proxmox = health["services"]["proxmox"]
                self.assertEqual(proxmox["status"], "not_connected")
                self.assertTrue(proxmox["mock"])
                self.assertIsNone(adapters.proxmox)
                self.assertIsNone(adapters["wazuh"])
                self.assertIsNotNone(adapters.proxmox_ops)
            finally:
                adapters.close()

    def test_laboratory_unconfigured_is_unavailable_never_mock(self):
        with tempfile.TemporaryDirectory() as tmp:
            adapters = build_adapters(
                lab_config(), Path(tmp) / "db.sqlite", environ={}
            )
            try:
                health = adapters.health()
                for entry in health["services"].values():
                    self.assertEqual(entry["status"], "unavailable")
                    self.assertFalse(entry["mock"])
                    self.assertFalse(entry["connected"])
            finally:
                adapters.close()

    def test_missing_secret_env_is_unavailable_not_crash(self):
        config = lab_config(
            proxmox={"base_url": "https://192.168.50.10:8006",
                     "node": "pve1"},
            wazuh={"base_url": "https://192.168.50.30:55000",
                   "username": "soc-reader"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            adapters = build_adapters(
                config, Path(tmp) / "db.sqlite", environ={}
            )
            try:
                self.assertIsNone(adapters.proxmox)
                self.assertIn("SOC_PROXMOX_TOKEN",
                              adapters.reasons["proxmox"])
                self.assertIn("SOC_WAZUH_PASSWORD",
                              adapters.reasons["wazuh"])
                health = adapters.health()
                self.assertEqual(
                    health["services"]["proxmox"]["status"], "unavailable"
                )
                self.assertFalse(health["services"]["proxmox"]["mock"])
            finally:
                adapters.close()

    def test_configured_clients_built_from_env_secrets(self):
        config = lab_config(
            proxmox={"base_url": "https://192.168.50.10:8006",
                     "node": "pve1"},
            wazuh={"base_url": "https://192.168.50.30:55000",
                   "username": "soc-reader"},
        )

        def proxmox_transport(method, url, headers, body):
            return 200, {}, b'{"data": {"release": "8.2"}}'

        def wazuh_transport(method, url, headers, body):
            if url.endswith("/security/user/authenticate"):
                return 200, {}, b'{"data": {"token": "tok"}}'
            if "/agents" in url:
                # Audit fix: healthy needs agent evidence too.
                return 200, {}, (
                    b'{"data": {"affected_items": '
                    b'[{"id": "001", "name": "victim",'
                    b' "status": "active"}]}}')
            return 200, {}, b'{"data": {"wazuh-managerd": "running"}}'

        with tempfile.TemporaryDirectory() as tmp:
            adapters = build_adapters(
                config,
                Path(tmp) / "db.sqlite",
                environ={
                    "SOC_PROXMOX_TOKEN": "root@pam!soc=secret",
                    "SOC_WAZUH_PASSWORD": "not-a-real-password",
                },
                proxmox_transport=proxmox_transport,
                wazuh_transport=wazuh_transport,
            )
            try:
                self.assertIsNotNone(adapters.proxmox)
                self.assertIsNotNone(adapters.wazuh)
                health = adapters.health()
                self.assertEqual(
                    health["services"]["proxmox"]["status"], "healthy"
                )
                self.assertFalse(health["services"]["proxmox"]["mock"])
                self.assertEqual(
                    health["services"]["wazuh"]["status"], "healthy"
                )
            finally:
                adapters.close()


if __name__ == "__main__":
    unittest.main()
