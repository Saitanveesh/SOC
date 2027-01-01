"""Static checks for deployment/ and the platform docs. No backend imports.

Scripts are read as text (bash syntax is checked separately with bash -n;
PowerShell is not executed here). Pins: dry-run/check defaults,
placeholder guards, stdlib-only manifest, no secrets in env example.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deployment"

SHELL_SCRIPTS = [
    "install-linux.sh", "start.sh", "stop.sh", "status.sh",
    "backup.sh", "restore.sh", "verify-install.sh",
]
ALL_FILES = SHELL_SCRIPTS + [
    "install-windows.ps1", "verify-install.ps1", "package-manifest.txt",
    "verify-packages.py", "soc.service", "env.example", "README.md",
    "ansible/site.yml", "ansible/inventory.example.ini", "ansible/README.md",
]


def read(rel):
    return (DEPLOY / rel).read_text(encoding="utf-8")


class DeploymentFilesTest(unittest.TestCase):
    def test_all_files_exist(self):
        for rel in ALL_FILES:
            self.assertTrue((DEPLOY / rel).is_file(), rel)

    def test_shell_scripts_have_shebang_and_strict_mode(self):
        for rel in SHELL_SCRIPTS:
            text = read(rel)
            self.assertTrue(text.startswith("#!/usr/bin/env bash"), rel)
            self.assertIn("set -eu", text, rel)

    def test_install_linux_dry_run_default_and_offline(self):
        text = read("install-linux.sh")
        self.assertIn('MODE="check"', text)
        self.assertIn("--apply", text)
        self.assertIn("python3", text)
        self.assertIn("init-db", text)
        for forbidden in ("curl", "wget", "pip install", "apt", "npm"):
            self.assertNotIn(forbidden, text)

    def test_install_windows_check_default_no_downloads(self):
        text = read("install-windows.ps1")
        self.assertIn("[switch]$Apply", text)
        self.assertIn("dry-run", text)
        self.assertIn("Placeholder", text)  # placeholder guard
        for forbidden in ("Invoke-WebRequest", "Invoke-RestMethod",
                          "Start-BitsTransfer", "pip install", "winget"):
            self.assertNotIn(forbidden, text)

    def test_restore_dry_run_default(self):
        text = read("restore.sh")
        self.assertIn("Dry run only", text)
        self.assertIn("--apply", text)

    def test_manifest_stdlib_only(self):
        text = read("package-manifest.txt")
        self.assertIn("python>=3.11", text)
        self.assertIn("standard library only", text)
        self.assertIn("no pip packages", text.lower())
        # No actual package pins beyond the python requirement.
        pins = [ln for ln in text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")]
        self.assertEqual(pins, ["python>=3.11"])

    def test_verify_packages_is_stdlib_sha256(self):
        text = read("verify-packages.py")
        self.assertIn("hashlib.sha256", text)
        self.assertIn("generate", text)
        self.assertIn("verify", text)
        imports = re.findall(r"^(?:from|import)\s+([\w.]+)", text, re.M)
        self.assertLessEqual(set(imports), {"__future__", "hashlib", "sys", "pathlib"})

    def test_env_example_has_no_secrets(self):
        text = read("env.example")
        self.assertIn("SOC_HOST=127.0.0.1", text)
        self.assertIn("{{SOC_DATA_DIR}}", text)
        for line in text.splitlines():
            if "=" in line and not line.strip().startswith("#"):
                key, _, value = line.partition("=")
                self.assertNotRegex(key, r"(?i)password|secret|token|api_?key")
                self.assertNotRegex(value, r"(?i)password|secret")

    def test_systemd_template_placeholders(self):
        text = read("soc.service")
        self.assertIn("{{SOC_USER}}", text)
        self.assertIn("{{SOC_INSTALL_DIR}}", text)
        self.assertIn("ExecStart=", text)
        self.assertIn("-m soc serve", text)

    def test_ansible_check_mode_and_no_real_hosts(self):
        site = read("ansible/site.yml")
        inventory = read("ansible/inventory.example.ini")
        readme = read("ansible/README.md")
        self.assertIn("--check", readme)
        self.assertIn("{{MONITOR_ADDRESS}}", inventory)
        self.assertNotRegex(site + inventory, r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

    def test_no_real_addresses_or_credentials_anywhere(self):
        for rel in ALL_FILES:
            text = read(rel)
            ips = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text))
            self.assertLessEqual(ips, {"127.0.0.1"}, f"{rel}: {ips}")
            self.assertNotRegex(text, r"(?i)password\s*=\s*\S+")


class PlatformDocsTest(unittest.TestCase):
    def test_docs_exist_and_cross_link(self):
        platform = (ROOT / "docs/platform.md").read_text(encoding="utf-8")
        deployment = (ROOT / "docs/deployment.md").read_text(encoding="utf-8")
        self.assertIn("```mermaid", platform)
        self.assertIn("mock", platform.lower())
        self.assertIn("not operational", platform)
        self.assertIn("CONFIGURE", deployment)
        self.assertIn("faculty approval", deployment.lower())
        self.assertIn("seed-demo", deployment)
        self.assertIn("create-user", deployment)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("docs/platform.md", readme)
        self.assertIn("docs/deployment.md", readme)
        self.assertIn("not operational", readme)

    def test_decisions_recorded(self):
        decisions = (ROOT / "docs/decisions.md").read_text(encoding="utf-8")
        for marker in ("D14", "D15", "D16", "vanilla", "Mock boundaries",
                       "Rust rewrite not justified"):
            self.assertIn(marker, decisions)


if __name__ == "__main__":
    unittest.main()
