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



class OfflinePackageHardeningTests(unittest.TestCase):
    def _load(self, rel, name):
        import importlib.util
        spec = importlib.util.spec_from_file_location(name, DEPLOY / rel)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_verify_packages_extra_file_fails(self):
        import tempfile
        vp = self._load("verify-packages.py", "verify_packages_a7")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("a")
            manifest = root / "checksums.sha256"
            self.assertEqual(vp.generate(root, manifest), 0)
            self.assertEqual(vp.verify(root, manifest), 0)
            (root / "evil.py").write_text("x")
            self.assertEqual(vp.verify(root, manifest), 1)

    def test_slot_id_traversal_and_self_attested_checksum_refused(self):
        import hashlib
        import json
        import tempfile
        build = self._load("offline-package/build-offline-package.py",
                           "build_offline_a7")
        verify = self._load("offline-package/verify-offline-package.py",
                            "verify_offline_a7")
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            repo = folder / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / "src" / "a.txt").write_text("a")
            installer = folder / "installer.bin"
            installer.write_bytes(b"bytes")
            digest = hashlib.sha256(b"bytes").hexdigest()

            def slots_file(slot):
                path = folder / "slots.json"
                path.write_text(json.dumps({"slots": [slot]}))
                return path

            base = {"slot_id": "example", "name": "Example",
                    "required": True, "source": "official example",
                    "filename": "installer.bin", "sha256": digest,
                    "local_path": str(installer)}
            with self.assertRaises(ValueError):
                build.build_manifest(
                    repo, slots_file({**base, "slot_id": "../../evil"}))
            # A CONFIGURE checksum must not become "present" by
            # hashing whatever file happens to be there.
            manifest = build.build_manifest(
                repo, slots_file({**base, "sha256": "CONFIGURE"}))
            self.assertFalse(manifest["complete"])
            self.assertNotEqual(manifest["slots"][0]["status"], "present")
            manifest = build.build_manifest(
                repo, slots_file({**base, "source": "CONFIGURE"}))
            self.assertFalse(manifest["complete"])
            # Malformed manifests are failures, not crashes.
            failures, _, _ = verify.verify_manifest([], repo)
            self.assertTrue(failures)
            failures, _, _ = verify.verify_manifest(
                {"repo_files": ["x"], "slots": []}, repo)
            self.assertTrue(failures)
            failures, _, _ = verify.verify_manifest(
                {"repo_files": [], "slots": [{
                    "slot_id": "x", "required": True, "status": "present",
                    "package_path": "../outside", "sha256": digest}]},
                repo, package_root=True)
            self.assertTrue(any("unsafe" in f for f in failures), failures)

    def test_backup_restore_round_trip_includes_database(self):
        import os
        import sqlite3
        import stat
        import subprocess
        import sys
        import tarfile
        import tempfile
        if sys.platform.startswith("win"):
            self.skipTest("POSIX scripts")
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            conn = sqlite3.connect(data / "soc.db")
            conn.execute("CREATE TABLE t (v TEXT)")
            conn.execute("INSERT INTO t VALUES ('kept')")
            conn.commit(); conn.close()
            (data / "soc.env").write_text("SOC_HOST=127.0.0.1\n")
            env = dict(os.environ, SOC_DATA_DIR=str(data))
            done = subprocess.run(
                ["bash", str(DEPLOY / "backup.sh")],
                capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(done.returncode, 0, done.stderr)
            archives = list((data / "backups").glob("*.tar.gz"))
            self.assertEqual(len(archives), 1)
            self.assertEqual(
                stat.S_IMODE(archives[0].stat().st_mode), 0o600)
            with tarfile.open(archives[0]) as tf:
                names = tf.getnames()
            self.assertTrue(
                any(n.startswith("soc-") and n.endswith(".db")
                    for n in names), names)
            # Destroy live state, then restore.
            (data / "soc.db").unlink()
            (data / "soc.env").write_text("SOC_HOST=changed\n")
            done = subprocess.run(
                ["bash", str(DEPLOY / "restore.sh"), str(archives[0]),
                 "--apply"],
                capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(done.returncode, 0, done.stderr)
            conn = sqlite3.connect(data / "soc.db")
            self.assertEqual(
                conn.execute("SELECT v FROM t").fetchone()[0], "kept")
            conn.close()
            self.assertIn("127.0.0.1", (data / "soc.env").read_text())

    def test_stop_does_not_kill_reused_pid(self):
        import os
        import subprocess
        import sys
        import tempfile
        import time
        if sys.platform.startswith("win") or not Path("/proc").exists():
            self.skipTest("needs /proc")
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            sleeper = subprocess.Popen(["sleep", "30"])
            try:
                (data / "soc.pid").write_text(str(sleeper.pid))
                env = dict(os.environ, SOC_DATA_DIR=str(data))
                done = subprocess.run(
                    ["bash", str(DEPLOY / "stop.sh")],
                    capture_output=True, text=True, env=env, timeout=60)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIsNone(sleeper.poll())  # left alone
                self.assertFalse((data / "soc.pid").exists())
            finally:
                sleeper.terminate()
                sleeper.wait(timeout=10)

if __name__ == "__main__":
    unittest.main()
