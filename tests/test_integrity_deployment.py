"""Integrity/deployment clean-room tests.

Pins the offline-package, doctor, backup/restore and shell-script
contracts: a package built from the source tree must verify in an
extracted tree, private files must never be packaged, tampered or
inconsistent manifests must fail, and restore must verify before it
touches live state. Synthetic data only; no lab system is touched.
"""

import ast
import hashlib
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path

import helpers
from soc import backup as backup_module
from soc import doctor

ROOT = helpers.ROOT
DEPLOY = ROOT / "deployment"
POSIX = not sys.platform.startswith("win")


def load_script(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BUILD = load_script(
    "build_offline_package_integrity",
    DEPLOY / "offline-package" / "build-offline-package.py")
VERIFY = load_script(
    "verify_offline_package_integrity",
    DEPLOY / "offline-package" / "verify-offline-package.py")


def fake_repo(folder):
    repo = Path(folder) / "repo"
    (repo / "src" / "soc").mkdir(parents=True)
    (repo / "src" / "soc" / "__init__.py").write_text(
        '__version__ = "0.1.0"\n', encoding="utf-8")
    (repo / "web").mkdir()
    for name in ("index.html", "app.js", "styles.css"):
        (repo / "web" / name).write_text("x\n", encoding="utf-8")
    (repo / "deployment").mkdir()
    (repo / "README.md").write_text("# Example\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools>=61"]\n'
        'build-backend = "setuptools.build_meta"\n'
        '[project]\nname = "x"\nversion = "0.1.0"\n'
        'requires-python = ">=3.11"\ndependencies = []\n',
        encoding="utf-8")
    return repo


def slots_file(folder, slots):
    path = Path(folder) / "slots.json"
    path.write_text(json.dumps({"slots": slots}), encoding="utf-8")
    return path


def present_slot(folder, slot_id="example"):
    installer = Path(folder) / "installer.bin"
    installer.write_bytes(b"fictional installer bytes")
    return {
        "slot_id": slot_id, "name": "Example", "required": True,
        "source": "official example", "filename": installer.name,
        "sha256": hashlib.sha256(installer.read_bytes()).hexdigest(),
        "local_path": str(installer),
    }


def make_db(path, rows=3):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE events (id INTEGER, label TEXT)")
    conn.executemany(
        "INSERT INTO events VALUES (?, ?)",
        [(i, f"event-{i}") for i in range(rows)])
    conn.commit()
    conn.close()


class OfflinePackageIntegrityTests(unittest.TestCase):
    def test_checksums_and_private_files_never_packaged(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = fake_repo(tmp)
            (repo / "tests").mkdir()
            (repo / "tests" / "x.txt").write_text("t\n")
            # Source-tree checksum list naming files the offline
            # package does not carry (tests/) must not be packaged,
            # or verify-install/doctor fail in the extracted tree.
            (repo / "deployment" / "checksums.sha256").write_text(
                "0" * 64 + "  tests/x.txt\n")
            (repo / "config").mkdir()
            (repo / "config" / "lab.json").write_text(
                '{"token": "filled-private-value"}')
            (repo / "config" / "lab.local.json").write_text("{}")
            (repo / "config" / "lab.example.json").write_text("{}")
            (repo / "deployment" / "token.txt").write_text("secret")
            (repo / "deployment" / "env.example").write_text("A=1\n")
            (repo / "deployment" / "filled-slots.json").write_text("{}")
            (repo / "deployment" / "package-slots.json").write_text("{}")
            (repo / "src" / "id_rsa").write_text("key")
            (repo / "src" / "cert.pfx").write_bytes(b"x")
            (repo / "src" / "credentials.json").write_text("{}")
            manifest = BUILD.build_manifest(
                repo, slots_file(tmp, [present_slot(tmp)]))
            paths = {e["path"] for e in manifest["repo_files"]}
            for private in (
                    "deployment/checksums.sha256", "config/lab.json",
                    "config/lab.local.json", "deployment/token.txt",
                    "deployment/filled-slots.json",
                    "deployment/package-slots.json", "src/id_rsa",
                    "src/cert.pfx", "src/credentials.json"):
                self.assertNotIn(private, paths)
            self.assertIn("config/lab.example.json", paths)
            self.assertIn("deployment/env.example", paths)
            zip_path = Path(tmp) / "package.zip"
            BUILD.create_zip(repo, manifest, zip_path)
            with zipfile.ZipFile(zip_path) as archive:
                names = archive.namelist()
                unpacked = Path(tmp) / "unpacked"
                archive.extractall(unpacked)
            self.assertNotIn("deployment/checksums.sha256", names)
            stored = json.loads(
                (unpacked / "manifest.json").read_text())
            failures, _, _ = VERIFY.verify_manifest(
                stored, unpacked, package_root=True)
            self.assertEqual(failures, [])

    def test_build_exit_code_missing_slots_and_dev_opt_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = fake_repo(tmp)
            slots = slots_file(tmp, [{
                "slot_id": "example", "name": "Example",
                "required": True, "source": "CONFIGURE",
                "filename": "CONFIGURE", "sha256": "CONFIGURE",
                "local_path": "CONFIGURE"}])
            manifest_path = Path(tmp) / "manifest.json"
            code = BUILD.main([
                "--repo", str(repo), "--slots", str(slots),
                "--manifest", str(manifest_path)])
            self.assertNotEqual(code, 0)
            self.assertTrue(manifest_path.is_file())
            code = BUILD.main([
                "--repo", str(repo), "--slots", str(slots),
                "--manifest", str(manifest_path), "--dev"])
            self.assertEqual(code, 0)

    def _built(self, tmp):
        repo = fake_repo(tmp)
        manifest = BUILD.build_manifest(
            repo, slots_file(tmp, [present_slot(tmp)]))
        zip_path = Path(tmp) / "package.zip"
        BUILD.create_zip(repo, manifest, zip_path)
        unpacked = Path(tmp) / "unpacked"
        with zipfile.ZipFile(zip_path) as archive:
            archive.extractall(unpacked)
        stored = json.loads((unpacked / "manifest.json").read_text())
        return unpacked, stored

    def test_verify_rejects_tampered_or_inconsistent_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            unpacked, stored = self._built(tmp)
            failures, _, _ = VERIFY.verify_manifest(
                stored, unpacked, package_root=True)
            self.assertEqual(failures, [])

            def mutated(mutator):
                data = json.loads(json.dumps(stored))
                mutator(data)
                failures, _, _ = VERIFY.verify_manifest(
                    data, unpacked, package_root=True)
                self.assertTrue(failures, data)

            mutated(lambda d: d.update(format_version=99))
            mutated(lambda d: d["repo_files"][0].update(size_bytes=999999))
            mutated(lambda d: d["slots"].append(dict(d["slots"][0])))
            mutated(lambda d: d.update(complete=False))
            mutated(lambda d: d.update(missing_configure=["example"]))
            mutated(lambda d: d["slots"][0].update(package_path=None))
            mutated(lambda d: d["slots"][0].update(status="bogus"))
            # Extra unlisted file in an unpacked package.
            (unpacked / "src" / "evil.py").write_text("x = 1\n")
            failures, _, _ = VERIFY.verify_manifest(
                stored, unpacked, package_root=True)
            self.assertTrue(
                any("evil.py" in f for f in failures), failures)

    def test_verify_cli_package_detection_not_manifest_location(self):
        # Manifest stored outside the unpacked tree must not skip
        # present-slot presence checks; --package forces them too.
        with tempfile.TemporaryDirectory() as tmp:
            unpacked, stored = self._built(tmp)
            (unpacked / "slots" / "example" / "installer.bin").unlink()
            outside = Path(tmp) / "elsewhere.json"
            outside.write_text(json.dumps(stored))
            script = DEPLOY / "offline-package" / "verify-offline-package.py"
            for extra in ([], ["--package"]):
                done = subprocess.run(
                    [sys.executable, str(script), str(outside),
                     "--root", str(unpacked), *extra],
                    capture_output=True, text=True, timeout=60)
                self.assertNotEqual(done.returncode, 0, done.stdout)


class CleanRoomTests(unittest.TestCase):
    def test_build_extract_import_doctor_dev_posture(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            manifest_path = folder / "manifest.json"
            zip_path = folder / "offline-package.zip"
            done = subprocess.run(
                [sys.executable,
                 str(DEPLOY / "offline-package"
                     / "build-offline-package.py"),
                 "--repo", str(ROOT),
                 "--manifest", str(manifest_path),
                 "--out", str(zip_path), "--dev"],
                capture_output=True, text=True, timeout=300)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            unpacked = folder / "unpacked"
            with zipfile.ZipFile(zip_path) as archive:
                self.assertNotIn(
                    "deployment/checksums.sha256", archive.namelist())
                archive.extractall(unpacked)
            done = subprocess.run(
                [sys.executable,
                 str(DEPLOY / "offline-package"
                     / "verify-offline-package.py"),
                 str(unpacked / "manifest.json"),
                 "--root", str(unpacked), "--dev"],
                capture_output=True, text=True, timeout=300)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            # Import soc/doctor/backup from the extracted tree only
            # and run doctor in development posture: no FAIL.
            probe = (
                "import json, soc, soc.backup, soc.doctor\n"
                "result = soc.doctor.run_doctor(\n"
                f"    {str(unpacked)!r}, check_port_available=False,\n"
                "    environ={})\n"
                "print(json.dumps(result))\n")
            env = dict(os.environ, PYTHONPATH=str(unpacked / "src"))
            env.pop("SOC_MODE", None)
            done = subprocess.run(
                [sys.executable, "-c", probe],
                capture_output=True, text=True, env=env, timeout=300,
                cwd=str(folder))
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            result = json.loads(done.stdout.strip().splitlines()[-1])
            fails = [c for c in result["checks"]
                     if c["status"] == "fail"]
            self.assertEqual(fails, [], result["checks"])
            self.assertEqual(result["mode"], "development")

    def test_stdlib_ast_scan_src_and_deployment(self):
        stdlib = set(sys.stdlib_module_names) | {"__future__", "soc"}
        offenders = []
        files = sorted((ROOT / "src").rglob("*.py")) + sorted(
            DEPLOY.rglob("*.py"))
        self.assertTrue(files)
        for path in files:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    names = [node.module or ""]
                for name in names:
                    top = name.split(".")[0]
                    if top and top not in stdlib:
                        offenders.append(f"{path.name}: {name}")
        self.assertEqual(offenders, [])
        data = tomllib.loads(
            (ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(data["project"]["dependencies"], [])


class DoctorPreflightTests(unittest.TestCase):
    def test_stdlib_scan_covers_deployment_scripts(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = fake_repo(tmp)
            (repo / "deployment" / "tool.py").write_text(
                "import requests\n")
            check = doctor.check_stdlib_only(repo)
            self.assertEqual(check["status"], "fail", check)

    def test_extra_unlisted_file_fails_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "a.txt").write_text("hello")
            digest = hashlib.sha256(b"hello").hexdigest()
            manifest = root / "checksums.sha256"
            manifest.write_text(f"{digest}  src/a.txt\n")
            self.assertEqual(
                doctor.check_manifest_hashes(root, manifest)["status"],
                "pass")
            (root / "src" / "evil.py").write_text("x = 1\n")
            check = doctor.check_manifest_hashes(root, manifest)
            self.assertEqual(check["status"], "fail", check)
            self.assertIn("evil.py", check["detail"])

    def test_package_tree_uses_offline_manifest_not_stale_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = fake_repo(tmp)
            manifest = BUILD.build_manifest(
                repo, slots_file(tmp, [present_slot(tmp)]))
            zip_path = Path(tmp) / "package.zip"
            BUILD.create_zip(repo, manifest, zip_path)
            unpacked = Path(tmp) / "unpacked"
            with zipfile.ZipFile(zip_path) as archive:
                archive.extractall(unpacked)
            # A stale source-tree checksum list carried in by hand
            # names files the package does not carry; the offline
            # manifest.json is authoritative in a package tree.
            (unpacked / "deployment").mkdir(exist_ok=True)
            (unpacked / "deployment" / "checksums.sha256").write_text(
                "0" * 64 + "  tests/x.txt\n")
            check = doctor.check_manifest_hashes(unpacked, None)
            self.assertNotEqual(check["status"], "fail", check)

    def test_dependency_manifest_pins_pythonpath_install(self):
        check = doctor.check_dependency_manifest(ROOT)
        self.assertEqual(check["status"], "pass", check)
        self.assertIn("PYTHONPATH", check["detail"])
        self.assertIn("setuptools", check["detail"])
        text = (DEPLOY / "package-manifest.txt").read_text()
        self.assertIn("PYTHONPATH", text)
        self.assertIn("setuptools", text)

    def test_preflight_lab_cases_fail_closed(self):
        config = {"mode": "laboratory", "bind_host": "192.0.2.10",
                  "proxmox": {"token": "CONFIGURE"}}
        self.assertEqual(
            doctor.check_config_slots(config, None, True)["status"],
            "fail")
        self.assertEqual(
            doctor.check_tls(config, {}, host="192.0.2.10",
                             laboratory=True)["status"], "fail")
        checks = doctor.check_database(Path("/nonexistent/soc.db"), True)
        self.assertEqual(checks[0]["status"], "fail")
        gates = doctor.check_lab_gates(config, None, "192.0.2.10", True)
        self.assertTrue(any(c["status"] == "fail" for c in gates))


class BackupRestoreIntegrityTests(unittest.TestCase):
    def test_populated_backup_restore_and_strict_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            make_db(folder / "soc.db", rows=5)
            result = backup_module.create_backup(
                folder / "soc.db", folder / "backup.db")
            self.assertEqual(result["tables"]["events"], 5)
            restored = backup_module.restore_backup(
                folder / "backup.db", folder / "restored.db")
            self.assertEqual(restored["total_rows"], 5)
            # Strict by default: deleting the manifest must not turn
            # an unverifiable file into a restorable one.
            backup_module.manifest_path_for(
                folder / "backup.db").unlink()
            with self.assertRaises(ValueError):
                backup_module.restore_backup(
                    folder / "backup.db", folder / "out.db")
            self.assertFalse((folder / "out.db").exists())
            # The explicit opt-out remains for a known-good file.
            backup_module.restore_backup(
                folder / "backup.db", folder / "out.db",
                require_manifest=False)
            self.assertTrue((folder / "out.db").is_file())

    def test_corrupt_backup_rejected_destination_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            make_db(folder / "soc.db")
            backup_module.create_backup(
                folder / "soc.db", folder / "backup.db")
            data = bytearray((folder / "backup.db").read_bytes())
            for index in range(len(data) // 2, len(data) // 2 + 64):
                data[index] ^= 0xFF
            (folder / "backup.db").write_bytes(bytes(data))
            target = folder / "restored.db"
            target.write_bytes(b"sentinel")
            with self.assertRaises(ValueError):
                backup_module.restore_backup(
                    folder / "backup.db", target, overwrite=True)
            self.assertEqual(target.read_bytes(), b"sentinel")


@unittest.skipUnless(POSIX, "POSIX scripts")
class ShellBackupRestoreTests(unittest.TestCase):
    def run_script(self, name, data, *args):
        env = dict(os.environ, SOC_DATA_DIR=str(data))
        return subprocess.run(
            ["bash", str(DEPLOY / name), *args],
            capture_output=True, text=True, env=env, timeout=120)

    def make_archive(self, folder, members):
        archive = Path(folder) / "backup.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            for name, path in members:
                tf.add(path, arcname=name)
        return archive

    def test_backup_sh_leaves_no_snapshot_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            make_db(data / "soc.db")
            (data / "soc.env").write_text("SOC_HOST=127.0.0.1\n")
            done = self.run_script("backup.sh", data)
            self.assertEqual(done.returncode, 0, done.stderr)
            leftovers = sorted(
                p.name for p in (data / "backups").iterdir())
            self.assertEqual(len(leftovers), 1, leftovers)
            self.assertTrue(leftovers[0].endswith(".tar.gz"))

    def _live_data(self, folder):
        data = Path(folder) / "data"
        data.mkdir()
        make_db(data / "soc.db", rows=1)
        (data / "soc.env").write_text("SOC_HOST=live\n")
        return data

    def _snapshot(self, folder, corrupt=False, manifest=True):
        make_db(Path(folder) / "source.db", rows=4)
        backup_module.create_backup(
            Path(folder) / "source.db",
            Path(folder) / "soc-20270102.db")
        if corrupt:
            path = Path(folder) / "soc-20270102.db"
            data = bytearray(path.read_bytes())
            for index in range(len(data) // 2, len(data) // 2 + 64):
                data[index] ^= 0xFF
            path.write_bytes(bytes(data))
        members = [("soc-20270102.db", Path(folder) / "soc-20270102.db")]
        if manifest:
            members.append((
                "soc-20270102.db.manifest.json",
                Path(folder) / "soc-20270102.db.manifest.json"))
        env_file = Path(folder) / "new.env"
        env_file.write_text("SOC_HOST=restored\n")
        members.append(("soc.env", env_file))
        return self.make_archive(folder, members)

    def assert_live_untouched(self, data):
        self.assertEqual((data / "soc.env").read_text(), "SOC_HOST=live\n")
        conn = sqlite3.connect(data / "soc.db")
        try:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                1)
        finally:
            conn.close()

    def test_restore_sh_verifies_before_touching_live_state(self):
        for kwargs in ({"corrupt": True}, {"manifest": False}):
            with tempfile.TemporaryDirectory() as tmp:
                data = self._live_data(tmp)
                archive = self._snapshot(tmp, **kwargs)
                done = self.run_script(
                    "restore.sh", data, str(archive), "--apply")
                self.assertNotEqual(done.returncode, 0, done.stdout)
                self.assert_live_untouched(data)

    def test_restore_sh_refuses_raw_database_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = self._live_data(tmp)
            raw = Path(tmp) / "raw.db"
            make_db(raw, rows=9)
            env_file = Path(tmp) / "new.env"
            env_file.write_text("SOC_HOST=restored\n")
            for member in ("soc.db", "nested/soc.db", "soc.db-wal",
                           "other.db"):
                archive = self.make_archive(
                    tmp, [(member, raw), ("soc.env", env_file)])
                done = self.run_script(
                    "restore.sh", data, str(archive), "--apply")
                self.assertNotEqual(
                    done.returncode, 0, f"{member}: {done.stdout}")
                self.assert_live_untouched(data)

    def test_restore_sh_good_archive_restores(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = self._live_data(tmp)
            archive = self._snapshot(tmp)
            done = self.run_script(
                "restore.sh", data, str(archive), "--apply")
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertEqual(
                (data / "soc.env").read_text(), "SOC_HOST=restored\n")
            conn = sqlite3.connect(data / "soc.db")
            try:
                self.assertEqual(
                    conn.execute(
                        "SELECT COUNT(*) FROM events").fetchone()[0], 4)
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
