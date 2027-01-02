"""VM profiles, workstation template, exercise packs, offline package.

These tests cover the laboratory planning templates: the committed
files must validate, unsafe mutations must be refused in plain
English, the synthetic-document generator must stay inside its
target folder, and the offline package must fail laboratory
verification while installer/media slots are still CONFIGURE.
"""

import copy
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

import helpers
from soc.profiles import (
    REQUIRED_PACK_SECTIONS,
    load_exercise_packs,
    load_vm_profiles,
    load_workstation_template,
    pack_section_errors,
    validate_exercise_packs,
    validate_vm_profile,
    validate_workstation,
)

ROOT = helpers.ROOT
VM_PROFILES = ROOT / "automation/templates/vm-profiles"
WORKSTATION = ROOT / "automation/templates/workstation"
PACKS = ROOT / "scenarios/packs"
OFFLINE = ROOT / "deployment/offline-package"


def load_script(name, filename):
    """Import a hyphen-named script as a module (no subprocess)."""
    spec = importlib.util.spec_from_file_location(name, filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


class VmProfileTests(unittest.TestCase):
    def test_committed_profiles_load_and_validate(self):
        profiles = load_vm_profiles(VM_PROFILES)
        self.assertEqual(
            {p["profile_id"] for p in profiles},
            {"windows11-victim", "ubuntu-victim",
             "windows-server-training", "active-directory-lab",
             "internal-web-server", "internal-dns-server",
             "file-server", "employee-workstation"})
        for profile in profiles:
            self.assertEqual(validate_vm_profile(profile), [])
            self.assertEqual(profile["official_media"]["sha256"],
                             "CONFIGURE")
            self.assertFalse(profile["isolation"]["host_sharing"])
            self.assertFalse(profile["isolation"]["external_network"])
            self.assertIn("clean-install", profile["snapshot_plan"])
            self.assertIn("training-baseline",
                          profile["snapshot_plan"])
            self.assertIn(profile["network_segment"],
                          ("exercise", "management", "soc"))

    def test_guest_agents_match_platform(self):
        profiles = {p["profile_id"]: p
                    for p in load_vm_profiles(VM_PROFILES)}
        self.assertEqual(profiles["windows11-victim"]["guest_agents"],
                         ["sysmon", "wazuh-agent"])
        self.assertEqual(
            profiles["windows-server-training"]["guest_agents"],
            ["sysmon", "wazuh-agent"])
        self.assertEqual(profiles["ubuntu-victim"]["guest_agents"],
                         ["auditd", "wazuh-agent"])

    def mutated(self, mutator):
        profile = read_json(VM_PROFILES / "windows11.json")
        mutator(profile)
        return validate_vm_profile(profile)

    def test_resource_ranges_enforced(self):
        self.assertTrue(self.mutated(lambda p: p.update(cpu=0,
                                                        cpu_cores=0)))
        self.assertTrue(self.mutated(lambda p: p.update(cpu=64,
                                                        cpu_cores=64)))
        self.assertTrue(self.mutated(lambda p: p.update(memory_mb=128)))
        self.assertTrue(self.mutated(lambda p: p.update(disk_gb=9999)))
        self.assertTrue(self.mutated(lambda p: p.update(cpu="four",
                                                        cpu_cores="four")))

    def test_media_checksum_must_be_configure_or_hex(self):
        good = "a" * 64
        self.assertEqual(self.mutated(
            lambda p: p["official_media"].update(sha256=good)), [])
        self.assertTrue(self.mutated(
            lambda p: p["official_media"].update(sha256="abc123")))
        self.assertTrue(self.mutated(
            lambda p: p["official_media"].update(filename="../x.iso")))

    def test_product_key_fields_and_values_refused(self):
        errors = self.mutated(lambda p: p.update(product_key="CONFIGURE"))
        self.assertTrue(any("product key" in e for e in errors))
        errors = self.mutated(
            lambda p: p.update(notes=["ABCDE-12345-FGHIJ-67890-KLMNO"]))
        self.assertTrue(any("licence key" in e for e in errors))

    def test_segment_and_isolation_enforced(self):
        self.assertTrue(self.mutated(
            lambda p: p.update(network_segment="internet")))
        self.assertTrue(self.mutated(
            lambda p: p["isolation"].update(host_sharing=True)))
        self.assertTrue(self.mutated(
            lambda p: p["isolation"].update(external_network=True)))
        self.assertTrue(self.mutated(
            lambda p: p.update(snapshot_plan=["clean-install"])))
        self.assertTrue(self.mutated(
            lambda p: p.update(guest_agents=["sysmon"])))

    def test_answer_file_templates_are_placeholders_only(self):
        windows = (VM_PROFILES / "autounattend.xml.template").read_text(
            encoding="utf-8")
        self.assertIn("{{COMPUTER_NAME}}", windows)
        self.assertIn("{{LOCAL_USER_NAME}}", windows)
        self.assertIn("SkipMachineOOBE", windows)
        self.assertNotIn("<ProductKey>", windows)
        self.assertIsNone(re.search(
            r"\b[A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4}\b", windows))
        ubuntu = (VM_PROFILES
                  / "ubuntu-autoinstall-user-data.template").read_text(
                      encoding="utf-8")
        self.assertIn("{{COMPUTER_NAME}}", ubuntu)
        self.assertIn('password: "CONFIGURE"', ubuntu)
        self.assertNotIn("$6$", ubuntu)  # no real password hash
        readme = (VM_PROFILES / "README.md").read_text(encoding="utf-8")
        self.assertIn("checksum", readme.lower())
        self.assertIn("Proxmox", readme)
        self.assertIn("official", readme.lower())


class WorkstationTests(unittest.TestCase):
    def test_committed_template_loads_and_validates(self):
        template = load_workstation_template(
            WORKSTATION / "employee-template.json")
        self.assertEqual(validate_workstation(template), [])
        for user in template["fictional_users"]:
            self.assertTrue(user["fictional"])
            self.assertTrue(user["email"].endswith(".example"))
        for app in template["approved_applications"]:
            self.assertEqual(app["installer_filename"], "CONFIGURE")
            self.assertEqual(app["sha256"], "CONFIGURE")

    def mutated(self, mutator):
        template = read_json(WORKSTATION / "employee-template.json")
        mutator(template)
        return validate_workstation(template)

    def test_real_looking_email_refused(self):
        errors = self.mutated(lambda t: t["fictional_users"][0].update(
            email="aisha@college.edu"))
        self.assertTrue(any(".example" in e for e in errors))

    def test_non_fictional_user_and_bad_app_checksum_refused(self):
        self.assertTrue(self.mutated(
            lambda t: t["fictional_users"][0].update(fictional=False)))
        self.assertTrue(self.mutated(
            lambda t: t["approved_applications"][0].update(
                sha256="not-a-checksum")))
        self.assertEqual(self.mutated(
            lambda t: t["approved_applications"][0].update(
                sha256="b" * 64)), [])

    def test_escaping_folder_and_password_field_refused(self):
        self.assertTrue(self.mutated(
            lambda t: t.update(
                synthetic_document_folders=["../outside"])))
        errors = self.mutated(
            lambda t: t["fictional_users"][0].update(password="x"))
        self.assertTrue(errors)

    def test_generator_writes_labelled_deterministic_documents(self):
        generator = load_script(
            "generate_synthetic_documents",
            WORKSTATION / "generate-synthetic-documents.py")
        template = read_json(WORKSTATION / "employee-template.json")
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "workstation"
            written = generator.generate_documents(target, template)
            self.assertTrue(written)
            for path in written:
                self.assertTrue(
                    str(path).startswith(str(target.resolve())))
                text = path.read_text(encoding="utf-8")
                self.assertTrue(
                    "FICTIONAL" in text or "fictional" in text,
                    path)
            suffixes = {path.suffix for path in written}
            self.assertTrue({".txt", ".md", ".csv"} <= suffixes)
            # Deterministic: a second target gets identical bytes.
            other = Path(tmp) / "again"
            generator.generate_documents(other, template)
            for path in written:
                twin = other / path.relative_to(target.resolve())
                self.assertEqual(path.read_bytes(), twin.read_bytes())
            # Refuses to overwrite without force.
            with self.assertRaises(ValueError):
                generator.generate_documents(target, template)
            generator.generate_documents(target, template, force=True)

    def test_generator_refuses_paths_outside_target(self):
        generator = load_script(
            "generate_synthetic_documents_escape",
            WORKSTATION / "generate-synthetic-documents.py")
        template = read_json(WORKSTATION / "employee-template.json")
        template["synthetic_document_folders"] = ["../escape"]
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "workstation"
            with self.assertRaises(ValueError):
                generator.generate_documents(target, template)
            self.assertFalse((Path(tmp) / "escape").exists())

    def test_setup_scripts_are_dry_run_and_download_nothing(self):
        windows = (WORKSTATION
                   / "setup-workstation-windows.example.ps1").read_text(
                       encoding="utf-8")
        self.assertIn("[switch]$Apply", windows)
        self.assertIn("Dry-run only", windows)
        self.assertIn("CONFIGURE", windows)
        for forbidden in ("Invoke-WebRequest", "Invoke-RestMethod",
                          "Start-BitsTransfer", "New-LocalUser"):
            self.assertNotIn(forbidden, windows)
        ubuntu = (WORKSTATION
                  / "setup-workstation-ubuntu.example.sh").read_text(
                      encoding="utf-8")
        self.assertIn("--apply", ubuntu)
        self.assertIn("Dry-run only", ubuntu)
        for forbidden in ("curl ", "wget ", "apt-get install",
                          "useradd"):
            self.assertNotIn(forbidden, ubuntu)

    @unittest.skipUnless(shutil.which("bash"), "bash not available")
    def test_ubuntu_setup_script_passes_bash_syntax_check(self):
        result = subprocess.run(
            ["bash", "-n",
             str(WORKSTATION / "setup-workstation-ubuntu.example.sh")],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


class ExercisePackTests(unittest.TestCase):
    EXPECTED = {
        "win-failed-logon", "win-suspicious-process", "win-file-change",
        "win-new-local-user", "win-service-stop-start",
        "net-dns-internal", "net-http-training-app",
        "linux-sudo-failure", "linux-ssh-failed-login",
    }

    def test_packs_load_and_are_non_destructive(self):
        packs = load_exercise_packs(PACKS)
        self.assertGreaterEqual(len(packs), 8)
        self.assertEqual({p["scenario_id"] for p in packs},
                         self.EXPECTED)
        for pack in packs:
            self.assertIs(pack["non_destructive"], True)
            self.assertTrue(pack["expected_signals"])
            self.assertTrue((PACKS / pack["pack_file"]).is_file())
        self.assertEqual(validate_exercise_packs(PACKS), [])

    def test_every_pack_has_exact_required_sections(self):
        for pack in load_exercise_packs(PACKS):
            text = (PACKS / pack["pack_file"]).read_text(
                encoding="utf-8")
            self.assertEqual(pack_section_errors(text), [], pack)
            headings = [line[3:].strip() for line in text.splitlines()
                        if line.startswith("## ")]
            self.assertEqual(headings, list(REQUIRED_PACK_SECTIONS),
                             pack["scenario_id"])
            self.assertIn("Signature:", text)
            self.assertIn("Date:", text)
            self.assertIn("training-baseline", text)

    def test_missing_section_and_destructive_flag_refused(self):
        text = (PACKS / "win-failed-logon.md").read_text(
            encoding="utf-8")
        broken = text.replace("## Retest", "## Repeat")
        self.assertTrue(pack_section_errors(broken))
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            index = read_json(PACKS / "index.json")
            index["packs"] = index["packs"][:1]
            index["packs"][0]["non_destructive"] = False
            (folder / "index.json").write_text(
                json.dumps(index), encoding="utf-8")
            shutil.copy(PACKS / index["packs"][0]["pack_file"],
                        folder / index["packs"][0]["pack_file"])
            errors = validate_exercise_packs(folder)
            self.assertTrue(any("non_destructive" in e
                                for e in errors))
            with self.assertRaises(ValueError):
                load_exercise_packs(folder)


class OfflinePackageTests(unittest.TestCase):
    def setUp(self):
        self.build = load_script(
            "build_offline_package",
            OFFLINE / "build-offline-package.py")
        self.verify = load_script(
            "verify_offline_package",
            OFFLINE / "verify-offline-package.py")

    def test_slots_example_covers_required_components(self):
        slots = read_json(OFFLINE / "package-slots.example.json")
        ids = {slot["slot_id"] for slot in slots["slots"]}
        self.assertEqual(ids, {
            "proxmox", "kali", "wazuh", "suricata", "zeek", "sysmon",
            "windows-media", "ubuntu-iso", "windows-server-media",
            "approved-apps", "python", "opnsense"})
        for slot in slots["slots"]:
            self.assertEqual(slot["filename"], "CONFIGURE")
            self.assertEqual(slot["sha256"], "CONFIGURE")

    def fake_repo(self, folder):
        """A tiny repository, so tests never race real edits."""
        repo = Path(folder) / "repo"
        (repo / "src/soc").mkdir(parents=True)
        (repo / "src/soc/profiles.py").write_text(
            "# fictional module\n", encoding="utf-8")
        (repo / "scenarios/packs").mkdir(parents=True)
        (repo / "scenarios/packs/index.json").write_text(
            "{}\n", encoding="utf-8")
        (repo / "README.md").write_text("# Example\n",
                                         encoding="utf-8")
        return repo

    def test_build_and_verify_on_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._build_and_verify(self.fake_repo(tmp))

    def _build_and_verify(self, repo):
        manifest = self.build.build_manifest(repo)
        self.assertTrue(manifest["repo_files"])
        paths = {entry["path"] for entry in manifest["repo_files"]}
        self.assertIn("src/soc/profiles.py", paths)
        self.assertIn("scenarios/packs/index.json", paths)
        self.assertFalse(manifest["complete"])
        self.assertEqual(len(manifest["missing_configure"]), 7)
        # Laboratory mode fails while slots are CONFIGURE.
        failures, warnings, checked = self.verify.verify_manifest(
            manifest, repo)
        self.assertEqual(len(failures), 7)
        self.assertEqual(checked, len(manifest["repo_files"]))
        # Development mode only warns.
        failures, warnings, _ = self.verify.verify_manifest(
            manifest, repo, dev=True)
        self.assertEqual(failures, [])
        self.assertEqual(len(warnings), 12)

    def test_present_slot_and_zip_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            installer = folder / "example-installer.bin"
            installer.write_bytes(b"fictional installer bytes")
            digest = hashlib.sha256(installer.read_bytes()).hexdigest()
            slots = {"slots": [{
                "slot_id": "example", "name": "Example",
                "required": True, "source": "official example",
                "filename": installer.name, "sha256": digest,
                "local_path": str(installer)}]}
            slots_path = folder / "slots.json"
            slots_path.write_text(json.dumps(slots), encoding="utf-8")
            repo = self.fake_repo(folder)
            manifest = self.build.build_manifest(repo, slots_path)
            self.assertTrue(manifest["complete"])
            self.assertEqual(manifest["slots"][0]["status"], "present")
            zip_path = folder / "package.zip"
            self.build.create_zip(repo, manifest, zip_path)
            unpacked = folder / "unpacked"
            with zipfile.ZipFile(zip_path) as archive:
                names = archive.namelist()
                archive.extractall(unpacked)
            self.assertIn("manifest.json", names)
            self.assertIn("slots/example/example-installer.bin", names)
            stored = read_json(unpacked / "manifest.json")
            self.assertNotIn("local_path", stored["slots"][0])
            failures, warnings, _ = self.verify.verify_manifest(
                stored, unpacked, package_root=True)
            self.assertEqual(failures, [])
            self.assertEqual(warnings, [])
            # Tampering with a packaged file is caught.
            target = unpacked / "slots/example/example-installer.bin"
            target.write_bytes(b"tampered")
            failures, _, _ = self.verify.verify_manifest(
                stored, unpacked, package_root=True)
            self.assertTrue(failures)

    def test_checksum_mismatch_slot_is_not_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            installer = folder / "example.bin"
            installer.write_bytes(b"bytes")
            slots = {"slots": [{
                "slot_id": "example", "name": "Example",
                "required": True, "filename": "example.bin",
                "sha256": "c" * 64, "local_path": str(installer)}]}
            slots_path = folder / "slots.json"
            slots_path.write_text(json.dumps(slots), encoding="utf-8")
            manifest = self.build.build_manifest(
                self.fake_repo(folder), slots_path)
            self.assertEqual(manifest["slots"][0]["status"],
                             "checksum_mismatch")
            self.assertFalse(manifest["complete"])


class LaboratoryConfigTests(unittest.TestCase):
    def test_example_is_laboratory_mode_and_unattested(self):
        config = read_json(ROOT / "config/lab-laboratory.example.json")
        self.assertEqual(config["mode"], "laboratory")
        self.assertEqual(config["instance_id"], "PTI-01")
        self.assertEqual(config["exercise_id"], "CONFIGURE")
        self.assertEqual(config["bind_host"], "127.0.0.1")
        self.assertFalse(config["allow_remote_management"])
        for service in ("proxmox", "wazuh"):
            self.assertIn("CONFIGURE", config[service]["base_url"])
            self.assertTrue(config[service]["verify_tls"])
        self.assertEqual(config["proxmox"]["token_env"],
                         "SOC_PROXMOX_TOKEN")
        self.assertEqual(config["wazuh"]["password_env"],
                         "SOC_WAZUH_PASSWORD")
        for source in config["ingestion"]["sources"]:
            self.assertEqual(source["path"], "CONFIGURE")
            self.assertIn(source["format"],
                          ("wazuh", "suricata", "zeek", "sysmon", "linux"))
        attestation = config["isolation"]
        self.assertEqual(attestation["verified_by"], "")
        self.assertEqual(attestation["verified_at"], "")
        for field in ("exercise_network_isolated", "no_internet_route",
                      "no_campus_route", "management_restricted",
                      "firewall_rules_checked"):
            self.assertFalse(attestation["checks"][field], field)

    def test_example_contains_no_secret_values_or_real_addresses(self):
        text = (ROOT / "config/lab-laboratory.example.json").read_text(
            encoding="utf-8")
        config = json.loads(text)

        def walk(value, key=""):
            if isinstance(value, dict):
                for name, item in value.items():
                    walk(item, name)
            elif isinstance(value, list):
                for item in value:
                    walk(item, key)
            elif isinstance(value, str):
                lowered = key.lower()
                if "password" in lowered or "token" in lowered:
                    # Only environment variable names are allowed.
                    self.assertTrue(key.endswith("_env"), key)
                    self.assertRegex(value, r"^[A-Z][A-Z0-9_]+$")
        walk(config)
        addresses = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)
        self.assertEqual(addresses, ["127.0.0.1"])


if __name__ == "__main__":
    unittest.main()
