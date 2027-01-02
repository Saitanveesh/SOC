"""Independent QA end-to-end checks for the integrity cycle.

Written from the QA brief, not from the implementation reports:
the methodology API is exercised through a real HTTP server
subprocess (seeded throwaway demo database), the sealed blinded
mapping is searched for in every response body received before
unblinding, the exported analysis script is run standalone with
``python3 -I``, the offline package is built and verified in
developer mode, backup/restore is drilled, statistics are spot
recomputed against published values, twin per-level accuracy is
checked for honest unavailable handling, and collector chain
tampering is tested on a copy.

Defect D1 (see docs/qa-integrity-report.md): a backup.sh archive
made after the evidence collector has records cannot be restored
by restore.sh, because the archive carries
``evidence-collector/*.sqlite3`` members that restore.sh refuses
as raw database members. The regression test is marked
expected-failure until the lead fixes it.
"""

import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import helpers  # noqa: F401  (path setup)

ROOT = helpers.ROOT
CFG_ALPHA = "cfg-alpha-secret"
CFG_BETA = "cfg-beta-secret"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class HttpQaTests(unittest.TestCase):
    """Methodology API through a real HTTP server subprocess."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = str(Path(cls.tmp.name) / "soc.db")
        cls.env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        seed = subprocess.run(
            [sys.executable, "-m", "soc", "seed-demo", "--db", cls.db],
            cwd=ROOT, env=cls.env, capture_output=True, text=True)
        assert seed.returncode == 0, seed.stderr
        cls.port = free_port()
        cls.bodies = []  # (label, text) for sealed-mapping search
        cls.cookies = {}
        cls._start_server()
        for username in ("admin", "analyst", "viewer"):
            status, headers, _ = cls._request(
                None, "POST", "/api/login",
                {"username": username,
                 "password": f"demo-{username}-change-me"},
                record=False)
            assert status == 200, username
            cls.cookies[username] = headers["Set-Cookie"].split(";")[0]

    @classmethod
    def tearDownClass(cls):
        cls._stop_server()
        cls.tmp.cleanup()

    @classmethod
    def _start_server(cls):
        cls.server = subprocess.Popen(
            [sys.executable, "-m", "soc", "serve", "--db", cls.db,
             "--host", "127.0.0.1", "--port", str(cls.port)],
            cwd=ROOT, env=cls.env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{cls.port}/", timeout=2)
                return
            except Exception:
                time.sleep(0.2)
        raise AssertionError("server did not start")

    @classmethod
    def _stop_server(cls):
        cls.server.terminate()
        try:
            cls.server.wait(timeout=5)
        except Exception:
            cls.server.kill()

    @classmethod
    def _request(cls, user, method, path, body=None, record=True):
        headers = {"Content-Type": "application/json"}
        if user:
            headers["Cookie"] = cls.cookies[user]
        req = urllib.request.Request(
            f"http://127.0.0.1:{cls.port}{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                status, hdrs = resp.status, dict(resp.headers)
                text = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status, hdrs = exc.code, dict(exc.headers)
            text = exc.read().decode("utf-8", "replace")
        if record:
            cls.bodies.append((f"{user} {method} {path}", text))
        return status, hdrs, text

    @classmethod
    def call(cls, user, method, path, body=None, record=True):
        status, _, text = cls._request(user, method, path, body, record)
        try:
            return status, json.loads(text)
        except ValueError:
            return status, {}

    def assert_no_sealed_leak(self, bodies):
        for label, text in bodies:
            for cfg in (CFG_ALPHA, CFG_BETA):
                self.assertNotIn(
                    cfg, text,
                    f"sealed config identity leaked in {label}")

    def test_rbac_matrix_analyst_viewer_anonymous_denied(self):
        writes = [
            ("POST", "/api/research/collector/records",
             {"raw": "x", "source": "monitor"}),
            ("POST", "/api/research/protocol",
             {"protocol_id": "qa-denied", "title": "Denied"}),
            ("POST", "/api/research/protocol/qa-denied/freeze", {}),
            ("POST", "/api/research/protocol/qa-denied/amend",
             {"changes": {}, "reason": "r"}),
            ("POST", "/api/research/protocol/qa-denied/approve", {}),
            ("POST",
             "/api/research/protocol/qa-denied/blinded-evaluations",
             {"evaluation_id": "e", "config_ids": ["a", "b"]}),
            ("POST", "/api/research/protocol/qa-denied"
             "/blinded-evaluations/e/scores",
             {"blinded_label": "Condition A", "score": 1}),
            ("POST", "/api/research/protocol/qa-denied"
             "/blinded-evaluations/e/lock", {}),
            ("POST", "/api/research/protocol/qa-denied"
             "/blinded-evaluations/e/unblind", {}),
            ("POST", "/api/research/protocol/qa-denied"
             "/analyst-experience", {"analyst_id": "a1"}),
            ("POST", "/api/research/protocol/qa-denied"
             "/institutional-approvals", {"approval_id": "ap"}),
            ("POST", "/api/research/protocol/qa-denied/consents",
             {"participant_id": "p1", "consent_given": True}),
            ("POST", "/api/research/protocol/qa-denied/outcomes",
             {"id": "o1", "record_type": "negative_result"}),
            ("POST", "/api/research/legitimate-activity",
             {"id": "l1", "description": "d"}),
            ("POST", "/api/research/availability-probes",
             {"id": "pr1", "service": "s", "available": True}),
            ("POST", "/api/research/ground-truth", {"id": "g1"}),
        ]
        reads = [
            "/api/research/collector/records",
            "/api/research/collector/verify",
            "/api/research/protocol",
            "/api/research/protocol/qa-denied",
            "/api/research/protocol/qa-denied/blinded-evaluations/e",
            "/api/research/legitimate-activity",
            "/api/research/availability-probes",
            "/api/research/ground-truth",
        ]
        for user, expected in (("analyst", 403), ("viewer", 403),
                               (None, 401)):
            for method, path, body in writes:
                status, _ = self.call(user, method, path, body)
                self.assertEqual(status, expected, (user, path))
            for path in reads:
                status, _ = self.call(user, "GET", path)
                self.assertEqual(status, expected, (user, path))

    def test_admin_flow_sealed_mapping_and_workspace_counts(self):
        mark = len(self.bodies)
        # Collector: append, write-once, verify.
        for rid in ("qa-col-1", "qa-col-2"):
            status, body = self.call(
                "admin", "POST", "/api/research/collector/records",
                {"raw": f"telemetry {rid}", "source": "monitor",
                 "record_id": rid})
            self.assertEqual(status, 201, body)
            self.assertEqual(len(body["content_hash"]), 64)
        status, _ = self.call(
            "admin", "POST", "/api/research/collector/records",
            {"raw": "overwrite", "source": "monitor",
             "record_id": "qa-col-1"})
        self.assertEqual(status, 400)
        status, body = self.call(
            "admin", "GET", "/api/research/collector/verify")
        self.assertEqual(status, 200)
        self.assertEqual(body["records"], 2)
        self.assertTrue(body["chain"]["valid"], body["chain"])

        # Protocol create + freeze (second freeze refused).
        status, body = self.call(
            "admin", "POST", "/api/research/protocol",
            {"protocol_id": "qa-p", "title": "QA protocol",
             "content": {"primary_outcome": {
                 "outcome_id": "recall", "label": "Recall",
                 "measure": "recall"}, "secondary_outcomes": []}})
        self.assertEqual(status, 201, body)
        status, body = self.call(
            "admin", "POST", "/api/research/protocol/qa-p/freeze", {})
        self.assertEqual(status, 200, body)
        self.assertIn("freeze_hash", body)
        status, _ = self.call(
            "admin", "POST", "/api/research/protocol/qa-p/freeze", {})
        self.assertEqual(status, 400)

        # Blinded evaluation with recognisable config identities:
        # neither identity may appear in ANY response before
        # unblinding, for any role, on any read surface.
        status, body = self.call(
            "admin", "POST",
            "/api/research/protocol/qa-p/blinded-evaluations",
            {"evaluation_id": "e1",
             "config_ids": [CFG_ALPHA, CFG_BETA], "seed": 7})
        self.assertEqual(status, 201, body)
        self.assertNotIn("mapping", body)
        labels = body["blinded_labels"]
        self.assertEqual(len(labels), 2)
        status, _ = self.call(
            "admin", "POST", "/api/research/protocol/qa-p"
            "/blinded-evaluations/e1/unblind", {})
        self.assertEqual(status, 400)  # scores not locked
        status, _ = self.call(
            "admin", "POST", "/api/research/protocol/qa-p"
            "/blinded-evaluations/e1/scores",
            {"blinded_label": "Condition Z", "analyst_id": "a1",
             "score": 3})
        self.assertEqual(status, 400)
        for label in labels:
            status, _ = self.call(
                "admin", "POST", "/api/research/protocol/qa-p"
                "/blinded-evaluations/e1/scores",
                {"blinded_label": label, "analyst_id": "a1",
                 "score": 4})
            self.assertEqual(status, 201)
        for user in ("admin", "analyst", "viewer", None):
            for path in ("/api/research/workspace",
                         "/api/research/methodology",
                         "/api/research", "/api/research/export",
                         "/api/research/protocol",
                         "/api/research/protocol/qa-p",
                         "/api/research/protocol/qa-p"
                         "/blinded-evaluations/e1",
                         "/api/research/collector/records",
                         "/api/research/collector/verify",
                         "/api/research/legitimate-activity",
                         "/api/research/availability-probes",
                         "/api/audit", "/api/overview"):
                self.call(user, "GET", path)
        self.assert_no_sealed_leak(self.bodies[mark:])

        # Lock, then restart the server: the sealed mapping must
        # survive persistence and still not leak before unblind.
        status, _ = self.call(
            "admin", "POST", "/api/research/protocol/qa-p"
            "/blinded-evaluations/e1/lock", {})
        self.assertEqual(status, 200)
        status, _ = self.call(
            "admin", "POST", "/api/research/protocol/qa-p"
            "/blinded-evaluations/e1/scores",
            {"blinded_label": labels[0], "analyst_id": "a1",
             "score": 1})
        self.assertEqual(status, 400)  # locked
        self._stop_server()
        self._start_server()
        mark = len(self.bodies)
        for path in ("/api/research/workspace",
                     "/api/research/protocol/qa-p",
                     "/api/research/export"):
            self.call("admin", "GET", path)
        self.assert_no_sealed_leak(self.bodies[mark:])
        status, body = self.call(
            "admin", "POST", "/api/research/protocol/qa-p"
            "/blinded-evaluations/e1/unblind", {}, record=False)
        self.assertEqual(status, 200, body)
        self.assertEqual(sorted(body["mapping"].values()),
                         [CFG_ALPHA, CFG_BETA])

        # Consent requires a recorded institutional approval.
        status, _ = self.call(
            "admin", "POST", "/api/research/protocol/qa-p/consents",
            {"participant_id": "px", "consent_given": True,
             "method": "written", "approval_id": "nonexistent"})
        self.assertEqual(status, 400)
        for path, payload in (
                ("/institutional-approvals",
                 {"approval_id": "ap1", "institution": "College",
                  "scope": "analyst tasks"}),
                ("/consents",
                 {"participant_id": "p1", "consent_given": True,
                  "method": "written", "approval_id": "ap1"}),
                ("/analyst-experience",
                 {"analyst_id": "a1", "years_experience": 2,
                  "role": "student"}),
                ("/outcomes",
                 {"id": "neg1", "record_type": "negative_result",
                  "experiment_ref": "qa", "data_origin": "pilot",
                  "description": "no improvement observed"})):
            status, body = self.call(
                "admin", "POST", f"/api/research/protocol/qa-p{path}",
                payload, record=False)
            self.assertEqual(status, 201, (path, body))
        status, _ = self.call(
            "admin", "POST", "/api/research/legitimate-activity",
            {"id": "qa-legit-1", "description": "browsing window",
             "data_origin": "pilot"}, record=False)
        self.assertEqual(status, 201)
        status, _ = self.call(
            "admin", "POST", "/api/research/legitimate-activity",
            {"id": "qa-legit-1", "description": "overwrite"},
            record=False)
        self.assertEqual(status, 400)
        status, _ = self.call(
            "admin", "POST", "/api/research/availability-probes",
            {"id": "qa-probe-1", "service": "internal web",
             "phase": "during_response", "available": True},
            record=False)
        self.assertEqual(status, 201)

        # Workspace status is real counts, visible to a viewer.
        status, body = self.call(
            "viewer", "GET", "/api/research/workspace",
            record=False)
        self.assertEqual(status, 200)
        meth = body["methodology"]
        self.assertEqual(meth["evidence_collector"]["records"], 2)
        self.assertTrue(meth["evidence_collector"]["chain"]["valid"])
        self.assertEqual(meth["protocol"]["protocols"], 1)
        self.assertEqual(meth["protocol"]["freeze_status"], "frozen")
        self.assertEqual(meth["blinded_evaluation"]["evaluations"], 1)
        self.assertEqual(meth["blinded_evaluation"]["unblinded"], 1)
        self.assertEqual(
            meth["human_subjects"]["institutional_approvals"], 1)
        self.assertEqual(
            meth["human_subjects"]["participant_consents"], 1)
        self.assertEqual(meth["human_subjects"]["analysts_recorded"], 1)
        self.assertEqual(meth["negative_results"]["count"], 1)
        self.assertEqual(meth["legitimate_activity"]["count"], 1)
        self.assertEqual(meth["availability_impact"]["count"], 1)

    def test_workspace_comparison_count_is_real_d2(self):
        """D2: with no paired trials the workspace must not report
        a comparison. Currently a hardcoded placeholder row
        (fairness unavailable, sample_size 0) is always present,
        so the Research header reads "Comparisons: 1" on a fresh
        database."""
        status, body = self.call(
            "viewer", "GET", "/api/research/workspace",
            record=False)
        self.assertEqual(status, 200)
        real = [c for c in body["comparisons"]
                if c.get("sample_size")]
        self.assertEqual(len(body["comparisons"]), len(real),
                         body["comparisons"])

    def test_http_export_bundle_reproduces_standalone(self):
        status, body = self.call(
            "viewer", "GET", "/api/research/export", record=False)
        self.assertEqual(status, 200)
        files = body["files"]
        for name in ("analysis.py", "dataset.csv", "dataset.json",
                     "headline_statistics.json", "manifest.json",
                     "limitations.txt"):
            self.assertIn(name, files)
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in files.items():
                target = Path(tmp) / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
            run = subprocess.run(
                [sys.executable, "-I", "analysis.py"], cwd=tmp,
                capture_output=True, text=True,
                env={"PATH": os.environ.get("PATH", "")})
            self.assertEqual(run.returncode, 0, run.stderr)
            reproduced = json.loads(run.stdout)
        self.assertEqual(reproduced, body["headline_statistics"])


class ExportReproductionQaTests(unittest.TestCase):
    def test_paired_bundle_headline_reproduces_and_tamper_fails(self):
        from soc.research_export import (reproducible_export_bundle,
                                         verify_bundle)
        records = []
        for i, (base, treat) in enumerate(
                zip([0.80, 0.82, 0.79, 0.81, 0.80],
                    [0.90, 0.91, 0.89, 0.92, 0.90]), 1):
            records.append({"data_origin": "final",
                            "metric": "recall",
                            "condition": "baseline",
                            "pair_id": f"r{i}",
                            "status": "completed", "value": base})
            records.append({"data_origin": "final",
                            "metric": "recall",
                            "condition": "treatment",
                            "pair_id": f"r{i}",
                            "status": "completed", "value": treat})
        bundle = reproducible_export_bundle(
            data_kind="synthetic", dataset=records,
            limitations=["QA fixture; synthetic data only."])
        self.assertTrue(verify_bundle(bundle)["ok"],
                        verify_bundle(bundle))
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in bundle["files"].items():
                target = Path(tmp) / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
            run = subprocess.run(
                [sys.executable, "-I", "analysis.py"], cwd=tmp,
                capture_output=True, text=True,
                env={"PATH": os.environ.get("PATH", "")})
            self.assertEqual(run.returncode, 0, run.stderr)
            reproduced = json.loads(run.stdout)
            self.assertEqual(reproduced,
                             bundle["headline_statistics"])
            # Non-trivial headline: treatment mean is 0.904.
            means = {(g["condition"]): g["mean"]
                     for g in reproduced["groups"]
                     if g["metric"] == "recall"}
            self.assertAlmostEqual(means["treatment"], 0.904,
                                   places=9)
            self.assertAlmostEqual(means["baseline"], 0.804,
                                   places=9)
            # Tampering with the written dataset breaks verification.
            dataset = Path(tmp) / "dataset.json"
            dataset.write_text(
                dataset.read_text(encoding="utf-8").replace(
                    "0.9", "0.1", 1), encoding="utf-8")
            self.assertFalse(verify_bundle(tmp)["ok"])


class OfflinePackageQaTests(unittest.TestCase):
    def test_dev_build_verify_lab_refusal_and_tamper(self):
        build = ROOT / "deployment" / "offline-package" / \
            "build-offline-package.py"
        verify = ROOT / "deployment" / "offline-package" / \
            "verify-offline-package.py"
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "pkg.zip"
            run = subprocess.run(
                [sys.executable, str(build), "--repo", str(ROOT),
                 "--manifest", str(Path(tmp) / "manifest.json"),
                 "--out", str(zip_path), "--dev"],
                cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("NOT ready for the laboratory", run.stdout)
            # Without --dev the same incomplete package fails.
            run = subprocess.run(
                [sys.executable, str(build), "--repo", str(ROOT),
                 "--manifest", str(Path(tmp) / "m2.json"),
                 "--out", str(Path(tmp) / "p2.zip")],
                cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(run.returncode, 1, run.stdout)
            unpacked = Path(tmp) / "unpacked"
            unpacked.mkdir()
            with zipfile.ZipFile(zip_path) as archive:
                names = archive.namelist()
                archive.extractall(unpacked)
            self.assertFalse(any(n.startswith("tests/")
                                 for n in names))
            manifest = str(unpacked / "manifest.json")
            run = subprocess.run(
                [sys.executable, str(verify), manifest,
                 "--root", str(unpacked), "--dev", "--package"],
                cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stdout)
            run = subprocess.run(
                [sys.executable, str(verify), manifest,
                 "--root", str(unpacked), "--package"],
                cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(run.returncode, 1, run.stdout)
            readme = unpacked / "README.md"
            readme.write_text(
                readme.read_text(encoding="utf-8") + "tamper\n",
                encoding="utf-8")
            run = subprocess.run(
                [sys.executable, str(verify), manifest,
                 "--root", str(unpacked), "--dev", "--package"],
                cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(run.returncode, 1, run.stdout)
            self.assertIn("CHECKSUM MISMATCH", run.stdout)


class BackupRestoreQaTests(unittest.TestCase):
    def _data_dir(self, tmp):
        from soc.demo import seed_demo
        from soc.evidence_collector import EvidenceCollector
        data = Path(tmp) / "data"
        data.mkdir()
        seed_demo(str(data / "soc.db"))
        collector = EvidenceCollector(
            data / "evidence-collector", data_kind="synthetic")
        collector.append("telemetry one", source="monitor",
                         record_id="c1")
        collector.append("telemetry two", source="monitor",
                         record_id="c2")
        (data / "soc.env").write_text("EXAMPLE=1\n", encoding="utf-8")
        return data, collector

    def test_python_backup_restore_and_corrupt_refusal(self):
        from soc import backup as backup_module
        with tempfile.TemporaryDirectory() as tmp:
            data, _ = self._data_dir(tmp)
            backup_path = Path(tmp) / "bk.db"
            backup_module.create_backup(data / "soc.db", backup_path)
            report = backup_module.verify_backup(backup_path)
            self.assertTrue(report["ok"], report["errors"])
            dest = Path(tmp) / "elsewhere" / "soc.db"
            result = backup_module.restore_backup(backup_path, dest)
            self.assertTrue(result["ok"])
            # Corrupt copy: verification fails, restore refuses and
            # leaves the destination untouched (absent).
            bad = Path(tmp) / "bad.db"
            shutil.copy(backup_path, bad)
            shutil.copy(str(backup_path) + ".manifest.json",
                        str(bad) + ".manifest.json")
            with open(bad, "r+b") as handle:
                handle.seek(100)
                handle.write(b"XXXX")
            self.assertFalse(
                backup_module.verify_backup(bad)["ok"])
            refused_dest = Path(tmp) / "nope.db"
            with self.assertRaises(ValueError):
                backup_module.restore_backup(bad, refused_dest)
            self.assertFalse(refused_dest.exists())

    def test_shell_backup_with_collector_restores_d1(self):
        """D1: backup.sh archive must be restorable by restore.sh.

        Currently fails: the archive carries
        evidence-collector/*.sqlite3 members, which restore.sh
        refuses as raw database members, so a backup taken after
        the collector has records cannot be restored at all.
        """
        if not sys.platform.startswith("linux"):
            self.skipTest("POSIX shell scripts")
        with tempfile.TemporaryDirectory() as tmp:
            data, collector = self._data_dir(tmp)
            head = collector.head_hash()
            env = dict(os.environ, SOC_DATA_DIR=str(data))
            run = subprocess.run(
                ["bash", "deployment/backup.sh"], cwd=ROOT, env=env,
                capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            archives = list((data / "backups").glob("*.tar.gz"))
            self.assertEqual(len(archives), 1)
            with tarfile.open(archives[0]) as archive:
                members = archive.getnames()
            self.assertTrue(
                any("evidence-collector" in m for m in members),
                members)
            target = Path(tmp) / "restored"
            target.mkdir()
            run = subprocess.run(
                ["bash", "deployment/restore.sh", str(archives[0]),
                 "--apply"], cwd=ROOT,
                env=dict(os.environ, SOC_DATA_DIR=str(target)),
                capture_output=True, text=True)
            self.assertEqual(run.returncode, 0,
                             run.stdout + run.stderr)
            from soc.evidence_collector import EvidenceCollector
            restored = EvidenceCollector(
                target / "evidence-collector", data_kind="synthetic")
            self.assertEqual(restored.count(), 2)
            self.assertEqual(restored.head_hash(), head)
            self.assertTrue(restored.verify_chain()["valid"])


class CollectorTamperQaTests(unittest.TestCase):
    def test_chain_tamper_detected_on_copy(self):
        from soc.evidence_collector import EvidenceCollector
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "collector"
            collector = EvidenceCollector(source,
                                          data_kind="synthetic")
            collector.append("line one", source="monitor",
                             record_id="c1")
            collector.append("line two", source="monitor",
                             record_id="c2")
            head = collector.head_hash()
            cases = [
                ("raw edit",
                 "UPDATE ec_records SET raw='forged' "
                 "WHERE sequence=1", False),
                ("source edit",
                 "UPDATE ec_records SET source='attacker' "
                 "WHERE sequence=2", False),
                ("hash edit",
                 "UPDATE ec_records SET entry_hash='00' "
                 "WHERE sequence=1", False),
                # Tail truncation is invisible to the chain alone
                # (documented in the verify detail) but detected
                # against an externally recorded head/count.
                ("delete tail",
                 "DELETE FROM ec_records WHERE sequence=2", True),
            ]
            for label, sql, chain_alone_valid in cases:
                copy = Path(tmp) / ("copy-" + label.replace(" ", "-"))
                shutil.copytree(source, copy)
                conn = sqlite3.connect(
                    copy / "evidence_collector.sqlite3")
                # A tamperer with file access drops write-once
                # triggers first; the hash chain must still catch it.
                for (trigger,) in conn.execute(
                        "SELECT name FROM sqlite_master "
                        "WHERE type='trigger'").fetchall():
                    conn.execute(f'DROP TRIGGER "{trigger}"')
                conn.execute(sql)
                conn.commit()
                conn.close()
                tampered = EvidenceCollector(copy,
                                             data_kind="synthetic")
                result = tampered.verify_chain()
                self.assertEqual(result["valid"], chain_alone_valid,
                                 (label, result))
                anchored = tampered.verify_chain(
                    expected_head_hash=head, expected_count=2)
                self.assertFalse(anchored["valid"], (label, anchored))


class StatisticsTwinQaTests(unittest.TestCase):
    def test_statistics_against_published_values(self):
        from soc.statistics_engine import (
            cohen_dz, cohen_kappa, mean_ci, normal_ppf,
            paired_t_test, percentile, sign_test, t_ppf,
            wilcoxon_signed_rank)
        self.assertAlmostEqual(t_ppf(0.975, 10),
                               2.2281388519649385, places=9)
        self.assertAlmostEqual(t_ppf(0.975, 1),
                               12.706204736174696, places=9)
        self.assertAlmostEqual(normal_ppf(0.975),
                               1.959963984540054, places=12)
        self.assertAlmostEqual(percentile([1, 2, 3, 4], 25), 1.75)
        # R sleep data, t.test(extra ~ group, paired=TRUE):
        # t = 4.0621, df = 9, p = 0.002833, mean difference 1.58.
        g1 = [0.7, -1.6, -0.2, -1.2, -0.1, 3.4, 3.7, 0.8, 0.0, 2.0]
        g2 = [1.9, 0.8, 1.1, 0.1, -0.1, 4.4, 5.5, 1.6, 4.6, 3.4]
        result = paired_t_test(g1, g2)
        self.assertAlmostEqual(result["mean_difference"], 1.58,
                               places=9)
        self.assertAlmostEqual(result["t_statistic"], 4.0621276834,
                               places=6)
        self.assertAlmostEqual(result["p_value"], 0.0028328902,
                               places=7)
        self.assertAlmostEqual(cohen_dz([1, 2, 3])["value"], 2.0)
        ci = mean_ci([1, 2, 3, 4, 5])
        self.assertAlmostEqual(ci["low"], 1.0367568385, places=6)
        self.assertAlmostEqual(ci["high"], 4.9632431615, places=6)
        # 2x2 table [[20, 5], [10, 15]]: po=0.7, pe=0.5, k=0.4.
        a = ["y"] * 25 + ["n"] * 25
        b = ["y"] * 20 + ["n"] * 5 + ["y"] * 10 + ["n"] * 15
        self.assertAlmostEqual(cohen_kappa(a, b)["value"], 0.4,
                               places=9)
        wilcoxon = wilcoxon_signed_rank([0, 0, 0, 0], [1, 2, 3, 4])
        self.assertEqual(wilcoxon["w_plus"], 10.0)
        self.assertAlmostEqual(wilcoxon["p_value"], 0.125)
        sign = sign_test([0] * 10, [1] * 9 + [-1])
        self.assertAlmostEqual(sign["p_value"], 0.021484375)

    def test_twin_per_level_unavailable_without_reference(self):
        from soc.twin_analytics import twin_accuracy_by_level
        state = {"entities": [{"id": "vm-1", "type": "vm",
                               "status": "running",
                               "services": ["ssh"]}],
                 "relationships": []}
        result = twin_accuracy_by_level(state, None)
        self.assertFalse(result["available"])
        self.assertEqual(result["status"], "unavailable")
        for level in result["levels"].values():
            self.assertIsNone(level["precision"])
            self.assertIsNone(level["recall"])
            self.assertIsNone(level["f1"])
            self.assertIn("unavailable",
                          level["undefined_reason"])
        # An asserted empty reference is different: precision is a
        # measured 0, recall undefined -- never conflated.
        empty = twin_accuracy_by_level(state, [])
        asset = empty["levels"]["asset"]
        self.assertEqual(asset["precision"], 0.0)
        self.assertIsNone(asset["recall"])
        # Identical reference scores a measured 1.0 per level.
        same = twin_accuracy_by_level(state, state)
        self.assertEqual(same["levels"]["asset"]["precision"], 1.0)
        self.assertEqual(same["levels"]["asset"]["recall"], 1.0)


if __name__ == "__main__":
    unittest.main()
