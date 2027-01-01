"""Reliability tests: kill -9, restart, resume, corrupt inputs.

Small and bounded by design: ephemeral loopback ports, temporary
databases, readiness polling with deadlines (never fixed sleeps
for correctness), and every subprocess is killed in a finally
block. Added suite time should stay in single-digit seconds.
"""

import http.client
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import helpers  # noqa: F401  (sets up sys.path)
from soc.backup import verify_backup
from soc.demo import seed_demo
from soc.ingestion_service import IngestionService
from soc.platform import Platform
from soc.retention import storage_stats
from soc.storage import EventStore

ROOT = Path(__file__).resolve().parents[1]
DEADLINE = 20.0


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(predicate, description, timeout=DEADLINE):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
        except Exception as exc:  # not ready yet; keep polling
            last_error = exc
            value = None
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError(
        f"timed out waiting for {description} (last error: {last_error})")


def http_json(port, method, path, body=None, cookie=""):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"Content-Type": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        conn.request(method, path,
                     json.dumps(body).encode() if body is not None else None,
                     headers)
        response = conn.getresponse()
        payload = response.read()
        return (response.status, dict(response.getheaders()),
                json.loads(payload) if payload else {})
    finally:
        conn.close()


def wazuh_line(minute):
    return json.dumps({
        "timestamp": f"2026-01-01T10:{minute:02d}:00.000+0000",
        "rule": {"level": 5, "id": "100001",
                 "description": "Failed login",
                 "groups": ["authentication_failed"]},
        "agent": {"name": "fictional-windows-victim"},
        "data": {"dstuser": "fictional.employee"},
    }) + "\n"


class SubprocessCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "soc.db"
        self.procs = []
        self.env = dict(os.environ)
        self.env["PYTHONPATH"] = str(ROOT / "src")

    def tearDown(self):
        for proc in self.procs:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)
            if proc.stdout is not None:
                proc.stdout.close()
        self.tmp.cleanup()

    def spawn(self, argv):
        proc = subprocess.Popen(
            argv, cwd=ROOT, env=self.env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.procs.append(proc)
        return proc

    def event_count(self):
        db = sqlite3.connect(f"file:{self.db}?mode=ro", uri=True, timeout=2)
        try:
            return db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            db.close()


class ServerKillRestartTests(SubprocessCase):
    def start_server(self, port):
        proc = self.spawn([
            sys.executable, "-m", "soc", "serve",
            "--db", str(self.db), "--host", "127.0.0.1",
            "--port", str(port),
        ])

        def ready():
            if proc.poll() is not None:
                raise AssertionError(
                    f"server exited early: {proc.stdout.read()}")
            status, _, _ = http_json(
                port, "POST", "/api/login",
                {"username": "admin",
                 "password": "demo-admin-change-me"})
            return status == 200

        wait_for(ready, "server login to succeed")
        return proc

    def login_cookie(self, port):
        status, headers, body = http_json(
            port, "POST", "/api/login",
            {"username": "admin", "password": "demo-admin-change-me"})
        self.assertEqual(status, 200, body)
        return headers["Set-Cookie"].split(";")[0]

    def test_kill9_restart_health_login_and_data_survive(self):
        seed_demo(str(self.db))
        port = free_port()
        proc = self.start_server(port)
        cookie = self.login_cookie(port)
        status, _, health = http_json(port, "GET", "/api/health",
                                      cookie=cookie)
        self.assertEqual(status, 200)
        self.assertTrue(health["integrity"]["ok"], health)
        self.assertIn("services", health)
        self.assertIn("adapters", health)
        # A real write, then an unclean kill (no shutdown hooks).
        status, _, asset = http_json(
            port, "POST", "/api/assets",
            {"name": "reliability-victim", "role": "victim",
             "instance_id": "PTI-01", "address": "192.0.2.99",
             "operating_system": "Windows"},
            cookie=cookie)
        self.assertEqual(status, 201, asset)
        events_before = self.event_count()
        proc.kill()  # SIGKILL
        proc.wait(timeout=10)

        # Database file itself is intact after the kill.
        db = sqlite3.connect(self.db)
        try:
            self.assertEqual(
                db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        finally:
            db.close()

        proc2 = self.start_server(port)
        cookie2 = self.login_cookie(port)
        status, _, health2 = http_json(port, "GET", "/api/health",
                                       cookie=cookie2)
        self.assertEqual(status, 200)
        self.assertTrue(health2["integrity"]["ok"], health2)
        status, _, assets = http_json(port, "GET", "/api/assets",
                                      cookie=cookie2)
        self.assertEqual(status, 200)
        names = {a.get("name") for a in assets.get("items", assets
                                                   if isinstance(assets, list)
                                                   else [])}
        self.assertIn("reliability-victim", names)
        self.assertEqual(self.event_count(), events_before)
        proc2.kill()
        proc2.wait(timeout=10)


class IngestionKillResumeTests(SubprocessCase):
    def test_kill9_offset_resume_no_duplicates(self):
        log = self.root / "wazuh.jsonl"
        log.write_text("".join(wazuh_line(m) for m in range(5)),
                       encoding="utf-8")
        runner = self.root / "run_ingestion.py"
        runner.write_text(
            "import sys\n"
            "from soc.ingestion_service import IngestionService\n"
            "from soc.storage import EventStore\n"
            "db, log = sys.argv[1], sys.argv[2]\n"
            "store = EventStore(db)\n"
            "service = IngestionService(db, store, [{\n"
            "    'name': 'wazuh-test', 'format': 'wazuh', 'path': log,\n"
            "    'instance_id': 'PTI-01', 'exercise_id': 'EX-TEST-001',\n"
            "}], role_map_provider={'fictional-windows-victim': 'victim'})\n"
            "service.run_forever(poll_seconds=0.1)\n",
            encoding="utf-8",
        )
        proc = self.spawn([sys.executable, str(runner),
                           str(self.db), str(log)])
        wait_for(lambda: self.db.exists() and self.event_count() == 5,
                 "first ingestion of 5 lines")
        proc.kill()  # SIGKILL mid-run; offsets must already be saved
        proc.wait(timeout=10)

        # Append two new lines plus an exact repeat of an old one:
        # offset resume must skip the old bytes, and dedupe must
        # absorb the repeated line. Exact total: 7.
        with log.open("a", encoding="utf-8") as handle:
            handle.write(wazuh_line(5))
            handle.write(wazuh_line(6))
            handle.write(wazuh_line(0))
        proc2 = self.spawn([sys.executable, str(runner),
                            str(self.db), str(log)])
        wait_for(lambda: self.event_count() == 7,
                 "resumed ingestion to reach exactly 7 events")
        # Give the poller several more cycles: count must not grow.
        time.sleep(0.6)
        self.assertEqual(self.event_count(), 7)
        proc2.kill()
        proc2.wait(timeout=10)
        db = sqlite3.connect(self.db)
        try:
            offset = db.execute(
                "SELECT offset FROM ingestion_offsets "
                "WHERE source_name = 'wazuh-test'").fetchone()[0]
            self.assertEqual(offset, log.stat().st_size)
            self.assertEqual(
                db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        finally:
            db.close()


class CorruptInputTests(SubprocessCase):
    def test_corrupt_database_plain_errors_from_new_modules(self):
        bad = self.root / "bad.db"
        bad.write_bytes(b"definitely not sqlite" * 20)
        report = verify_backup(bad)
        self.assertFalse(report["ok"])
        self.assertTrue(report["errors"])
        with self.assertRaises(ValueError) as ctx:
            storage_stats(bad)
        self.assertIn("not a readable SQLite database", str(ctx.exception))

    def test_corrupt_config_cli_plain_error_no_traceback(self):
        bad = self.root / "bad.json"
        bad.write_text("{broken json", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-m", "soc", "validate-config", str(bad)],
            cwd=ROOT, env=self.env, capture_output=True, text=True,
            timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not valid", result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stdout + result.stderr)

    def test_corrupt_database_cli_fails_nonzero(self):
        # NOTE: `soc stats` on a corrupt file currently exits with a
        # Python traceback (sqlite3.DatabaseError is not caught in
        # cli.py). That is outside this worker's files; the plain-
        # error fix is reported to the coordinator. Here we only
        # pin the nonzero exit so the failure is never silent.
        bad = self.root / "bad.db"
        bad.write_bytes(b"definitely not sqlite" * 20)
        result = subprocess.run(
            [sys.executable, "-m", "soc", "stats", "--db", str(bad)],
            cwd=ROOT, env=self.env, capture_output=True, text=True,
            timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)


class DegradationTests(unittest.TestCase):
    def test_missing_ingestion_file_is_unavailable_not_healthy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = EventStore(root / "soc.db")
            service = IngestionService(
                root / "soc.db", store,
                [{"name": "gone", "format": "wazuh",
                  "path": str(root / "missing.jsonl"),
                  "instance_id": "PTI-01", "exercise_id": "EX-1"}],
            )
            try:
                report = service.poll_once()
                self.assertEqual(report["imported"], 0)
                health = service.health()
                self.assertEqual(health["status"], "down")
                self.assertFalse(health["connected"])
                self.assertFalse(health["mock"])
                self.assertEqual(health["sources"][0]["state"],
                                 "unavailable")
            finally:
                service.close()
                store.close()

    def test_platform_health_shape_and_unavailable_external(self):
        with tempfile.TemporaryDirectory() as tmp:
            platform = Platform(Path(tmp) / "soc.db")
            try:
                services = platform.check_health(
                    {"wazuh-manager": {"status": "down",
                                       "detail": "connection refused",
                                       "mock": False}})
                by_name = {s["name"]: s for s in services}
                self.assertEqual(by_name["database"]["status"], "healthy")
                self.assertEqual(by_name["wazuh-manager"]["status"], "down")
                # Unsupplied external tools are never reported healthy.
                self.assertNotEqual(by_name["zeek"]["status"], "healthy")
            finally:
                platform.close()


if __name__ == "__main__":
    unittest.main()
