"""Concurrency tests: parallel writers, ingestion, correlation, API.

Every test asserts exact final counts, so a lost record, a double
store or an escaping ``sqlite3.OperationalError: database is
locked`` fails loudly. Threads start on a barrier to maximise
overlap. Sizes are small; the whole file should run in seconds.
"""

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

import helpers  # noqa: F401  (sets up sys.path)
from soc.correlation import run_correlation
from soc.demo import seed_demo
from soc.ingestion_service import IngestionService
from soc.server import SOCApplication, make_server
from soc.storage import EventStore


def endpoint_event(event_id, minute=0, second=0, **overrides):
    record = {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": "EX-CONC-001",
        "instance_id": "PTI-01",
        "timestamp": f"2026-01-01T10:{minute:02d}:{second:02d}+00:00",
        "role": "victim",
        "event_type": "authentication_failure",
        "summary": "Synthetic failed login",
        "severity": "low",
        "user": "fictional.employee",
        "source": "synthetic",
        "synthetic": True,
    }
    record.update(overrides)
    return record


def run_parallel(workers):
    """Run callables on barrier-synchronised threads; return results.

    Any exception in a worker (including a leaked database-locked
    error) is re-raised as an assertion failure with its identity.
    """
    barrier = threading.Barrier(len(workers))
    results = [None] * len(workers)
    errors = []

    def target(index, fn):
        try:
            barrier.wait(timeout=10)
            results[index] = fn()
        except Exception as exc:  # collected, then asserted below
            errors.append((index, exc))

    threads = [
        threading.Thread(target=target, args=(i, fn))
        for i, fn in enumerate(workers)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not any(t.is_alive() for t in threads), "worker thread hung"
    assert not errors, f"parallel workers failed: {errors!r}"
    return results


class ParallelInsertTests(unittest.TestCase):
    def test_parallel_insert_many_exact_counts_and_dedupe(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "soc.db"
            EventStore(db).close()  # schema first, then race inserts
            shared = [endpoint_event(f"EVT-SHARED-{i}", second=i)
                      for i in range(10)]

            def make_worker(index):
                def work():
                    store = EventStore(db)
                    try:
                        unique = [
                            endpoint_event(
                                f"EVT-W{index}-{i}",
                                minute=i % 60, second=index)
                            for i in range(50)
                        ]
                        return store.insert_many(unique + shared)
                    finally:
                        store.close()
                return work

            outcomes = run_parallel([make_worker(i) for i in range(8)])
            expected_total = 8 * 50 + 10
            self.assertEqual(
                sum(o["imported"] for o in outcomes), expected_total)
            self.assertEqual(
                sum(o["duplicates"] for o in outcomes),
                8 * 60 - expected_total)
            self.assertTrue(all(o["rejected"] == [] for o in outcomes))
            store = EventStore(db)
            try:
                self.assertEqual(store.stats()["total_events"],
                                 expected_total)
            finally:
                store.close()


class ParallelIngestionTests(unittest.TestCase):
    def test_parallel_poll_separate_files_exact_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "soc.db"
            EventStore(db).close()
            services = []
            for index in range(4):
                log = root / f"wazuh-{index}.jsonl"
                lines = []
                for i in range(25):
                    lines.append(json.dumps({
                        "timestamp":
                            f"2026-01-01T10:{i:02d}:00.000+0000",
                        "rule": {"level": 5, "id": "100001",
                                 "description": "Failed login",
                                 "groups": ["authentication_failed"]},
                        "agent": {"name": "fictional-windows-victim"},
                        "data": {"dstuser": f"user-{index}-{i}"},
                    }) + "\n")
                log.write_text("".join(lines), encoding="utf-8")
                services.append(IngestionService(
                    db, EventStore(db),
                    [{"name": f"wazuh-{index}", "format": "wazuh",
                      "path": str(log), "instance_id": "PTI-01",
                      "exercise_id": "EX-CONC-001"}],
                    role_map_provider={
                        "fictional-windows-victim": "victim"},
                ))
            try:
                reports = run_parallel(
                    [svc.poll_once for svc in services])
                self.assertEqual(sum(r["imported"] for r in reports), 100)
                self.assertEqual(sum(r["duplicates"] for r in reports), 0)
                self.assertEqual(sum(r["rejected"] for r in reports), 0)
                # Second parallel poll: offsets mean nothing re-read.
                reports = run_parallel(
                    [svc.poll_once for svc in services])
                self.assertEqual(sum(r["imported"] for r in reports), 0)
                self.assertEqual(sum(r["duplicates"] for r in reports), 0)
            finally:
                for svc in services:
                    svc.close()
                    svc.store.close()
            store = EventStore(db)
            try:
                self.assertEqual(store.stats()["total_events"], 100)
            finally:
                store.close()


class ParallelCorrelationTests(unittest.TestCase):
    def test_parallel_correlation_alerts_stored_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "soc.db"
            store = EventStore(db)
            store.insert_many(
                [endpoint_event(f"EVT-AUTH-{i}", minute=i)
                 for i in range(6)])
            store.close()

            def make_worker():
                def work():
                    own = EventStore(db)
                    try:
                        return run_correlation(
                            own, "PTI-01", "EX-CONC-001")
                    finally:
                        own.close()
                return work

            outcomes = run_parallel([make_worker() for _ in range(4)])
            created = sum(o["alerts_created"] for o in outcomes)
            self.assertGreaterEqual(created, 1)
            store = EventStore(db)
            try:
                alerts = store.query(kind="security_alert", limit=1000)
                # Exactly the alerts the workers claim to have
                # created: no duplicates, none lost.
                self.assertEqual(len(alerts), created)
                self.assertEqual(
                    len({a["alert_id"] for a in alerts}), created)
                # A further run is a pure duplicate pass.
                again = run_correlation(store, "PTI-01", "EX-CONC-001")
                self.assertEqual(again["alerts_created"], 0)
            finally:
                store.close()


class ParallelApiTests(unittest.TestCase):
    def test_parallel_login_reads_and_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "soc.db")
            seed_demo(db)
            app = SOCApplication(db)
            server = make_server("127.0.0.1", 0, app)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever,
                                      daemon=True)
            thread.start()
            try:
                def make_worker(index):
                    def work():
                        def call(method, path, body=None, cookie=""):
                            conn = http.client.HTTPConnection(
                                "127.0.0.1", port, timeout=10)
                            try:
                                headers = {
                                    "Content-Type": "application/json"}
                                if cookie:
                                    headers["Cookie"] = cookie
                                conn.request(
                                    method, path,
                                    json.dumps(body).encode()
                                    if body is not None else None,
                                    headers)
                                response = conn.getresponse()
                                payload = response.read()
                                return (response.status,
                                        dict(response.getheaders()),
                                        json.loads(payload)
                                        if payload else {})
                            finally:
                                conn.close()

                        status, headers, body = call(
                            "POST", "/api/login",
                            {"username": "admin",
                             "password": "demo-admin-change-me"})
                        assert status == 200, body
                        cookie = headers["Set-Cookie"].split(";")[0]
                        for path in ("/api/health", "/api/events",
                                     "/api/assets"):
                            status, _, body = call(
                                "GET", path, cookie=cookie)
                            assert status == 200, (path, body)
                        status, _, body = call(
                            "POST", "/api/assets",
                            {"name": f"conc-victim-{index}",
                             "role": "victim", "instance_id": "PTI-01",
                             "address": f"192.0.2.{50 + index}",
                             "operating_system": "Windows"},
                            cookie=cookie)
                        assert status == 201, body
                        return index
                    return work

                results = run_parallel(
                    [make_worker(i) for i in range(6)])
                self.assertEqual(sorted(results), list(range(6)))
                # All six writes landed exactly once.
                status, headers, _ = self._login(port)
                conn = http.client.HTTPConnection("127.0.0.1", port,
                                                  timeout=10)
                try:
                    conn.request("GET", "/api/assets",
                                 headers={"Cookie": headers})
                    response = conn.getresponse()
                    assets = json.loads(response.read())
                finally:
                    conn.close()
                items = assets.get("items", []) \
                    if isinstance(assets, dict) else assets
                names = [a.get("name") for a in items]
                for index in range(6):
                    self.assertEqual(names.count(f"conc-victim-{index}"), 1)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=10)

    @staticmethod
    def _login(port):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request(
                "POST", "/api/login",
                json.dumps({"username": "admin",
                            "password": "demo-admin-change-me"}).encode(),
                {"Content-Type": "application/json"})
            response = conn.getresponse()
            response.read()
            return (response.status,
                    response.getheader("Set-Cookie").split(";")[0], None)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
