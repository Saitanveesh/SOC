"""Ground-truth security boundary + moderate-scale performance checks.

Security half: the leakage boundary is structural, not just
behavioural -- ground_truth imports nothing from the platform, the
detection-path modules do not import ground_truth, and every public
read on the store demands an evaluation purpose. It also pins the
server RBAC fact the integration lead must wire around (faculty and
analyst share a rank, so ground-truth routes need an explicit
``allowed=`` role tuple, never ``min_role``).

Performance half: twin/correlation/ground-truth spot checks at
moderate scale with generous absolute bounds (roughly two orders of
magnitude above local timings). They exist to catch accidental
quadratic blow-ups, not to benchmark; exact timings are printed by
the test run, not asserted tightly, so they should not flake on a
slow machine. All data is fictional/synthetic.
"""

import ast
import inspect
import threading
import time
import tracemalloc
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc import ground_truth
from soc.correlation import correlate
from soc.ground_truth import (
    AccessRefusedError,
    GroundTruthStore,
    measure_evaluation_call,
)
from soc.research_metrics import resource_use_summary, scalability_summary
from soc.twin import build_twin, update_twin

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "soc"
# Generous bound per operation: local runs are well under a second.
PERF_BOUND_SECONDS = 20.0


def imported_modules(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                names.add(node.module)
            names.update(alias.name for alias in node.names)
    return names


class LeakageBoundaryTests(unittest.TestCase):
    def test_ground_truth_imports_no_platform_module(self):
        imports = imported_modules(SRC / "ground_truth.py")
        platform = {name for name in imports
                    if name == "soc" or name.startswith("soc.")
                    or name in ("detection", "correlation", "twin",
                                "monitoring", "server", "adaptive")}
        self.assertEqual(platform, set())

    def test_detection_path_does_not_import_ground_truth(self):
        # Server/evaluation wiring may import ground_truth; the
        # detection path never may, or answers could leak into the
        # system being measured.
        for module in ("detection.py", "correlation.py", "twin.py",
                       "monitoring.py", "adaptive.py", "ingest.py"):
            with self.subTest(module=module):
                imports = imported_modules(SRC / module)
                self.assertNotIn("ground_truth", imports)
                self.assertNotIn("soc.ground_truth", imports)

    def test_every_public_read_requires_purpose(self):
        for name in ("get_record", "list_records", "summary",
                     "access_log", "compare_to_ground_truth"):
            with self.subTest(method=name):
                params = inspect.signature(
                    getattr(GroundTruthStore, name)).parameters
                self.assertIn("purpose", params)

    def test_public_surface_is_the_documented_one(self):
        self.assertEqual(
            set(ground_truth.__all__),
            {"ALLOWED_SOURCES", "DATA_KINDS", "EVALUATION_PURPOSE",
             "INSTRUCTOR_ROLES", "RECORD_KINDS",
             "VERIFICATION_STATUSES", "AccessRefusedError",
             "GroundTruthError", "GroundTruthStore",
             "measure_evaluation_call"})

    def test_writes_never_echo_payload(self):
        store = GroundTruthStore()
        try:
            meta = store.add_instructor_verified(
                verifier="fictional.instructor",
                payload={"items": ["evt-secret-1"],
                         "note": "fictional answer key"})
            self.assertNotIn("payload", meta)
            self.assertNotIn("evt-secret-1", repr(meta))
            listed = store.list_records(purpose="evaluation")
            self.assertNotIn("evt-secret-1", repr(listed))
        finally:
            store.close()

    def test_sql_metacharacters_are_data_not_syntax(self):
        store = GroundTruthStore()
        try:
            store.add_reference_snapshot(
                payload={"items": ["evt-1"]},
                exercise_id="EX-1' OR '1'='1")
            self.assertEqual(store.list_records(
                purpose="evaluation", exercise_id="EX-1"), [])
            self.assertEqual(len(store.list_records(
                purpose="evaluation",
                exercise_id="EX-1' OR '1'='1")), 1)
            with self.assertRaises(Exception):
                store.get_record("x' OR '1'='1",
                                 purpose="evaluation")
        finally:
            store.close()

    def test_concurrent_writers_and_evaluators(self):
        store = GroundTruthStore()
        errors = []

        def worker(number):
            try:
                meta = store.add_independent_observation(
                    payload={"items": [f"evt-{number}"]},
                    recorded_by=f"fictional.observer{number}")
                result = store.compare_to_ground_truth(
                    [f"evt-{number}"], meta["gt_id"],
                    actor=f"fictional.evaluator{number}")
                assert result["tp"] == 1
                try:
                    store.get_record(meta["gt_id"],
                                     purpose="detection")
                except AccessRefusedError:
                    pass
                else:  # pragma: no cover - failure path
                    errors.append("detection read was allowed")
            except Exception as exc:  # noqa: BLE001 - collected
                errors.append(repr(exc))

        threads = [threading.Thread(target=worker, args=(n,))
                   for n in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        try:
            self.assertEqual(errors, [])
            summary = store.summary(purpose="evaluation")
            self.assertEqual(summary["record_count"], 16)
            log = store.access_log(purpose="evaluation", limit=1000)
            refused = [e for e in log if not e["allowed"]]
            self.assertEqual(len(refused), 16)
        finally:
            store.close()

    def test_server_rbac_fact_for_ground_truth_wiring(self):
        # Pins the wiring constraint: ROLE_RANK gives faculty and
        # analyst the same rank, so a min_role="faculty" (or
        # "analyst") ground-truth route would also admit analysts,
        # and min_role="viewer" would admit viewers. Ground-truth
        # routes must use allowed=("faculty", "admin"). If ranks
        # change, revisit that guidance deliberately.
        from soc.server import ROLE_RANK
        self.assertEqual(ROLE_RANK["faculty"], ROLE_RANK["analyst"])
        self.assertLess(ROLE_RANK["student"], ROLE_RANK["viewer"])
        self.assertLess(ROLE_RANK["analyst"], ROLE_RANK["admin"])


class ResourceHelperTests(unittest.TestCase):
    def test_measure_call_result_duration_and_memory(self):
        def work():
            time.sleep(0.02)
            return [f"fictional-{n}" * 20 for n in range(2000)]

        measured = measure_evaluation_call(work)
        self.assertEqual(len(measured["result"]), 2000)
        self.assertGreaterEqual(measured["duration_seconds"], 0.02)
        self.assertLess(measured["duration_seconds"],
                        PERF_BOUND_SECONDS)
        # The retained result is traced memory still held at return.
        self.assertGreater(measured["memory_delta_bytes"], 0)
        self.assertGreaterEqual(measured["peak_memory_bytes"],
                                measured["memory_delta_bytes"])
        self.assertFalse(tracemalloc.is_tracing())

    def test_measure_call_propagates_and_restores_tracing(self):
        def boom():
            raise RuntimeError("fictional failure")

        with self.assertRaises(RuntimeError):
            measure_evaluation_call(boom)
        self.assertFalse(tracemalloc.is_tracing())
        tracemalloc.start()
        try:
            measured = measure_evaluation_call(lambda: 7)
            self.assertEqual(measured["result"], 7)
            self.assertTrue(tracemalloc.is_tracing())
        finally:
            tracemalloc.stop()

    def test_resource_use_summary_exact_values(self):
        samples = [
            {"cpu_percent": cpu, "memory_mb": mem, "latency_ms": lat}
            for cpu, mem, lat in ((10, 100, 1000), (20, 200, 2000),
                                  (30, 300, 3000), (40, 400, 4000))
        ]
        summary = resource_use_summary(samples, data_kind="synthetic")
        self.assertEqual(summary["sample_count"], 4)
        self.assertEqual(summary["cpu_percent"]["value"], 25.0)
        self.assertEqual(summary["cpu_percent"]["median"], 25.0)
        self.assertEqual(summary["cpu_percent"]["p95"], 40.0)
        self.assertEqual(summary["memory_mb"]["value"], 250.0)
        # latency_ms is converted to duration_seconds.
        self.assertEqual(summary["duration_seconds"]["value"], 2.5)
        missing = resource_use_summary([{"cpu_percent": 5}],
                                       data_kind="synthetic")
        self.assertIsNone(missing["memory_mb"]["value"])
        self.assertTrue(missing["memory_mb"]["undefined_reason"])

    def test_scalability_summary_exact_throughput(self):
        summary = scalability_summary(
            [{"records_processed": 1000, "duration_seconds": 2.0},
             {"records_processed": 4000, "duration_seconds": 4.0}],
            data_kind="synthetic")
        throughputs = [run["throughput"]["value"]
                       for run in summary["runs"]]
        self.assertEqual(throughputs, [500.0, 1000.0])


def auth_failures(count, users=50):
    return [{
        "kind": "endpoint_event", "event_id": f"E{i}",
        "exercise_id": "EX-1", "instance_id": "PTI-01",
        "timestamp": (f"2026-01-01T{10 + i // 3600:02d}:"
                      f"{(i // 60) % 60:02d}:{i % 60:02d}+00:00"),
        "role": "victim", "event_type": "authentication_failure",
        "summary": "Synthetic failed login", "severity": "low",
        "user": f"fictional.user{i % users}", "synthetic": True,
        "source": "synthetic",
    } for i in range(count)]


def network_events(count):
    return [{
        "kind": "network_event", "event_id": f"N{i}",
        "exercise_id": "EX-1", "instance_id": "PTI-01",
        "timestamp": "2026-01-01T10:06:00+00:00",
        "source_role": "attacker", "destination_role": "victim",
        "protocol": "TCP", "destination_port": 443,
        "summary": "Synthetic network event", "severity": "high",
        "source": "suricata", "synthetic": True,
    } for i in range(count)]


class PerformanceSpotCheckTests(unittest.TestCase):
    def test_correlation_at_moderate_scale(self):
        records = auth_failures(20000)
        measured = measure_evaluation_call(correlate, records)
        alerts = measured["result"]
        self.assertGreater(len(alerts), 0)
        # Deterministic: same input, same alert identities.
        again = correlate(records)
        self.assertEqual([a["alert_id"] for a in alerts],
                         [a["alert_id"] for a in again])
        self.assertLess(measured["duration_seconds"],
                        PERF_BOUND_SECONDS)

    def test_twin_build_and_update_at_moderate_scale(self):
        roles = ("attacker", "victim", "monitor", "blue_team")
        assets = [{
            "asset_id": f"A-{i}", "instance_id": "PTI-01",
            "role": roles[i % len(roles)], "name": f"fictional-{i}",
            "host": f"fictional-{i}", "operating_system": "unknown",
            "address": "", "status": "planned",
        } for i in range(200)]
        measured = measure_evaluation_call(
            build_twin, assets, network_events(10000),
            now="2026-01-01T10:10:00+00:00")
        state = measured["result"]
        self.assertGreaterEqual(len(state["nodes"]), 200)
        self.assertLess(measured["duration_seconds"],
                        PERF_BOUND_SECONDS)
        updated = measure_evaluation_call(
            update_twin, state, auth_failures(5000),
            now="2026-01-01T10:11:00+00:00")
        self.assertGreaterEqual(len(updated["result"]["nodes"]), 200)
        self.assertLess(updated["duration_seconds"],
                        PERF_BOUND_SECONDS)

    def test_ground_truth_compare_at_moderate_scale(self):
        store = GroundTruthStore()
        try:
            items = [f"evt-{i}" for i in range(10000)]
            meta = store.add_instructor_verified(
                verifier="fictional.instructor",
                payload={"items": items})
            observed = items[::2] + [f"evt-extra-{i}"
                                     for i in range(1000)]
            measured = measure_evaluation_call(
                store.compare_to_ground_truth, observed, meta["gt_id"])
            result = measured["result"]
            self.assertEqual(
                (result["tp"], result["fp"], result["fn"]),
                (5000, 1000, 5000))
            self.assertLess(measured["duration_seconds"],
                            PERF_BOUND_SECONDS)
        finally:
            store.close()

    def test_ground_truth_many_records_list_and_log(self):
        store = GroundTruthStore()
        try:
            measured = measure_evaluation_call(
                lambda: [store.add_independent_observation(
                    payload={"items": [f"evt-{i}"]},
                    exercise_id="EX-1") for i in range(500)])
            self.assertEqual(len(measured["result"]), 500)
            self.assertLess(measured["duration_seconds"],
                            PERF_BOUND_SECONDS)
            listed = measure_evaluation_call(
                store.list_records, purpose="evaluation",
                exercise_id="EX-1")
            self.assertEqual(len(listed["result"]), 500)
            self.assertLess(listed["duration_seconds"],
                            PERF_BOUND_SECONDS)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
