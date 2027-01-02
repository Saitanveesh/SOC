"""SIMULATED scale test: insert, correlation, detection, queries.

Generates a deterministic synthetic workload of N normalized records
(10k / 100k / 1M are the interesting sizes), spread over many
exercises, instances and users so correlation groups stay bounded
the way a multi-exercise lab store would, then measures:

- batched generation + insert throughput (events/second),
- full correlation (fetch + correlate + store alerts),
- full detection evaluation with the built-in rule pack,
- an incremental batch (default 1,000 new records) through
  ``run_correlation_incremental`` and ``evaluate_incremental``
  after the watermarks are caught up, including how many records
  each incremental run actually examined (the no-full-scan proof),
- filtered query latency p50/p95, database size and peak RSS.

Everything is SIMULATED on this machine with a temporary database;
it is not a measurement of the college lab or of any real tool.
Run:

    PYTHONPATH=src python3 benchmarks/scale_test.py 100000
    PYTHONPATH=src python3 benchmarks/scale_test.py --events 1000000 --json
"""

from __future__ import annotations

import argparse
import json
import random
try:
    import resource
except ImportError:  # Windows has no resource module
    resource = None  # type: ignore[assignment]
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from soc.correlation import correlate, run_correlation_incremental  # noqa: E402
from soc.detection import DetectionEngine  # noqa: E402
from soc.storage import EventStore  # noqa: E402

_BASE_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)
# Two seconds of simulated time per record across the whole store.
_STEP_SECONDS = 2


def _severity(rng: random.Random) -> str:
    roll = rng.random()
    if roll < 0.50:
        return "info"
    if roll < 0.80:
        return "low"
    if roll < 0.90:
        return "medium"
    if roll < 0.95:
        return "high"
    return "critical"


class _Generator:
    """Deterministic synthetic records, generated in batches."""

    def __init__(self, total: int, seed: int) -> None:
        self.rng = random.Random(seed)
        self.exercises = max(5, min(100, total // 2000))
        self.users = max(20, min(1000, total // 100))
        self.index = 0

    def batch(self, count: int) -> list[dict]:
        records = []
        for _ in range(count):
            records.append(self._record(self.index))
            self.index += 1
        return records

    def _record(self, index: int) -> dict:
        rng = self.rng
        exercise_number = index % self.exercises
        exercise_id = f"EX-SCALE-{exercise_number:03d}"
        instance_id = f"PTI-{exercise_number % 10:02d}"
        timestamp = (
            _BASE_TIME + timedelta(seconds=index * _STEP_SECONDS)
        ).isoformat()
        event_id = f"SCALE-{index:08d}"
        # A deterministic auth-failure burst every ~1,000 records so
        # correlation and detection have real clusters at any scale.
        if index >= 3 and index % 997 < 3:
            burst = index // 997
            return {
                "kind": "endpoint_event",
                "event_id": event_id,
                "exercise_id": f"EX-SCALE-{burst % self.exercises:03d}",
                "instance_id": f"PTI-{(burst % self.exercises) % 10:02d}",
                "timestamp": timestamp,
                "role": "victim",
                "event_type": "authentication_failure",
                "summary": "SIMULATED failed login",
                "severity": "low",
                "user": f"user-{burst % self.users:04d}",
                "source": "wazuh",
                "synthetic": True,
            }
        roll = rng.random()
        if roll < 0.30:
            dns = rng.random() < 0.15
            return {
                "kind": "network_event",
                "event_id": event_id,
                "exercise_id": exercise_id,
                "instance_id": instance_id,
                "timestamp": timestamp,
                "source_role": "attacker",
                "destination_role": "victim",
                "protocol": "udp" if dns else "tcp",
                "destination_port": 53 if dns else 443,
                "summary": (
                    "SIMULATED dns query" if dns
                    else "SIMULATED network event"
                ),
                "severity": _severity(rng),
                "source": "suricata" if rng.random() < 0.5 else "zeek",
                "synthetic": True,
            }
        auth = rng.random() < 0.03
        powershell = rng.random() < 0.01
        record = {
            "kind": "endpoint_event",
            "event_id": event_id,
            "exercise_id": exercise_id,
            "instance_id": instance_id,
            "timestamp": timestamp,
            "role": "victim",
            "event_type": (
                "authentication_failure" if auth else "process_start"
            ),
            "summary": (
                "SIMULATED failed login" if auth
                else "SIMULATED powershell process" if powershell
                else "SIMULATED endpoint event"
            ),
            "severity": "low" if auth else _severity(rng),
            "user": f"user-{rng.randrange(self.users):04d}",
            "source": "wazuh" if rng.random() < 0.5 else "sysmon",
            "synthetic": True,
        }
        if powershell:
            record["process_name"] = "powershell.exe"
        return record


def _rss_peak_mb() -> float:
    # ru_maxrss is kilobytes on Linux (this project's platform).
    if resource is None:
        return 0.0
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


def _percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    position = min(len(ordered) - 1, int(fraction * len(ordered)))
    return ordered[position]


def run_scale(
    events: int,
    *,
    seed: int = 20260101,
    batch_size: int = 5000,
    incremental_events: int = 1000,
    query_repeats: int = 50,
    tmp_dir: str | Path | None = None,
) -> dict:
    """Run one SIMULATED scale in a temporary store; return metrics."""
    if events < 100:
        raise ValueError("events must be at least 100")
    generator = _Generator(events, seed)
    if tmp_dir is not None:
        Path(tmp_dir).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="soc-scale-sim-", dir=tmp_dir
    ) as tmp:
        db_path = Path(tmp) / "scale-sim.db"
        store = EventStore(db_path)
        engine = DetectionEngine(db_path)
        try:
            engine.seed_builtin_rules()

            generation_seconds = 0.0
            insert_seconds = 0.0
            imported = duplicates = rejected = 0
            remaining = events
            while remaining > 0:
                count = min(batch_size, remaining)
                start = time.perf_counter()
                records = generator.batch(count)
                generation_seconds += time.perf_counter() - start
                start = time.perf_counter()
                outcome = store.insert_many(records)
                insert_seconds += time.perf_counter() - start
                imported += outcome["imported"]
                duplicates += outcome["duplicates"]
                rejected += len(outcome["rejected"])
                remaining -= count

            # Full correlation: fetch everything, correlate, store.
            start = time.perf_counter()
            all_records = [
                record for _rowid, record in store.records_after(0)
            ]
            alerts = correlate(all_records)
            corr_outcome = store.insert_many(alerts)
            full_correlation_seconds = time.perf_counter() - start
            full_records = len(all_records)
            del all_records, alerts

            start = time.perf_counter()
            detection = engine.evaluate(store)
            detection_seconds = time.perf_counter() - start

            # Catch the incremental pipelines up, then add one batch.
            caught_up = store.max_rowid()
            store.set_watermark("correlation", caught_up)
            store.set_watermark("detection", caught_up)
            start = time.perf_counter()
            outcome = store.insert_many(
                generator.batch(incremental_events)
            )
            incremental_insert_seconds = time.perf_counter() - start

            start = time.perf_counter()
            incremental_corr = run_correlation_incremental(store)
            incremental_correlation_seconds = time.perf_counter() - start

            start = time.perf_counter()
            incremental_det = engine.evaluate_incremental(store)
            incremental_detection_seconds = time.perf_counter() - start

            query_times_ms = []
            for repeat in range(query_repeats):
                exercise = (
                    f"EX-SCALE-{repeat % generator.exercises:03d}"
                )
                start = time.perf_counter()
                store.query(
                    kind="network_event",
                    exercise_id=exercise,
                    min_severity="medium",
                    limit=100,
                )
                query_times_ms.append(
                    (time.perf_counter() - start) * 1000.0
                )
            total_stored = store.count_events()
        finally:
            engine.close()
            store.close()
        db_bytes = sum(
            path.stat().st_size
            for path in (
                db_path,
                Path(str(db_path) + "-wal"),
                Path(str(db_path) + "-shm"),
            )
            if path.exists()
        )
    return {
        "label": "SIMULATED",
        "events": events,
        "seed": seed,
        "exercises": generator.exercises,
        "users": generator.users,
        "imported": imported,
        "duplicates": duplicates,
        "rejected": rejected,
        "generation_seconds": round(generation_seconds, 4),
        "insert_seconds": round(insert_seconds, 4),
        "insert_events_per_second": (
            round(events / insert_seconds, 1) if insert_seconds else None
        ),
        "full_correlation_seconds": round(full_correlation_seconds, 4),
        "full_correlation_records": full_records,
        "full_correlation_alerts": corr_outcome["imported"],
        "detection_seconds": round(detection_seconds, 4),
        "detection_events_examined": detection["events_examined"],
        "detection_alerts": detection["alerts_created"],
        "incremental_events": incremental_events,
        "incremental_insert_seconds": round(
            incremental_insert_seconds, 4
        ),
        "incremental_correlation_seconds": round(
            incremental_correlation_seconds, 4
        ),
        "incremental_correlation_records_examined": (
            incremental_corr["records_examined"]
        ),
        "incremental_correlation_new_records": (
            incremental_corr["new_records"]
        ),
        "incremental_correlation_alerts": (
            incremental_corr["alerts_created"]
        ),
        "incremental_detection_seconds": round(
            incremental_detection_seconds, 4
        ),
        "incremental_detection_events_examined": (
            incremental_det["events_examined"]
        ),
        "incremental_detection_alerts": (
            incremental_det["alerts_created"]
        ),
        "query_p50_ms": round(_percentile(query_times_ms, 0.50), 3),
        "query_p95_ms": round(_percentile(query_times_ms, 0.95), 3),
        "total_stored": total_stored,
        "db_size_mb": round(db_bytes / (1024 * 1024), 3),
        "peak_rss_mb": round(_rss_peak_mb(), 1),
    }


def format_table(result: dict) -> str:
    lines = [
        "SIMULATED scale test (synthetic workload, this machine only)",
        (
            f"events={result['events']} seed={result['seed']} "
            f"exercises={result['exercises']} users={result['users']}"
        ),
        "",
        f"{'phase':<34} {'seconds':>10}  detail",
        (
            f"{'insert':<34} {result['insert_seconds']:>10.3f}  "
            f"{result['insert_events_per_second']} ev/s "
            f"(generation {result['generation_seconds']:.3f}s)"
        ),
        (
            f"{'full correlation':<34} "
            f"{result['full_correlation_seconds']:>10.3f}  "
            f"{result['full_correlation_records']} records, "
            f"{result['full_correlation_alerts']} alerts"
        ),
        (
            f"{'full detection':<34} "
            f"{result['detection_seconds']:>10.3f}  "
            f"{result['detection_events_examined']} events, "
            f"{result['detection_alerts']} alerts"
        ),
        (
            f"{'incremental correlation':<34} "
            f"{result['incremental_correlation_seconds']:>10.3f}  "
            f"+{result['incremental_events']} events, examined "
            f"{result['incremental_correlation_records_examined']}, "
            f"{result['incremental_correlation_alerts']} alerts"
        ),
        (
            f"{'incremental detection':<34} "
            f"{result['incremental_detection_seconds']:>10.3f}  "
            f"examined "
            f"{result['incremental_detection_events_examined']}, "
            f"{result['incremental_detection_alerts']} alerts"
        ),
        (
            f"{'query p50/p95':<34} "
            f"{result['query_p50_ms']:>10.3f}  "
            f"p95 {result['query_p95_ms']} ms"
        ),
        (
            f"{'db size / peak RSS':<34} "
            f"{result['db_size_mb']:>10.3f}  "
            f"MB db, {result['peak_rss_mb']} MB RSS, "
            f"{result['total_stored']} stored"
        ),
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "SIMULATED scale test for insert/correlation/detection "
            "(see module docstring)."
        )
    )
    parser.add_argument(
        "events_positional", nargs="?", type=int,
        help="synthetic event count, e.g. 10000, 100000, 1000000",
    )
    parser.add_argument("--events", type=int, default=None)
    parser.add_argument("--seed", type=int, default=20260101)
    parser.add_argument("--batch-size", type=int, default=5000)
    parser.add_argument("--incremental-events", type=int, default=1000)
    parser.add_argument(
        "--tmp-dir", default=None,
        help=(
            "directory for the temporary database (the 1M scale "
            "needs over 1 GB; point this at a real disk if /tmp "
            "is a small tmpfs)"
        ),
    )
    parser.add_argument(
        "--json", action="store_true",
        help="print JSON instead of the table",
    )
    args = parser.parse_args(argv)
    events = args.events or args.events_positional or 10000
    result = run_scale(
        events,
        seed=args.seed,
        batch_size=args.batch_size,
        incremental_events=args.incremental_events,
        tmp_dir=args.tmp_dir,
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(format_table(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
