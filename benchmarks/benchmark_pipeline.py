"""Benchmark the offline monitoring pipeline on synthetic logs.

Generates synthetic Wazuh, Suricata and Sysmon log lines in a
temporary folder, imports them through soc.ingest into a temporary
SQLite event store, then measures filtered query latency.

Standard library only, like the rest of the foundation. Run:

    PYTHONPATH=src python3 benchmarks/benchmark_pipeline.py
    PYTHONPATH=src python3 benchmarks/benchmark_pipeline.py --events 100000

The numbers describe this machine and this synthetic mix only. They
exist to answer one question with evidence: is Python fast enough
for one pilot instance (3-4 machines), or is a Rust component
justified? See docs/monitoring-pipeline.md for the recorded run.
"""

from __future__ import annotations

import argparse
import json
import platform
try:
    import resource
except ImportError:  # Windows has no resource module
    resource = None  # type: ignore[assignment]
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from soc.ingest import IngestContext, parse_log_text  # noqa: E402
from soc.storage import EventStore  # noqa: E402

ROLE_MAP = {
    "192.0.2.10": "attacker",
    "192.0.2.20": "victim",
    "198.51.100.30": "monitor",
    "fictional-windows-victim": "victim",
}


def wazuh_lines(count: int) -> str:
    lines = []
    for i in range(count):
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-01-01T10:{i % 60:02d}:{i % 60:02d}.000+0000",
                    "rule": {
                        "level": 5 + (i % 8),
                        "id": "100001",
                        "description": f"Synthetic benchmark event {i}",
                        "groups": ["authentication_failed"],
                    },
                    "agent": {"name": "fictional-windows-victim"},
                    "data": {"dstuser": "fictional.employee"},
                }
            )
        )
    return "\n".join(lines)


def suricata_lines(count: int) -> str:
    lines = []
    for i in range(count):
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-01-01T10:{i % 60:02d}:{i % 60:02d}.000000+0000",
                    "event_type": "alert" if i % 3 == 0 else "flow",
                    "src_ip": "192.0.2.10",
                    "dest_ip": "192.0.2.20",
                    "dest_port": 443,
                    "proto": "TCP",
                    "alert": {
                        "signature_id": 9000001,
                        "signature": f"Synthetic benchmark alert {i}",
                        "severity": 1 + (i % 3),
                    },
                }
            )
        )
    return "\n".join(lines)


def sysmon_lines(count: int) -> str:
    lines = []
    for i in range(count):
        lines.append(
            json.dumps(
                {
                    "@timestamp": f"2026-01-01T10:{i % 60:02d}:{i % 60:02d}.000Z",
                    "winlog": {
                        "event_id": 1 + (i % 22),
                        "computer_name": "fictional-windows-victim",
                        "event_data": {
                            "UtcTime": f"2026-01-01 10:{i % 60:02d}:{i % 60:02d}.000",
                            "Image": "C:\\FictionalApps\\training-app.exe",
                            "User": "FICTIONAL\\fictional.employee",
                            "CommandLine": f"training-app.exe --synthetic {i}",
                        },
                    },
                }
            )
        )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--events",
        type=int,
        default=30_000,
        help="total synthetic log lines across the three formats",
    )
    args = parser.parse_args()
    if args.events < 3:
        parser.error("--events must be at least 3")
    per_format = args.events // 3
    ctx = IngestContext(
        instance_id="PTI-01",
        exercise_id="EX-BENCH-001",
        role_map=ROLE_MAP,
        synthetic=True,
    )
    texts = {
        "wazuh": wazuh_lines(per_format),
        "suricata": suricata_lines(per_format),
        "sysmon": sysmon_lines(per_format),
    }
    total_lines = per_format * 3

    tracemalloc.start()
    started = time.perf_counter()
    records = []
    rejected = 0
    for log_format, text in texts.items():
        result = parse_log_text(text, log_format, ctx)
        records.extend(result.records)
        rejected += len(result.rejected)
    parse_seconds = time.perf_counter() - started

    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "events.db"
        started = time.perf_counter()
        with EventStore(db_path) as store:
            outcome = store.insert_many(records)
        store_seconds = time.perf_counter() - started
        db_size_mb = db_path.stat().st_size / (1024 * 1024)

        with EventStore(db_path) as store:
            started = time.perf_counter()
            for _ in range(20):
                store.query(min_severity="high", limit=100)
                store.query(text="benchmark", limit=100)
                store.stats()
            query_seconds = (time.perf_counter() - started) / 60

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    peak_rss_mb = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
                   if resource else 0.0)

    total_seconds = parse_seconds + store_seconds
    print(f"machine: {platform.machine()}  python: {platform.python_version()}")
    print(f"synthetic log lines: {total_lines} (3 formats, {per_format} each)")
    print(f"records produced: {len(records)}  rejected: {rejected}")
    print(
        f"stored: {outcome['imported']}  duplicates: {outcome['duplicates']}"
    )
    print(f"parse+normalize: {parse_seconds:.2f} s "
          f"({total_lines / parse_seconds:,.0f} lines/s)")
    print(f"sqlite insert:   {store_seconds:.2f} s "
          f"({outcome['imported'] / store_seconds:,.0f} records/s)")
    print(f"total pipeline:  {total_seconds:.2f} s "
          f"({total_lines / total_seconds:,.0f} lines/s)")
    print(f"filtered query+stats average: {query_seconds * 1000:.1f} ms")
    print(f"peak traced memory: {peak_bytes / (1024 * 1024):.1f} MB")
    print(f"peak process RSS: {peak_rss_mb:.1f} MB")
    print(f"database size: {db_size_mb:.1f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
