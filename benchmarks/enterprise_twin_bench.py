"""Enterprise twin benchmark: build / incremental / query / size.

Synthetic fictional assets only, in temporary databases on this
machine. Measures, per scale (50/100/500/1000 assets):

- build: migration from asset records into the entity store
- events: applying a scaled telemetry batch (10 events per asset)
- incremental 1k: applying 1,000 fresh telemetry events (median of 5)
- query p50/p95: graph neighbours + shortest path + blast radius
- state size: SQLite file bytes and canonical state JSON bytes
- peak RSS of this process

Criteria checked honestly at the end: incremental 1k < 100 ms at
1000 assets, state < 5 MB at 500 assets, query p95 < 50 ms.

Run:

    PYTHONPATH=src python3 benchmarks/enterprise_twin_bench.py
    PYTHONPATH=src python3 benchmarks/enterprise_twin_bench.py --json-only
"""

from __future__ import annotations

import argparse
import json
try:
    import resource
except ImportError:  # Windows has no resource module
    resource = None  # type: ignore[assignment]
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from soc.knowledge_graph import KnowledgeGraph  # noqa: E402
from soc.twin_entities import EntityStore, load_entities_from_assets  # noqa: E402
from soc.twin_sync import SyncEngine  # noqa: E402

ROLES = ("victim", "monitor", "attacker", "blue_team")
NOW = "2026-01-01T10:00:00+00:00"


def _assets(count: int) -> list[dict]:
    return [{
        "asset_id": f"A-{i}", "instance_id": "PTI-01",
        "role": ROLES[i % len(ROLES)], "name": f"host-{i}",
        "host": f"host-{i}", "operating_system": "unknown",
        "address": "", "status": "active",
    } for i in range(count)]


def _events(count: int, assets: int, prefix: str) -> list[dict]:
    return [{
        "event_id": f"{prefix}-{i}", "kind": "endpoint_event",
        "hostname": f"host-{i % assets}", "source": "wazuh",
        "timestamp": NOW,
    } for i in range(count)]


def _percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1,
                max(0, int(round(fraction * (len(ordered) - 1)))))
    return ordered[index]


def bench_scale(assets: int) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "twin.db"
        store = EntityStore(db_path)
        start = time.perf_counter()
        load_entities_from_assets(store, _assets(assets), timestamp=NOW)
        build_ms = (time.perf_counter() - start) * 1000

        engine = SyncEngine(store)
        scaled = assets * 10
        start = time.perf_counter()
        engine.apply_events(_events(scaled, assets, "scaled"))
        events_ms = (time.perf_counter() - start) * 1000

        incremental = []
        for run in range(5):
            start = time.perf_counter()
            engine.apply_events(
                _events(1000, assets, f"incr-{run}"))
            incremental.append((time.perf_counter() - start) * 1000)

        graph = KnowledgeGraph(store)
        ids = sorted(graph.nodes)
        query_ms = []
        for i in range(60):
            node = ids[(i * 37) % len(ids)]
            other = ids[(i * 91 + 13) % len(ids)]
            start = time.perf_counter()
            graph.neighbours(node, depth=2, limit=50)
            graph.shortest_path(node, other, direction="both")
            graph.blast_radius(node, limit=50)
            query_ms.append((time.perf_counter() - start) * 1000)

        state = store.state(now=NOW)
        state_json_bytes = len(json.dumps(
            state, sort_keys=True, default=str).encode())
        counts = store.counts()
        store.flush()
        # Checkpoint so db_bytes is the durable file size, not
        # main file + uncheckpointed WAL double-counted.
        store.connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        db_bytes = db_path.stat().st_size
        wal = Path(str(db_path) + "-wal")
        if wal.exists():
            db_bytes += wal.stat().st_size
        store.close()
    return {
        "assets": assets,
        "entities": counts["entities"],
        "relationships": counts["relationships"],
        "build_ms": round(build_ms, 2),
        "scaled_events": scaled,
        "scaled_events_ms": round(events_ms, 2),
        "incremental_1k_ms_median": round(
            statistics.median(incremental), 2),
        "incremental_1k_ms_runs": [round(v, 2) for v in incremental],
        "query_p50_ms": round(_percentile(query_ms, 0.50), 3),
        "query_p95_ms": round(_percentile(query_ms, 0.95), 3),
        "state_json_bytes": state_json_bytes,
        "db_bytes": db_bytes,
        "peak_rss_mb": round(
            resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
        if resource else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scales", default="50,100,500,1000")
    parser.add_argument("--json-only", action="store_true")
    args = parser.parse_args()
    try:
        scales = [int(s) for s in args.scales.split(",") if s.strip()]
    except ValueError:
        parser.error("--scales must be comma-separated whole numbers")
    if not scales or any(s < 1 for s in scales):
        parser.error("--scales must be positive whole numbers")
    rows = [bench_scale(scale) for scale in scales]
    by_assets = {row["assets"]: row for row in rows}
    criteria = {
        "incremental_1k_under_100ms_at_1000_assets": (
            by_assets[1000]["incremental_1k_ms_median"] < 100
            if 1000 in by_assets else None),
        "state_under_5mb_at_500_assets": (
            max(by_assets[500]["state_json_bytes"],
                by_assets[500]["db_bytes"]) < 5 * 1024 * 1024
            if 500 in by_assets else None),
        "query_p95_under_50ms_all_scales": all(
            row["query_p95_ms"] < 50 for row in rows),
    }
    report = {"synthetic": True, "rows": rows, "criteria": criteria}
    if not args.json_only:
        print("Enterprise twin benchmark (synthetic, this machine)")
        print(f"{'assets':>7} {'entities':>9} {'build_ms':>9} "
              f"{'events':>7} {'events_ms':>10} {'incr1k_ms':>10} "
              f"{'q_p50':>8} {'q_p95':>8} {'state_KB':>9} "
              f"{'db_KB':>8} {'rss_MB':>7}")
        for row in rows:
            print(f"{row['assets']:>7} {row['entities']:>9} "
                  f"{row['build_ms']:>9} {row['scaled_events']:>7} "
                  f"{row['scaled_events_ms']:>10} "
                  f"{row['incremental_1k_ms_median']:>10} "
                  f"{row['query_p50_ms']:>8} {row['query_p95_ms']:>8} "
                  f"{row['state_json_bytes'] / 1024:>9.1f} "
                  f"{row['db_bytes'] / 1024:>8.1f} "
                  f"{row['peak_rss_mb']:>7}")
        print("criteria:", json.dumps(criteria))
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
