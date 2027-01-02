"""SIMULATED capacity test: how far does the local pipeline scale?

Workload model (an assumption, stated plainly so it can be argued
with): each workstation produces ``events_per_workstation_per_minute``
normalized monitoring records (default 20), sustained for
``simulated_minutes`` (default 10), at scales of 1, 5, 10, 25 and 50
workstations. So the largest default run is 50 x 20 x 10 = 10,000
records. Records are a deterministic synthetic mix labelled by
source: Wazuh-like endpoint events, Suricata-like network events and
Sysmon-like endpoint events, already normalized to the shared
monitoring record shape (the raw-log parsers are benchmarked
separately in benchmarks/benchmark_pipeline.py).

For each scale the records are inserted into a temporary EventStore,
then correlation, a filtered query and stats are run and timed.
Correlation runs over a deterministic sample of at most
``correlation_sample`` records (default 2,000, the first records of
the scale): the current correlation rules compare network alerts
against endpoint events pairwise, so full correlation of the
10,000-record scale takes about a minute on its own and would hide
every other number. The sample size is reported per scale; insert,
query and stats always cover every record. Severities are weighted
(about 50% info, 30% low, 10% medium, 5% high, 5% critical).
Reported: insert throughput (events/second), correlation time and
alerts created, query latency, stats latency, database file size,
tracemalloc peak and RSS change.

Everything here is SIMULATED. The numbers describe this machine and
this assumed workload only. They are not a measurement of the real
lab, of Wazuh/Suricata/Sysmon, or of any network. Run:

    PYTHONPATH=src python3 benchmarks/capacity_test.py
    PYTHONPATH=src python3 benchmarks/capacity_test.py --json
    PYTHONPATH=src python3 benchmarks/capacity_test.py \
        --scales 1,5 --simulated-minutes 2
"""

from __future__ import annotations

import argparse
import json
try:
    import resource
except ImportError:  # Windows has no resource module
    resource = None  # type: ignore[assignment]
import sys
import tempfile
import time
import tracemalloc
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from soc.correlation import correlate  # noqa: E402
from soc.storage import EventStore  # noqa: E402

DEFAULT_SCALES = (1, 5, 10, 25, 50)
DEFAULT_EVENTS_PER_WORKSTATION_PER_MINUTE = 20
DEFAULT_SIMULATED_MINUTES = 10

_BASE_TIME = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
def _severity_for(index: int) -> str:
    """Weighted severity mix: mostly info/low, few high/critical."""
    slot = index % 20
    if slot < 10:
        return "info"
    if slot < 16:
        return "low"
    if slot < 18:
        return "medium"
    if slot == 18:
        return "high"
    return "critical"


def _check_positive_int(value, field):
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f"{field} must be a whole number, 1 or more")
    return value


def generate_records(
    workstations: int,
    events_per_workstation_per_minute: int = (
        DEFAULT_EVENTS_PER_WORKSTATION_PER_MINUTE
    ),
    simulated_minutes: int = DEFAULT_SIMULATED_MINUTES,
) -> list[dict]:
    """Deterministic synthetic normalized records for one scale.

    Mix by position: every third record is a Suricata-like network
    event (attacker role to victim role), the rest alternate
    Wazuh-like and Sysmon-like endpoint events on the victim role.
    A small share are authentication failures so correlation has
    something real to find. All records are marked synthetic.
    """
    workstations = _check_positive_int(workstations, "workstations")
    per_minute = _check_positive_int(
        events_per_workstation_per_minute,
        "events_per_workstation_per_minute",
    )
    minutes = _check_positive_int(simulated_minutes, "simulated_minutes")
    total = workstations * per_minute * minutes
    records: list[dict] = []
    for index in range(total):
        workstation = index % workstations
        minute = (index // max(1, workstations * per_minute)) % minutes
        second = index % 60
        timestamp = (
            _BASE_TIME + timedelta(minutes=minute, seconds=second)
        ).isoformat()
        event_id = f"CAP-{workstations:03d}-{index:06d}"
        severity = _severity_for(index)
        if index % 3 == 2:
            records.append(
                {
                    "kind": "network_event",
                    "event_id": event_id,
                    "exercise_id": "EX-CAPACITY-SIM",
                    "instance_id": "PTI-01",
                    "timestamp": timestamp,
                    "source_role": "attacker",
                    "destination_role": "victim",
                    "protocol": "TCP",
                    "destination_port": 443 if index % 2 else 80,
                    "summary": (
                        "SIMULATED Suricata-like network event for "
                        f"workstation group {workstation}"
                    ),
                    "severity": severity,
                    "source": "suricata",
                    "synthetic": True,
                }
            )
        else:
            source = "wazuh" if index % 3 == 0 else "sysmon"
            # Roughly one endpoint record in ten is an authentication
            # failure, so correlation rules can fire.
            event_type = (
                "authentication_failure"
                if index % 10 == 0
                else "process_start"
            )
            records.append(
                {
                    "kind": "endpoint_event",
                    "event_id": event_id,
                    "exercise_id": "EX-CAPACITY-SIM",
                    "instance_id": "PTI-01",
                    "timestamp": timestamp,
                    "role": "victim",
                    "event_type": event_type,
                    "summary": (
                        f"SIMULATED {source}-like endpoint event for "
                        f"workstation group {workstation}"
                    ),
                    "severity": severity,
                    "source": source,
                    "synthetic": True,
                }
            )
    return records


def _rss_bytes() -> int:
    # ru_maxrss is kilobytes on Linux (this project's platform) and
    # is a peak, so the delta is a lower bound on growth.
    if resource is None:
        return 0
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024


def run_scale(
    workstations: int,
    events_per_workstation_per_minute: int = (
        DEFAULT_EVENTS_PER_WORKSTATION_PER_MINUTE
    ),
    simulated_minutes: int = DEFAULT_SIMULATED_MINUTES,
    *,
    query_repeats: int = 5,
    correlation_sample: int = 2000,
) -> dict:
    """Run one SIMULATED scale in a temporary event store."""
    query_repeats = _check_positive_int(query_repeats, "query_repeats")
    correlation_sample = _check_positive_int(
        correlation_sample, "correlation_sample"
    )
    records = generate_records(
        workstations,
        events_per_workstation_per_minute,
        simulated_minutes,
    )
    rss_before = _rss_bytes()
    started_tracing = False
    if not tracemalloc.is_tracing():
        tracemalloc.start()
        started_tracing = True
    else:
        tracemalloc.reset_trace()
    try:
        with tempfile.TemporaryDirectory(
            prefix="soc-capacity-sim-"
        ) as tmp:
            db_path = Path(tmp) / "capacity-sim.db"
            store = EventStore(db_path)
            try:
                start = time.perf_counter()
                imported = duplicates = 0
                rejected: list[str] = []
                for offset in range(0, len(records), 1000):
                    outcome = store.insert_many(
                        records[offset:offset + 1000]
                    )
                    imported += outcome["imported"]
                    duplicates += outcome["duplicates"]
                    rejected.extend(outcome["rejected"])
                insert_seconds = time.perf_counter() - start

                correlation_records = records[:correlation_sample]
                start = time.perf_counter()
                alerts = correlate(correlation_records)
                correlation_seconds = time.perf_counter() - start
                if alerts:
                    store.insert_many(alerts)

                query_times_ms = []
                query_rows = 0
                for _ in range(query_repeats):
                    start = time.perf_counter()
                    rows = store.query(
                        kind="network_event",
                        instance_id="PTI-01",
                        min_severity="medium",
                        limit=100,
                    )
                    query_times_ms.append(
                        (time.perf_counter() - start) * 1000.0
                    )
                    query_rows = len(rows)

                start = time.perf_counter()
                stats = store.stats()
                stats_ms = (time.perf_counter() - start) * 1000.0
            finally:
                store.close()
            db_size = db_path.stat().st_size if db_path.exists() else 0
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        if started_tracing:
            tracemalloc.stop()
    rss_after = _rss_bytes()
    total_seconds = insert_seconds + correlation_seconds
    return {
        "label": "SIMULATED",
        "workstations": workstations,
        "events": len(records),
        "imported": imported,
        "duplicates": duplicates,
        "rejected": len(rejected),
        "insert_seconds": round(insert_seconds, 4),
        "insert_events_per_second": (
            round(len(records) / insert_seconds, 1)
            if insert_seconds > 0
            else None
        ),
        "correlation_seconds": round(correlation_seconds, 4),
        "correlation_records": len(correlation_records),
        "correlation_sample_cap": correlation_sample,
        "correlation_alerts": len(alerts),
        "end_to_end_events_per_second": (
            round(len(records) / total_seconds, 1)
            if total_seconds > 0
            else None
        ),
        "query_ms_mean": round(
            sum(query_times_ms) / len(query_times_ms), 3
        ),
        "query_ms_max": round(max(query_times_ms), 3),
        "query_rows": query_rows,
        "stats_ms": round(stats_ms, 3),
        "total_events_stored": stats["total_events"],
        "db_size_bytes": db_size,
        "tracemalloc_peak_bytes": int(peak),
        "rss_peak_bytes": rss_after,
        "rss_delta_bytes": max(0, rss_after - rss_before),
    }


def run_capacity(
    scales=DEFAULT_SCALES,
    events_per_workstation_per_minute: int = (
        DEFAULT_EVENTS_PER_WORKSTATION_PER_MINUTE
    ),
    simulated_minutes: int = DEFAULT_SIMULATED_MINUTES,
    correlation_sample: int = 2000,
) -> dict:
    """Run every scale; return assumptions plus per-scale results."""
    if isinstance(scales, (str, bytes)) or not scales:
        raise ValueError("scales must be a non-empty list of workstation counts")
    clean_scales = []
    for scale in scales:
        clean_scales.append(_check_positive_int(scale, "scales entry"))
    if len(set(clean_scales)) != len(clean_scales):
        raise ValueError("scales must not repeat a workstation count")
    per_minute = _check_positive_int(
        events_per_workstation_per_minute,
        "events_per_workstation_per_minute",
    )
    minutes = _check_positive_int(simulated_minutes, "simulated_minutes")
    correlation_sample = _check_positive_int(
        correlation_sample, "correlation_sample"
    )
    results = [
        run_scale(
            scale, per_minute, minutes,
            correlation_sample=correlation_sample,
        )
        for scale in clean_scales
    ]
    return {
        "label": "SIMULATED",
        "assumptions": {
            "workstations_scales": clean_scales,
            "events_per_workstation_per_minute": per_minute,
            "simulated_minutes": minutes,
            "events_formula": (
                "workstations x events_per_workstation_per_minute "
                "x simulated_minutes"
            ),
            "record_mix": (
                "deterministic synthetic normalized records: about "
                "1/3 Suricata-like network events, 2/3 Wazuh-like "
                "and Sysmon-like endpoint events; severities about "
                "50% info, 30% low, 10% medium, 5% high, 5% critical"
            ),
            "correlation_sample_cap": correlation_sample,
            "correlation_note": (
                "correlation runs over the first "
                f"{correlation_sample} records of each scale "
                "(pairwise rules make full correlation of the "
                "largest scale take about a minute); insert, query "
                "and stats cover every record"
            ),
            "note": (
                "SIMULATED workload on this machine only; not a "
                "measurement of the real lab or of the monitoring "
                "tools."
            ),
        },
        "results": results,
    }


def format_table(report: dict) -> str:
    """Human-readable SIMULATED results table."""
    assumptions = report["assumptions"]
    lines = [
        "SIMULATED capacity test (synthetic workload, this machine only)",
        (
            f"Assumption: {assumptions['events_per_workstation_per_minute']} "
            "events/workstation/minute for "
            f"{assumptions['simulated_minutes']} simulated minute(s); "
            "about 1/3 network, 2/3 endpoint records."
        ),
        "",
        (
            f"{'stations':>8} {'events':>8} {'insert ev/s':>12} "
            f"{'corr s':>8} {'alerts':>7} {'query ms':>9} "
            f"{'stats ms':>9} {'db KB':>9} {'peak MB':>8}"
        ),
    ]
    for row in report["results"]:
        lines.append(
            f"{row['workstations']:>8} {row['events']:>8} "
            f"{row['insert_events_per_second']:>12} "
            f"{row['correlation_seconds']:>8} "
            f"{row['correlation_alerts']:>7} "
            f"{row['query_ms_mean']:>9} {row['stats_ms']:>9} "
            f"{row['db_size_bytes'] / 1024:>9.1f} "
            f"{row['tracemalloc_peak_bytes'] / (1024 * 1024):>8.2f}"
        )
    lines.append("")
    lines.append(assumptions["note"])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "SIMULATED capacity test for the local SOC pipeline "
            "(synthetic workload; see module docstring for the model)."
        )
    )
    parser.add_argument(
        "--scales",
        default=",".join(str(s) for s in DEFAULT_SCALES),
        help="comma-separated workstation counts (default 1,5,10,25,50)",
    )
    parser.add_argument(
        "--events-per-workstation-per-minute",
        type=int,
        default=DEFAULT_EVENTS_PER_WORKSTATION_PER_MINUTE,
    )
    parser.add_argument(
        "--simulated-minutes",
        type=int,
        default=DEFAULT_SIMULATED_MINUTES,
    )
    parser.add_argument(
        "--correlation-sample",
        type=int,
        default=2000,
        help="max records per scale fed to correlation (default 2000)",
    )
    parser.add_argument(
        "--json", action="store_true", help="print JSON instead of a table"
    )
    args = parser.parse_args(argv)
    try:
        scales = [int(part) for part in args.scales.split(",") if part.strip()]
    except ValueError:
        parser.error("--scales must be comma-separated whole numbers")
    report = run_capacity(
        scales=scales,
        events_per_workstation_per_minute=(
            args.events_per_workstation_per_minute
        ),
        simulated_minutes=args.simulated_minutes,
        correlation_sample=args.correlation_sample,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_table(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
