"""SIMULATED research evaluation of the SOC cyber digital twin.

Runs soc.research_eval.run_evaluation against deterministic synthetic
ground truth and prints the full JSON report, then a short table
summary. Everything is synthetic, in temporary databases, on this
machine; it is not a measurement of the college lab or of any real
tool. Sections whose module is not in this checkout are reported as
unavailable, never estimated.

Run:

    PYTHONPATH=src python3 benchmarks/twin_eval.py
    PYTHONPATH=src python3 benchmarks/twin_eval.py --scale 1000,10000,100000
    PYTHONPATH=src python3 benchmarks/twin_eval.py --seed 7 --json-only
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from soc.research_eval import run_evaluation  # noqa: E402


def _parse_scales(text: str) -> tuple[int, ...]:
    scales = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        value = int(part)
        if value < 0:
            raise argparse.ArgumentTypeError("scales must be 0 or more")
        scales.append(value)
    if not scales:
        raise argparse.ArgumentTypeError("give at least one scale")
    return tuple(scales)


def _fmt(value) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.3f}".rstrip("0").rstrip(".")
    return str(value)


def print_table(report: dict) -> None:
    sections = report["sections"]
    print()
    print("SOC digital twin research evaluation (synthetic, this machine)")
    print(f"seed={report['seed']}  scenario_hash="
          f"{report['scenario_hash'][:16]}...  peak_rss_mb="
          f"{_fmt(report['peak_rss_mb'])}")
    print()
    print(f"{'section':<28} {'status':<12} detail")
    print("-" * 78)
    for name in ("twin_sync", "reconstruction", "rule_validation",
                 "coverage", "posture", "adaptive_recommendations",
                 "replay", "event_to_state_latency", "processing"):
        section = sections.get(name) or {}
        detail = ""
        if section.get("status") == "unavailable":
            detail = section.get("reason", "")
        elif section.get("status") == "error":
            detail = section.get("error", "")
        elif name == "twin_sync":
            sync = section.get("sync") or {}
            detail = (f"sync accuracy {_fmt(sync.get('accuracy'))}, "
                      f"latency {_fmt(section.get('latency_ms'))} ms")
        elif name == "reconstruction":
            recon = section.get("reconstruction") or {}
            detail = (f"edge F1 {_fmt(recon.get('accuracy'))}, "
                      f"labelling_ok={recon.get('labelling_ok')}")
        elif name == "adaptive_recommendations":
            recs = section.get("recommendations") or {}
            detail = f"category F1 {_fmt(recs.get('accuracy'))}"
        elif name == "replay":
            detail = (f"{section.get('frame_count')} frames, "
                      f"hash equal on rebuild: "
                      f"{section.get('hash_equal_on_rebuild')}")
        elif name == "event_to_state_latency":
            stats = section.get("stats") or {}
            detail = (f"median {_fmt(stats.get('median'))} ms, "
                      f"p95 {_fmt(stats.get('p95'))} ms "
                      f"({stats.get('count')} samples)")
        elif name == "processing":
            detail = (f"{section.get('record_count')} records inserted "
                      f"in {_fmt(section.get('ground_truth_insert_ms'))} ms")
        else:
            summary = section.get("result_summary") or {}
            detail = (f"latency {_fmt(section.get('latency_ms'))} ms, "
                      f"summary keys: "
                      f"{', '.join(summary.get('keys') or [])[:60]}")
        print(f"{name:<28} {section.get('status', '-'):<12} {detail}")
    print()
    print(f"{'records':>10} {'insert ms':>12} {'twin ms':>12} "
          f"{'replay ms':>12} {'frames':>10} {'peak RSS MB':>12}")
    print("-" * 78)
    for entry in sections.get("scaling") or []:
        print(f"{entry['records']:>10} "
              f"{_fmt(entry.get('insert_ms')):>12} "
              f"{_fmt(entry.get('twin_build_ms')):>12} "
              f"{_fmt(entry.get('replay_build_ms')):>12} "
              f"{entry.get('replay_frame_count', '-'):>10} "
              f"{_fmt(entry.get('peak_rss_mb')):>12}")
    print()
    print("Limits (from the report):")
    for limit in report["limits"]:
        print(f"  - {limit}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Synthetic research evaluation of the SOC "
                    "digital twin (see module docstring)."
    )
    parser.add_argument("--seed", type=int, default=7,
                        help="synthetic scenario seed (default 7)")
    parser.add_argument(
        "--scale", type=_parse_scales, default=(1000, 10000),
        metavar="N,N,...",
        help="scaling record counts, comma separated "
             "(default 1000,10000; add 100000 for the large run)",
    )
    parser.add_argument("--json-only", action="store_true",
                        help="print only the JSON report, no table")
    args = parser.parse_args(argv)

    report = run_evaluation(seed=args.seed, scales=args.scale)
    print(json.dumps(report, indent=2, sort_keys=True))
    if not args.json_only:
        print_table(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
