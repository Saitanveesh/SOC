"""Continuous-validation benchmark: incremental + concurrent runs.

Synthetic context only, temporary database, this machine only.
Measures: one campaign run (checks + simulations), the cached
incremental rerun with unchanged inputs, concurrent campaign runs
on separate campaigns, and concurrent benign simulations.
A pass here measures software speed, not detection quality.

Run: PYTHONPATH=src python3 benchmarks/validation_bench.py
"""

from __future__ import annotations

import copy
import json
import tempfile
import threading
import time
from pathlib import Path

from soc.bas import list_simulations, run_simulation
from soc.coverage import analyze_coverage
from soc.detection import BUILTIN_RULES
from soc.rule_validation import validate_rules
from soc.validation_engine import (
    CampaignStore,
    create_campaign,
    run_campaign,
)


def _context() -> dict:
    rules = copy.deepcopy(BUILTIN_RULES)
    run = validate_rules(rules)
    coverage = analyze_coverage(rules=rules, validation_run=run)
    return {
        "rules": rules,
        "coverage": coverage,
        "validation_run": run,
        "controls": {"checks": [], "summary": {
            "pass": 0, "fail": 0, "unknown": 0, "total": 0}},
        "gaps": {"gaps": [], "summary": {"total": 0}},
        "posture": {"range": {"score": 80, "confidence_percent": 90}},
    }


def main() -> int:
    context = _context()
    simulations = [s["simulation_id"] for s in list_simulations()]
    results: dict = {"simulations_in_catalogue": len(simulations)}
    with tempfile.TemporaryDirectory(prefix="soc-validation-bench-") as tmp:
        store = CampaignStore(Path(tmp) / "bench.db")
        try:
            definition = {
                "name": "bench campaign",
                "instance_id": "PTI-01",
                "checks": ["coverage_validated_at_least",
                           "rule_validation_clean",
                           "simulations_pass"],
                "check_params": {
                    "coverage_validated_at_least": {"threshold": 50}},
                "simulations": simulations[:5],
            }
            campaign = create_campaign(store, definition, "bench")
            started = time.perf_counter()
            first = run_campaign(store, campaign["id"], context)
            results["campaign_run_ms"] = round(
                (time.perf_counter() - started) * 1000, 1)
            results["campaign_outcome"] = first["result"]["outcome"]

            started = time.perf_counter()
            cached = run_campaign(store, campaign["id"], context)
            results["campaign_cached_rerun_ms"] = round(
                (time.perf_counter() - started) * 1000, 1)
            results["cached"] = cached["cached"]

            campaigns = [
                create_campaign(
                    store,
                    {**definition, "name": f"bench concurrent {i}"},
                    "bench")
                for i in range(4)
            ]
            outcomes: list = []
            errors: list = []

            def worker(campaign_id: int) -> None:
                try:
                    run = run_campaign(
                        store, campaign_id, context, force=True)
                    outcomes.append(run["result"]["outcome"])
                except Exception as exc:  # reported, not hidden
                    errors.append(str(exc))

            threads = [threading.Thread(target=worker, args=(c["id"],))
                       for c in campaigns]
            started = time.perf_counter()
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            results["concurrent_campaigns"] = len(campaigns)
            results["concurrent_campaigns_wall_ms"] = round(
                (time.perf_counter() - started) * 1000, 1)
            results["concurrent_outcomes"] = sorted(outcomes)
            results["concurrent_errors"] = errors
        finally:
            store.close()

    rules = context["rules"]
    started = time.perf_counter()
    sequential = [run_simulation(sid, rules) for sid in simulations]
    results["simulations_sequential_ms"] = round(
        (time.perf_counter() - started) * 1000, 1)
    results["simulations_passed"] = sum(
        1 for r in sequential if r["status"] == "pass")

    parallel_results: list = []

    def sim_worker(simulation_id: str) -> None:
        parallel_results.append(run_simulation(simulation_id, rules))

    threads = [threading.Thread(target=sim_worker, args=(sid,))
               for sid in simulations]
    started = time.perf_counter()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    results["simulations_concurrent_wall_ms"] = round(
        (time.perf_counter() - started) * 1000, 1)
    results["simulations_concurrent_passed"] = sum(
        1 for r in parallel_results if r["status"] == "pass")
    results["note"] = (
        "synthetic context on this machine; incremental rerun "
        "returns the cached run when the input hash is unchanged")
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
