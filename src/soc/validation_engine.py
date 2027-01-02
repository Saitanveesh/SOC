"""Continuous validation campaigns over supplied state.

A campaign is a named, repeatable set of checks plus benign
simulations (``soc.bas``). Running a campaign answers: does the
state the caller supplied still meet the expectations the campaign
records, and did the expected rules fire on labelled synthetic
records in isolation?

Boundaries, stated plainly:

- The engine does no full database scans of its own. The caller
  (server or CLI) gathers real state and passes it as a context
  dict: ``rules``, ``coverage``, ``controls``, ``twin``,
  ``posture``, ``gaps``, ``validation_run`` and optionally
  ``bas_results``. Checks judge only what was supplied.
- Missing input is ``unknown``, never a pass. A check with no
  evidence says so; it does not default to secure.
- Simulations run through ``soc.bas.run_simulation``: labelled
  synthetic records in an isolated temporary store only. No
  command is executed, synthetic records never enter the genuine
  store, and a synthetic pass is not real-world proof.
- There is no daemon thread and no built-in scheduler loop.
  Scheduling is data (``next_run_at`` plus ``due_campaigns``); an
  external scheduler such as a systemd timer or cron entry calls
  the CLI, which gathers context and calls ``run_campaign``.
- Incremental runs: when the relevant supplied state is unchanged
  (same ``input_hash`` as the last completed run) and ``force`` is
  false, checks and simulations are not re-executed and no new run
  row is recorded. The previous run is returned with
  ``cached: True`` and a note. Only the campaign's ``next_run_at``
  advances, so a scheduler does not see the campaign as due
  forever; ``last_run_at`` keeps meaning the last real execution.
- A campaign failure is recorded, not raised into the scheduler:
  an exception during execution marks the run ``failed`` with the
  error text and the run record is returned. Caller errors before
  a run exists (unknown campaign, non-dict context) still raise
  plain ``ValueError``.
- Runs left in ``running`` by a crash are marked ``interrupted``
  by ``recover_interrupted``, which ``CampaignStore`` also calls
  on open. That assumes one scheduler process owns campaign
  execution; opening a second store while another process is
  mid-run would mark that run interrupted, so do not do that.

Context shapes accepted (the shapes the rest of SOC already
produces, plus plain summaries):

- ``coverage``: ``soc.coverage.analyze_coverage`` result
  (``summary`` and/or ``matrix``).
- ``controls``: a list of check/control dicts (``name``/``check``/
  ``id`` plus ``passed``/``ok`` or ``status``), a dict with
  ``checks``/``controls``, or twin controls with ``provenance``.
  Falls back to ``twin["controls"]`` when not supplied directly.
- ``posture``: ``soc.posture.assess_posture`` result
  (``range.score`` / ``range.confidence_percent``) or a plain
  ``{"score": ..., "confidence": ...}`` dict.
- ``gaps``: a list of gap dicts with ``severity`` or ``priority``,
  or a dict with a ``gaps`` list. An empty list is a supplied
  statement that there are no gaps; a missing key is unknown.
- ``validation_run``: a ``soc.rule_validation.validate_rules``
  result (``totals`` and/or ``per_rule``), optionally wrapped in a
  ValidationStore record under ``run``.
- ``rules``: rule dicts in the ``soc.detection`` shape.
- ``bas_results``: earlier ``soc.bas`` results, used by the
  ``simulations_pass`` check when the campaign itself names no
  simulations.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from . import bas
from .coverage import compare_coverage

_SCHEMA = """
CREATE TABLE IF NOT EXISTS validation_campaigns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    definition_json TEXT NOT NULL,
    schedule_interval_minutes INTEGER,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    next_run_at TEXT,
    last_run_at TEXT
);
CREATE TABLE IF NOT EXISTS validation_campaign_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER NOT NULL
        REFERENCES validation_campaigns(id),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    result_json TEXT,
    input_hash TEXT
);
CREATE INDEX IF NOT EXISTS idx_validation_runs_campaign
    ON validation_campaign_runs (campaign_id, id);
"""

RUN_STATUSES = ("running", "completed", "failed", "interrupted")

_DEFINITION_FIELDS = {
    "name",
    "checks",
    "check_params",
    "simulations",
    "instance_id",
    "exercise_id",
    "schedule_interval_minutes",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_text() -> str:
    return _now().isoformat()


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(
                value.strip().replace("Z", "+00:00")
            )
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _text(value: Any, field: str, *, required: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be non-empty text")
    return value.strip()


# ----------------------------------------------------------------------
# Reading supplied context shapes
# ----------------------------------------------------------------------

def _coverage_summary(coverage: Any) -> dict | None:
    if isinstance(coverage, dict) and isinstance(
        coverage.get("summary"), dict
    ):
        return coverage["summary"]
    return None


def _coverage_matrix(coverage: Any) -> list[dict] | None:
    if isinstance(coverage, dict) and isinstance(
        coverage.get("matrix"), list
    ):
        return [row for row in coverage["matrix"] if isinstance(row, dict)]
    return None


def _validated_percent(coverage: Any) -> float | None:
    summary = _coverage_summary(coverage)
    if summary is not None:
        percent = summary.get("validated_percent")
        if isinstance(percent, (int, float)) and not isinstance(
            percent, bool
        ):
            return float(percent)
        total = summary.get("total")
        validated = summary.get("validated")
        if (
            isinstance(total, (int, float))
            and total > 0
            and isinstance(validated, (int, float))
        ):
            return round(100.0 * float(validated) / float(total), 1)
    matrix = _coverage_matrix(coverage)
    if matrix:
        validated = sum(
            1 for row in matrix if row.get("status") == "validated"
        )
        return round(100.0 * validated / len(matrix), 1)
    return None


def _blind_techniques(coverage: Any) -> list[str] | None:
    matrix = _coverage_matrix(coverage)
    if matrix is not None:
        return sorted(
            str(row.get("technique"))
            for row in matrix
            if row.get("status") == "blind" and row.get("technique")
        )
    summary = _coverage_summary(coverage)
    if summary is not None and isinstance(summary.get("blind"), int):
        # Count known, names not supplied.
        return [f"blind technique {i + 1}" for i in range(summary["blind"])]
    return None


_CONTROL_PASS = {
    "pass", "passed", "ok", "healthy", "active", "up", "observed",
}
_CONTROL_FAIL = {
    "fail", "failed", "failure", "down", "offline", "error",
    "not_connected", "unavailable", "critical",
}


def _control_status(entry: dict) -> str:
    passed = entry.get("passed", entry.get("ok"))
    if passed is True:
        return "pass"
    if passed is False:
        return "fail"
    status = str(entry.get("status") or "").strip().lower()
    if status in _CONTROL_PASS:
        return "pass"
    if status in _CONTROL_FAIL:
        return "fail"
    provenance = str(entry.get("provenance") or "").strip().lower()
    if provenance == "observed":
        return "pass"
    # Configured, stale or inferred twin controls are not observed
    # evidence (same rule as soc.controls): unknown, not a pass
    # and not a failure.
    return "unknown"


def _controls_list(context: dict) -> list[dict] | None:
    """Normalised [{id, status}] from context, or None if absent."""
    raw = context.get("controls")
    if raw is None and isinstance(context.get("twin"), dict):
        raw = context["twin"].get("controls")
    if isinstance(raw, dict):
        for key in ("checks", "controls", "items"):
            if isinstance(raw.get(key), list):
                raw = raw[key]
                break
        else:
            return None
    if not isinstance(raw, list):
        return None
    controls = []
    for index, entry in enumerate(raw):
        if not isinstance(entry, dict):
            continue
        control_id = (
            entry.get("check_id")
            or entry.get("id")
            or entry.get("name")
            or entry.get("check")
            or entry.get("control_id")
            or f"control {index + 1}"
        )
        controls.append(
            {"id": str(control_id), "status": _control_status(entry)}
        )
    return controls


def _posture_values(posture: Any) -> tuple[float | None, float | None]:
    """(score, confidence) from assess_posture or plain shapes."""
    if not isinstance(posture, dict):
        return None, None
    node = posture
    if isinstance(posture.get("range"), dict):
        node = posture["range"]
    elif isinstance(posture.get("posture"), dict):
        return _posture_values(posture["posture"])

    def number(*keys: str) -> float | None:
        for key in keys:
            value = node.get(key)
            if isinstance(value, (int, float)) and not isinstance(
                value, bool
            ):
                return float(value)
        return None

    score = number("score", "overall_score", "posture_score", "value")
    confidence = number("confidence_percent", "confidence")
    return score, confidence


def _gaps_list(context: dict) -> list[dict] | None:
    raw = context.get("gaps")
    if isinstance(raw, dict) and isinstance(raw.get("gaps"), list):
        raw = raw["gaps"]
    if not isinstance(raw, list):
        return None
    return [gap if isinstance(gap, dict) else {"severity": "high", "malformed": True} for gap in raw]


def _gap_severity(gap: dict) -> str:
    return str(
        gap.get("severity") or gap.get("priority") or ""
    ).strip().lower()


def _validation_totals(context: dict) -> dict | None:
    run = context.get("validation_run")
    if not isinstance(run, dict):
        return None
    totals = run.get("totals")
    if not isinstance(totals, dict) and isinstance(run.get("run"), dict):
        totals = run["run"].get("totals")
    if isinstance(totals, dict) and (
        isinstance(totals.get("fp"), int)
        and isinstance(totals.get("fn"), int)
    ):
        return {"fp": totals["fp"], "fn": totals["fn"],
                "tp": totals.get("tp")}
    per_rule = run.get("per_rule")
    if not isinstance(per_rule, dict) and isinstance(run.get("run"), dict):
        per_rule = run["run"].get("per_rule")
    if isinstance(per_rule, dict) and per_rule:
        fp = fn = tp = 0
        for entry in per_rule.values():
            if not isinstance(entry, dict):
                return None
            for key in ("fp", "fn", "tp"):
                if not isinstance(entry.get(key), int):
                    return None
            fp += entry["fp"]
            fn += entry["fn"]
            tp += entry["tp"]
        return {"fp": fp, "fn": fn, "tp": tp}
    return None


# ----------------------------------------------------------------------
# Built-in checks
#
# Each check takes (context, params) and returns
# {check_id, expected, observed, status, evidence} with status
# pass | fail | unknown. Unknown means the input needed to judge
# was not supplied; it is never reported as a pass.
# ----------------------------------------------------------------------

def _check_result(
    check_id: str,
    expected: Any,
    observed: Any,
    status: str,
    evidence: list[str],
) -> dict:
    return {
        "check_id": check_id,
        "expected": expected,
        "observed": observed,
        "status": status,
        "evidence": evidence,
    }


def _threshold(params: dict | None, default: float) -> float:
    if isinstance(params, dict):
        value = params.get("threshold")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    return float(default)


def _check_coverage_validated_at_least(
    context: dict, params: dict | None = None
) -> dict:
    check_id = "coverage_validated_at_least"
    threshold = _threshold(params, 50.0)
    expected = f"validated_percent >= {threshold:g}"
    percent = _validated_percent(context.get("coverage"))
    if percent is None:
        return _check_result(
            check_id, expected, None, "unknown",
            ["no coverage summary or matrix was supplied, so "
             "validated coverage is unknown, not zero and not a pass"],
        )
    summary = _coverage_summary(context.get("coverage")) or {}
    observed = {
        "validated_percent": percent,
        "validated": summary.get("validated"),
        "total": summary.get("total"),
    }
    status = "pass" if percent >= threshold else "fail"
    return _check_result(
        check_id, expected, observed, status,
        [f"validated coverage is {percent:g}% of techniques "
         f"(threshold {threshold:g}%); validated means labelled "
         "synthetic validation or an observed alert, configured "
         "alone does not count"],
    )


def _check_no_blind_techniques(
    context: dict, params: dict | None = None
) -> dict:
    check_id = "no_blind_techniques"
    blind = _blind_techniques(context.get("coverage"))
    if blind is None:
        return _check_result(
            check_id, "no blind techniques", None, "unknown",
            ["no coverage matrix or summary was supplied, so blind "
             "techniques are unknown"],
        )
    status = "pass" if not blind else "fail"
    evidence = (
        ["every technique in the supplied coverage has at least a "
         "configured rule or validation evidence"]
        if not blind
        else [f"{len(blind)} blind technique(s): {', '.join(blind)}"]
    )
    return _check_result(
        check_id, "no blind techniques",
        {"blind": blind, "blind_count": len(blind)}, status, evidence,
    )


def _check_controls_no_failures(
    context: dict, params: dict | None = None
) -> dict:
    check_id = "controls_no_failures"
    controls = _controls_list(context)
    if not controls:
        return _check_result(
            check_id, "no failing controls", None, "unknown",
            ["no controls were supplied (directly or through the "
             "twin), so control failures are unknown"],
        )
    failing = [c["id"] for c in controls if c["status"] == "fail"]
    unknown = [c["id"] for c in controls if c["status"] == "unknown"]
    observed = {
        "total": len(controls),
        "pass": sum(1 for c in controls if c["status"] == "pass"),
        "fail": len(failing),
        "unknown": len(unknown),
        "failing": failing,
        "unknown_controls": unknown,
    }
    if failing:
        return _check_result(
            check_id, "no failing controls", observed, "fail",
            [f"failing control(s): {', '.join(failing)}"],
        )
    if unknown:
        return _check_result(
            check_id, "no failing controls", observed, "unknown",
            [f"no control is failing, but {len(unknown)} control(s) "
             f"have unknown state ({', '.join(unknown)}); unknown "
             "is not a pass"],
        )
    return _check_result(
        check_id, "no failing controls", observed, "pass",
        [f"all {len(controls)} supplied control(s) report pass"],
    )


def _check_posture_at_least(
    context: dict, params: dict | None = None
) -> dict:
    check_id = "posture_at_least"
    threshold = _threshold(params, 50.0)
    expected = f"posture score >= {threshold:g}"
    score, confidence = _posture_values(context.get("posture"))
    if score is None:
        return _check_result(
            check_id, expected, None, "unknown",
            ["no posture score was supplied, so posture is unknown"],
        )
    status = "pass" if score >= threshold else "fail"
    return _check_result(
        check_id, expected,
        {"score": score, "confidence": confidence}, status,
        [f"posture score is {score:g} (threshold {threshold:g})"
         + (f" with confidence {confidence:g}%"
            if confidence is not None else "")],
    )


def _check_gaps_no_high(
    context: dict, params: dict | None = None
) -> dict:
    check_id = "gaps_no_high"
    gaps = _gaps_list(context)
    if gaps is None:
        return _check_result(
            check_id, "no high or critical gaps", None, "unknown",
            ["no gaps list was supplied, so high gaps are unknown; "
             "an empty list would state there are none"],
        )
    high = [
        str(gap.get("gap_id") or gap.get("id") or gap.get("title")
            or gap.get("name")
            or "gap")
        for gap in gaps
        if _gap_severity(gap) in ("high", "critical")
    ]
    observed = {"total": len(gaps), "high": len(high), "high_gaps": high}
    if high:
        return _check_result(
            check_id, "no high or critical gaps", observed, "fail",
            [f"{len(high)} high/critical gap(s): {', '.join(high)}"],
        )
    return _check_result(
        check_id, "no high or critical gaps", observed, "pass",
        [f"none of the {len(gaps)} supplied gap(s) is high or "
         "critical"],
    )


def _check_rule_validation_clean(
    context: dict, params: dict | None = None
) -> dict:
    check_id = "rule_validation_clean"
    totals = _validation_totals(context)
    if totals is None:
        return _check_result(
            check_id,
            "false positives = 0 and false negatives = 0",
            None, "unknown",
            ["no rule validation run with totals was supplied, so "
             "false positives/negatives are unknown, not zero"],
        )
    clean = totals["fp"] == 0 and totals["fn"] == 0
    return _check_result(
        check_id,
        "false positives = 0 and false negatives = 0",
        totals,
        "pass" if clean else "fail",
        [f"labelled synthetic validation measured fp={totals['fp']} "
         f"and fn={totals['fn']}; synthetic evidence, not a live "
         "false-alarm rate"],
    )


def _check_simulations_pass(
    context: dict, params: dict | None = None
) -> dict:
    check_id = "simulations_pass"
    results = context.get("bas_results")
    if not isinstance(results, list) or not results:
        return _check_result(
            check_id, "all simulations pass", None, "unknown",
            ["no simulation results were supplied and the campaign "
             "named no simulations, so simulation outcome is unknown"],
        )
    rows = [r for r in results if isinstance(r, dict)]
    if len(rows) != len(results):
        return _check_result(
            check_id, "all simulations pass",
            {"total": len(results), "malformed": len(results) - len(rows)},
            "unknown",
            ["some simulation results were unreadable, so the "
             "outcome is unknown, not a pass"])

    failed = [
        str(r.get("simulation_id") or "recorded_replay")
        for r in rows
        if r.get("status") != "pass"
    ]
    observed = {
        "total": len(rows),
        "passed": len(rows) - len(failed),
        "failed": failed,
    }
    if failed:
        return _check_result(
            check_id, "all simulations pass", observed, "fail",
            [f"simulation(s) did not pass: {', '.join(failed)} "
             "(labelled synthetic records in an isolated store)"],
        )
    return _check_result(
        check_id, "all simulations pass", observed, "pass",
        [f"all {len(rows)} simulation(s) passed on labelled "
         "synthetic records in an isolated store; not real-world "
         "proof"],
    )


CHECKS: dict[str, Callable[[dict, dict | None], dict]] = {
    "coverage_validated_at_least": _check_coverage_validated_at_least,
    "no_blind_techniques": _check_no_blind_techniques,
    "controls_no_failures": _check_controls_no_failures,
    "posture_at_least": _check_posture_at_least,
    "gaps_no_high": _check_gaps_no_high,
    "rule_validation_clean": _check_rule_validation_clean,
    "simulations_pass": _check_simulations_pass,
}

CHECK_DESCRIPTIONS: dict[str, str] = {
    "coverage_validated_at_least": (
        "Validated coverage percent is at least the threshold "
        "param (default 50)."
    ),
    "no_blind_techniques": "No technique is blind in supplied coverage.",
    "controls_no_failures": (
        "No supplied control is failing; unknown controls make the "
        "check unknown."
    ),
    "posture_at_least": (
        "Posture score is at least the threshold param (default 50)."
    ),
    "gaps_no_high": "No supplied gap is high or critical severity.",
    "rule_validation_clean": (
        "Supplied rule validation run has fp=0 and fn=0."
    ),
    "simulations_pass": (
        "All campaign simulations (or supplied bas_results) pass."
    ),
}


# ----------------------------------------------------------------------
# Campaign definitions
# ----------------------------------------------------------------------

def _normalise_definition(definition: Any) -> tuple[dict, list[str]]:
    """Return (normalised definition, plain errors)."""
    errors: list[str] = []
    if not isinstance(definition, dict):
        return {}, ["campaign definition must be an object"]
    for key in sorted(set(definition) - _DEFINITION_FIELDS):
        errors.append(f"{key}: unknown field for a campaign definition")

    name = definition.get("name")
    if not isinstance(name, str) or not name.strip():
        errors.append("name must be non-empty text")
        name = ""
    elif len(name.strip()) > 200:
        errors.append("name must be at most 200 characters")

    instance_id = definition.get("instance_id")
    if not isinstance(instance_id, str) or not instance_id.strip():
        errors.append("instance_id must be non-empty text")
        instance_id = ""

    exercise_id = definition.get("exercise_id")
    if exercise_id is not None and (
        not isinstance(exercise_id, str) or not exercise_id.strip()
    ):
        errors.append("exercise_id must be non-empty text when given")
        exercise_id = None

    # Checks: list of check IDs, or dicts {check_id, threshold} /
    # {check_id, params: {threshold}}. Normalised to IDs plus a
    # check_params mapping so stored definitions stay simple.
    checks: list[str] = []
    check_params: dict[str, dict] = {}
    raw_params = definition.get("check_params") or {}
    if not isinstance(raw_params, dict):
        errors.append("check_params must be an object")
        raw_params = {}
    for check_id, params in raw_params.items():
        if check_id not in CHECKS:
            errors.append(f"check_params.{check_id}: unknown check")
        elif not isinstance(params, dict):
            errors.append(f"check_params.{check_id} must be an object")
        else:
            check_params[check_id] = dict(params)

    raw_checks = definition.get("checks") or []
    if not isinstance(raw_checks, list):
        errors.append("checks must be a list of check IDs")
        raw_checks = []
    for entry in raw_checks:
        params: dict = {}
        if isinstance(entry, str):
            check_id = entry
        elif isinstance(entry, dict):
            check_id = entry.get("check_id") or entry.get("id")
            if isinstance(entry.get("params"), dict):
                params.update(entry["params"])
            if "threshold" in entry:
                params["threshold"] = entry["threshold"]
            unknown = set(entry) - {"check_id", "id", "params", "threshold"}
            for key in sorted(unknown):
                errors.append(f"checks entry: unknown field {key!r}")
        else:
            errors.append("checks entries must be check IDs or objects")
            continue
        if check_id not in CHECKS:
            errors.append(
                f"check {check_id!r} does not exist; known checks: "
                + ", ".join(sorted(CHECKS))
            )
            continue
        if check_id in checks:
            errors.append(f"check {check_id!r} is listed twice")
            continue
        checks.append(check_id)
        if params:
            merged = dict(check_params.get(check_id) or {})
            merged.update(params)
            check_params[check_id] = merged

    for check_id, params in check_params.items():
        threshold = params.get("threshold")
        if threshold is not None and (
            not isinstance(threshold, (int, float))
            or isinstance(threshold, bool)
            or not 0 <= float(threshold) <= 100
        ):
            errors.append(
                f"check_params.{check_id}.threshold must be a number "
                "from 0 to 100"
            )

    simulations: list[str] = []
    raw_simulations = definition.get("simulations") or []
    if not isinstance(raw_simulations, list):
        errors.append("simulations must be a list of simulation IDs")
        raw_simulations = []
    known_simulations = {
        s["simulation_id"] for s in bas.list_simulations()
    }
    for simulation_id in raw_simulations:
        if simulation_id not in known_simulations:
            errors.append(
                f"simulation {simulation_id!r} does not exist; known "
                "simulations: "
                + ", ".join(sorted(known_simulations))
            )
        elif simulation_id in simulations:
            errors.append(f"simulation {simulation_id!r} is listed twice")
        else:
            simulations.append(simulation_id)

    if not checks and not simulations:
        errors.append(
            "campaign must name at least one check or one simulation"
        )

    interval = definition.get("schedule_interval_minutes")
    if interval is not None and (
        not isinstance(interval, int)
        or isinstance(interval, bool)
        or interval < 1
    ):
        errors.append(
            "schedule_interval_minutes must be a whole number of "
            "minutes, 1 or more, when given"
        )
        interval = None

    normalised = {
        "name": name.strip() if isinstance(name, str) else "",
        "checks": checks,
        "check_params": check_params,
        "simulations": simulations,
        "instance_id": (
            instance_id.strip() if isinstance(instance_id, str) else ""
        ),
        "exercise_id": (
            exercise_id.strip() if isinstance(exercise_id, str) else None
        ),
        "schedule_interval_minutes": interval,
    }
    return normalised, errors


def validate_campaign(definition: Any) -> list[str]:
    """Return plain-English problems with a campaign definition."""
    return _normalise_definition(definition)[1]


# ----------------------------------------------------------------------
# Store
# ----------------------------------------------------------------------

class CampaignStore:
    """Store validation campaigns and runs in a local SQLite file.

    Same pattern as the other SOC stores: one connection,
    ``check_same_thread=False``, every operation under a re-entrant
    lock, WAL journal. Opening the store recovers interrupted runs
    (see module docstring for the single-scheduler assumption).
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" \
                and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = NORMAL")
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()
        recover_interrupted(self)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "CampaignStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _campaign_record(row: sqlite3.Row) -> dict:
    definition = json.loads(row["definition_json"])
    return {
        "id": row["id"],
        "name": row["name"],
        "definition": definition,
        "checks": definition.get("checks", []),
        "simulations": definition.get("simulations", []),
        "instance_id": definition.get("instance_id"),
        "exercise_id": definition.get("exercise_id"),
        "schedule_interval_minutes": row["schedule_interval_minutes"],
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "next_run_at": row["next_run_at"],
        "last_run_at": row["last_run_at"],
    }


def _run_record(row: sqlite3.Row) -> dict:
    result = (
        json.loads(row["result_json"]) if row["result_json"] else None
    )
    record = {
        "id": row["id"],
        "campaign_id": row["campaign_id"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "status": row["status"],
        "result": result,
        "input_hash": row["input_hash"],
        "cached": False,
    }
    if isinstance(result, dict) and result.get("outcome"):
        record["outcome"] = result["outcome"]
    return record


def _get_campaign_row(store: CampaignStore, campaign_id: Any) -> sqlite3.Row:
    if not isinstance(campaign_id, int) or isinstance(campaign_id, bool):
        raise ValueError("campaign id must be a whole number")
    row = store._db.execute(
        "SELECT * FROM validation_campaigns WHERE id = ?",
        (campaign_id,),
    ).fetchone()
    if row is None:
        raise ValueError(f"campaign {campaign_id} does not exist")
    return row


def create_campaign(
    store: CampaignStore, definition: dict, created_by: str
) -> dict:
    """Validate and store a campaign; return its record.

    A scheduled campaign is due immediately (``next_run_at`` is its
    creation time) until its first run sets the next time from the
    interval.
    """
    normalised, errors = _normalise_definition(definition)
    if errors:
        raise ValueError("; ".join(errors))
    creator = _text(created_by, "created_by")
    now = _now_text()
    interval = normalised["schedule_interval_minutes"]
    with store._lock:
        with store._db:
            cursor = store._db.execute(
                "INSERT INTO validation_campaigns (name, "
                "definition_json, schedule_interval_minutes, "
                "created_by, created_at, next_run_at, last_run_at) "
                "VALUES (?, ?, ?, ?, ?, ?, NULL)",
                (
                    normalised["name"],
                    json.dumps(normalised, sort_keys=True),
                    interval,
                    creator,
                    now,
                    now if interval is not None else None,
                ),
            )
        return _campaign_record(
            _get_campaign_row(store, int(cursor.lastrowid))
        )


def list_campaigns(store: CampaignStore) -> list[dict]:
    """All campaigns, oldest first."""
    with store._lock:
        rows = store._db.execute(
            "SELECT * FROM validation_campaigns ORDER BY id"
        ).fetchall()
    return [_campaign_record(row) for row in rows]


def get_campaign(store: CampaignStore, campaign_id: int) -> dict | None:
    """One campaign by ID, or None when there is no such campaign."""
    with store._lock:
        try:
            row = _get_campaign_row(store, campaign_id)
        except ValueError:
            return None
    return _campaign_record(row)


def list_runs(
    store: CampaignStore, campaign_id: int, limit: int = 50
) -> list[dict]:
    """Runs for one campaign, newest first."""
    if not isinstance(limit, int) or isinstance(limit, bool) \
            or not 1 <= limit <= 1000:
        raise ValueError("limit must be a whole number from 1 to 1000")
    with store._lock:
        _get_campaign_row(store, campaign_id)
        rows = store._db.execute(
            "SELECT * FROM validation_campaign_runs "
            "WHERE campaign_id = ? ORDER BY id DESC LIMIT ?",
            (campaign_id, limit),
        ).fetchall()
    return [_run_record(row) for row in rows]


def latest_run(store: CampaignStore, campaign_id: int) -> dict | None:
    """Most recent run of any status, or None if never run."""
    runs = list_runs(store, campaign_id, limit=1)
    return runs[0] if runs else None


def _latest_completed_run(
    store: CampaignStore, campaign_id: int
) -> dict | None:
    with store._lock:
        row = store._db.execute(
            "SELECT * FROM validation_campaign_runs "
            "WHERE campaign_id = ? AND status = 'completed' "
            "ORDER BY id DESC LIMIT 1",
            (campaign_id,),
        ).fetchone()
    return _run_record(row) if row else None


def recover_interrupted(store: CampaignStore) -> dict:
    """Mark runs left ``running`` by a crash as ``interrupted``.

    Returns ``{"recovered": count, "run_ids": [...]}``. Called by
    ``CampaignStore.__init__`` and safe to call explicitly. A run
    that is genuinely executing in another process would also be
    marked, so one scheduler process must own execution.
    """
    note = (
        "run was left in running state, most likely by a crash or "
        "restart; marked interrupted and not resumed automatically"
    )
    with store._lock:
        rows = store._db.execute(
            "SELECT id, result_json FROM validation_campaign_runs "
            "WHERE status = 'running' ORDER BY id"
        ).fetchall()
        now = _now_text()
        with store._db:
            for row in rows:
                result = (
                    json.loads(row["result_json"])
                    if row["result_json"]
                    else {}
                )
                if not isinstance(result, dict):
                    result = {"previous_result": result}
                result.setdefault("outcome", "unknown")
                result["note"] = note
                store._db.execute(
                    "UPDATE validation_campaign_runs SET "
                    "status = 'interrupted', finished_at = ?, "
                    "result_json = ? WHERE id = ?",
                    (now, json.dumps(result, sort_keys=True), row["id"]),
                )
    return {
        "recovered": len(rows),
        "run_ids": [row["id"] for row in rows],
    }


def compute_next_run(
    last_run_at: Any, schedule_interval_minutes: int | None
) -> str | None:
    """Next scheduled time: last run plus the interval, or None."""
    if schedule_interval_minutes is None:
        return None
    moment = _parse_time(last_run_at)
    if moment is None:
        return None
    return (
        moment + timedelta(minutes=int(schedule_interval_minutes))
    ).isoformat()


def due_campaigns(
    store: CampaignStore, now: Any = None
) -> list[dict]:
    """Scheduled campaigns whose next run time has arrived.

    ``now`` may be a datetime or ISO text; default is the current
    UTC time. Unscheduled campaigns are never due. There is no
    daemon: an external scheduler calls this (through the CLI)
    and runs what is due.
    """
    moment = _parse_time(now) if now is not None else _now()
    if moment is None:
        raise ValueError("now must be a datetime or ISO 8601 timestamp")
    due = []
    for campaign in list_campaigns(store):
        if campaign["schedule_interval_minutes"] is None:
            continue
        next_run = _parse_time(campaign["next_run_at"])
        if next_run is None or next_run <= moment:
            due.append(campaign)
    return due


# ----------------------------------------------------------------------
# Running a campaign
# ----------------------------------------------------------------------

def _input_summary(definition: dict, context: dict) -> dict:
    """Relevant supplied state, reduced to JSON primitives.

    This is what ``input_hash`` covers: if none of this changed,
    re-running would produce the same checks and simulations, so
    the cached run is returned instead. Timestamps and other
    volatile fields of the supplied state are deliberately left
    out; rule identity is ID + version + enabled, coverage is its
    summary and per-technique status, controls are ID + status.
    """
    coverage = context.get("coverage")
    matrix = _coverage_matrix(coverage)
    score, confidence = _posture_values(context.get("posture"))
    gaps = _gaps_list(context)
    rules = context.get("rules")
    bas_results = context.get("bas_results")
    return {
        "checks": definition.get("checks", []),
        "check_params": definition.get("check_params", {}),
        "simulations": definition.get("simulations", []),
        "instance_id": definition.get("instance_id"),
        "exercise_id": definition.get("exercise_id"),
        "coverage_summary": _coverage_summary(coverage),
        "coverage_matrix": (
            sorted(
                [str(row.get("technique")), str(row.get("status"))]
                for row in matrix
            )
            if matrix is not None
            else None
        ),
        "controls": _controls_list(context),
        "posture": {"score": score, "confidence": confidence},
        "gaps": (
            sorted(
                [
                    str(gap.get("gap_id") or gap.get("id")
                        or gap.get("title") or gap.get("name")
                        or "gap"),
                    _gap_severity(gap),
                ]
                for gap in gaps
            )
            if gaps is not None
            else None
        ),
        "validation_totals": _validation_totals(context),
        # Rule identity includes a content hash, so an edited rule
        # dict with an unchanged version number still busts the
        # cache instead of returning a stale result.
        "rules": (
            sorted(
                [
                    str(rule.get("rule_id")),
                    rule.get("version", 1),
                    bool(rule.get("enabled", True)),
                    hashlib.sha256(
                        json.dumps(
                            rule, sort_keys=True, default=str
                        ).encode()
                    ).hexdigest(),
                ]
                for rule in rules
                if isinstance(rule, dict)
            )
            if isinstance(rules, list)
            else None
        ),
        "bas_results": (
            sorted(
                [
                    str(r.get("simulation_id")),
                    str(r.get("status")),
                    ",".join(r.get("missed") or []),
                ]
                for r in bas_results
                if isinstance(r, dict)
            )
            if isinstance(bas_results, list)
            else None
        ),
        "live_exercise": bool(context.get("live_exercise")),
        "instructor_approved_by": (
            context["instructor_approval"].get("approved_by")
            if isinstance(context.get("instructor_approval"), dict)
            else None
        ),
        "seed": context.get("seed", 42),
    }


def _input_hash(definition: dict, context: dict) -> str:
    canonical = json.dumps(
        _input_summary(definition, context),
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def _execute_campaign(
    definition: dict, context: dict, started_at: str
) -> dict:
    """Run simulations then checks; return the result dict."""
    rules = context.get("rules") or []
    simulation_results: list[dict] = []
    for simulation_id in definition.get("simulations", []):
        simulation_results.append(
            bas.run_simulation(
                simulation_id,
                rules,
                seed=context.get("seed", 42),
                instructor_approval=context.get("instructor_approval"),
                live_exercise=bool(context.get("live_exercise")),
            )
        )

    check_context = dict(context)
    if simulation_results:
        check_context["bas_results"] = simulation_results

    check_results: list[dict] = []
    check_params = definition.get("check_params") or {}
    for check_id in definition.get("checks", []):
        check_results.append(
            CHECKS[check_id](check_context, check_params.get(check_id))
        )

    failures: list[dict] = []
    for check in check_results:
        if check["status"] == "fail":
            failures.append(
                {
                    "kind": "check",
                    "id": check["check_id"],
                    "detail": "; ".join(check["evidence"]),
                }
            )
    for simulation in simulation_results:
        if simulation["status"] != "pass":
            failures.append(
                {
                    "kind": "simulation",
                    "id": simulation["simulation_id"],
                    "detail": (
                        "expected rule(s) did not fire on labelled "
                        "synthetic records: "
                        + ", ".join(simulation["missed"])
                    ),
                }
            )

    if failures:
        outcome = "fail"
    elif any(c["status"] == "unknown" for c in check_results):
        outcome = "unknown"
    else:
        outcome = "pass"

    return {
        "campaign_name": definition.get("name"),
        "instance_id": definition.get("instance_id"),
        "exercise_id": definition.get("exercise_id"),
        "started_at": started_at,
        "outcome": outcome,
        "checks": check_results,
        "simulations": simulation_results,
        "failures": failures,
        "note": (
            "Checks judged only the state supplied by the caller; "
            "unknown means input was missing, not that it passed. "
            "Simulations used labelled synthetic records in an "
            "isolated store; a pass is not real-world proof."
        ),
    }


def run_campaign(
    store: CampaignStore,
    campaign_id: int,
    context: dict,
    *,
    now: Any = None,
    force: bool = False,
) -> dict:
    """Run one campaign against caller-supplied context.

    Returns the run record ``{id, campaign_id, started_at,
    finished_at, status, result, input_hash, cached, outcome}``.
    ``status`` is the run lifecycle (completed/failed); the
    campaign verdict is ``result["outcome"]`` (pass/fail/unknown).

    Incremental behaviour: if the last completed run has the same
    ``input_hash`` and ``force`` is false, nothing is re-executed
    and no new run row is recorded; the previous run is returned
    with ``cached: True`` and a note, and only ``next_run_at``
    advances. An exception during execution is captured as a
    ``failed`` run with the error text and returned, never raised
    into the scheduler. Unknown campaign or a non-dict context
    raises ``ValueError`` before any run exists.
    """
    if not isinstance(context, dict):
        raise ValueError("context must be an object of supplied state")
    moment = _parse_time(now) if now is not None else _now()
    if moment is None:
        raise ValueError("now must be a datetime or ISO 8601 timestamp")
    started_at = moment.isoformat()

    with store._lock:
        campaign = _campaign_record(_get_campaign_row(store, campaign_id))
        definition = campaign["definition"]
        input_hash = _input_hash(definition, context)
        interval = campaign["schedule_interval_minutes"]

        if not force:
            previous = _latest_completed_run(store, campaign_id)
            if previous is not None \
                    and previous["input_hash"] == input_hash:
                if interval is not None:
                    with store._db:
                        store._db.execute(
                            "UPDATE validation_campaigns SET "
                            "next_run_at = ? WHERE id = ?",
                            (
                                compute_next_run(moment, interval),
                                campaign_id,
                            ),
                        )
                cached = deepcopy(previous)
                cached["cached"] = True
                cached["note"] = (
                    "inputs unchanged since the last completed run "
                    "(same input_hash); checks and simulations were "
                    "not re-executed and no new run was recorded. "
                    "Pass force=True to run anyway."
                )
                return cached

        running = store._db.execute(
            "SELECT id FROM validation_campaign_runs "
            "WHERE campaign_id = ? AND status = 'running' LIMIT 1",
            (campaign_id,),
        ).fetchone()
        if running is not None:
            raise ValueError(
                f"campaign {campaign_id} already has a running run "
                f"({running['id']}); if that run crashed, call "
                "recover_interrupted(store) before running again"
            )
        with store._db:
            cursor = store._db.execute(
                "INSERT INTO validation_campaign_runs (campaign_id, "
                "started_at, finished_at, status, result_json, "
                "input_hash) VALUES (?, ?, NULL, 'running', NULL, ?)",
                (campaign_id, started_at, input_hash),
            )
        run_id = int(cursor.lastrowid)

    # Execute outside the store lock: simulations build temporary
    # stores and checks are pure functions of the context, so a
    # long run does not block readers. The running row above is
    # what interrupted-recovery looks for after a crash.
    try:
        result = _execute_campaign(definition, context, started_at)
        status = "completed"
    except Exception as exc:  # recorded, never raised to scheduler
        status = "failed"
        result = {
            "campaign_name": definition.get("name"),
            "instance_id": definition.get("instance_id"),
            "exercise_id": definition.get("exercise_id"),
            "started_at": started_at,
            "outcome": "unknown",
            "checks": [],
            "simulations": [],
            "failures": [
                {
                    "kind": "campaign",
                    "id": str(campaign_id),
                    "detail": f"campaign run failed: {exc}",
                }
            ],
            "error": str(exc),
            "note": (
                "the run failed before completing; this is recorded "
                "so the failure is visible, and the scheduler was "
                "not crashed"
            ),
        }
    result["input_hash"] = input_hash
    finished = _now()
    finished_at = finished.isoformat()

    with store._lock:
        with store._db:
            store._db.execute(
                "UPDATE validation_campaign_runs SET finished_at = ?, "
                "status = ?, result_json = ? WHERE id = ?",
                (
                    finished_at,
                    status,
                    json.dumps(result, sort_keys=True, default=str),
                    run_id,
                ),
            )
            store._db.execute(
                "UPDATE validation_campaigns SET last_run_at = ?, "
                "next_run_at = ? WHERE id = ?",
                (
                    finished_at,
                    compute_next_run(finished, interval),
                    campaign_id,
                ),
            )
        row = store._db.execute(
            "SELECT * FROM validation_campaign_runs WHERE id = ?",
            (run_id,),
        ).fetchone()
    return _run_record(row)


# ----------------------------------------------------------------------
# Comparing two validation states
# ----------------------------------------------------------------------

def _state_controls(state: dict) -> list[dict] | None:
    return _controls_list(state)


def compare_validation_states(before: dict, after: dict) -> dict:
    """Diff two supplied states {coverage, controls, posture, gaps}.

    Coverage uses ``soc.coverage.compare_coverage`` when both sides
    carry a matrix, else summary deltas. Controls report pass/fail/
    unknown count deltas plus newly failing/passing control IDs.
    Posture reports score and confidence deltas. A section missing
    on either side is reported ``unknown`` for that section, never
    as unchanged or improved. ``improvements`` and ``regressions``
    are plain flag lists derived from those deltas.
    """
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise ValueError("before and after must be state objects")

    improvements: list[str] = []
    regressions: list[str] = []
    unknown_sections: list[str] = []

    # Coverage.
    before_matrix = _coverage_matrix(before.get("coverage"))
    after_matrix = _coverage_matrix(after.get("coverage"))
    if before_matrix is not None and after_matrix is not None:
        coverage_diff: dict = compare_coverage(
            before["coverage"], after["coverage"]
        )
        coverage_diff["status"] = "compared"
        if coverage_diff["gained"]:
            improvements.append(
                "coverage gained for "
                + ", ".join(
                    row["technique"] for row in coverage_diff["gained"]
                )
            )
        if coverage_diff["lost"]:
            regressions.append(
                "coverage lost for "
                + ", ".join(
                    row["technique"] for row in coverage_diff["lost"]
                )
            )
    else:
        before_summary = _coverage_summary(before.get("coverage"))
        after_summary = _coverage_summary(after.get("coverage"))
        if before_summary is not None and after_summary is not None:
            deltas = {}
            for key in (
                "validated", "configured", "blind",
                "telemetry_missing", "validated_percent",
                "configured_percent",
            ):
                if isinstance(before_summary.get(key), (int, float)) \
                        and isinstance(after_summary.get(key), (int, float)):
                    deltas[key] = round(
                        float(after_summary[key])
                        - float(before_summary[key]),
                        1,
                    )
            coverage_diff = {
                "status": "compared",
                "summary_delta": deltas,
                "before": before_summary,
                "after": after_summary,
                "note": (
                    "compared from summaries only; no matrix was "
                    "supplied on both sides"
                ),
            }
            if deltas.get("validated_percent", 0) > 0:
                improvements.append("validated coverage percent rose")
            elif deltas.get("validated_percent", 0) < 0:
                regressions.append("validated coverage percent fell")
            if deltas.get("blind", 0) > 0:
                regressions.append("blind technique count rose")
            elif deltas.get("blind", 0) < 0:
                improvements.append("blind technique count fell")
        else:
            coverage_diff = {
                "status": "unknown",
                "note": (
                    "coverage was not supplied on both sides, so "
                    "coverage change is unknown"
                ),
            }
            unknown_sections.append("coverage")

    # Controls.
    before_controls = _state_controls(before)
    after_controls = _state_controls(after)
    if before_controls is not None and after_controls is not None:
        before_by_id = {c["id"]: c["status"] for c in before_controls}
        after_by_id = {c["id"]: c["status"] for c in after_controls}

        def counts(rows: list[dict]) -> dict:
            return {
                status: sum(1 for c in rows if c["status"] == status)
                for status in ("pass", "fail", "unknown")
            }

        before_counts = counts(before_controls)
        after_counts = counts(after_controls)
        newly_failing = sorted(
            control_id
            for control_id, status in after_by_id.items()
            if status == "fail"
            and before_by_id.get(control_id) != "fail"
        )
        newly_passing = sorted(
            control_id
            for control_id, status in after_by_id.items()
            if status == "pass"
            and before_by_id.get(control_id) in ("fail", "unknown")
        )
        newly_unknown = sorted(
            control_id
            for control_id, status in after_by_id.items()
            if status == "unknown"
            and before_by_id.get(control_id) in ("pass", "fail")
        )
        controls_diff = {
            "status": "compared",
            "before": before_counts,
            "after": after_counts,
            "delta": {
                status: after_counts[status] - before_counts[status]
                for status in ("pass", "fail", "unknown")
            },
            "newly_failing": newly_failing,
            "newly_passing": newly_passing,
            "newly_unknown": newly_unknown,
        }
        if newly_failing:
            regressions.append(
                "control(s) newly failing: " + ", ".join(newly_failing)
            )
        if newly_passing:
            improvements.append(
                "control(s) newly passing: " + ", ".join(newly_passing)
            )
        if newly_unknown:
            regressions.append(
                "control(s) became unknown: " + ", ".join(newly_unknown)
            )
    else:
        controls_diff = {
            "status": "unknown",
            "note": (
                "controls were not supplied on both sides, so "
                "control change is unknown"
            ),
        }
        unknown_sections.append("controls")

    # Posture.
    before_score, before_confidence = _posture_values(
        before.get("posture")
    )
    after_score, after_confidence = _posture_values(after.get("posture"))
    if before_score is not None and after_score is not None:
        score_delta = round(after_score - before_score, 1)
        confidence_delta = (
            round(after_confidence - before_confidence, 1)
            if before_confidence is not None
            and after_confidence is not None
            else None
        )
        posture_diff = {
            "status": "compared",
            "before": {
                "score": before_score,
                "confidence": before_confidence,
            },
            "after": {
                "score": after_score,
                "confidence": after_confidence,
            },
            "score_delta": score_delta,
            "confidence_delta": confidence_delta,
        }
        if score_delta > 0:
            improvements.append(f"posture score rose by {score_delta:g}")
        elif score_delta < 0:
            regressions.append(f"posture score fell by {-score_delta:g}")
        if confidence_delta is not None and confidence_delta < 0:
            regressions.append(
                "posture confidence fell; less is known than before"
            )
    else:
        posture_diff = {
            "status": "unknown",
            "note": (
                "posture score was not supplied on both sides, so "
                "posture change is unknown"
            ),
        }
        unknown_sections.append("posture")

    # Gaps.
    before_gaps = _gaps_list(before)
    after_gaps = _gaps_list(after)
    if before_gaps is not None and after_gaps is not None:
        def high_count(gaps: list[dict]) -> int:
            return sum(
                1 for gap in gaps
                if _gap_severity(gap) in ("high", "critical")
            )

        gaps_diff = {
            "status": "compared",
            "before": {
                "total": len(before_gaps),
                "high": high_count(before_gaps),
            },
            "after": {
                "total": len(after_gaps),
                "high": high_count(after_gaps),
            },
            "high_delta": high_count(after_gaps) - high_count(before_gaps),
            "total_delta": len(after_gaps) - len(before_gaps),
        }
        if gaps_diff["high_delta"] > 0:
            regressions.append("high/critical gap count rose")
        elif gaps_diff["high_delta"] < 0:
            improvements.append("high/critical gap count fell")
    else:
        gaps_diff = {
            "status": "unknown",
            "note": (
                "gaps were not supplied on both sides, so gap "
                "change is unknown"
            ),
        }
        unknown_sections.append("gaps")

    return {
        "coverage": coverage_diff,
        "controls": controls_diff,
        "posture": posture_diff,
        "gaps": gaps_diff,
        "improvements": improvements,
        "regressions": regressions,
        "summary": {
            "improved": bool(improvements),
            "regressed": bool(regressions),
            "unknown_sections": unknown_sections,
        },
        "note": (
            "sections missing on either side are unknown, never "
            "unchanged; synthetic validation evidence inside "
            "coverage is not real-world proof"
        ),
    }
