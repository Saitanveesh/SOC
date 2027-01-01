"""Benign breach-and-attack simulation (BAS) checks, isolated only.

This module answers one narrow question: if labelled synthetic
records for one technique are placed in a throwaway event store, do
the supplied detection rules raise the expected alerts?

Hard boundaries, stated plainly:

- No command is ever executed. A "simulation" here is only a set of
  labelled synthetic records from
  ``soc.rule_validation.generate_labelled_dataset`` inserted into a
  temporary ``EventStore`` that is deleted afterwards.
- Synthetic records never enter the genuine (caller) event store.
  This module never receives the caller's store at all; it builds
  its own temporary store and temporary ``DetectionEngine``.
- A passing simulation is synthetic evidence that the rule logic
  fires on these labelled examples. It is not proof of detection
  on real lab traffic, and it must never be reported as such.
- A simulation linked to a live exercise needs instructor approval
  (``live_exercise=True`` plus an ``instructor_approval`` dict with
  ``approved_by`` and ``approved_at``). The approval gate does not
  turn the simulation into a live action; it only records that an
  instructor agreed to link this synthetic check to that exercise.
  The real exercise packs in ``scenarios/packs/`` remain human-run,
  non-destructive activities outside this code.
- Recorded genuine records may be replayed, but only into the same
  kind of isolated temporary store. Replay results are labelled
  ``recorded_replay`` and nothing is ever written back.

The catalogue is derived, not hard-coded: positives from the
labelled dataset are grouped by technique, so when the built-in
rule pack or the dataset grows, the catalogue grows with it. The
only manual table is the exercise-pack mapping below, which links
each of the nine instructor packs to the closest dataset technique
by filename keywords. One pack has no matching technique yet and
is mapped to ``None`` rather than forced onto a wrong technique.
"""

from __future__ import annotations

import json
import tempfile
import time
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from typing import Any

from .detection import MITRE_TECHNIQUES, DetectionEngine, validate_rule
from .monitoring import validate_record
from .rule_validation import generate_labelled_dataset
from .storage import EventStore

EXECUTION_NOTE = (
    "none — labelled synthetic records in an isolated store only"
)

NOTE = (
    "Synthetic labelled records were evaluated in an isolated "
    "temporary store that was deleted afterwards; no command was "
    "executed and the genuine event store was not touched. A pass "
    "means the supplied rules fired on these synthetic examples; "
    "it is not proof of detection on real lab traffic."
)

REPLAY_NOTE = (
    "Recorded records were replayed in an isolated temporary store "
    "that was deleted afterwards; nothing was written back to the "
    "genuine event store and no command was executed."
)

# Manual exercise-pack -> dataset-technique mapping, by filename
# keywords, for the nine packs in scenarios/packs/index.json.
# The pack is the human-run exercise; the technique is only the
# closest labelled synthetic dataset group used for this isolated
# check. They are linked for planning, never merged: running a
# simulation does not run the pack.
#
# - win-failed-logon / linux-ssh-failed-login: repeated failed
#   logons are the brute-force technique (T1110).
# - linux-sudo-failure: repeated authentication failure for a
#   fictional account; closest dataset group is also T1110. (A
#   privilege-escalation technique would need its own labelled
#   dataset group and rule first.)
# - win-new-local-user: account creation (T1136).
# - win-service-stop-start: a stopped security/monitoring service
#   is impair-defenses (T1562); the pack also restarts the service,
#   which the synthetic positives do not model.
# - win-suspicious-process: command interpreter process marker
#   (T1059).
# - net-dns-internal: DNS application-layer protocol (T1071.004).
# - net-http-training-app: application-layer protocol (T1071).
#   The synthetic positives are high-severity network events, so a
#   pass says nothing about an ordinary low-severity HTTP request.
# - win-file-change: no labelled dataset group and no built-in
#   rule cover file changes yet, so the mapping is None. Forcing
#   it onto a collection/discovery technique without labelled
#   records would invent coverage that does not exist.
PACK_TECHNIQUE_MAP: dict[str, str | None] = {
    "win-failed-logon": "T1110",
    "win-suspicious-process": "T1059",
    "win-file-change": None,
    "win-new-local-user": "T1136",
    "win-service-stop-start": "T1562",
    "net-dns-internal": "T1071.004",
    "net-http-training-app": "T1071",
    "linux-sudo-failure": "T1110",
    "linux-ssh-failed-login": "T1110",
}


def _pack_ids() -> list[str]:
    """Exercise pack IDs from scenarios/packs/index.json, if present.

    Order follows the index file so the primary pack chosen for a
    technique is deterministic. When the index is missing or
    unreadable the manual mapping keys are used, so the catalogue
    still works in a packaged copy without the scenarios folder.
    """
    index_path = (
        Path(__file__).resolve().parents[2]
        / "scenarios" / "packs" / "index.json"
    )
    try:
        data = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return list(PACK_TECHNIQUE_MAP)
    packs = data.get("packs") if isinstance(data, dict) else None
    if not isinstance(packs, list):
        return list(PACK_TECHNIQUE_MAP)
    ids = [
        pack["scenario_id"]
        for pack in packs
        if isinstance(pack, dict)
        and isinstance(pack.get("scenario_id"), str)
        and pack["scenario_id"].strip()
    ]
    return ids or list(PACK_TECHNIQUE_MAP)


def _simulation_id(technique: str) -> str:
    return "BAS-" + technique.replace(".", "-")


def _build_catalogue() -> list[dict]:
    """Derive the simulation catalogue from the labelled dataset."""
    dataset = generate_labelled_dataset(seed=42)
    grouped: dict[str, dict] = {}
    for case in dataset:
        if case.get("label") != "positive":
            continue
        technique = case.get("technique")
        if not isinstance(technique, str) or not technique:
            continue
        entry = grouped.setdefault(
            technique, {"expected_rule_ids": set(), "record_count": 0}
        )
        entry["expected_rule_ids"].update(case.get("expected_rule_ids") or [])
        entry["record_count"] += 1

    packs_by_technique: dict[str, list[str]] = {}
    for pack_id in _pack_ids():
        technique = PACK_TECHNIQUE_MAP.get(pack_id)
        if technique is not None:
            packs_by_technique.setdefault(technique, []).append(pack_id)

    catalogue: list[dict] = []
    for technique in sorted(grouped):
        entry = grouped[technique]
        pack_ids = packs_by_technique.get(technique, [])
        name = MITRE_TECHNIQUES.get(technique, (None, None))[1]
        title = (
            f"Benign simulation: {name} ({technique})"
            if name
            else f"Benign simulation: {technique}"
        )
        catalogue.append(
            {
                "simulation_id": _simulation_id(technique),
                "title": title,
                "technique": technique,
                "exercise_pack_id": pack_ids[0] if pack_ids else None,
                "exercise_pack_ids": list(pack_ids),
                "expected_rule_ids": sorted(entry["expected_rule_ids"]),
                "record_count": entry["record_count"],
                "synthetic": True,
                "execution": EXECUTION_NOTE,
            }
        )
    return catalogue


# Built once at import from the current dataset. Callers that need
# a fresh view after the dataset changes should restart the
# process, exactly as with BUILTIN_RULES. list_simulations()
# returns deep copies so callers cannot mutate the catalogue.
SIMULATIONS: list[dict] = _build_catalogue()


def list_simulations() -> list[dict]:
    """Return the benign simulation catalogue (deep copies)."""
    return deepcopy(SIMULATIONS)


def _get_simulation(simulation_id: Any) -> dict:
    for simulation in SIMULATIONS:
        if simulation["simulation_id"] == simulation_id:
            return simulation
    known = ", ".join(s["simulation_id"] for s in SIMULATIONS)
    raise ValueError(
        f"simulation {simulation_id!r} does not exist; known "
        f"simulations: {known or 'none'}"
    )


def _check_approval(
    instructor_approval: Any, live_exercise: bool
) -> dict | None:
    """Validate the instructor approval gate; return it cleaned."""
    if instructor_approval is None:
        if live_exercise:
            raise ValueError(
                "a simulation linked to a live exercise needs "
                "instructor approval: pass instructor_approval with "
                "approved_by and approved_at"
            )
        return None
    if not isinstance(instructor_approval, dict):
        raise ValueError(
            "instructor_approval must be an object with approved_by "
            "and approved_at"
        )
    approved_by = instructor_approval.get("approved_by")
    approved_at = instructor_approval.get("approved_at")
    if not isinstance(approved_by, str) or not approved_by.strip():
        raise ValueError(
            "instructor_approval.approved_by must name the instructor "
            "who approved linking this simulation to a live exercise"
        )
    if not isinstance(approved_at, str) or not approved_at.strip():
        raise ValueError(
            "instructor_approval.approved_at must be an ISO 8601 "
            "timestamp text"
        )
    try:
        parsed = datetime.fromisoformat(
            approved_at.strip().replace("Z", "+00:00")
        )
    except ValueError:
        raise ValueError(
            "instructor_approval.approved_at must be an ISO 8601 "
            "timestamp text"
        ) from None
    if parsed.tzinfo is None:
        raise ValueError(
            "instructor_approval.approved_at must include a time "
            "zone offset"
        )
    return {
        "approved_by": approved_by.strip(),
        "approved_at": approved_at.strip(),
    }


def _check_rules(rules: Any) -> list[dict]:
    """Validate supplied rule dicts; an empty list is allowed.

    Empty is allowed on purpose: a simulation run with the expected
    rule removed must report the miss, not crash. A disabled rule
    is measured as disabled, exactly as in rule validation.
    """
    if rules is None:
        return []
    if not isinstance(rules, list):
        raise ValueError("rules must be a list of rule objects")
    seen: set[str] = set()
    for rule in rules:
        errors = validate_rule(rule)
        if errors:
            raise ValueError("; ".join(errors))
        if rule["rule_id"] in seen:
            raise ValueError(f"rule {rule['rule_id']!r} appears twice")
        seen.add(rule["rule_id"])
    return rules


def _evaluate_isolated(
    records: list[dict], rules: list[dict]
) -> tuple[list[dict], float]:
    """Insert records and evaluate rules in a throwaway store.

    Returns the alert records and the insert+evaluate latency in
    milliseconds (a rough local figure, not a performance promise).
    The temporary directory, store and engine are deleted/closed
    before returning; the caller's database is never touched.
    """
    with tempfile.TemporaryDirectory(prefix="soc-bas-") as tmp:
        db_path = Path(tmp) / "bas.db"
        store = EventStore(db_path)
        engine = DetectionEngine(db_path)
        try:
            for rule in rules:
                clean = {
                    key: deepcopy(value)
                    for key, value in rule.items()
                    if key not in ("version", "created_at", "updated_at")
                }
                engine.create_rule(clean)
            started = time.perf_counter()
            outcome = store.insert_many(deepcopy(records))
            if outcome["rejected"]:
                raise ValueError(
                    "records were rejected by the isolated event "
                    "store: " + "; ".join(outcome["rejected"])
                )
            if outcome["duplicates"]:
                raise ValueError(
                    f"{outcome['duplicates']} record(s) were "
                    "duplicates inside the isolated store and were "
                    "not evaluated twice; remove duplicate records "
                    "before replay"
                )
            result = engine.evaluate(store)
            latency_ms = (time.perf_counter() - started) * 1000.0
        finally:
            engine.close()
            store.close()
    return result["alerts"], latency_ms


def _result(
    *,
    simulation_id: str | None,
    technique: str | None,
    expected_rule_ids: list[str],
    alerts: list[dict],
    latency_ms: float,
    record_count: int,
    synthetic: bool,
    source_label: str,
    note: str,
    extra: dict | None = None,
) -> dict:
    # Alerts carry the rule ID in source_event_id (see
    # soc.detection._alert_for).
    generated = sorted(
        {
            alert["source_event_id"]
            for alert in alerts
            if isinstance(alert.get("source_event_id"), str)
        }
    )
    expected = sorted(set(expected_rule_ids))
    missed = [rule_id for rule_id in expected if rule_id not in generated]
    result = {
        "simulation_id": simulation_id,
        "technique": technique,
        "expected_alerts": expected,
        "generated_alerts": generated,
        "missed": missed,
        "unexpected_alerts": [
            rule_id for rule_id in generated if rule_id not in expected
        ],
        "alert_count": len(alerts),
        "record_count": record_count,
        "latency_ms": round(latency_ms, 3),
        # Pass means every expected rule fired. Extra alerts from
        # other supplied rules are reported above, not hidden, but
        # they do not fail this simulation: false-positive scoring
        # belongs to labelled rule validation, which also has
        # negative cases.
        "status": "pass" if not missed else "fail",
        "synthetic": synthetic,
        "isolated": True,
        "source_label": source_label,
        "execution": EXECUTION_NOTE,
        "note": note,
    }
    if extra:
        result.update(extra)
    return result


def run_simulation(
    simulation_id: str,
    rules: list[dict],
    *,
    seed: int = 42,
    instructor_approval: dict | None = None,
    live_exercise: bool = False,
) -> dict:
    """Run one benign simulation against the supplied rules.

    Positive labelled synthetic records for the simulation's
    technique are inserted into an isolated temporary store and
    the supplied rules are evaluated there. ``rules`` are rule
    dicts in the ``soc.detection`` shape (for example
    ``DetectionEngine.list_rules()``); disabled or missing expected
    rules are reported as missed. Nothing is executed and the
    caller's database is never touched.

    With ``live_exercise=True`` the run is linked to a live
    exercise and ``instructor_approval`` (a dict with
    ``approved_by`` and ``approved_at``) is required; without it a
    plain ``ValueError`` is raised before anything runs.
    """
    simulation = _get_simulation(simulation_id)
    approval = _check_approval(instructor_approval, bool(live_exercise))
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValueError("seed must be a whole number")
    checked_rules = _check_rules(rules)

    dataset = generate_labelled_dataset(seed=seed)
    positives = [
        case
        for case in dataset
        if case.get("label") == "positive"
        and case.get("technique") == simulation["technique"]
    ]
    if not positives:  # pragma: no cover - catalogue/dataset drift guard
        raise ValueError(
            f"simulation {simulation_id!r} has no labelled positive "
            "records in the current dataset"
        )
    expected: set[str] = set()
    for case in positives:
        expected.update(case.get("expected_rule_ids") or [])
    records = [case["record"] for case in positives]
    alerts, latency_ms = _evaluate_isolated(records, checked_rules)
    return _result(
        simulation_id=simulation["simulation_id"],
        technique=simulation["technique"],
        expected_rule_ids=sorted(expected),
        alerts=alerts,
        latency_ms=latency_ms,
        record_count=len(records),
        synthetic=True,
        source_label="synthetic_simulation",
        note=NOTE,
        extra={
            "exercise_pack_id": simulation["exercise_pack_id"],
            "live_exercise": bool(live_exercise),
            "instructor_approval": approval,
            "seed": seed,
        },
    )


def run_replay_evaluation(
    records: list[dict],
    rules: list[dict],
    expected_rule_ids: list[str],
) -> dict:
    """Replay recorded records in isolation against supplied rules.

    Recorded genuine records (``synthetic`` false or absent) may be
    replayed: that is the point of replay. They are inserted only
    into an isolated temporary store, evaluated there, and never
    written back to the genuine store. The result is labelled
    ``recorded_replay``; ``synthetic`` in the result is true only
    when every replayed record is marked synthetic.

    Every record must pass ``soc.monitoring.validate_record`` and
    be a storable event kind (endpoint, network or security
    alert); invalid records are rejected with plain errors before
    anything runs. Duplicate record IDs are rejected so no record
    is silently dropped by store de-duplication.
    """
    if not isinstance(records, list) or not records:
        raise ValueError("records must be a non-empty list of records")
    if not isinstance(expected_rule_ids, list) or not all(
        isinstance(item, str) and item.strip()
        for item in expected_rule_ids
    ):
        raise ValueError("expected_rule_ids must be a list of rule IDs")
    checked_rules = _check_rules(rules)

    seen_ids: set[str] = set()
    for index, record in enumerate(records):
        errors = validate_record(record)
        if errors:
            raise ValueError(f"records[{index}]: {'; '.join(errors)}")
        if record.get("kind") not in (
            "endpoint_event",
            "network_event",
            "security_alert",
        ):
            raise ValueError(
                f"records[{index}]: kind {record.get('kind')!r} "
                "cannot be replayed as an event; use endpoint_event, "
                "network_event or security_alert"
            )
        record_id = record.get("event_id") or record.get("alert_id")
        if record_id in seen_ids:
            raise ValueError(
                f"records[{index}]: record ID {record_id!r} is used "
                "twice; remove the duplicate before replay"
            )
        seen_ids.add(record_id)

    alerts, latency_ms = _evaluate_isolated(records, checked_rules)
    return _result(
        simulation_id=None,
        technique=None,
        expected_rule_ids=list(expected_rule_ids),
        alerts=alerts,
        latency_ms=latency_ms,
        record_count=len(records),
        synthetic=all(r.get("synthetic") is True for r in records),
        source_label="recorded_replay",
        note=REPLAY_NOTE,
    )
