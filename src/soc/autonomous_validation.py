"""Approval-gated autonomous validation of predefined non-destructive tests.

This module sequences a fixed catalogue of predefined,
non-destructive validation tests. It is approval-gated autonomous
validation of predefined non-destructive tests only: catalogue IDs
only, no arbitrary shell, no arbitrary target selection, and no
test that is not already in the catalogue.

Honesty boundary, stated plainly:

- The orchestrator never executes anything on the victim asset.
- In development mode a test is an isolated synthetic simulation
  only (``soc.bas.run_simulation`` in a throwaway store). A pass is
  synthetic evidence about rule logic; it is not proof of detection
  on real lab traffic.
- In laboratory mode the instructor runs the exercise pack steps on
  the victim by hand. The orchestrator only sequences
  approval -> window -> collection -> analysis -> retest around
  those human steps, and collects and analyses genuine records
  already in the event store, read-only. It executes nothing on
  the victim.
- Defensive actions suggested by the analysis are recommendations
  only. They need separate human approval and are never executed
  by this module.

Safety gates, all fail-closed: a request names catalogue tests, one
authorized victim asset (registered with role ``victim``), an
exercise, an instance and a time window; an administrator who is
not the requester must approve that exact scope; the approval
expires at the end of the window; laboratory runs also need a
complete and fresh isolation attestation. An administrator or
faculty member can stop a run at any point between tests or steps.
A run left in an active state by a restart is marked interrupted
on the next start and is never resumed automatically.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import sqlite3
import threading
import time
import uuid
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import bas
from .mode import REQUIRED_ISOLATION_CHECKS

DEVELOPMENT = "development"
LABORATORY = "laboratory"
MODES = (DEVELOPMENT, LABORATORY)

DEFAULT_TIMEOUT_SECONDS = 300
MAX_TIMEOUT_SECONDS = 3600
DEFAULT_MAX_EVENTS = 500
MAX_EVENTS_LIMIT = 1000  # soc.storage.EventStore.query limit cap
MAX_TESTS_PER_REQUEST = 20
DEFAULT_ISOLATION_MAX_AGE_DAYS = 30
DEFAULT_CAMPAIGN_MAX_SECONDS = 3600

ACTIVE_RUN_STATUSES = ("running", "collecting", "analyzing", "retesting")
REQUEST_STATUSES = (
    "pending_approval", "approved", "rejected", "running",
    "collecting", "analyzing", "retesting", "completed", "failed",
    "stopped", "interrupted",
)
# State machine: pending_approval -> approved -> running ->
# collecting -> analyzing -> retesting -> completed / failed /
# stopped. Rejected and interrupted are side exits; neither resumes
# on its own. A new run needs the same unexpired approval.
STATE_MACHINE = (
    "pending_approval", "approved", "running", "collecting",
    "analyzing", "retesting", "completed",
)

ALLOWED_PARAMETERS = ("seed", "max_events")

EXECUTION_DEVELOPMENT = "isolated synthetic simulation only"
EXECUTION_LABORATORY = (
    "instructor runs pack steps on victim; orchestrator "
    "collects/analyzes genuine records only — it executes "
    "nothing on the victim"
)

LIMITATIONS = [
    "Development results are isolated synthetic simulations only; "
    "they are not proof of detection on real lab traffic.",
    "In laboratory mode the orchestrator executed nothing on the "
    "victim; the instructor ran the exercise pack steps by hand "
    "and the orchestrator only collected and analysed genuine "
    "records already in the event store.",
    "Only catalogue tests, the approved victim asset, the approved "
    "exercise and the approved window were in scope. Nothing "
    "outside that scope was tested or observed.",
    "A per-test timeout is checked after the test finishes; a "
    "running simulation cannot be pre-empted, so a timeout is "
    "reported, not enforced mid-test.",
    "Recommended defensive actions are approval-gated and "
    "separate; this module executed none of them.",
]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS autonomous_requests (
    id TEXT PRIMARY KEY,
    request_json TEXT NOT NULL,
    status TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS autonomous_runs (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    status TEXT NOT NULL,
    state_json TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS autonomous_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT,
    run_id TEXT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS autonomous_runs_request
    ON autonomous_runs (request_id);
CREATE INDEX IF NOT EXISTS autonomous_audit_request
    ON autonomous_audit (request_id, id);
"""


def _now_dt(value: Any = None) -> datetime:
    """Resolve ``now`` (datetime, ISO text or None) to aware UTC."""
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        parsed = _parse_time(value, "now")
    else:
        raise ValueError("now must be a datetime or ISO 8601 text")
    if parsed.tzinfo is None:
        raise ValueError("now must include a time zone offset")
    return parsed.astimezone(timezone.utc)


def _parse_time(value: Any, label: str) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(
                value.strip().replace("Z", "+00:00")
            )
        except ValueError:
            raise ValueError(
                f"{label} must be ISO 8601 date-time text"
            ) from None
    else:
        raise ValueError(f"{label} must be ISO 8601 date-time text")
    if parsed.tzinfo is None:
        raise ValueError(f"{label} must include a time zone offset")
    return parsed.astimezone(timezone.utc)


def _parse_date_or_time(value: Any, label: str) -> datetime:
    """Parse an isolation verified_at: ISO date or date-time."""
    if isinstance(value, datetime):
        parsed = value
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be an ISO date or date-time")
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(
            f"{label} must be an ISO date or date-time"
        ) from None
    if parsed.tzinfo is None:
        # A bare date (or naive date-time) from the isolation
        # attestation is read as UTC; freshness is checked in days.
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be non-empty text")
    return value.strip()


def _canonical_hash(value: Any) -> str:
    payload = json.dumps(
        value, sort_keys=True, separators=(",", ":"), default=str
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _pack_index() -> dict[str, dict]:
    """Exercise packs from scenarios/packs/index.json, if present."""
    index_path = (
        Path(__file__).resolve().parents[2]
        / "scenarios" / "packs" / "index.json"
    )
    try:
        data = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    packs = data.get("packs") if isinstance(data, dict) else None
    if not isinstance(packs, list):
        return {}
    return {
        pack["scenario_id"]: pack
        for pack in packs
        if isinstance(pack, dict)
        and isinstance(pack.get("scenario_id"), str)
        and pack["scenario_id"].strip()
    }


def _cleanup_steps(pack: dict | None) -> list[str]:
    where = (
        f" for pack {pack['scenario_id']!r}" if pack else ""
    )
    return [
        f"Restore the victim snapshot taken before the exercise{where}.",
        "Remove the fictional account and any fictional files "
        "created for the exercise.",
        "Verify monitoring reconnects: confirm fresh genuine "
        "records from the victim role reach the monitor.",
    ]


def _recovery_steps(pack: dict | None) -> list[str]:
    where = (
        f" for pack {pack['scenario_id']!r}" if pack else ""
    )
    return [
        f"Stop the exercise steps{where} and leave the victim "
        "asset as it is until the instructor checks it.",
        "Restore the victim from its clean snapshot.",
        "Remove the fictional account and any fictional files "
        "created for the exercise.",
        "Verify monitoring reconnects before any new exercise.",
        "Record what happened in the exercise notes; do not "
        "restart the run without a new approval check.",
    ]


def build_test_catalogue() -> list[dict]:
    """Catalogue derived from bas.list_simulations() + exercise packs.

    Each test keeps the simulation ID as its test ID. Expected
    evidence comes from the linked pack's ``expected_signals`` when
    a pack is linked, and is generic rule-alert wording otherwise.
    """
    packs = _pack_index()
    catalogue: list[dict] = []
    for simulation in bas.list_simulations():
        pack_id = simulation.get("exercise_pack_id")
        pack = packs.get(pack_id) if pack_id else None
        expected_rules = list(simulation.get("expected_rule_ids") or [])
        if pack and pack.get("expected_signals"):
            expected_evidence = list(pack["expected_signals"])
        else:
            expected_evidence = [
                f"security alert for rule {rule_id}"
                for rule_id in expected_rules
            ] or ["security alert for the expected rule"]
        catalogue.append(
            {
                "test_id": simulation["simulation_id"],
                "title": simulation["title"],
                "technique": simulation["technique"],
                "exercise_pack_id": pack_id,
                "exercise_pack_ids": list(
                    simulation.get("exercise_pack_ids") or []
                ),
                "expected_rule_ids": expected_rules,
                "expected_evidence": expected_evidence,
                "timeout_seconds": DEFAULT_TIMEOUT_SECONDS,
                "max_events": DEFAULT_MAX_EVENTS,
                "cleanup_steps": _cleanup_steps(pack),
                "recovery_steps": _recovery_steps(pack),
                "non_destructive": True,
                "execution": {
                    "development": EXECUTION_DEVELOPMENT,
                    "laboratory": EXECUTION_LABORATORY,
                },
                "record_count": simulation.get("record_count"),
            }
        )
    return catalogue


# Built once at import, like bas.SIMULATIONS. Callers get deep
# copies through list_tests(); an orchestrator may be given a
# catalogue override (for example a shorter timeout in tests).
TEST_CATALOGUE: list[dict] = build_test_catalogue()


def list_tests() -> list[dict]:
    """Return the predefined test catalogue (deep copies)."""
    return deepcopy(TEST_CATALOGUE)


def _validate_catalogue(catalogue: Any) -> list[dict]:
    if not isinstance(catalogue, list) or not catalogue:
        raise ValueError("catalogue must be a non-empty list of tests")
    seen: set[str] = set()
    cleaned: list[dict] = []
    for entry in catalogue:
        if not isinstance(entry, dict):
            raise ValueError("each catalogue test must be an object")
        test = deepcopy(entry)
        test_id = _text(test.get("test_id"), "catalogue test_id")
        if test_id in seen:
            raise ValueError(f"catalogue test {test_id!r} appears twice")
        seen.add(test_id)
        if test.get("non_destructive") is not True:
            raise ValueError(
                f"catalogue test {test_id!r} is not marked "
                "non_destructive; only predefined non-destructive "
                "tests may be catalogued"
            )
        timeout = test.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not 0 < timeout <= MAX_TIMEOUT_SECONDS
        ):
            raise ValueError(
                f"catalogue test {test_id!r} timeout_seconds must "
                f"be more than 0 and at most {MAX_TIMEOUT_SECONDS}"
            )
        max_events = test.get("max_events", DEFAULT_MAX_EVENTS)
        if (
            isinstance(max_events, bool)
            or not isinstance(max_events, int)
            or not 1 <= max_events <= MAX_EVENTS_LIMIT
        ):
            raise ValueError(
                f"catalogue test {test_id!r} max_events must be a "
                f"whole number from 1 to {MAX_EVENTS_LIMIT}"
            )
        rules = test.get("expected_rule_ids") or []
        if not isinstance(rules, list) or not all(
            isinstance(rule, str) and rule.strip() for rule in rules
        ):
            raise ValueError(
                f"catalogue test {test_id!r} expected_rule_ids "
                "must be a list of rule IDs"
            )
        test.setdefault("title", test_id)
        test.setdefault("technique", None)
        test.setdefault("exercise_pack_id", None)
        test.setdefault("exercise_pack_ids", [])
        test.setdefault("expected_evidence", [])
        test.setdefault("cleanup_steps", _cleanup_steps(None))
        test.setdefault("recovery_steps", _recovery_steps(None))
        test.setdefault(
            "execution",
            {
                "development": EXECUTION_DEVELOPMENT,
                "laboratory": EXECUTION_LABORATORY,
            },
        )
        test["test_id"] = test_id
        test["timeout_seconds"] = timeout
        test["max_events"] = max_events
        test["expected_rule_ids"] = list(rules)
        cleaned.append(test)
    return cleaned


class AutonomousValidation:
    """Approval-gated orchestrator for predefined validation tests.

    ``db_path`` holds requests, runs and the audit trail (SQLite,
    WAL, thread-safe). ``catalogue`` may override the built-in
    catalogue, for example with a shorter per-test timeout in
    tests; entries are validated the same way and must still be
    predefined non-destructive tests.
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        catalogue: list[dict] | None = None,
        campaign_max_seconds: float = DEFAULT_CAMPAIGN_MAX_SECONDS,
        isolation_max_age_days: int = DEFAULT_ISOLATION_MAX_AGE_DAYS,
    ) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if (
            isinstance(campaign_max_seconds, bool)
            or not isinstance(campaign_max_seconds, (int, float))
            or not 0 < campaign_max_seconds <= 86400
        ):
            raise ValueError(
                "campaign_max_seconds must be more than 0 and at "
                "most 86400"
            )
        if (
            isinstance(isolation_max_age_days, bool)
            or not isinstance(isolation_max_age_days, int)
            or not 1 <= isolation_max_age_days <= 365
        ):
            raise ValueError(
                "isolation_max_age_days must be a whole number "
                "from 1 to 365"
            )
        self.campaign_max_seconds = campaign_max_seconds
        self.isolation_max_age_days = isolation_max_age_days
        self._catalogue = _validate_catalogue(
            deepcopy(catalogue) if catalogue is not None
            else deepcopy(TEST_CATALOGUE)
        )
        self._tests = {t["test_id"]: t for t in self._catalogue}
        self._known_packs = set(_pack_index()) | {
            t["exercise_pack_id"]
            for t in self._catalogue
            if t.get("exercise_pack_id")
        } | {
            pack_id
            for t in self._catalogue
            for pack_id in t.get("exercise_pack_ids") or []
        }
        self._lock = threading.RLock()
        self._db = sqlite3.connect(
            self.db_path, check_same_thread=False
        )
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = NORMAL")
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()
            self._mark_interrupted()

    # -- lifecycle -------------------------------------------------

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "AutonomousValidation":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _mark_interrupted(self) -> None:
        """Active runs from before a restart become interrupted.

        They are never resumed automatically; a person must decide
        whether to start a new run under the same unexpired
        approval. Caller holds the lock.
        """
        rows = self._db.execute(
            "SELECT id, request_id, status, state_json FROM "
            "autonomous_runs WHERE status IN (?, ?, ?, ?)",
            ACTIVE_RUN_STATUSES,
        ).fetchall()
        now_text = _now_dt().isoformat()
        for row in rows:
            try:
                state = json.loads(row["state_json"])
            except ValueError:
                state = {}
            state["interrupted"] = {
                "at": now_text,
                "previous_status": row["status"],
                "note": "marked interrupted on start; never "
                        "auto-resumed",
            }
            with self._db:
                self._db.execute(
                    "UPDATE autonomous_runs SET status = "
                    "'interrupted', state_json = ?, finished_at = ? "
                    "WHERE id = ?",
                    (json.dumps(state, sort_keys=True), now_text,
                     row["id"]),
                )
                self._db.execute(
                    "UPDATE autonomous_requests SET status = "
                    "'interrupted', updated_at = ? WHERE id = ? "
                    "AND status IN (?, ?, ?, ?)",
                    (now_text, row["request_id"],
                     *ACTIVE_RUN_STATUSES),
                )
            self._audit_locked(
                row["request_id"], row["id"], "system",
                "interrupted",
                f"run was {row['status']} at start; marked "
                "interrupted and never auto-resumed",
                at=now_text,
            )

    # -- catalogue -------------------------------------------------

    def catalogue(self) -> list[dict]:
        return deepcopy(self._catalogue)

    def list_tests(self) -> list[dict]:
        return self.catalogue()

    # -- storage helpers (lock held by caller unless noted) --------

    def _audit_locked(
        self, request_id: str | None, run_id: str | None,
        actor: str, action: str, detail: str = "",
        at: str | None = None,
    ) -> None:
        with self._db:
            self._db.execute(
                "INSERT INTO autonomous_audit (request_id, run_id, "
                "at, actor, action, detail) VALUES (?, ?, ?, ?, ?, ?)",
                (request_id, run_id, at or _now_dt().isoformat(),
                 actor, action, detail),
            )

    def _audit(self, request_id, run_id, actor, action, detail=""):
        with self._lock:
            self._audit_locked(request_id, run_id, actor, action, detail)

    def _request_row(self, request_id: str) -> sqlite3.Row | None:
        return self._db.execute(
            "SELECT * FROM autonomous_requests WHERE id = ?",
            (request_id,),
        ).fetchone()

    @staticmethod
    def _request_record(row: sqlite3.Row) -> dict:
        record = json.loads(row["request_json"])
        record["id"] = row["id"]
        record["request_id"] = row["id"]
        record["status"] = row["status"]
        record["requested_by"] = row["requested_by"]
        record["created_at"] = row["created_at"]
        record["updated_at"] = row["updated_at"]
        return record

    def _save_request(
        self, request_id: str, record: dict, status: str,
        now: datetime,
    ) -> None:
        stored = {
            key: value for key, value in record.items()
            if key not in ("id", "request_id", "status",
                           "created_at", "updated_at")
        }
        with self._lock, self._db:
            self._db.execute(
                "UPDATE autonomous_requests SET request_json = ?, "
                "status = ?, updated_at = ? WHERE id = ?",
                (json.dumps(stored, sort_keys=True), status,
                 now.isoformat(), request_id),
            )

    def _set_request_status(
        self, request_id: str, status: str, now: datetime
    ) -> None:
        with self._lock, self._db:
            self._db.execute(
                "UPDATE autonomous_requests SET status = ?, "
                "updated_at = ? WHERE id = ?",
                (status, now.isoformat(), request_id),
            )

    def _run_row(self, run_id: str) -> sqlite3.Row | None:
        return self._db.execute(
            "SELECT * FROM autonomous_runs WHERE id = ?", (run_id,)
        ).fetchone()

    @staticmethod
    def _run_record(row: sqlite3.Row) -> dict:
        state = json.loads(row["state_json"])
        return {
            "id": row["id"],
            "run_id": row["id"],
            "request_id": row["request_id"],
            "status": row["status"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "state": state,
        }

    def _save_run_state(
        self, run_id: str, status: str, state: dict,
        finished_at: str | None = None,
    ) -> None:
        with self._lock:
            # Never wipe a stop flag persisted by stop() from
            # another thread while this run was between checks.
            row = self._run_row(run_id)
            if row is not None and not state.get("stop_requested"):
                try:
                    existing = json.loads(row["state_json"])
                except ValueError:
                    existing = {}
                if existing.get("stop_requested"):
                    state["stop_requested"] = existing[
                        "stop_requested"
                    ]
        with self._lock, self._db:
            if finished_at is None:
                self._db.execute(
                    "UPDATE autonomous_runs SET status = ?, "
                    "state_json = ? WHERE id = ?",
                    (status, json.dumps(state, sort_keys=True), run_id),
                )
            else:
                self._db.execute(
                    "UPDATE autonomous_runs SET status = ?, "
                    "state_json = ?, finished_at = ? WHERE id = ?",
                    (status, json.dumps(state, sort_keys=True),
                     finished_at, run_id),
                )

    def _transition(
        self, request_id: str, run_id: str, status: str,
        state: dict, actor: str, detail: str = "",
        platform: Any = None, finished: bool = False,
    ) -> None:
        """Persist one state transition and audit it."""
        now = _now_dt()
        state["status"] = status
        state.setdefault("transitions", []).append(
            {"status": status, "at": now.isoformat(), "actor": actor}
        )
        self._save_run_state(
            run_id, status, state,
            finished_at=now.isoformat() if finished else None,
        )
        self._set_request_status(request_id, status, now)
        self._audit(
            request_id, run_id, actor, f"transition:{status}", detail
        )
        if platform is not None:
            audit = getattr(platform, "audit", None)
            if callable(audit):
                try:
                    audit(actor, f"autonomous_validation:{status}",
                          request_id, status, detail)
                except Exception:
                    pass  # platform audit is a mirror, never a gate

    # -- request validation helpers --------------------------------

    @staticmethod
    def _authorized_victim_ids(authorized_victims: Any) -> set[str]:
        """IDs of caller-supplied assets registered role=victim.

        Entries may be asset dicts (``asset_id``/``id`` plus
        ``role``; the role must be ``victim``) or plain asset ID
        text the caller asserts is an authorized victim.
        """
        if authorized_victims is None:
            raise ValueError(
                "authorized_victims is required: supply the assets "
                "registered with role victim that may be tested"
            )
        if isinstance(authorized_victims, (str, dict)):
            authorized_victims = [authorized_victims]
        if not isinstance(authorized_victims, (list, tuple, set)):
            raise ValueError(
                "authorized_victims must be a list of victim assets"
            )
        ids: set[str] = set()
        for entry in authorized_victims:
            if isinstance(entry, str) and entry.strip():
                ids.add(entry.strip())
            elif isinstance(entry, dict):
                asset_id = entry.get("asset_id") or entry.get("id")
                role = str(entry.get("role") or "").strip().lower()
                if role != "victim":
                    raise ValueError(
                        f"asset {asset_id!r} has role {role!r}; only "
                        "assets registered with role victim may be "
                        "authorized"
                    )
                ids.add(_text(asset_id, "authorized victim asset_id"))
            else:
                raise ValueError(
                    "each authorized victim must be an asset object "
                    "with role victim or an asset ID"
                )
        if not ids:
            raise ValueError(
                "authorized_victims is empty; no victim asset is "
                "authorized"
            )
        return ids

    def _check_victim(
        self, victim_asset_id: str, authorized_victims: Any
    ) -> None:
        if victim_asset_id not in self._authorized_victim_ids(
            authorized_victims
        ):
            raise ValueError(
                f"victim asset {victim_asset_id!r} is not in the "
                "authorized victims list; refused"
            )

    def _check_packs(
        self, test_ids: list[str], approved_packs: Any
    ) -> list[str]:
        """Exercise packs for these tests must be approved packs.

        With no list supplied, the catalogue packs are the approved
        set. A test with no linked pack has no pack steps to
        approve and passes this check; that is recorded in reports.
        """
        if approved_packs is None:
            approved = set(self._known_packs)
        else:
            if isinstance(approved_packs, str):
                approved_packs = [approved_packs]
            if not isinstance(approved_packs, (list, tuple, set)):
                raise ValueError(
                    "approved_packs must be a list of exercise pack IDs"
                )
            approved = {
                _text(pack, "approved pack ID")
                for pack in approved_packs
            }
            unknown = sorted(approved - self._known_packs)
            if unknown:
                raise ValueError(
                    "approved pack(s) not in the catalogue: "
                    + ", ".join(unknown)
                )
        packs: list[str] = []
        for test_id in test_ids:
            pack_id = self._tests[test_id].get("exercise_pack_id")
            if pack_id is None:
                continue
            if pack_id not in approved:
                raise ValueError(
                    f"exercise pack {pack_id!r} for test "
                    f"{test_id!r} is not in the approved packs list; "
                    "refused"
                )
            if pack_id not in packs:
                packs.append(pack_id)
        return packs

    @staticmethod
    def _check_parameters(parameters: Any) -> dict:
        if parameters is None:
            parameters = {}
        if not isinstance(parameters, dict):
            raise ValueError("parameters must be an object")
        unknown = sorted(set(parameters) - set(ALLOWED_PARAMETERS))
        if unknown:
            raise ValueError(
                "unknown parameter(s): " + ", ".join(unknown)
                + "; allowed parameters are "
                + ", ".join(ALLOWED_PARAMETERS)
            )
        seed = parameters.get("seed", 42)
        if (
            isinstance(seed, bool) or not isinstance(seed, int)
            or not -2**31 <= seed <= 2**31 - 1
        ):
            raise ValueError(
                "parameters.seed must be a whole number in the "
                "signed 32-bit range"
            )
        max_events = parameters.get(
            "max_events", DEFAULT_MAX_EVENTS
        )
        if (
            isinstance(max_events, bool)
            or not isinstance(max_events, int)
            or not 1 <= max_events <= MAX_EVENTS_LIMIT
        ):
            raise ValueError(
                "parameters.max_events must be a whole number "
                f"from 1 to {MAX_EVENTS_LIMIT}"
            )
        return {"seed": seed, "max_events": max_events}

    @staticmethod
    def _scope_hash(record: dict) -> str:
        """Hash of the exact approved scope."""
        return _canonical_hash(
            {
                "test_ids": list(record["test_ids"]),
                "victim_asset_id": record["victim_asset_id"],
                "exercise_id": record["exercise_id"],
                "instance_id": record["instance_id"],
                "window_start": record["window_start"],
                "window_end": record["window_end"],
                "parameters": record["parameters"],
            }
        )

    # -- requests and approval -------------------------------------

    def create_request(
        self,
        requested_by: Any = None,
        *,
        authorized_victims: Any = None,
        approved_packs: Any = None,
        now: Any = None,
        **fields: Any,
    ) -> dict:
        """Create a pending-approval request for catalogue tests.

        ``requested_by`` is the requester name, or a request dict
        holding the fields below. Fields: ``test_ids`` (catalogue
        IDs only), ``victim_asset_id``, ``exercise_id``,
        ``instance_id``, ``window_start``, ``window_end``,
        optional ``schedule_at`` and allowlisted ``parameters``
        (``seed``, ``max_events``). Unknown fields or parameters
        are refused.
        """
        if isinstance(requested_by, dict):
            merged = dict(requested_by)
            merged.update(fields)
            fields = merged
            requested_by = fields.pop("requested_by", None)
            supplied_victims = fields.pop("authorized_victims", None)
            if authorized_victims is None:
                authorized_victims = supplied_victims
            supplied_packs = fields.pop("approved_packs", None)
            if approved_packs is None:
                approved_packs = supplied_packs
        allowed_fields = {
            "test_ids", "victim_asset_id", "exercise_id",
            "instance_id", "window_start", "window_end",
            "schedule_at", "parameters",
        }
        unknown = sorted(set(fields) - allowed_fields)
        if unknown:
            raise ValueError(
                "unknown request field(s): " + ", ".join(unknown)
            )
        requester = _text(requested_by, "requested_by")
        test_ids = fields.get("test_ids")
        if (
            not isinstance(test_ids, (list, tuple))
            or not test_ids
            or not all(
                isinstance(t, str) and t.strip() for t in test_ids
            )
        ):
            raise ValueError(
                "test_ids must be a non-empty list of catalogue "
                "test IDs"
            )
        test_ids = [t.strip() for t in test_ids]
        if len(set(test_ids)) != len(test_ids):
            raise ValueError("test_ids contains a duplicate test")
        if len(test_ids) > MAX_TESTS_PER_REQUEST:
            raise ValueError(
                f"at most {MAX_TESTS_PER_REQUEST} tests per request"
            )
        for test_id in test_ids:
            if test_id not in self._tests:
                raise ValueError(
                    f"test {test_id!r} is not in the catalogue; "
                    "only predefined catalogue tests may be "
                    "requested"
                )
        victim = _text(fields.get("victim_asset_id"),
                       "victim_asset_id")
        self._check_victim(victim, authorized_victims)
        exercise_id = _text(fields.get("exercise_id"), "exercise_id")
        instance_id = _text(fields.get("instance_id"), "instance_id")
        window_start = _parse_time(
            fields.get("window_start"), "window_start"
        )
        window_end = _parse_time(fields.get("window_end"), "window_end")
        if window_end <= window_start:
            raise ValueError("window_end must be after window_start")
        if window_end - window_start > timedelta(days=31):
            raise ValueError("the window must be at most 31 days")
        schedule_at = fields.get("schedule_at")
        schedule_text = None
        if schedule_at is not None:
            schedule = _parse_time(schedule_at, "schedule_at")
            if schedule > window_end:
                raise ValueError(
                    "schedule_at must not be after window_end"
                )
            schedule_text = schedule.isoformat()
        parameters = self._check_parameters(fields.get("parameters"))
        packs = self._check_packs(test_ids, approved_packs)
        created = _now_dt(now)
        record = {
            "test_ids": test_ids,
            "victim_asset_id": victim,
            "exercise_id": exercise_id,
            "instance_id": instance_id,
            "window_start": window_start.isoformat(),
            "window_end": window_end.isoformat(),
            "schedule_at": schedule_text,
            "parameters": parameters,
            "exercise_pack_ids": packs,
            "approval": None,
            "rejection": None,
            "stop_requested": None,
        }
        record["scope_hash"] = self._scope_hash(record)
        request_id = "AV-REQ-" + uuid.uuid4().hex[:12].upper()
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO autonomous_requests (id, request_json, "
                "status, requested_by, created_at, updated_at) "
                "VALUES (?, ?, 'pending_approval', ?, ?, ?)",
                (request_id, json.dumps(record, sort_keys=True),
                 requester, created.isoformat(), created.isoformat()),
            )
        self._audit(
            request_id, None, requester, "request_created",
            f"tests={','.join(test_ids)} victim={victim} "
            f"exercise={exercise_id} window="
            f"{record['window_start']}..{record['window_end']}",
        )
        return self.get_request(request_id)

    # Friendly alias: a request is created, never edited in place.
    request = create_request

    def get_request(self, request_id: str) -> dict:
        with self._lock:
            row = self._request_row(_text(request_id, "request_id"))
        if row is None:
            raise ValueError(f"request {request_id!r} does not exist")
        return self._request_record(row)

    def list_requests(self, status: str | None = None) -> list[dict]:
        if status is not None and status not in REQUEST_STATUSES:
            raise ValueError(
                "status must be one of " + ", ".join(REQUEST_STATUSES)
            )
        with self._lock:
            if status is None:
                rows = self._db.execute(
                    "SELECT * FROM autonomous_requests "
                    "ORDER BY created_at, id"
                ).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT * FROM autonomous_requests WHERE "
                    "status = ? ORDER BY created_at, id", (status,)
                ).fetchall()
        return [self._request_record(row) for row in rows]

    def list_runs(
        self, request_id: str | None = None
    ) -> list[dict]:
        with self._lock:
            if request_id is None:
                rows = self._db.execute(
                    "SELECT * FROM autonomous_runs "
                    "ORDER BY started_at, id"
                ).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT * FROM autonomous_runs WHERE "
                    "request_id = ? ORDER BY started_at, id",
                    (request_id,),
                ).fetchall()
        return [self._run_record(row) for row in rows]

    def audit_trail(self, request_id: str) -> list[dict]:
        self.get_request(request_id)
        with self._lock:
            rows = self._db.execute(
                "SELECT id, request_id, run_id, at, actor, action, "
                "detail FROM autonomous_audit WHERE request_id = ? "
                "ORDER BY id", (request_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def _decide(
        self, request_id: str, approver: Any, approver_role: Any,
        decision: str, now: Any,
    ) -> dict:
        record = self.get_request(request_id)
        actor = _text(approver, "approver")
        role = str(approver_role or "").strip().lower()
        decided_at = _now_dt(now)
        try:
            if role != "admin":
                raise ValueError(
                    f"only an admin may {decision} a validation "
                    f"request (role {role!r} refused)"
                )
            if actor.strip().casefold() == str(record["requested_by"]).strip().casefold():
                raise ValueError(
                    "the requester cannot approve or reject their "
                    "own request; a different admin must decide"
                )
            if record["status"] != "pending_approval":
                raise ValueError(
                    f"request is {record['status']}; only a "
                    "pending_approval request can be decided"
                )
            if decided_at > _parse_time(
                record["window_end"], "window_end"
            ):
                raise ValueError(
                    "the window has ended; this request can no "
                    "longer be approved"
                )
        except ValueError as exc:
            self._audit(
                request_id, None, actor,
                f"{decision}_refused", str(exc),
            )
            raise
        if decision == "approve":
            record["approval"] = {
                "approved_by": actor,
                "approver_role": role,
                "approved_at": decided_at.isoformat(),
                "expires_at": record["window_end"],
                "scope_hash": self._scope_hash(record),
            }
            status = "approved"
        else:
            record["rejection"] = {
                "rejected_by": actor,
                "approver_role": role,
                "rejected_at": decided_at.isoformat(),
            }
            status = "rejected"
        self._save_request(request_id, record, status, decided_at)
        self._audit(
            request_id, None, actor, status,
            f"scope_hash={record['scope_hash']} "
            f"expires_at={record['window_end']}",
        )
        return self.get_request(request_id)

    def approve(
        self, request_id: str, approver: str, approver_role: str,
        *, now: Any = None,
    ) -> dict:
        """Admin approval of the exact scope; expires at window end.

        The approver must be an admin and must not be the
        requester, so self-approval is impossible by construction.
        """
        return self._decide(
            request_id, approver, approver_role, "approve", now
        )

    def reject(
        self, request_id: str, approver: str, approver_role: str,
        *, now: Any = None,
    ) -> dict:
        return self._decide(
            request_id, approver, approver_role, "reject", now
        )

    def due_requests(self, now: Any = None) -> list[dict]:
        """Approved, scheduled requests whose time has come.

        There is no daemon; a caller polls this and starts runs.
        A request is due when its schedule time has been reached
        and its window has not ended.
        """
        moment = _now_dt(now)
        due = []
        for record in self.list_requests(status="approved"):
            if not record.get("schedule_at"):
                continue
            schedule = _parse_time(record["schedule_at"], "schedule_at")
            window_end = _parse_time(record["window_end"], "window_end")
            if schedule <= moment <= window_end:
                due.append(record)
        return due

    # -- emergency stop --------------------------------------------

    def stop(
        self, target_id: str, actor: str, actor_role: str,
        *, now: Any = None,
    ) -> dict:
        """Emergency stop by an admin or faculty member.

        ``target_id`` may be a run ID or a request ID. The stop
        flag is persisted; the orchestrator checks it between
        tests and steps and then moves the run to ``stopped``,
        surfacing the recovery steps. Stopping a request that is
        not running marks it stopped so it cannot start.
        """
        name = _text(actor, "actor")
        role = str(actor_role or "").strip().lower()
        if role not in ("admin", "faculty"):
            raise ValueError(
                "only an admin or faculty member may stop a "
                f"validation run (role {role!r} refused)"
            )
        target = _text(target_id, "target_id")
        moment = _now_dt(now)
        with self._lock:
            run_row = self._run_row(target)
            request_id = (
                run_row["request_id"] if run_row else target
            )
            request_row = self._request_row(request_id)
            if request_row is None:
                raise ValueError(
                    f"request or run {target!r} does not exist"
                )
            record = self._request_record(request_row)
            active = self._db.execute(
                "SELECT * FROM autonomous_runs WHERE request_id = ? "
                "AND status IN (?, ?, ?, ?) ORDER BY started_at",
                (request_id, *ACTIVE_RUN_STATUSES),
            ).fetchall()
            stop_info = {
                "stopped_by": name,
                "actor_role": role,
                "stopped_at": moment.isoformat(),
            }
            for row in active:
                state = json.loads(row["state_json"])
                state["stop_requested"] = stop_info
                with self._db:
                    self._db.execute(
                        "UPDATE autonomous_runs SET state_json = ? "
                        "WHERE id = ?",
                        (json.dumps(state, sort_keys=True), row["id"]),
                    )
            record["stop_requested"] = stop_info
            status = record["status"]
            if not active and status in (
                "pending_approval", "approved",
            ):
                status = "stopped"
            self._save_request(request_id, record, status, moment)
        self._audit(
            request_id,
            active[0]["id"] if active else None,
            name, "stop_requested",
            f"role={role} active_runs={len(active)}",
        )
        result = self.get_request(request_id)
        result["recovery_steps"] = self._recovery_for(record)
        return result

    def stop_all(
        self, actor: str, actor_role: str, *, now: Any = None
    ) -> dict:
        """Emergency stop active runs and startable requests."""
        name = _text(actor, "actor")
        role = str(actor_role or "").strip().lower()
        if role not in ("admin", "faculty"):
            raise ValueError(
                "only an admin or faculty member may stop all "
                f"validation runs (role {role!r} refused)"
            )
        with self._lock:
            rows = self._db.execute(
                "SELECT DISTINCT request_id FROM autonomous_runs "
                "WHERE status IN (?, ?, ?, ?)",
                ACTIVE_RUN_STATUSES,
            ).fetchall()
            startable = self._db.execute(
                "SELECT id AS request_id FROM autonomous_requests "
                "WHERE status IN ('pending_approval', 'approved')"
            ).fetchall()
            seen = {row["request_id"] for row in rows}
            rows = list(rows) + [r for r in startable
                                 if r["request_id"] not in seen]
        stopped = [
            self.stop(row["request_id"], name, role, now=now)["id"]
            for row in rows
        ]
        self._audit(
            None, None, name, "stop_all",
            f"role={role} requests={','.join(stopped) or 'none'}",
        )
        return {
            "stopped_request_ids": stopped,
            "stopped_by": name,
            "note": "active runs stop between tests/steps; "
                    "pending and approved requests are also stopped; new requests need their own approval",
        }

    def _recovery_for(self, record: dict) -> list[str]:
        steps: list[str] = []
        for test_id in record.get("test_ids") or []:
            test = self._tests.get(test_id)
            for step in (test or {}).get("recovery_steps") or []:
                if step not in steps:
                    steps.append(step)
        return steps

    def _cleanup_for(self, record: dict) -> list[str]:
        steps: list[str] = []
        for test_id in record.get("test_ids") or []:
            test = self._tests.get(test_id)
            for step in (test or {}).get("cleanup_steps") or []:
                if step not in steps:
                    steps.append(step)
        return steps

    # -- isolation gate --------------------------------------------

    def _isolation_summary(
        self, isolation: Any, mode: str, moment: datetime,
        max_age_days: int,
    ) -> dict:
        """Check the isolation attestation; laboratory fails closed."""
        if mode == DEVELOPMENT:
            return {
                "required": False,
                "provided": isolation is not None,
                "complete": None,
                "label": "isolation not required in development; "
                         "isolated synthetic simulation only",
            }
        if isolation is None:
            raise ValueError(
                "laboratory mode needs a complete isolation "
                "attestation; none was supplied, refused"
            )
        if isinstance(isolation, dict) and isinstance(
            isolation.get("isolation"), dict
        ):
            isolation = isolation["isolation"]
        problems: list[str] = []
        checks: Any = None
        complete: Any = None
        verified_at: Any = None
        verified_by: Any = None
        if isinstance(isolation, dict):
            checks = isolation.get("checks")
            complete = isolation.get("complete")
            verified_at = isolation.get("verified_at")
            verified_by = isolation.get("verified_by")
            raw_problems = isolation.get("problems")
            if isinstance(raw_problems, (list, tuple)):
                problems = [str(p) for p in raw_problems]
        else:
            checks = getattr(isolation, "checks", None)
            complete = getattr(isolation, "complete", None)
            verified_at = getattr(isolation, "verified_at", None)
            verified_by = getattr(isolation, "verified_by", None)
            problems_fn = getattr(isolation, "problems", None)
            if callable(problems_fn):
                problems = [str(p) for p in problems_fn()]
        if True:
            if not isinstance(checks, dict) or not checks:
                problems.append("isolation checks are missing")
                checks = {}
            for check in REQUIRED_ISOLATION_CHECKS:
                if checks.get(check) is not True:
                    problems.append(
                        f"isolation check {check!r} is not "
                        "confirmed true"
                    )
            for check in sorted(
                set(checks) - set(REQUIRED_ISOLATION_CHECKS)
            ):
                problems.append(f"unknown isolation check {check!r}")
            if not (isinstance(verified_by, str)
                    and verified_by.strip()):
                problems.append(
                    "isolation verified_by is missing: name the "
                    "person who checked the isolation"
                )
        elif complete is not True and not problems:
            problems.append(
                "isolation attestation is not complete: supply "
                "the required checks, verified_by and verified_at"
            )
        if problems:
            raise ValueError(
                "laboratory isolation is incomplete, refused: "
                + "; ".join(sorted(set(problems)))
            )
        verified = _parse_date_or_time(
            verified_at, "isolation verified_at"
        )
        age_days = (moment - verified).total_seconds() / 86400.0
        if age_days < -1:
            raise ValueError(
                "isolation verified_at is in the future; refused"
            )
        if age_days > max_age_days:
            raise ValueError(
                f"isolation attestation is stale: verified "
                f"{age_days:.0f} days ago, more than the "
                f"{max_age_days} day limit; re-check isolation "
                "and record a fresh attestation"
            )
        return {
            "required": True,
            "provided": True,
            "complete": True,
            "verified_by": verified_by,
            "verified_at": verified.isoformat(),
            "age_days": round(age_days, 2),
            "max_age_days": max_age_days,
            "checks": dict(checks) if isinstance(checks, dict) else {},
            "label": "complete and fresh isolation attestation",
        }

    # -- per-test execution / collection ---------------------------

    def _blank_test_result(self, test: dict, mode: str) -> dict:
        return {
            "test_id": test["test_id"],
            "title": test["title"],
            "technique": test.get("technique"),
            "exercise_pack_id": test.get("exercise_pack_id"),
            "expected_rule_ids": list(test["expected_rule_ids"]),
            "expected_evidence": list(
                test.get("expected_evidence") or []
            ),
            "expected_alerts": list(test["expected_rule_ids"]),
            "generated_alerts": [],
            "observed_alert_rule_ids": [],
            "missed": list(test["expected_rule_ids"]),
            "status": "pending",
            "timeout_seconds": test["timeout_seconds"],
            "duration_seconds": None,
            "synthetic": mode == DEVELOPMENT,
            "source_label": (
                "synthetic_simulation" if mode == DEVELOPMENT
                else "genuine_records"
            ),
            "execution": test["execution"][mode],
            "evidence_hashes": [],
            "collection_hash": None,
            "evidence_registration": None,
            "incident": None,
            "record_count": 0,
            "excluded_synthetic_records": 0,
            "error": None,
            "note": None,
        }

    def _run_dev_test(
        self, result: dict, rules: list[dict], seed: int
    ) -> None:
        started = time.monotonic()
        try:
            simulation = bas.run_simulation(
                result["test_id"], deepcopy(rules), seed=seed
            )
        except Exception as exc:
            result["duration_seconds"] = round(
                time.monotonic() - started, 6
            )
            result["status"] = "error"
            result["error"] = str(exc)
            return
        duration = time.monotonic() - started
        result["duration_seconds"] = round(duration, 6)
        result["expected_alerts"] = simulation["expected_alerts"]
        result["generated_alerts"] = simulation["generated_alerts"]
        result["observed_alert_rule_ids"] = simulation[
            "generated_alerts"
        ]
        result["missed"] = simulation["missed"]
        result["record_count"] = simulation["record_count"]
        result["simulation"] = simulation
        result["collection_hash"] = _canonical_hash(simulation)
        result["evidence_hashes"] = [
            {
                "record_id": result["test_id"],
                "sha256": result["collection_hash"],
                "synthetic": True,
            }
        ]
        result["note"] = (
            "isolated synthetic simulation only; not proof of "
            "detection on real lab traffic"
        )
        if duration > result["timeout_seconds"]:
            # The simulation cannot be pre-empted; the timeout is
            # measured and reported after it finishes.
            result["status"] = "timeout"
            result["error"] = (
                f"test took {duration:.6f} seconds, over its "
                f"{result['timeout_seconds']} second timeout "
                "(checked after finishing; a running simulation "
                "cannot be pre-empted)"
            )
        else:
            result["status"] = (
                "pass" if not result["missed"] else "fail"
            )

    def _collect_lab_records(
        self, record: dict, store: Any, max_events: int
    ) -> list[dict]:
        """Read genuine records for the window; never writes events."""
        records = store.query(
            exercise_id=record["exercise_id"],
            instance_id=record["instance_id"],
            since=record["window_start"],
            until=record["window_end"],
            limit=max_events,
        )
        return [r for r in records if isinstance(r, dict)]

    def _analyze_lab_test(
        self, result: dict, records: list[dict], *,
        record: dict, run_id: str, actor: str, store: Any,
        platform: Any, create_incident: bool,
    ) -> None:
        started = time.monotonic()
        genuine = [r for r in records if r.get("synthetic") is not True]
        result["excluded_synthetic_records"] = (
            len(records) - len(genuine)
        )
        result["record_count"] = len(genuine)
        alerts = [
            r for r in genuine if r.get("kind") == "security_alert"
        ]
        expected = list(result["expected_rule_ids"])
        observed: set[str] = set()
        for alert in alerts:
            source = alert.get("source_event_id")
            if isinstance(source, str) and source.strip():
                observed.add(source.strip())
            title = alert.get("title") or ""
            for rule_id in expected:
                if rule_id in title:
                    observed.add(rule_id)
        result["observed_alert_rule_ids"] = sorted(observed)
        result["generated_alerts"] = [
            rule_id for rule_id in expected if rule_id in observed
        ]
        result["missed"] = [
            rule_id for rule_id in expected if rule_id not in observed
        ]
        result["evidence_hashes"] = [
            {
                "record_id": (
                    r.get("event_id") or r.get("alert_id") or "unknown"
                ),
                "kind": r.get("kind"),
                "sha256": _canonical_hash(r),
                "synthetic": False,
            }
            for r in genuine
        ]
        result["collection_hash"] = _canonical_hash(
            sorted(
                entry["sha256"]
                for entry in result["evidence_hashes"]
            )
        )
        result["note"] = (
            "genuine records collected read-only; the instructor "
            "ran the pack steps, the orchestrator executed "
            "nothing on the victim"
        )
        if platform is not None:
            register = getattr(platform, "register_evidence", None)
            if callable(register):
                try:
                    registered = register(
                        {
                            "name": (
                                "autonomous validation "
                                f"{result['test_id']} {run_id}"
                            ),
                            "sha256": result["collection_hash"],
                            "instance_id": record["instance_id"],
                            "exercise_id": record["exercise_id"],
                            "synthetic": False,
                            "registered_by": actor,
                            "description": (
                                "SHA-256 of canonical genuine "
                                "records collected for "
                                f"{result['test_id']}; content "
                                "stays in the event store"
                            ),
                        }
                    )
                    result["evidence_registration"] = {
                        "evidence_id": (
                            registered.get("evidence_id")
                            or registered.get("id")
                        ),
                        "sha256": result["collection_hash"],
                    }
                except Exception as exc:
                    result["evidence_registration"] = {
                        "error": str(exc)
                    }
        if create_incident and result["missed"]:
            # A missed expected alert is a finding. Link an
            # incident to a stored genuine record when one exists;
            # with no stored record there is nothing honest to
            # link, and that is recorded instead of invented.
            link_id = None
            for entry in genuine:
                link_id = entry.get("alert_id") or entry.get("event_id")
                if link_id:
                    break
            if link_id is None or store is None:
                result["incident"] = {
                    "error": "expected alert missed but no genuine "
                             "record is stored to link an incident "
                             "to; record the finding by hand"
                }
            else:
                incident_id = (
                    "INC-AV-"
                    + run_id.removeprefix("AV-RUN-")
                    + "-"
                    + result["test_id"].removeprefix("BAS-")
                )[:64]
                try:
                    incident = store.create_incident(
                        incident_id=incident_id,
                        exercise_id=record["exercise_id"],
                        instance_id=record["instance_id"],
                        alert_id=link_id,
                        summary=(
                            "Autonomous validation finding: "
                            f"{result['test_id']} expected alert(s) "
                            + ", ".join(result["missed"])
                            + " were not observed in genuine "
                            "records for the approved window."
                        ),
                        synthetic=False,
                    )
                    result["incident"] = {
                        "incident_id": incident.get("incident_id"),
                        "linked_record_id": link_id,
                        "summary": incident.get("summary"),
                    }
                except Exception as exc:
                    result["incident"] = {"error": str(exc)}
        duration = time.monotonic() - started
        result["duration_seconds"] = round(duration, 6)
        if duration > result["timeout_seconds"]:
            result["status"] = "timeout"
            result["error"] = (
                f"collection/analysis took {duration:.6f} "
                f"seconds, over its {result['timeout_seconds']} "
                "second timeout (checked after finishing)"
            )
        else:
            result["status"] = (
                "pass" if not result["missed"] else "fail"
            )

    def _recommendations(
        self, results: list[dict], adaptive_context: Any
    ) -> list[dict]:
        """Evidence-backed, approval-gated defensive recommendations."""
        recommendations: list[dict] = []
        if isinstance(adaptive_context, dict) and adaptive_context:
            try:
                from .adaptive import recommend

                allowed = {
                    "twin", "posture", "coverage", "incidents",
                    "alerts", "compliance", "settings",
                }
                context = {
                    key: value
                    for key, value in adaptive_context.items()
                    if key in allowed
                }
                if context:
                    recommendations = [
                        dict(item) for item in recommend(**context)
                    ]
            except Exception:
                recommendations = []
        if not recommendations:
            for result in results:
                if result["status"] == "timeout":
                    title = (
                        f"Check why {result['test_id']} timed out "
                        "before retesting"
                    )
                    evidence = [result["error"] or "timeout"]
                elif result["missed"]:
                    title = (
                        "Add or fix the detection rule(s) "
                        + ", ".join(result["missed"])
                        + f" for {result['test_id']}"
                    )
                    evidence = [
                        "expected alert(s) "
                        + ", ".join(result["missed"])
                        + " were not observed",
                        f"source: {result['source_label']}",
                    ]
                else:
                    continue
                recommendations.append(
                    {
                        "title": title,
                        "category": "detection_coverage",
                        "priority": "medium",
                        "evidence": evidence,
                        "approval_required": True,
                        "execution": "manual/recorded only",
                        "target": {
                            "type": "test",
                            "test_id": result["test_id"],
                            "technique": result.get("technique"),
                        },
                        "provenance": (
                            "autonomous validation analysis of "
                            f"{result['test_id']}"
                        ),
                    }
                )
        for item in recommendations:
            item["approval_required"] = True
            item.setdefault("execution", "manual/recorded only")
        return recommendations

    # -- orchestrator run ------------------------------------------

    def _stop_seen(
        self, request_id: str, run_id: str, stop_check: Any
    ) -> bool:
        with self._lock:
            row = self._run_row(run_id)
            if row is not None:
                state = json.loads(row["state_json"])
                if state.get("stop_requested"):
                    return True
        if stop_check is not None:
            try:
                parameters = inspect.signature(stop_check).parameters
                takes_args = any(
                    p.kind in (
                        inspect.Parameter.POSITIONAL_ONLY,
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                        inspect.Parameter.VAR_POSITIONAL,
                    )
                    for p in parameters.values()
                )
            except (TypeError, ValueError):
                takes_args = False
            if takes_args:
                return bool(stop_check(request_id, run_id))
            return bool(stop_check())
        return False

    def run(
        self,
        request_id: str,
        *,
        actor: str,
        mode: Any = DEVELOPMENT,
        rules: list[dict] | None = None,
        authorized_victims: Any = None,
        approved_packs: Any = None,
        isolation: Any = None,
        store: Any = None,
        platform: Any = None,
        now: Any = None,
        stop_check: Any = None,
        remediation_recorded: bool = False,
        adaptive_context: dict | None = None,
        isolation_max_age_days: int | None = None,
    ) -> dict:
        """Run one approved request through the state machine.

        Development: each test is an isolated synthetic simulation
        against ``rules``. Laboratory: the instructor has run (or
        runs) the pack steps on the victim by hand; this collects
        genuine records from ``store`` read-only and analyses them.
        It executes nothing on the victim in either mode.
        """
        record = self.get_request(request_id)
        name = _text(actor, "actor")
        moment = _now_dt(now)
        # Mode may be text, a LabConfig, or a dict holding mode /
        # isolation (for example LabConfig.to_dict()).
        mode_value = mode
        if isinstance(mode, dict):
            if isolation is None:
                isolation = mode.get("isolation")
            mode_value = mode.get("mode")
        elif not isinstance(mode, str):
            if isolation is None:
                isolation = getattr(mode, "isolation", None)
            mode_value = getattr(mode, "mode", None)
        mode_text = str(mode_value or "").strip().lower()
        max_age = (
            self.isolation_max_age_days
            if isolation_max_age_days is None
            else isolation_max_age_days
        )
        try:
            if mode_text not in MODES:
                raise ValueError(
                    "mode must be 'development' or 'laboratory'"
                )
            if (
                isinstance(max_age, bool)
                or not isinstance(max_age, int)
                or not 1 <= max_age <= 365
            ):
                raise ValueError(
                    "isolation_max_age_days must be a whole "
                    "number from 1 to 365"
                )
            approval = record.get("approval")
            if record["status"] == "pending_approval" or not approval:
                raise ValueError(
                    "no approval: an admin who is not the "
                    "requester must approve this request before "
                    "it can run"
                )
            if record["status"] == "rejected":
                raise ValueError(
                    "this request was rejected; it cannot run"
                )
            if record["status"] == "stopped":
                raise ValueError(
                    "this request was emergency-stopped; create "
                    "and approve a new request to run again"
                )
            if record["status"] in ACTIVE_RUN_STATUSES:
                raise ValueError(
                    "this request already has an active run"
                )
            if approval.get("scope_hash") != self._scope_hash(record):
                raise ValueError(
                    "approval scope mismatch: the request no "
                    "longer matches the exact scope that was "
                    "approved; refused"
                )
            if moment < _parse_time(record["window_start"], "window_start"):
                raise ValueError(
                    "the approved window has not started yet; refused"
                )
            if moment > _parse_time(record["window_end"], "window_end"):
                raise ValueError(
                    "approval expired: the approved window has "
                    "ended; refused"
                )
            if record.get("schedule_at") and moment < _parse_time(
                record["schedule_at"], "schedule_at"
            ):
                raise ValueError(
                    "this request is scheduled for "
                    f"{record['schedule_at']}; it is not due yet"
                )
            self._check_victim(
                record["victim_asset_id"], authorized_victims
            )
            self._check_packs(record["test_ids"], approved_packs)
            isolation_summary = self._isolation_summary(
                isolation, mode_text, moment, max_age
            )
            if mode_text == LABORATORY:
                if store is None or not callable(
                    getattr(store, "query", None)
                ):
                    raise ValueError(
                        "laboratory mode needs the genuine event "
                        "store to collect records from; refused "
                        "without it"
                    )
            checked_rules = list(rules) if rules is not None else []
            if not isinstance(checked_rules, list):
                raise ValueError("rules must be a list of rule objects")
            if checked_rules:
                from .detection import validate_rule

                seen_rules: set[str] = set()
                for rule in checked_rules:
                    errors = validate_rule(rule)
                    if errors:
                        raise ValueError("; ".join(errors))
                    if rule["rule_id"] in seen_rules:
                        raise ValueError(
                            f"rule {rule['rule_id']!r} appears twice"
                        )
                    seen_rules.add(rule["rule_id"])
        except ValueError as exc:
            self._audit(
                request_id, None, name, "run_refused", str(exc)
            )
            raise

        parameters = record["parameters"]
        tests = [self._tests[t] for t in record["test_ids"]]
        results = [
            self._blank_test_result(test, mode_text) for test in tests
        ]
        state: dict[str, Any] = {
            "request_id": request_id,
            "mode": mode_text,
            "actor": name,
            "victim_asset_id": record["victim_asset_id"],
            "exercise_id": record["exercise_id"],
            "instance_id": record["instance_id"],
            "window_start": record["window_start"],
            "window_end": record["window_end"],
            "parameters": parameters,
            "approval": approval,
            "isolation": isolation_summary,
            "execution": (
                EXECUTION_DEVELOPMENT if mode_text == DEVELOPMENT
                else EXECUTION_LABORATORY
            ),
            "synthetic": mode_text == DEVELOPMENT,
            "tests": results,
            "analysis": {},
            "recommendations": [],
            "defensive_actions": (
                "recommendations only; defensive actions are "
                "approval-gated separately and none were executed"
            ),
            "retest": {"status": "pending"},
            "cleanup_steps": self._cleanup_for(record),
            "recovery_steps": self._recovery_for(record),
            "limitations": list(LIMITATIONS),
            "stop_requested": None,
            "transitions": [],
            "error": None,
        }
        run_id = "AV-RUN-" + uuid.uuid4().hex[:12].upper()
        # Concurrency gate + run creation are one locked step:
        # one live run per victim asset.
        with self._lock:
            active = self._db.execute(
                "SELECT r.id, r.request_id, q.request_json FROM "
                "autonomous_runs r JOIN autonomous_requests q "
                "ON q.id = r.request_id WHERE r.status IN "
                "(?, ?, ?, ?)",
                ACTIVE_RUN_STATUSES,
            ).fetchall()
            for row in active:
                other = json.loads(row["request_json"])
                if other.get("victim_asset_id") == (
                    record["victim_asset_id"]
                ):
                    message = (
                        "victim asset "
                        f"{record['victim_asset_id']!r} already "
                        f"has a live run ({row['id']}); one live "
                        "run per victim, refused"
                    )
                    self._audit_locked(
                        request_id, None, name, "run_refused", message
                    )
                    raise ValueError(message)
            record["stop_requested"] = None
            self._save_request(request_id, record, "running", moment)
            with self._db:
                self._db.execute(
                    "INSERT INTO autonomous_runs (id, request_id, "
                    "status, state_json, started_at, finished_at) "
                    "VALUES (?, ?, 'running', ?, ?, NULL)",
                    (run_id, request_id,
                     json.dumps(state, sort_keys=True),
                     moment.isoformat()),
                )
        state["run_id"] = run_id
        campaign_started = time.monotonic()
        stopped = False
        campaign_timed_out = False

        def stop_seen() -> bool:
            return self._stop_seen(request_id, run_id, stop_check)

        def campaign_over() -> bool:
            return (
                time.monotonic() - campaign_started
                > self.campaign_max_seconds
            )

        try:
            self._transition(
                request_id, run_id, "running", state, name,
                f"mode={mode_text} tests="
                + ",".join(record["test_ids"]),
                platform=platform,
            )
            # Running: development simulates in isolation;
            # laboratory only sequences around the instructor's
            # pack steps and executes nothing on the victim.
            for result in results:
                if stop_seen():
                    stopped = True
                    break
                if campaign_over():
                    campaign_timed_out = True
                    break
                if mode_text == DEVELOPMENT:
                    self._run_dev_test(
                        result, checked_rules, parameters["seed"]
                    )
                    self._audit(
                        request_id, run_id, name,
                        f"test:{result['test_id']}",
                        f"status={result['status']} synthetic "
                        "simulation only",
                    )
                    self._save_run_state(run_id, "running", state)
                else:
                    result["note"] = (
                        "instructor runs pack steps on victim; "
                        "orchestrator executes nothing on the "
                        "victim"
                    )
                    self._audit(
                        request_id, run_id, name,
                        f"test:{result['test_id']}",
                        "awaiting genuine records from instructor "
                        "pack steps; nothing executed on victim",
                    )
            # Collecting.
            if not stopped and not campaign_timed_out:
                if stop_seen():
                    stopped = True
                else:
                    self._transition(
                        request_id, run_id, "collecting", state,
                        name,
                        "synthetic simulation results"
                        if mode_text == DEVELOPMENT else
                        "genuine records, read-only",
                        platform=platform,
                    )
                    if mode_text == LABORATORY:
                        max_events = min(
                            [parameters["max_events"]]
                            + [t["max_events"] for t in tests]
                        )
                        records = self._collect_lab_records(
                            record, store, max_events
                        )
                        state["collected_record_count"] = len(records)
                        for result in results:
                            if stop_seen():
                                stopped = True
                                break
                            self._analyze_lab_test(
                                result, records, record=record,
                                run_id=run_id, actor=name,
                                store=store, platform=platform,
                                create_incident=False,
                            )
                            self._save_run_state(
                                run_id, "collecting", state
                            )
                    else:
                        state["collected_record_count"] = sum(
                            r["record_count"] for r in results
                        )
            # Analyzing: expected / generated / missed, incidents
            # for missed laboratory alerts, recommendations.
            if not stopped and not campaign_timed_out:
                if stop_seen():
                    stopped = True
                else:
                    self._transition(
                        request_id, run_id, "analyzing", state, name,
                        platform=platform,
                    )
                    if mode_text == LABORATORY:
                        # Incident creation is part of analysis,
                        # after collection has shown the miss.
                        records = self._collect_lab_records(
                            record, store,
                            min(
                                [parameters["max_events"]]
                                + [t["max_events"] for t in tests]
                            ),
                        )
                        for result in results:
                            if result["missed"]:
                                self._analyze_lab_test(
                                    result, records, record=record,
                                    run_id=run_id, actor=name,
                                    store=store, platform=None,
                                    create_incident=True,
                                )
                    state["analysis"] = self._analysis(results, mode_text)
                    state["recommendations"] = self._recommendations(
                        results, adaptive_context
                    )
                    self._audit(
                        request_id, run_id, name, "analysis",
                        json.dumps(
                            state["analysis"], sort_keys=True
                        )[:500],
                    )
                    self._save_run_state(run_id, "analyzing", state)
            # Retesting: once, only after recorded remediation.
            if not stopped and not campaign_timed_out:
                if stop_seen():
                    stopped = True
                else:
                    self._transition(
                        request_id, run_id, "retesting", state, name,
                        platform=platform,
                    )
                    if remediation_recorded:
                        state["retest"] = self._retest(
                            record, tests, results, mode_text,
                            checked_rules, parameters, store,
                            run_id, name,
                        )
                    else:
                        state["retest"] = {
                            "status": "skipped",
                            "reason": "no remediation was recorded; "
                                      "retesting skipped",
                        }
                    self._audit(
                        request_id, run_id, name, "retest",
                        f"status={state['retest']['status']}",
                    )
                    self._save_run_state(run_id, "retesting", state)
        except Exception as exc:  # persisted failure, never silent
            state["error"] = str(exc)
            self._transition(
                request_id, run_id, "failed", state, name,
                f"error: {exc}", platform=platform, finished=True,
            )
            return self._run_result(run_id, state, "failed")

        if stopped:
            for result in results:
                if result["status"] == "pending":
                    result["status"] = "skipped"
                    result["note"] = "not run: emergency stop"
            state["analysis"] = self._analysis(results, mode_text)
            self._transition(
                request_id, run_id, "stopped", state, name,
                "emergency stop; recovery steps surfaced in "
                "the result and report",
                platform=platform, finished=True,
            )
            return self._run_result(run_id, state, "stopped")
        if campaign_timed_out:
            for result in results:
                if result["status"] == "pending":
                    result["status"] = "skipped"
                    result["note"] = "not run: campaign time limit"
            state["error"] = (
                "campaign exceeded its "
                f"{self.campaign_max_seconds} second limit"
            )
            state["analysis"] = self._analysis(results, mode_text)
            self._transition(
                request_id, run_id, "failed", state, name,
                state["error"], platform=platform, finished=True,
            )
            return self._run_result(run_id, state, "failed")
        failed = any(
            r["status"] in ("timeout", "error") for r in results
        )
        final = "failed" if failed else "completed"
        self._transition(
            request_id, run_id, final, state, name,
            "missed alerts are findings, not orchestrator "
            "failure" if final == "completed" else
            "a test timed out or errored",
            platform=platform, finished=True,
        )
        return self._run_result(run_id, state, final)

    @staticmethod
    def _analysis(results: list[dict], mode: str) -> dict:
        return {
            "mode": mode,
            "synthetic": mode == DEVELOPMENT,
            "tests_total": len(results),
            "tests_passed": sum(
                1 for r in results if r["status"] == "pass"
            ),
            "tests_failed": sum(
                1 for r in results if r["status"] == "fail"
            ),
            "tests_timeout": sum(
                1 for r in results if r["status"] == "timeout"
            ),
            "tests_error": sum(
                1 for r in results if r["status"] == "error"
            ),
            "tests_skipped": sum(
                1 for r in results if r["status"] == "skipped"
            ),
            "expected_alerts": sorted(
                {rule for r in results for rule in r["expected_alerts"]}
            ),
            "generated_alerts": sorted(
                {rule for r in results
                 for rule in r["generated_alerts"]}
            ),
            "missed_alerts": sorted(
                {rule for r in results for rule in r["missed"]
                 if r["status"] in ("fail", "timeout", "error")}
            ),
            "incidents": [
                r["incident"] for r in results if r.get("incident")
            ],
        }

    def _retest(
        self, record, tests, results, mode, rules, parameters,
        store, run_id, actor,
    ) -> dict:
        """Rerun the tests once and compare missed alerts."""
        comparisons = []
        lab_records = None
        if mode == LABORATORY:
            lab_records = self._collect_lab_records(
                record, store,
                min(
                    [parameters["max_events"]]
                    + [t["max_events"] for t in tests]
                ),
            )
        for test, before in zip(tests, results):
            after = self._blank_test_result(test, mode)
            if mode == DEVELOPMENT:
                self._run_dev_test(after, rules, parameters["seed"])
            else:
                self._analyze_lab_test(
                    after, lab_records, record=record,
                    run_id=run_id, actor=actor, store=store,
                    platform=None, create_incident=False,
                )
            comparisons.append(
                {
                    "test_id": test["test_id"],
                    "before_status": before["status"],
                    "after_status": after["status"],
                    "before_missed": list(before["missed"]),
                    "after_missed": list(after["missed"]),
                    "improved": (
                        len(after["missed"]) < len(before["missed"])
                    ),
                    "collection_hash": after["collection_hash"],
                }
            )
        return {
            "status": "completed",
            "reason": "remediation was recorded; tests rerun once",
            "comparisons": comparisons,
        }

    @staticmethod
    def _run_result(run_id: str, state: dict, status: str) -> dict:
        result = deepcopy(state)
        result["run_id"] = run_id
        result["id"] = run_id
        result["status"] = status
        return result

    # -- report ------------------------------------------------------

    def report(
        self, request_id: str, run_id: str | None = None
    ) -> dict:
        """Full report dict for a request and its latest run."""
        record = self.get_request(request_id)
        runs = self.list_runs(request_id)
        chosen = None
        if run_id is not None:
            for run in runs:
                if run["run_id"] == run_id:
                    chosen = run
                    break
            if chosen is None:
                raise ValueError(
                    f"run {run_id!r} does not belong to request "
                    f"{request_id!r}"
                )
        elif runs:
            chosen = runs[-1]
        state = chosen["state"] if chosen else {}
        tests = state.get("tests")
        if not tests:
            tests = [
                self._blank_test_result(self._tests[t], DEVELOPMENT)
                for t in record["test_ids"]
            ]
            for test in tests:
                test["synthetic"] = None
                test["source_label"] = "not_run"
        return {
            "title": (
                "Approval-gated autonomous validation of "
                "predefined non-destructive tests"
            ),
            "request_id": request_id,
            "run_id": chosen["run_id"] if chosen else None,
            "status": (
                chosen["status"] if chosen else record["status"]
            ),
            "request_status": record["status"],
            "mode": state.get("mode"),
            "synthetic": state.get("synthetic"),
            "execution": state.get("execution"),
            "scope": {
                "test_ids": record["test_ids"],
                "victim_asset_id": record["victim_asset_id"],
                "exercise_id": record["exercise_id"],
                "instance_id": record["instance_id"],
                "window_start": record["window_start"],
                "window_end": record["window_end"],
                "schedule_at": record.get("schedule_at"),
                "parameters": record["parameters"],
                "exercise_pack_ids": record.get(
                    "exercise_pack_ids", []
                ),
                "scope_hash": record.get("scope_hash"),
                "requested_by": record["requested_by"],
            },
            "approval": record.get("approval"),
            "rejection": record.get("rejection"),
            "isolation": state.get("isolation"),
            "tests": tests,
            "evidence_hashes": [
                {
                    "test_id": test["test_id"],
                    "collection_hash": test.get("collection_hash"),
                    "records": test.get("evidence_hashes", []),
                    "registration": test.get(
                        "evidence_registration"
                    ),
                }
                for test in tests
            ],
            "analysis": state.get("analysis") or {},
            "recommendations": state.get("recommendations") or [],
            "defensive_actions": state.get(
                "defensive_actions",
                "recommendations only; defensive actions are "
                "approval-gated separately and none were executed",
            ),
            "retest": state.get("retest") or {"status": "not_run"},
            "cleanup_steps": state.get("cleanup_steps")
            or self._cleanup_for(record),
            "recovery_steps": state.get("recovery_steps")
            or self._recovery_for(record),
            "transitions": state.get("transitions") or [],
            "audit_trail": self.audit_trail(request_id),
            "limitations": list(LIMITATIONS),
            "error": state.get("error"),
            "started_at": chosen["started_at"] if chosen else None,
            "finished_at": chosen["finished_at"] if chosen else None,
        }

    def report_markdown(
        self, request_id: str, run_id: str | None = None
    ) -> str:
        """The report as plain Markdown for people to read."""
        report = self.report(request_id, run_id=run_id)
        scope = report["scope"]
        lines = [
            "# Approval-gated autonomous validation of predefined "
            "non-destructive tests",
            "",
            f"- Request: `{report['request_id']}`",
            f"- Run: `{report['run_id'] or 'not run yet'}`",
            f"- Status: {report['status']}",
            f"- Mode: {report['mode'] or 'not run yet'}",
            f"- Execution: {report['execution'] or 'not run yet'}",
            "",
            "## Scope",
            "",
            f"- Tests: {', '.join(scope['test_ids'])}",
            f"- Victim asset: {scope['victim_asset_id']}",
            f"- Exercise: {scope['exercise_id']} "
            f"(instance {scope['instance_id']})",
            f"- Window: {scope['window_start']} to "
            f"{scope['window_end']}",
            f"- Exercise packs: "
            f"{', '.join(scope['exercise_pack_ids']) or 'none linked'}",
            f"- Requested by: {scope['requested_by']}",
            f"- Scope hash: `{scope['scope_hash']}`",
            "",
            "## Approval",
            "",
        ]
        approval = report["approval"]
        if approval:
            lines += [
                f"- Approved by: {approval['approved_by']} "
                f"({approval['approver_role']})",
                f"- Approved at: {approval['approved_at']}",
                f"- Expires at: {approval['expires_at']}",
                f"- Approved scope hash: "
                f"`{approval['scope_hash']}`",
            ]
        else:
            lines.append("- No approval recorded.")
        isolation = report["isolation"] or {}
        lines += [
            "",
            "## Isolation",
            "",
            f"- {isolation.get('label', 'not recorded')}",
        ]
        if isolation.get("verified_at"):
            lines.append(
                f"- Verified by {isolation.get('verified_by')} "
                f"at {isolation['verified_at']}"
            )
        lines += ["", "## Tests", ""]
        for test in report["tests"]:
            lines += [
                f"### {test['test_id']} — {test['title']}",
                "",
                f"- Status: {test['status']}",
                f"- Technique: {test.get('technique')}",
                f"- Exercise pack: "
                f"{test.get('exercise_pack_id') or 'none linked'}",
                f"- Expected alerts: "
                f"{', '.join(test['expected_alerts']) or 'none'}",
                f"- Observed alerts: "
                f"{', '.join(test['generated_alerts']) or 'none'}",
                f"- Missed alerts: "
                f"{', '.join(test['missed']) or 'none'}",
                f"- Evidence collection hash: "
                f"`{test.get('collection_hash') or 'none'}`",
            ]
            if test.get("incident"):
                lines.append(f"- Incident: {test['incident']}")
            if test.get("error"):
                lines.append(f"- Error: {test['error']}")
            if test.get("note"):
                lines.append(f"- Note: {test['note']}")
            lines.append("")
        analysis = report["analysis"]
        lines += [
            "## Analysis",
            "",
            f"- Tests: {analysis.get('tests_total', 0)} total, "
            f"{analysis.get('tests_passed', 0)} passed, "
            f"{analysis.get('tests_failed', 0)} failed, "
            f"{analysis.get('tests_timeout', 0)} timed out, "
            f"{analysis.get('tests_skipped', 0)} skipped",
            f"- Missed alerts: "
            f"{', '.join(analysis.get('missed_alerts') or []) or 'none'}",
            "",
            "## Recommendations",
            "",
            f"{report['defensive_actions']}.",
            "",
        ]
        if report["recommendations"]:
            for item in report["recommendations"]:
                lines.append(
                    f"- {item.get('title')} "
                    "(approval required, manual only)"
                )
        else:
            lines.append("- None.")
        retest = report["retest"]
        lines += [
            "",
            "## Retest",
            "",
            f"- Status: {retest.get('status')}",
        ]
        if retest.get("reason"):
            lines.append(f"- {retest['reason']}")
        for comparison in retest.get("comparisons") or []:
            lines.append(
                f"- {comparison['test_id']}: "
                f"{comparison['before_status']} -> "
                f"{comparison['after_status']}, missed "
                f"{comparison['before_missed']} -> "
                f"{comparison['after_missed']}"
            )
        lines += ["", "## Cleanup steps", ""]
        lines += [f"- {step}" for step in report["cleanup_steps"]]
        lines += ["", "## Recovery steps", ""]
        lines += [f"- {step}" for step in report["recovery_steps"]]
        lines += ["", "## Audit trail", ""]
        for entry in report["audit_trail"]:
            lines.append(
                f"- {entry['at']} {entry['actor']} "
                f"{entry['action']}: {entry['detail']}"
            )
        lines += ["", "## Limitations", ""]
        lines += [f"- {item}" for item in report["limitations"]]
        lines.append("")
        return "\n".join(lines)
