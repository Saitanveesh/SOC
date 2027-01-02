"""Defensive response playbooks with human approval (SOAR records).

This module records *guided manual response*: reviewed playbooks,
step-by-step runs, approvals and notes. It does not execute anything
on any infrastructure. Every action is a request or a record for a
human to carry out through the normal lab process:

- ``notify`` / ``record_note`` / ``manual_check``: tell a person,
  write a note, check something by hand.
- ``collect_evidence``: a person collects and registers evidence.
- ``request_snapshot`` / ``request_isolation`` / ``request_restore``:
  a person asks the lab operator/faculty to snapshot, isolate or
  restore a VM. This module never calls Proxmox, a firewall or a
  host, and there is no code path here that can.

Approval steps need an approver who is neither the requester nor
the person performing the step, and whose role is admin, faculty
or analyst. A run snapshots the playbook definition (and its
version hash) at start: replacing the playbook mid-run never
changes the steps, title or recovery guidance of a running run. Every step needs a manual
confirmation note from the person who did it. Each transition is
stored in the run history and returned as an audit-ready entry with
the same fields :meth:`soc.platform.Platform.audit` accepts, so the
caller can write it into the platform audit log.

Playbooks and runs live in this module's own SQLite tables in the
same database file as the platform/event store. All SQL uses bound
parameters. Errors are plain ``ValueError`` with simple English.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from copy import deepcopy
from functools import wraps
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .monitoring import SEVERITIES

EXECUTION_NOTE = "manual/recorded only"

ACTIONS = (
    "notify",
    "collect_evidence",
    "request_snapshot",
    "request_isolation",
    "request_restore",
    "manual_check",
    "record_note",
)

# Roles allowed to approve an approval-required step. The approver
# must also be a different person from the run requester.
APPROVER_ROLES = ("admin", "faculty", "analyst")

RUN_STATUSES = (
    "running",
    "awaiting_approval",
    "completed",
    "cancelled",
    "failed",
)
_TERMINAL = ("completed", "cancelled", "failed")

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
_MAX_TEXT = 2000
_MAX_STEPS = 50

_SCHEMA = """
CREATE TABLE IF NOT EXISTS soar_playbooks (
    playbook_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    definition_json TEXT NOT NULL,
    builtin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS soar_runs (
    run_id TEXT PRIMARY KEY,
    playbook_id TEXT NOT NULL,
    incident_id TEXT NOT NULL DEFAULT '',
    alert_id TEXT NOT NULL DEFAULT '',
    exercise_id TEXT NOT NULL DEFAULT '',
    instance_id TEXT NOT NULL DEFAULT 'PTI-01',
    requester TEXT NOT NULL,
    status TEXT NOT NULL,
    current_step INTEGER NOT NULL DEFAULT 0,
    step_states_json TEXT NOT NULL,
    history_json TEXT NOT NULL,
    playbook_snapshot_json TEXT NOT NULL DEFAULT '',
    playbook_version TEXT NOT NULL DEFAULT '', 
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_soar_runs_status ON soar_runs (status);
CREATE INDEX IF NOT EXISTS idx_soar_runs_playbook ON soar_runs (playbook_id);
CREATE TABLE IF NOT EXISTS soar_run_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    step_id TEXT NOT NULL DEFAULT '',
    detail_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_soar_run_events_run
    ON soar_run_events (run_id, id);
"""


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _text(value: Any, field: str, *, required: bool = True) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    value = value.strip()
    if required and not value:
        raise ValueError(f"{field} must not be empty")
    if len(value) > _MAX_TEXT:
        raise ValueError(f"{field} is too long (over {_MAX_TEXT} characters)")
    return value


# ----------------------------------------------------------------------
# Playbook schema
# ----------------------------------------------------------------------


def validate_playbook(data: Any) -> list[str]:
    """Return plain-English problems with one playbook definition."""
    if not isinstance(data, dict):
        return ["playbook: must be an object"]
    errors: list[str] = []
    allowed = {
        "playbook_id",
        "title",
        "description",
        "trigger",
        "steps",
        "recovery_summary",
        "recovery_steps",
        "execution",
        "builtin",
    }
    for key in sorted(set(data) - allowed):
        errors.append(f"{key}: unknown field")

    playbook_id = data.get("playbook_id")
    if not isinstance(playbook_id, str) or not _ID_RE.match(playbook_id or ""):
        errors.append(
            "playbook_id: must be 1-64 characters of letters, numbers, "
            "'-', '_' or '.', starting with a letter or number"
        )
    title = data.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append("title: must be non-empty text")
    elif len(title) > _MAX_TEXT:
        errors.append("title: is too long")
    for field in ("description", "recovery_summary"):
        if field in data and not isinstance(data[field], str):
            errors.append(f"{field}: must be text")

    trigger = data.get("trigger")
    if not isinstance(trigger, dict):
        errors.append("trigger: must be an object")
    else:
        for key in sorted(set(trigger) - {"alert_types", "severities"}):
            errors.append(f"trigger.{key}: unknown field")
        alert_types = trigger.get("alert_types", [])
        severities = trigger.get("severities", [])
        if not isinstance(alert_types, list) or not all(
            isinstance(item, str) and item.strip() for item in alert_types
        ):
            errors.append(
                "trigger.alert_types: must be a list of non-empty texts"
            )
            alert_types = []
        if not isinstance(severities, list) or not all(
            isinstance(item, str) for item in severities
        ):
            errors.append("trigger.severities: must be a list of texts")
            severities = []
        else:
            for severity in severities:
                if severity not in SEVERITIES:
                    errors.append(
                        f"trigger.severities: {severity!r} must be one "
                        f"of {', '.join(SEVERITIES)}"
                    )
        if not alert_types and not severities:
            errors.append(
                "trigger: give at least one alert type or one severity"
            )

    steps = data.get("steps")
    if not isinstance(steps, list) or not steps:
        errors.append("steps: must be a list with at least one step")
    elif len(steps) > _MAX_STEPS:
        errors.append(f"steps: at most {_MAX_STEPS} steps are allowed")
    else:
        seen: set[str] = set()
        for index, step in enumerate(steps):
            where = f"steps[{index}]"
            if not isinstance(step, dict):
                errors.append(f"{where}: must be an object")
                continue
            for key in sorted(
                set(step)
                - {
                    "step_id",
                    "title",
                    "action",
                    "approval_required",
                    "recovery_step",
                    "detail",
                    "execution",
                }
            ):
                errors.append(f"{where}.{key}: unknown field")
            step_id = step.get("step_id")
            if not isinstance(step_id, str) or not _ID_RE.match(step_id or ""):
                errors.append(f"{where}.step_id: must be a simple ID text")
            elif step_id in seen:
                errors.append(f"{where}.step_id: {step_id!r} is used twice")
            else:
                seen.add(step_id)
            if not isinstance(step.get("title"), str) or not step["title"].strip():
                errors.append(f"{where}.title: must be non-empty text")
            if step.get("action") not in ACTIONS:
                errors.append(
                    f"{where}.action: must be one of {', '.join(ACTIONS)}; "
                    "actions are requests/records for a human, never "
                    "automatic execution"
                )
            for field in ("approval_required", "recovery_step"):
                if field in step and not isinstance(step[field], bool):
                    errors.append(f"{where}.{field}: must be true or false")
            if "detail" in step and not isinstance(step["detail"], str):
                errors.append(f"{where}.detail: must be text")
    return errors


def normalize_playbook(data: Any) -> dict:
    """Validate and return a clean playbook dict (raises ValueError)."""
    errors = validate_playbook(data)
    if errors:
        raise ValueError("; ".join(errors))
    steps = []
    for step in data["steps"]:
        steps.append(
            {
                "step_id": step["step_id"],
                "title": step["title"].strip(),
                "action": step["action"],
                "approval_required": bool(step.get("approval_required", False)),
                "recovery_step": bool(step.get("recovery_step", False)),
                "detail": str(step.get("detail") or "").strip(),
                "execution": EXECUTION_NOTE,
            }
        )
    recovery_steps = [s for s in steps if s["recovery_step"]]
    recovery_summary = str(data.get("recovery_summary") or "").strip()
    if not recovery_summary:
        if recovery_steps:
            titles = "; ".join(s["title"] for s in recovery_steps)
            recovery_summary = (
                f"Recovery steps if the run is cancelled or fails: {titles}."
            )
        else:
            recovery_summary = (
                "No recovery steps are defined; a human must decide "
                "how to return the lab to its clean state."
            )
    trigger = data["trigger"]
    return {
        "playbook_id": data["playbook_id"],
        "title": data["title"].strip(),
        "description": str(data.get("description") or "").strip(),
        "trigger": {
            "alert_types": [t.strip() for t in trigger.get("alert_types", [])],
            "severities": list(trigger.get("severities", [])),
        },
        "steps": steps,
        "recovery_steps": recovery_steps,
        "recovery_summary": recovery_summary,
        "execution": EXECUTION_NOTE,
        "builtin": bool(data.get("builtin", False)),
    }


def _step(step_id, title, action, *, approval=False, recovery=False, detail=""):
    return {
        "step_id": step_id,
        "title": title,
        "action": action,
        "approval_required": approval,
        "recovery_step": recovery,
        "detail": detail,
    }


# Reviewed defensive catalogue. Every step is a human request/record.
BUILTIN_PLAYBOOKS: tuple[dict, ...] = (
    {
        "playbook_id": "PB-AUTH-001",
        "title": "Repeated authentication failures",
        "description": (
            "Guide the blue team when many login failures are seen on "
            "the victim during an approved exercise."
        ),
        "trigger": {
            "alert_types": ["authentication_failure", "repeated_auth_failures"],
            "severities": ["high", "critical"],
        },
        "steps": [
            _step("notify-lead", "Notify the exercise lead and blue team",
                  "notify"),
            _step("collect-evidence",
                  "Collect and register the login event evidence",
                  "collect_evidence"),
            _step("check-success",
                  "Manually check whether any login succeeded afterwards",
                  "manual_check"),
            _step("request-snapshot",
                  "Request a victim VM snapshot from the lab operator",
                  "request_snapshot", approval=True),
            _step("request-isolation",
                  "Request victim isolation from the lab operator if "
                  "activity is outside the approved exercise",
                  "request_isolation", approval=True),
            _step("record-outcome", "Record the outcome and decision",
                  "record_note"),
            _step("request-restore",
                  "Request restore of the victim to the clean snapshot",
                  "request_restore", approval=True, recovery=True),
            _step("verify-clean",
                  "Manually verify the victim is back to its clean state",
                  "manual_check", recovery=True),
        ],
        "recovery_summary": (
            "Restore the victim VM to the clean snapshot (approved "
            "request to the lab operator) and verify the clean state "
            "by hand before the next exercise."
        ),
    },
    {
        "playbook_id": "PB-NET-001",
        "title": "Network alert on the exercise segment",
        "description": (
            "Guide the blue team when the network monitor raises an "
            "alert about exercise-segment traffic."
        ),
        "trigger": {
            "alert_types": ["network_alert", "network_event"],
            "severities": ["medium", "high", "critical"],
        },
        "steps": [
            _step("notify-lead", "Notify the exercise lead and blue team",
                  "notify"),
            _step("collect-evidence",
                  "Collect and register the network alert evidence",
                  "collect_evidence"),
            _step("compare-endpoint",
                  "Manually compare with victim endpoint events",
                  "manual_check"),
            _step("request-isolation",
                  "Request victim isolation from the lab operator if "
                  "traffic is outside the approved exercise",
                  "request_isolation", approval=True),
            _step("record-outcome", "Record the outcome and decision",
                  "record_note"),
            _step("request-restore",
                  "Request restore of the victim to the clean snapshot",
                  "request_restore", approval=True, recovery=True),
            _step("verify-clean",
                  "Manually verify normal exercise traffic only",
                  "manual_check", recovery=True),
        ],
        "recovery_summary": (
            "Restore the victim to the clean snapshot if it was "
            "changed, then verify only expected exercise traffic is "
            "seen."
        ),
    },
    {
        "playbook_id": "PB-FILE-001",
        "title": "File integrity change on the victim",
        "description": (
            "Guide the blue team when a watched file changes on the "
            "victim VM."
        ),
        "trigger": {
            "alert_types": ["file_integrity_change"],
            "severities": ["medium", "high", "critical"],
        },
        "steps": [
            _step("notify-lead", "Notify the exercise lead and blue team",
                  "notify"),
            _step("collect-evidence",
                  "Collect and register the file-change evidence",
                  "collect_evidence"),
            _step("request-snapshot",
                  "Request a victim VM snapshot before any cleanup",
                  "request_snapshot", approval=True),
            _step("compare-clean",
                  "Manually compare the changed file with the clean "
                  "snapshot copy",
                  "manual_check"),
            _step("record-outcome", "Record the outcome and decision",
                  "record_note"),
            _step("request-restore",
                  "Request restore of the victim to the clean snapshot",
                  "request_restore", approval=True, recovery=True),
            _step("verify-clean",
                  "Manually verify the file matches the clean state",
                  "manual_check", recovery=True),
        ],
        "recovery_summary": (
            "Restore the victim to the clean snapshot (approved "
            "request) and verify the watched file is back to its "
            "clean state."
        ),
    },
    {
        "playbook_id": "PB-MON-001",
        "title": "Monitor or log collection down",
        "description": (
            "Guide the team when monitoring health checks say the "
            "monitor or a log source is down. Do not draw conclusions "
            "from missing evidence."
        ),
        "trigger": {
            "alert_types": ["monitoring_down", "monitor_down"],
            "severities": ["high", "critical"],
        },
        "steps": [
            _step("notify-lead", "Notify the exercise lead and faculty",
                  "notify"),
            _step("check-monitor",
                  "Manually check the monitor host and log sources",
                  "manual_check"),
            _step("collect-evidence",
                  "Collect and register the health-check evidence",
                  "collect_evidence"),
            _step("record-gap",
                  "Record the evidence gap (what was not collected, "
                  "and for how long)",
                  "record_note"),
            _step("verify-collection",
                  "Manually verify events are arriving again before "
                  "the exercise continues",
                  "manual_check", recovery=True),
            _step("record-outcome", "Record the outcome and decision",
                  "record_note", recovery=True),
        ],
        "recovery_summary": (
            "Restore log collection by hand, verify events arrive "
            "again, and record the evidence gap so missing data is "
            "never read as 'nothing happened'."
        ),
    },
)


def builtin_playbooks() -> list[dict]:
    """Return clean copies of the reviewed builtin playbooks."""
    result = []
    for definition in BUILTIN_PLAYBOOKS:
        playbook = normalize_playbook(deepcopy(definition))
        playbook["builtin"] = True
        result.append(playbook)
    return result


# ----------------------------------------------------------------------
# Engine
# ----------------------------------------------------------------------


def _locked(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapper


class SoarEngine:
    """Playbook catalogue and guided manual response runs.

    ``db_path`` is the shared platform SQLite file (or any path);
    this engine only creates/uses its own ``soar_*`` tables there.
    """

    def __init__(self, db_path: str | Path, *, seed_builtins: bool = True):
        self.path = Path(db_path)
        if self.path.parent != Path("") and not self.path.parent.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        # ThreadingHTTPServer serves requests on worker threads; the
        # connection must be usable across threads, serialised by _lock.
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)
        # Migrate databases created before playbook snapshots.
        columns = {row[1] for row in self._db.execute(
            "PRAGMA table_info(soar_runs)")}
        for column in ("playbook_snapshot_json", "playbook_version"):
            if column not in columns:
                self._db.execute(
                    f"ALTER TABLE soar_runs ADD COLUMN {column} "
                    "TEXT NOT NULL DEFAULT ''")
        self._db.commit()
        if seed_builtins:
            self.seed_builtin_playbooks()

    @_locked
    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> "SoarEngine":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- playbooks --------------------------------------------------

    @_locked
    def seed_builtin_playbooks(self) -> list[dict]:
        """Insert the builtin catalogue if missing; return it.

        Idempotent: existing playbooks (builtin or edited copies with
        the same ID) are left untouched.
        """
        now = _now_text()
        with self._db:
            for playbook in builtin_playbooks():
                self._db.execute(
                    "INSERT OR IGNORE INTO soar_playbooks (playbook_id, "
                    "title, definition_json, builtin, created_at, "
                    "updated_at) VALUES (?, ?, ?, 1, ?, ?)",
                    (
                        playbook["playbook_id"],
                        playbook["title"],
                        json.dumps(playbook, sort_keys=True),
                        now,
                        now,
                    ),
                )
        return self.list_playbooks()

    @_locked
    def list_playbooks(self) -> list[dict]:
        rows = self._db.execute(
            "SELECT definition_json FROM soar_playbooks "
            "ORDER BY playbook_id"
        ).fetchall()
        return [json.loads(row["definition_json"]) for row in rows]

    @_locked
    def get_playbook(self, playbook_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT definition_json FROM soar_playbooks "
            "WHERE playbook_id = ?",
            (playbook_id,),
        ).fetchone()
        return json.loads(row["definition_json"]) if row else None

    @_locked
    def add_playbook(self, data: dict, *, replace: bool = False) -> dict:
        """Validate and store a playbook. Builtins cannot be replaced."""
        playbook = normalize_playbook(data)
        existing = self.get_playbook(playbook["playbook_id"])
        if existing is not None:
            if existing.get("builtin"):
                raise ValueError(
                    f"playbook {playbook['playbook_id']!r} is a reviewed "
                    "builtin and cannot be replaced; use a new ID"
                )
            if not replace:
                raise ValueError(
                    f"playbook {playbook['playbook_id']!r} already exists"
                )
        playbook["builtin"] = False
        now = _now_text()
        with self._db:
            self._db.execute(
                "INSERT INTO soar_playbooks (playbook_id, title, "
                "definition_json, builtin, created_at, updated_at) "
                "VALUES (?, ?, ?, 0, ?, ?) "
                "ON CONFLICT(playbook_id) DO UPDATE SET title = "
                "excluded.title, definition_json = "
                "excluded.definition_json, updated_at = excluded.updated_at",
                (
                    playbook["playbook_id"],
                    playbook["title"],
                    json.dumps(playbook, sort_keys=True),
                    now,
                    now,
                ),
            )
        return self.get_playbook(playbook["playbook_id"])

    @_locked
    def matching_playbooks(
        self,
        *,
        alert_type: str | None = None,
        severity: str | None = None,
    ) -> list[dict]:
        """Playbooks whose trigger matches the alert type/severity."""
        if severity is not None and severity not in SEVERITIES:
            raise ValueError(
                f"severity must be one of {', '.join(SEVERITIES)}"
            )
        matches = []
        for playbook in self.list_playbooks():
            trigger = playbook["trigger"]
            if alert_type is not None and trigger["alert_types"]:
                if alert_type not in trigger["alert_types"]:
                    continue
            if severity is not None and trigger["severities"]:
                if severity not in trigger["severities"]:
                    continue
            matches.append(playbook)
        return matches

    # -- runs -------------------------------------------------------

    def _audit_entry(self, actor, action, target, result, detail):
        # Same field names as Platform.audit(actor, action, target,
        # result, detail) so callers can pass them straight through.
        return {
            "timestamp": _now_text(),
            "actor": actor,
            "action": action,
            "target": target,
            "result": result,
            "detail": detail,
        }

    def _record_event(self, run_id, actor, action, step_id, detail):
        entry = {
            "timestamp": _now_text(),
            "actor": actor,
            "action": action,
            "step_id": step_id or "",
            "detail": detail,
        }
        with self._db:
            self._db.execute(
                "INSERT INTO soar_run_events (run_id, timestamp, actor, "
                "action, step_id, detail_json) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    entry["timestamp"],
                    actor,
                    action,
                    entry["step_id"],
                    json.dumps(detail, sort_keys=True),
                ),
            )
        return entry

    def _save_run(self, run: dict) -> None:
        run["updated_at"] = _now_text()
        with self._db:
            self._db.execute(
                "UPDATE soar_runs SET status = ?, current_step = ?, "
                "step_states_json = ?, history_json = ?, updated_at = ? "
                "WHERE run_id = ?",
                (
                    run["status"],
                    run["current_step_index"],
                    json.dumps(run["step_states"], sort_keys=True),
                    json.dumps(run["history"], sort_keys=True),
                    run["updated_at"],
                    run["run_id"],
                ),
            )

    def _run_record(self, row: sqlite3.Row) -> dict:
        # The snapshot taken at run start governs the run; the
        # current catalogue entry is only a fallback for legacy
        # runs created before snapshots existed.
        snapshot = None
        keys = row.keys()
        if "playbook_snapshot_json" in keys and row["playbook_snapshot_json"]:
            try:
                snapshot = json.loads(row["playbook_snapshot_json"])
            except json.JSONDecodeError:
                snapshot = None
        playbook = snapshot or self.get_playbook(row["playbook_id"]) or {}
        steps = playbook.get("steps", [])
        index = row["current_step"]
        current = steps[index] if 0 <= index < len(steps) else None
        if row["status"] in _TERMINAL:
            current = None
        return {
            "run_id": row["run_id"],
            "playbook_id": row["playbook_id"],
            "playbook_title": playbook.get("title", ""),
            "incident_id": row["incident_id"],
            "alert_id": row["alert_id"],
            "exercise_id": row["exercise_id"],
            "instance_id": row["instance_id"],
            "requester": row["requester"],
            "status": row["status"],
            "current_step_index": index,
            "total_steps": len(steps),
            "current_step": current,
            "step_states": json.loads(row["step_states_json"]),
            "history": json.loads(row["history_json"]),
            "recovery_steps": playbook.get("recovery_steps", []),
            "recovery_summary": playbook.get("recovery_summary", ""),
            "recovery_required": row["status"] in ("cancelled", "failed"),
            "playbook_snapshot": snapshot,
            "playbook_version": (
                row["playbook_version"]
                if "playbook_version" in keys else ""),
            "execution": EXECUTION_NOTE,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @_locked
    def get_run(self, run_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT * FROM soar_runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        return self._run_record(row) if row else None

    @_locked
    def list_runs(
        self,
        *,
        status: str | None = None,
        playbook_id: str | None = None,
        limit: int = 100,
    ) -> list[dict]:
        if status is not None and status not in RUN_STATUSES:
            raise ValueError(
                f"status must be one of {', '.join(RUN_STATUSES)}"
            )
        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or not 1 <= limit <= 1000
        ):
            raise ValueError("limit must be a whole number from 1 to 1000")
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if playbook_id is not None:
            clauses.append("playbook_id = ?")
            params.append(playbook_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._db.execute(
            f"SELECT * FROM soar_runs {where} "
            "ORDER BY created_at, run_id LIMIT ?",
            (*params, limit),
        ).fetchall()
        return [self._run_record(row) for row in rows]

    @_locked
    def start_run(
        self,
        playbook_id: str,
        *,
        requester: str,
        incident_id: str = "",
        alert_id: str = "",
        exercise_id: str = "",
        instance_id: str = "PTI-01",
    ) -> dict:
        """Start a guided run. Records only; nothing is executed."""
        playbook = self.get_playbook(_text(playbook_id, "playbook_id"))
        if playbook is None:
            raise ValueError(f"playbook {playbook_id!r} does not exist")
        requester = _text(requester, "requester")
        incident_id = _text(incident_id, "incident_id", required=False)
        alert_id = _text(alert_id, "alert_id", required=False)
        exercise_id = _text(exercise_id, "exercise_id", required=False)
        instance_id = _text(instance_id, "instance_id")
        run_id = f"SOAR-{uuid.uuid4().hex[:12].upper()}"
        steps = playbook["steps"]
        status = (
            "awaiting_approval"
            if steps and steps[0]["approval_required"]
            else "running"
        )
        step_states = [
            {
                "step_id": step["step_id"],
                "action": step["action"],
                "approval_required": step["approval_required"],
                "recovery_step": step["recovery_step"],
                "status": "current" if i == 0 else "pending",
                "completed_by": "",
                "approved_by": "",
                "note": "",
                "completed_at": "",
            }
            for i, step in enumerate(steps)
        ]
        now = _now_text()
        history_entry = {
            "timestamp": now,
            "actor": requester,
            "action": "run_started",
            "step_id": steps[0]["step_id"] if steps else "",
            "note": "",
            "approved_by": "",
        }
        snapshot = deepcopy(playbook)
        snapshot_json = json.dumps(snapshot, sort_keys=True)
        playbook_version = hashlib.sha256(
            snapshot_json.encode()).hexdigest()[:16]
        with self._db:
            self._db.execute(
                "INSERT INTO soar_runs (run_id, playbook_id, incident_id, "
                "alert_id, exercise_id, instance_id, requester, status, "
                "current_step, step_states_json, history_json, "
                "playbook_snapshot_json, playbook_version, "
                "created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    playbook["playbook_id"],
                    incident_id,
                    alert_id,
                    exercise_id,
                    instance_id,
                    requester,
                    status,
                    json.dumps(step_states, sort_keys=True),
                    json.dumps([history_entry], sort_keys=True),
                    snapshot_json,
                    playbook_version,
                    now,
                    now,
                ),
            )
        self._record_event(
            run_id, requester, "run_started", history_entry["step_id"],
            {"playbook_id": playbook["playbook_id"],
             "playbook_version": playbook_version,
             "incident_id": incident_id, "alert_id": alert_id},
        )
        run = self.get_run(run_id)
        run["audit_entry"] = self._audit_entry(
            requester, "soar_run_started", run_id, status,
            f"Playbook {playbook['playbook_id']} started "
            f"({EXECUTION_NOTE}).",
        )
        run["audit_entries"] = [run["audit_entry"]]
        return run

    def _require_run(self, run_id: str) -> dict:
        run = self.get_run(_text(run_id, "run_id"))
        if run is None:
            raise ValueError(f"run {run_id!r} does not exist")
        return run

    @_locked
    def advance_step(
        self,
        run_id: str,
        *,
        actor: str,
        note: str,
        actor_role: str = "",
        approved_by: str | None = None,
        approved_by_role: str = "",
    ) -> dict:
        """Confirm the current step was done by hand; move to the next.

        ``note`` (manual confirmation) is always required. When the
        current step needs approval, ``approved_by`` must name a
        person other than both the requester and the step actor,
        and ``approved_by_role`` must be admin, faculty or analyst.
        Nothing is executed here: the step action was a
        request/record for a human.
        """
        run = self._require_run(run_id)
        if run["status"] in _TERMINAL:
            raise ValueError(
                f"run is {run['status']}; it cannot be advanced"
            )
        actor = _text(actor, "actor")
        note = _text(note, "note (manual confirmation)")
        actor_role = _text(actor_role, "actor_role", required=False).lower()
        step = run["current_step"]
        if step is None:
            raise ValueError("run has no current step to advance")
        approver = ""
        if step["approval_required"]:
            # Two-phase approval: an approver records approval first
            # (approve_step); the person performing the step then
            # advances. A recorded approval is used when the caller
            # does not supply a distinct approver directly.
            pending = (run["step_states"][run["current_step_index"]]
                       .get("pending_approval") or {})
            if (not approved_by
                    or approved_by.casefold() == actor.casefold()):
                approved_by = pending.get("approved_by") or approved_by
                approved_by_role = (
                    pending.get("approved_by_role") or approved_by_role)
            approver = _text(approved_by or "", "approved_by")
            approver_role = _text(
                approved_by_role, "approved_by_role"
            ).lower()
            if approver.casefold() == run["requester"].casefold():
                raise ValueError(
                    "the approver must be a different person from the "
                    "requester"
                )
            if approver.casefold() == actor.casefold():
                raise ValueError(
                    "the approver must be a different person from the "
                    "person performing the step"
                )
            if approver_role not in APPROVER_ROLES:
                raise ValueError(
                    "approved_by_role must be one of "
                    + ", ".join(APPROVER_ROLES)
                )
        index = run["current_step_index"]
        state = run["step_states"][index]
        state["status"] = "completed"
        state.pop("pending_approval", None)
        state["completed_by"] = actor
        state["approved_by"] = approver
        state["note"] = note
        state["completed_at"] = _now_text()
        history_entry = {
            "timestamp": state["completed_at"],
            "actor": actor,
            "action": "step_completed",
            "step_id": step["step_id"],
            "note": note,
            "approved_by": approver,
        }
        run["history"].append(history_entry)
        next_index = index + 1
        audit_entries = [
            self._audit_entry(
                actor, "soar_step_completed", run["run_id"], "completed",
                f"Step {step['step_id']} ({step['action']}, "
                f"{EXECUTION_NOTE}): {note}",
            )
        ]
        if next_index >= run["total_steps"]:
            run["status"] = "completed"
            run["current_step_index"] = next_index
            run["history"].append(
                {
                    "timestamp": _now_text(),
                    "actor": actor,
                    "action": "run_completed",
                    "step_id": "",
                    "note": note,
                    "approved_by": approver,
                }
            )
            audit_entries.append(
                self._audit_entry(
                    actor, "soar_run_completed", run["run_id"],
                    "completed",
                    f"Playbook {run['playbook_id']} finished "
                    f"({EXECUTION_NOTE}).",
                )
            )
        else:
            run["current_step_index"] = next_index
            run["step_states"][next_index]["status"] = "current"
            snapshot = run.get("playbook_snapshot") or {}
            steps = snapshot.get("steps") or []
            if next_index < len(steps):
                next_step = steps[next_index]
            else:  # legacy run without a snapshot
                playbook = self.get_playbook(run["playbook_id"])
                next_step = playbook["steps"][next_index]
            run["status"] = (
                "awaiting_approval"
                if next_step["approval_required"]
                else "running"
            )
        self._save_run(run)
        self._record_event(
            run["run_id"], actor, "step_completed", step["step_id"],
            {"note": note, "approved_by": approver,
             "action": step["action"]},
        )
        if run["status"] == "completed":
            self._record_event(
                run["run_id"], actor, "run_completed", "", {"note": note}
            )
        result = self.get_run(run["run_id"])
        result["audit_entry"] = audit_entries[-1]
        result["audit_entries"] = audit_entries
        return result

    # Short alias for callers that prefer it.
    advance = advance_step

    @_locked
    def approve_step(self, run_id: str, *, approver: str,
                     approver_role: str = "") -> dict:
        """Record approval for the current step (phase one).

        The approver must differ from the requester and hold an
        approver role. The step is performed afterwards by another
        person via advance_step, which consumes this approval.
        """
        run = self._require_run(run_id)
        if run["status"] in _TERMINAL:
            raise ValueError(
                f"run is {run['status']}; it cannot be approved")
        approver = _text(approver, "approver")
        role = _text(approver_role, "approver_role").lower()
        step = run["current_step"]
        if step is None or not step["approval_required"]:
            raise ValueError("current step does not require approval")
        if approver.casefold() == run["requester"].casefold():
            raise ValueError(
                "the approver must be a different person from the "
                "requester")
        if role not in APPROVER_ROLES:
            raise ValueError(
                "approver_role must be one of "
                + ", ".join(APPROVER_ROLES))
        state = run["step_states"][run["current_step_index"]]
        if state.get("pending_approval"):
            raise ValueError(
                "this step already has a recorded approval; it "
                "cannot be silently replaced")
        state["pending_approval"] = {
            "approved_by": approver,
            "approved_by_role": role,
            "approved_at": _now_text(),
        }
        run["history"].append({
            "timestamp": _now_text(), "actor": approver,
            "action": "step_approved", "step_id": step["step_id"],
            "note": "", "approved_by": approver,
        })
        self._save_run(run)
        self._record_event(
            run["run_id"], approver, "step_approved", step["step_id"],
            {"approved_by_role": role})
        result = self.get_run(run["run_id"])
        result["audit_entry"] = self._audit_entry(
            approver, "soar_step_approved", run["run_id"], "approved",
            f"Step {step['step_id']} approved ({EXECUTION_NOTE}).")
        result["audit_entries"] = [result["audit_entry"]]
        return result

    def _end_run(self, run_id, *, actor, note, status, action):
        run = self._require_run(run_id)
        if run["status"] in _TERMINAL:
            raise ValueError(
                f"run is {run['status']}; it cannot be {status}"
            )
        actor = _text(actor, "actor")
        note = _text(note, "note")
        for state in run["step_states"]:
            if state["status"] in ("current", "pending"):
                state["status"] = "skipped"
        run["status"] = status
        run["history"].append(
            {
                "timestamp": _now_text(),
                "actor": actor,
                "action": action,
                "step_id": "",
                "note": note,
                "approved_by": "",
            }
        )
        self._save_run(run)
        self._record_event(
            run["run_id"], actor, action, "",
            {"note": note,
             "recovery_steps": [s["step_id"] for s in run["recovery_steps"]]},
        )
        result = self.get_run(run["run_id"])
        # Recovery steps are surfaced, not executed: a human decides.
        result["recovery_required"] = True
        result["audit_entry"] = self._audit_entry(
            actor, f"soar_{action}", run["run_id"], status,
            f"{note} Recovery: {result['recovery_summary']} "
            f"({EXECUTION_NOTE}).",
        )
        result["audit_entries"] = [result["audit_entry"]]
        return result

    @_locked
    def cancel_run(self, run_id: str, *, actor: str, note: str) -> dict:
        """Cancel a run; recovery steps are surfaced for a human."""
        return self._end_run(
            run_id, actor=actor, note=note,
            status="cancelled", action="run_cancelled",
        )

    @_locked
    def fail_run(self, run_id: str, *, actor: str, note: str) -> dict:
        """Mark a run failed; recovery steps are surfaced for a human."""
        return self._end_run(
            run_id, actor=actor, note=note,
            status="failed", action="run_failed",
        )
