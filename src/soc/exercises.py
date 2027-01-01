"""Exercise planning, lifecycle, responses and reporting.

An exercise is one training run on one lab instance. This module
records the plan (scenario, roles), enforces the start gate (a
clean victim snapshot must be confirmed by a human first), stores
blue-team responses, and aggregates events, alerts and incidents
from the event store for reporting.

Aggregates are strictly separated: only records with the same
``instance_id`` *and* ``exercise_id`` are counted. Nothing here
runs an exercise, touches a VM or executes a simulation; faculty
approval and the physical lab remain outside this code.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any

from .monitoring import ROLES, SEVERITIES

EXERCISE_STATUSES = ("planned", "running", "stopped", "completed")

_CATALOGUE = (
    {
        "scenario_id": "WIN-001",
        "title": "Windows authentication failures",
        "platform": "Windows VM",
        "status": "available",
        "description": (
            "Repeated failed logons against the Windows victim; the "
            "blue team detects, investigates and reports them."
        ),
        "expected_signals": [
            "endpoint authentication failure events",
            "repeated-failure security alert",
        ],
        "catalogue_ids": ["SIM-001"],
    },
    {
        "scenario_id": "LIN-001",
        "title": "Linux authentication failures",
        "platform": "Linux VM",
        "status": "planned",
        "description": (
            "Linux victim variant of the authentication exercise; "
            "planned after the Windows victim is working."
        ),
        "expected_signals": [
            "sshd failed password events",
            "repeated-failure security alert",
        ],
        "catalogue_ids": ["SIM-001"],
    },
    {
        "scenario_id": "NET-001",
        "title": "Network sensor alert review",
        "platform": "Network",
        "status": "available",
        "description": (
            "Exercise traffic seen by the network sensor; the blue "
            "team correlates the network alert with endpoint events."
        ),
        "expected_signals": [
            "network event from the sensor",
            "correlated network and endpoint alert",
        ],
        "catalogue_ids": ["SIM-003"],
    },
    {
        "scenario_id": "SIM-001",
        "title": "Labelled authentication failure event replay",
        "platform": "Synthetic replay",
        "status": "available",
        "description": (
            "Approved catalogue simulation SIM-001: replay of "
            "labelled synthetic authentication failure events."
        ),
        "expected_signals": ["authentication failure"],
        "catalogue_ids": ["SIM-001"],
    },
    {
        "scenario_id": "SIM-002",
        "title": "Labelled file change event replay",
        "platform": "Synthetic replay",
        "status": "available",
        "description": (
            "Approved catalogue simulation SIM-002: replay of "
            "labelled synthetic file integrity events."
        ),
        "expected_signals": ["file integrity event"],
        "catalogue_ids": ["SIM-002"],
    },
    {
        "scenario_id": "SIM-003",
        "title": "Labelled network alert replay",
        "platform": "Synthetic replay",
        "status": "available",
        "description": (
            "Approved catalogue simulation SIM-003: replay of "
            "labelled synthetic network IDS events."
        ),
        "expected_signals": ["network IDS event"],
        "catalogue_ids": ["SIM-003"],
    },
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS exercises (
    exercise_id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL,
    scenario_id TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'planned',
    roles_json TEXT NOT NULL DEFAULT '{}',
    synthetic INTEGER NOT NULL DEFAULT 0,
    retest_of TEXT NOT NULL DEFAULT '',
    snapshot_confirmed INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    started_at TEXT,
    ended_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_exercises_instance ON exercises (instance_id);
CREATE TABLE IF NOT EXISTS exercise_responses (
    response_id TEXT PRIMARY KEY,
    exercise_id TEXT NOT NULL,
    author TEXT NOT NULL DEFAULT 'system',
    kind TEXT NOT NULL DEFAULT 'response',
    summary TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exercise_responses_exercise
    ON exercise_responses (exercise_id, created_at);
"""

_DEFAULT_ROLES = {role: role for role in ROLES}


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _locked(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


class ExerciseManager:
    """Exercise records plus event-store aggregates and reports."""

    def __init__(self, db_path: str | Path, event_store: Any = None) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.event_store = event_store
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.executescript(_SCHEMA)
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> ExerciseManager:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- catalogue -----------------------------------------------------

    def catalogue(self) -> list[dict]:
        """Scenarios: instructor packs on real OSes plus SIM replays.

        Instructor packs (scenarios/packs/) are non-destructive
        exercises for the actual victim operating systems and are
        not synthetic. SIM entries are labelled synthetic replays
        for development only.
        """
        result = []
        for entry in _CATALOGUE:
            record = dict(entry)
            record.update(
                id=entry["scenario_id"],
                name=entry["title"],
                roles=dict(_DEFAULT_ROLES),
                synthetic=entry["scenario_id"].startswith("SIM-"),
            )
            result.append(record)
        try:
            from .profiles import load_exercise_packs

            packs_dir = (
                Path(__file__).resolve().parents[2]
                / "scenarios" / "packs"
            )
            known = {r["scenario_id"] for r in result}
            for pack in load_exercise_packs(packs_dir):
                if pack.get("scenario_id") in known:
                    continue
                record = dict(pack)
                record.update(
                    id=pack.get("scenario_id"),
                    name=pack.get("title"),
                    status="available",
                    roles=dict(_DEFAULT_ROLES),
                    synthetic=False,
                    non_destructive=True,
                )
                result.append(record)
        except Exception:
            pass  # packs are additive; built-in catalogue still works
        return result

    # -- exercise records ------------------------------------------------

    @staticmethod
    def _exercise_record(row: sqlite3.Row) -> dict:
        return {
            "exercise_id": row["exercise_id"],
            "id": row["exercise_id"],
            "instance_id": row["instance_id"],
            "scenario_id": row["scenario_id"],
            "title": row["title"],
            "name": row["title"],
            "status": row["status"],
            "roles": json.loads(row["roles_json"]),
            "synthetic": bool(row["synthetic"]),
            "retest_of": row["retest_of"] or None,
            "snapshot_confirmed": bool(row["snapshot_confirmed"]),
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            "started_at": row["started_at"],
            "ended_at": row["ended_at"],
        }

    @staticmethod
    def _clean_roles(value: Any) -> dict:
        roles = dict(_DEFAULT_ROLES)
        if value is None:
            return roles
        if not isinstance(value, dict):
            raise ValueError("roles must be an object keyed by role name")
        for key, assigned in value.items():
            role = str(key).replace("-", "_")
            if role not in ROLES:
                raise ValueError(
                    f"unknown role {key!r}; use {', '.join(ROLES)}"
                )
            if not isinstance(assigned, str) or not assigned.strip():
                raise ValueError(f"roles.{role} must be non-empty text")
            roles[role] = assigned.strip()
        return roles

    @_locked
    def create_exercise(self, data: dict) -> dict:
        """Plan a new exercise. It always starts as ``planned``."""
        if not isinstance(data, dict):
            raise ValueError("exercise data must be an object")
        exercise_id = str(
            data.get("exercise_id") or data.get("id") or ""
        ).strip() or f"EX-{uuid.uuid4().hex[:8].upper()}"
        if len(exercise_id) > 128:
            raise ValueError("exercise_id is too long")
        instance_id = str(data.get("instance_id") or "PTI-01").strip()
        if not instance_id:
            raise ValueError("instance_id must not be empty")
        scenario_id = str(data.get("scenario_id") or "WIN-001").strip()
        if not scenario_id:
            raise ValueError("scenario_id must not be empty")
        title = str(data.get("title") or data.get("name") or "").strip()
        if not title:
            known = next(
                (e for e in _CATALOGUE if e["scenario_id"] == scenario_id),
                None,
            )
            title = known["title"] if known else f"Exercise {scenario_id}"
        synthetic = data.get("synthetic", False)
        if not isinstance(synthetic, bool):
            raise ValueError("synthetic must be true or false")
        roles = self._clean_roles(data.get("roles"))
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO exercises (exercise_id, instance_id, "
                    "scenario_id, title, status, roles_json, synthetic, "
                    "retest_of, created_by, created_at) VALUES "
                    "(?, ?, ?, ?, 'planned', ?, ?, ?, ?, ?)",
                    (
                        exercise_id,
                        instance_id,
                        scenario_id,
                        title,
                        json.dumps(roles),
                        1 if synthetic else 0,
                        str(data.get("retest_of") or ""),
                        str(data.get("created_by") or data.get("actor")
                            or "system"),
                        _now_text(),
                    ),
                )
        except sqlite3.IntegrityError:
            raise ValueError(
                f"exercise {exercise_id!r} already exists"
            ) from None
        return self.get_exercise(exercise_id)

    @_locked
    def list_exercises(self, instance_id: str | None = None) -> list[dict]:
        if instance_id:
            rows = self._db.execute(
                "SELECT * FROM exercises WHERE instance_id = ? "
                "ORDER BY created_at, exercise_id",
                (instance_id,),
            ).fetchall()
        else:
            rows = self._db.execute(
                "SELECT * FROM exercises ORDER BY created_at, exercise_id"
            ).fetchall()
        return [self._exercise_record(row) for row in rows]

    @_locked
    def get_exercise(self, exercise_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT * FROM exercises WHERE exercise_id = ?", (exercise_id,)
        ).fetchone()
        return self._exercise_record(row) if row else None

    def _require_exercise(self, exercise_id: str) -> dict:
        exercise = self.get_exercise(exercise_id)
        if exercise is None:
            raise ValueError(f"exercise {exercise_id!r} does not exist")
        return exercise

    # -- lifecycle ---------------------------------------------------------

    @_locked
    def start_exercise(
        self, exercise_id: str, snapshot_confirmed: bool,
        actor: str = "system",
    ) -> dict:
        """Start a planned exercise; snapshot confirmation is required."""
        exercise = self._require_exercise(exercise_id)
        if exercise["status"] != "planned":
            raise ValueError(
                f"exercise is {exercise['status']}; only a planned "
                "exercise can be started"
            )
        if snapshot_confirmed is not True:
            raise ValueError(
                "a clean victim snapshot must be confirmed before the "
                "exercise starts (snapshot_confirmed)"
            )
        with self._db:
            self._db.execute(
                "UPDATE exercises SET status = 'running', "
                "snapshot_confirmed = 1, started_at = ? "
                "WHERE exercise_id = ?",
                (_now_text(), exercise_id),
            )
        return self.get_exercise(exercise_id)

    @_locked
    def stop_exercise(self, exercise_id: str, actor: str = "system") -> dict:
        exercise = self._require_exercise(exercise_id)
        if exercise["status"] != "running":
            raise ValueError(
                f"exercise is {exercise['status']}; only a running "
                "exercise can be stopped"
            )
        with self._db:
            self._db.execute(
                "UPDATE exercises SET status = 'stopped', ended_at = ? "
                "WHERE exercise_id = ?",
                (_now_text(), exercise_id),
            )
        return self.get_exercise(exercise_id)

    @_locked
    def complete_exercise(
        self, exercise_id: str, actor: str = "system"
    ) -> dict:
        exercise = self._require_exercise(exercise_id)
        if exercise["status"] not in ("running", "stopped"):
            raise ValueError(
                f"exercise is {exercise['status']}; only a running or "
                "stopped exercise can be completed"
            )
        with self._db:
            self._db.execute(
                "UPDATE exercises SET status = 'completed', "
                "ended_at = COALESCE(ended_at, ?) WHERE exercise_id = ?",
                (_now_text(), exercise_id),
            )
        return self.get_exercise(exercise_id)

    @_locked
    def create_retest(self, exercise_id: str, actor: str = "system") -> dict:
        """Plan a fresh exercise linked to the original as a retest."""
        original = self._require_exercise(exercise_id)
        number = 1
        while True:
            candidate = f"{exercise_id}-RETEST-{number}"
            if self.get_exercise(candidate) is None:
                break
            number += 1
        return self.create_exercise(
            {
                "exercise_id": candidate,
                "instance_id": original["instance_id"],
                "scenario_id": original["scenario_id"],
                "title": f"{original['title']} (retest)",
                "roles": original["roles"],
                "synthetic": original["synthetic"],
                "retest_of": exercise_id,
                "created_by": actor or "system",
            }
        )

    # -- aggregates ----------------------------------------------------------

    def _records(self, exercise: dict) -> list[dict]:
        """Store records for exactly this instance and exercise."""
        if self.event_store is None:
            return []
        records: list[dict] = []
        offset = 0
        while True:
            page = self.event_store.query(
                instance_id=exercise["instance_id"],
                exercise_id=exercise["exercise_id"],
                limit=1000,
                offset=offset,
            )
            records.extend(page)
            if len(page) < 1000:
                return records
            offset += 1000

    def _incidents(self, exercise: dict) -> list[dict]:
        if self.event_store is None:
            return []
        return [
            incident
            for incident in self.event_store.list_incidents(
                exercise_id=exercise["exercise_id"]
            )
            if incident.get("instance_id") == exercise["instance_id"]
        ]

    @staticmethod
    def _detection_seconds(
        first_event_at: str | None, first_alert_at: str | None
    ) -> float | None:
        event_time = _parse_time(first_event_at)
        alert_time = _parse_time(first_alert_at)
        if event_time is None or alert_time is None:
            return None
        return round(max(0.0, (alert_time - event_time).total_seconds()), 3)

    @_locked
    def status(self, exercise_id: str) -> dict:
        """Counts and detection time for one exercise only."""
        exercise = self._require_exercise(exercise_id)
        records = self._records(exercise)
        events = [r for r in records if r.get("kind") != "security_alert"]
        alerts = [r for r in records if r.get("kind") == "security_alert"]
        incidents = self._incidents(exercise)
        by_severity = {severity: 0 for severity in SEVERITIES}
        for record in records:
            if record.get("severity") in by_severity:
                by_severity[record["severity"]] += 1
        first_event_at = min(
            (r["timestamp"] for r in events if r.get("timestamp")),
            default=None,
        )
        first_alert_at = min(
            (r["timestamp"] for r in alerts if r.get("timestamp")),
            default=None,
        )
        return {
            "exercise_id": exercise_id,
            "instance_id": exercise["instance_id"],
            "status": exercise["status"],
            "events": len(events),
            "alerts": len(alerts),
            "incidents": len(incidents),
            "total": len(records),
            "by_severity": by_severity,
            "first_event_at": first_event_at,
            "first_alert_at": first_alert_at,
            "detection_seconds": self._detection_seconds(
                first_event_at, first_alert_at
            ),
        }

    # -- blue-team responses ---------------------------------------------------

    @_locked
    def add_response(self, exercise_id: str, data: dict) -> dict:
        self._require_exercise(exercise_id)
        if not isinstance(data, dict):
            raise ValueError("response data must be an object")
        summary = str(
            data.get("summary") or data.get("text") or data.get("note")
            or data.get("action") or ""
        ).strip()
        if not summary:
            raise ValueError(
                "response needs a summary (what the blue team did or saw)"
            )
        if len(summary) > 2000:
            raise ValueError("response summary is too long")
        author = str(data.get("author") or data.get("actor") or "system")
        kind = str(data.get("kind") or data.get("type") or "response")
        response_id = f"RESP-{uuid.uuid4().hex[:12].upper()}"
        created_at = _now_text()
        detail = {
            key: value
            for key, value in data.items()
            if key not in ("summary", "text", "note", "author", "actor",
                           "kind", "type")
        }
        try:
            encoded = json.dumps(detail)
        except (TypeError, ValueError):
            raise ValueError("response detail must be JSON data") from None
        with self._db:
            self._db.execute(
                "INSERT INTO exercise_responses (response_id, "
                "exercise_id, author, kind, summary, detail_json, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (response_id, exercise_id, author, kind, summary,
                 encoded, created_at),
            )
        return {
            "response_id": response_id,
            "id": response_id,
            "exercise_id": exercise_id,
            "author": author,
            "kind": kind,
            "summary": summary,
            "detail": detail,
            "created_at": created_at,
        }

    @_locked
    def list_responses(self, exercise_id: str) -> list[dict]:
        self._require_exercise(exercise_id)
        rows = self._db.execute(
            "SELECT * FROM exercise_responses WHERE exercise_id = ? "
            "ORDER BY created_at, response_id",
            (exercise_id,),
        ).fetchall()
        return [
            {
                "response_id": row["response_id"],
                "id": row["response_id"],
                "exercise_id": row["exercise_id"],
                "author": row["author"],
                "kind": row["kind"],
                "summary": row["summary"],
                "detail": json.loads(row["detail_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    # -- reports -----------------------------------------------------------------

    @_locked
    def report(self, exercise_id: str) -> dict:
        exercise = self._require_exercise(exercise_id)
        summary = self.status(exercise_id)
        records = self._records(exercise)
        alerts = [r for r in records if r.get("kind") == "security_alert"]
        return {
            "exercise": exercise,
            "counts": {
                "events": summary["events"],
                "alerts": summary["alerts"],
                "incidents": summary["incidents"],
                "total": summary["total"],
            },
            "event_count": summary["events"],
            "alert_count": summary["alerts"],
            "incident_count": summary["incidents"],
            "by_severity": summary["by_severity"],
            "alerts": alerts,
            "incidents": self._incidents(exercise),
            "responses": self.list_responses(exercise_id),
            "first_event_at": summary["first_event_at"],
            "first_alert_at": summary["first_alert_at"],
            "detection_seconds": summary["detection_seconds"],
            "synthetic": exercise["synthetic"],
            "generated_at": _now_text(),
        }

    @_locked
    def report_markdown(self, exercise_id: str) -> str:
        report = self.report(exercise_id)
        exercise = report["exercise"]
        counts = report["counts"]

        def clean(text: Any) -> str:
            return str(text).replace("|", "\\|").replace("\n", " ")

        lines = [
            f"# Exercise report: {clean(exercise['title'])}",
            "",
            f"- Exercise: {exercise['exercise_id']}",
            f"- Instance: {exercise['instance_id']}",
            f"- Scenario: {exercise['scenario_id']}",
            f"- Status: {exercise['status']}",
            "- Data: "
            + ("synthetic (made-up) data" if report["synthetic"]
               else "lab exercise data"),
        ]
        if exercise["retest_of"]:
            lines.append(f"- Retest of: {exercise['retest_of']}")
        lines += [
            "",
            "## Counts",
            "",
            "| Measure | Count |",
            "| --- | --- |",
            f"| Events | {counts['events']} |",
            f"| Alerts | {counts['alerts']} |",
            f"| Incidents | {counts['incidents']} |",
            "",
            "## Detection",
            "",
            f"- First event: {report['first_event_at'] or 'none recorded'}",
            f"- First alert: {report['first_alert_at'] or 'none recorded'}",
            "- Detection time: "
            + (
                f"{report['detection_seconds']} seconds"
                if report["detection_seconds"] is not None
                else "not measurable (needs both an event and an alert)"
            ),
            "",
            "## Alerts",
            "",
        ]
        if report["alerts"]:
            for alert in report["alerts"]:
                lines.append(
                    f"- [{alert.get('severity', 'unknown')}] "
                    f"{clean(alert.get('title', 'alert'))} "
                    f"({alert.get('timestamp', '')})"
                )
        else:
            lines.append("- No alerts recorded for this exercise.")
        lines += ["", "## Incidents", ""]
        if report["incidents"]:
            for incident in report["incidents"]:
                lines.append(
                    f"- {incident['incident_id']} "
                    f"({incident['status']}): {clean(incident['summary'])}"
                )
        else:
            lines.append("- No incidents recorded for this exercise.")
        lines += ["", "## Blue-team responses", ""]
        if report["responses"]:
            for response in report["responses"]:
                lines.append(
                    f"- {clean(response['author'])}: "
                    f"{clean(response['summary'])}"
                )
        else:
            lines.append("- No responses recorded yet.")
        lines.append("")
        return "\n".join(lines)
