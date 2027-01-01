"""Persistent local event storage on SQLite (standard library only).

Imported monitoring records live in one local SQLite file so the
blue team can close the tool, reopen it later, filter events and
work incidents without re-importing logs. This is a local file on
the monitor/blue-team computer; it is never committed to Git and
holds no credentials.

Guarantees:

- Duplicate detection: every event has a unique fingerprint (from
  soc.ingest, or computed here from the record content). Importing
  the same log twice stores it once and counts the rest as
  duplicates.
- Filtering by kind, severity, exercise, instance, source, time
  range and summary text, with deterministic ordering and
  limit/offset pagination.
- Incident records follow the shared monitoring shape, with a small
  status lifecycle (open -> investigating -> resolved -> closed;
  closed is final). Resolving needs a resolution note.
- All SQL uses bound parameters. Log text that looks like SQL is
  stored as inert text, exactly like any other summary.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .monitoring import SEVERITIES, validate_record

_EVENT_KINDS = ("endpoint_event", "network_event", "security_alert")
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
_INCIDENT_TRANSITIONS = {
    "open": ("investigating", "resolved", "closed"),
    "investigating": ("open", "resolved", "closed"),
    "resolved": ("investigating", "closed"),
    "closed": (),
}
MAX_LIMIT = 1000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    exercise_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    source TEXT,
    summary TEXT NOT NULL,
    record_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_kind ON events (kind);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events (severity_rank);
CREATE INDEX IF NOT EXISTS idx_events_exercise ON events (exercise_id);
CREATE INDEX IF NOT EXISTS idx_events_source ON events (source);
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    exercise_id TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    assigned_to TEXT NOT NULL DEFAULT '',
    resolution TEXT NOT NULL DEFAULT '',
    synthetic INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_incidents_exercise ON incidents (exercise_id);
"""


def _record_id(record: dict) -> str:
    return record.get("event_id") or record.get("alert_id") or ""


def _record_summary(record: dict) -> str:
    return record.get("summary") or record.get("title") or ""


def _fingerprint_for(record: dict) -> str:
    if isinstance(record.get("fingerprint"), str):
        return record["fingerprint"]
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class EventStore:
    """SQLite-backed store for normalized events and incidents."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        if self.path.parent != Path("") and not self.path.parent.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> EventStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- events ----------------------------------------------------

    def insert_many(self, records: list[dict]) -> dict:
        """Insert event records; report imported/duplicates/rejected.

        A record is a duplicate when its fingerprint (or its event
        ID) is already stored. Duplicates are counted, not stored
        again and not treated as errors.
        """
        rejected: list[str] = []
        rows = []
        for record in records:
            if not isinstance(record, dict) or record.get("kind") not in _EVENT_KINDS:
                kind = record.get("kind") if isinstance(record, dict) else None
                rejected.append(
                    f"kind {kind!r} cannot be stored as an event; "
                    f"use one of {', '.join(_EVENT_KINDS)}"
                )
                continue
            errors = validate_record(record)
            if errors:
                rejected.append("; ".join(errors))
                continue
            rows.append(
                (
                    _record_id(record),
                    _fingerprint_for(record),
                    record["kind"],
                    record["instance_id"],
                    record["exercise_id"],
                    record["timestamp"],
                    record["severity"],
                    _SEVERITY_RANK[record["severity"]],
                    record.get("source"),
                    _record_summary(record),
                    json.dumps(record, sort_keys=True),
                )
            )
        # One transaction, one executemany: row-by-row inserts were
        # several times slower in benchmarks/benchmark_pipeline.py.
        with self._db:
            before = self._db.total_changes
            self._db.executemany(
                "INSERT OR IGNORE INTO events (event_id, fingerprint, "
                "kind, instance_id, exercise_id, timestamp, severity, "
                "severity_rank, source, summary, record_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            imported = self._db.total_changes - before
        return {
            "imported": imported,
            "duplicates": len(rows) - imported,
            "rejected": rejected,
        }

    def query(
        self,
        *,
        kind: str | None = None,
        min_severity: str | None = None,
        exercise_id: str | None = None,
        instance_id: str | None = None,
        source: str | None = None,
        since: str | None = None,
        until: str | None = None,
        text: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict]:
        """Return stored records matching every given filter.

        Order is deterministic: timestamp, then event ID. ``text``
        is a plain substring search over the summary/title; SQL
        wildcards in it are escaped, not interpreted.
        """
        if kind is not None and kind not in _EVENT_KINDS:
            raise ValueError(
                f"kind must be one of {', '.join(_EVENT_KINDS)} (got {kind!r})"
            )
        if min_severity is not None and min_severity not in _SEVERITY_RANK:
            raise ValueError(
                f"min_severity must be one of {', '.join(SEVERITIES)}"
            )
        if not isinstance(limit, int) or isinstance(limit, bool) or not (
            1 <= limit <= MAX_LIMIT
        ):
            raise ValueError(f"limit must be a whole number from 1 to {MAX_LIMIT}")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise ValueError("offset must be a whole number, 0 or more")
        clauses: list[str] = []
        params: list[Any] = []
        if kind is not None:
            clauses.append("kind = ?")
            params.append(kind)
        if min_severity is not None:
            clauses.append("severity_rank >= ?")
            params.append(_SEVERITY_RANK[min_severity])
        if exercise_id is not None:
            clauses.append("exercise_id = ?")
            params.append(exercise_id)
        if instance_id is not None:
            clauses.append("instance_id = ?")
            params.append(instance_id)
        if source is not None:
            clauses.append("source = ?")
            params.append(source)
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since)
        if until is not None:
            clauses.append("timestamp <= ?")
            params.append(until)
        if text:
            escaped = (
                text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            )
            clauses.append("summary LIKE ? ESCAPE '\\'")
            params.append(f"%{escaped}%")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._db.execute(
            f"SELECT record_json FROM events {where} "
            "ORDER BY timestamp ASC, event_id ASC LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
        return [json.loads(row["record_json"]) for row in rows]

    def get_event(self, event_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT record_json FROM events WHERE event_id = ?", (event_id,)
        ).fetchone()
        return json.loads(row["record_json"]) if row else None

    def stats(self) -> dict:
        """Counts by kind, severity and source, plus incident status."""

        def counts(column: str) -> dict[str, int]:
            rows = self._db.execute(
                f"SELECT {column} AS name, COUNT(*) AS n FROM events "
                f"GROUP BY {column}"
            ).fetchall()
            return {(row["name"] or "unknown"): row["n"] for row in rows}

        total = self._db.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
        incident_rows = self._db.execute(
            "SELECT status AS name, COUNT(*) AS n FROM incidents GROUP BY status"
        ).fetchall()
        return {
            "total_events": total,
            "by_kind": counts("kind"),
            "by_severity": counts("severity"),
            "by_source": counts("source"),
            "incidents_by_status": {row["name"]: row["n"] for row in incident_rows},
        }

    # -- incidents -------------------------------------------------

    def create_incident(
        self,
        *,
        incident_id: str,
        exercise_id: str,
        instance_id: str,
        alert_id: str,
        summary: str,
        assigned_to: str = "",
        synthetic: bool = False,
    ) -> dict:
        """Open an incident for a stored alert (or event) ID."""
        if self.get_event(alert_id) is None:
            raise ValueError(
                f"alert {alert_id!r} is not in the store; import its "
                "log first, then open the incident"
            )
        record = {
            "kind": "incident",
            "incident_id": incident_id,
            "exercise_id": exercise_id,
            "instance_id": instance_id,
            "alert_id": alert_id,
            "status": "open",
            "summary": summary,
        }
        if assigned_to:
            record["assigned_to"] = assigned_to
        if synthetic:
            record["synthetic"] = True
        errors = validate_record(record)
        if errors:
            raise ValueError("; ".join(errors))
        now = _now()
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO incidents (incident_id, exercise_id, "
                    "instance_id, alert_id, status, summary, assigned_to, "
                    "resolution, synthetic, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, 'open', ?, ?, '', ?, ?, ?)",
                    (
                        incident_id,
                        exercise_id,
                        instance_id,
                        alert_id,
                        summary,
                        assigned_to,
                        1 if synthetic else 0,
                        now,
                        now,
                    ),
                )
        except sqlite3.IntegrityError:
            raise ValueError(
                f"incident {incident_id!r} already exists"
            ) from None
        return self.get_incident(incident_id)

    def get_incident(self, incident_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone()
        return self._incident_record(row) if row else None

    def list_incidents(
        self, *, status: str | None = None, exercise_id: str | None = None
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            if status not in _INCIDENT_TRANSITIONS:
                raise ValueError(
                    "status must be one of "
                    + ", ".join(_INCIDENT_TRANSITIONS)
                )
            clauses.append("status = ?")
            params.append(status)
        if exercise_id is not None:
            clauses.append("exercise_id = ?")
            params.append(exercise_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._db.execute(
            f"SELECT * FROM incidents {where} ORDER BY created_at, incident_id",
            params,
        ).fetchall()
        return [self._incident_record(row) for row in rows]

    def update_incident(
        self,
        incident_id: str,
        *,
        status: str | None = None,
        assigned_to: str | None = None,
        resolution: str | None = None,
    ) -> dict:
        """Move an incident through its lifecycle, with checks."""
        current = self.get_incident(incident_id)
        if current is None:
            raise ValueError(f"incident {incident_id!r} does not exist")
        new_status = status if status is not None else current["status"]
        if new_status not in _INCIDENT_TRANSITIONS:
            raise ValueError(
                "status must be one of " + ", ".join(_INCIDENT_TRANSITIONS)
            )
        if new_status != current["status"] and new_status not in (
            _INCIDENT_TRANSITIONS[current["status"]]
        ):
            allowed = _INCIDENT_TRANSITIONS[current["status"]]
            raise ValueError(
                f"incident is {current['status']}; it cannot move to "
                f"{new_status}"
                + (
                    f" (allowed: {', '.join(allowed)})"
                    if allowed
                    else " (closed is final)"
                )
            )
        new_resolution = (
            resolution if resolution is not None else current.get("resolution", "")
        )
        if new_status in ("resolved", "closed") and not new_resolution.strip():
            raise ValueError(
                "a resolution note is required before an incident can "
                "be resolved or closed"
            )
        new_assigned = (
            assigned_to if assigned_to is not None else current.get("assigned_to", "")
        )
        record = deepcopy(current)
        # created_at/updated_at are store metadata, not part of the
        # shared incident record shape.
        record.pop("created_at", None)
        record.pop("updated_at", None)
        record["status"] = new_status
        if new_assigned:
            record["assigned_to"] = new_assigned
        else:
            record.pop("assigned_to", None)
        if new_resolution:
            record["resolution"] = new_resolution
        errors = validate_record(record)
        if errors:
            raise ValueError("; ".join(errors))
        with self._db:
            self._db.execute(
                "UPDATE incidents SET status = ?, assigned_to = ?, "
                "resolution = ?, updated_at = ? WHERE incident_id = ?",
                (new_status, new_assigned, new_resolution, _now(), incident_id),
            )
        return self.get_incident(incident_id)

    @staticmethod
    def _incident_record(row: sqlite3.Row) -> dict:
        record: dict[str, Any] = {
            "kind": "incident",
            "incident_id": row["incident_id"],
            "exercise_id": row["exercise_id"],
            "instance_id": row["instance_id"],
            "alert_id": row["alert_id"],
            "status": row["status"],
            "summary": row["summary"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if row["assigned_to"]:
            record["assigned_to"] = row["assigned_to"]
        if row["resolution"]:
            record["resolution"] = row["resolution"]
        if row["synthetic"]:
            record["synthetic"] = True
        return record
