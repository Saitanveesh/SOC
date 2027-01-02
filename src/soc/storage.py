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
- The fingerprint column is UNIQUE (that constraint is also its
  index); composite indexes cover instance/exercise/time, kind/time
  and severity/time query shapes.
- Thread safety: one connection opened with
  ``check_same_thread=False`` and every public operation held under
  a re-entrant lock, so a single EventStore may be shared between
  the API and ingestion threads. Separate EventStore objects on the
  same file are also safe: WAL mode plus a busy timeout let SQLite
  serialise writers across connections/processes.
- Incremental pipelines (correlation, detection) keep a rowid
  watermark per pipeline name in ``processing_watermarks`` and fetch
  only newer rows plus a time lookback via ``records_after``.
- All SQL uses bound parameters. Log text that looks like SQL is
  stored as inert text, exactly like any other summary.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from copy import deepcopy
from functools import wraps
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from .monitoring import (KIND_LABELS, SEVERITIES, SEVERITY_LABELS,
                         SOURCES, STATUS_LABELS, source_label,
                         validate_record)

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
-- Composite indexes only: each also serves its leftmost column, so
-- separate single-column indexes on kind/severity/exercise/instance
-- would just slow inserts. (Databases created by older versions
-- keep their single-column indexes; they are harmless.)
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_source_ts
    ON events (source, timestamp, event_id);
CREATE INDEX IF NOT EXISTS idx_events_instance_exercise_ts
    ON events (instance_id, exercise_id, timestamp, event_id);
CREATE INDEX IF NOT EXISTS idx_events_exercise_ts
    ON events (exercise_id, timestamp, event_id);
CREATE INDEX IF NOT EXISTS idx_events_kind_ts
    ON events (kind, timestamp, event_id);
CREATE INDEX IF NOT EXISTS idx_events_severity_ts
    ON events (severity_rank, timestamp, event_id);
CREATE INDEX IF NOT EXISTS idx_events_exercise_kind_sev_ts
    ON events (exercise_id, kind, severity_rank, timestamp, event_id);
CREATE TABLE IF NOT EXISTS processing_watermarks (
    pipeline TEXT PRIMARY KEY,
    last_rowid INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);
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


def _locked(method):
    """Hold the store lock for one public operation (re-entrant)."""

    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class EventStore:
    """SQLite-backed store for normalized events and incidents."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        if self.path.parent != Path("") and not self.path.parent.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        # WAL lets readers proceed while one writer appends (the
        # ingestion thread); synchronous=NORMAL is the standard WAL
        # durability/performance trade-off (a power loss can lose
        # the last transactions, never corrupt the file). For an
        # in-memory database journal_mode stays "memory".
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = NORMAL")
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()

    def close(self) -> None:
        with self._lock:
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
        with self._lock:
            return self._insert_many(records)

    def _insert_many(self, records: list[dict]) -> dict:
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
        # An ID already stored with *different* content is not a
        # duplicate: silently ignoring it would lose the new record
        # while reporting success. Detect that (and the same clash
        # inside one batch) and reject it with a reason; identical
        # fingerprints remain plain duplicates.
        seen: dict[str, str] = {}
        unique_rows = []
        for row in rows:
            prior = seen.get(row[0])
            if prior is not None and prior != row[1]:
                rejected.append(
                    f"event ID {row[0]!r} appears twice in this batch "
                    "with different content; refusing the second copy"
                )
                continue
            seen[row[0]] = row[1]
            unique_rows.append(row)
        rows = unique_rows
        if rows:
            existing: dict[str, str] = {}
            ids = [row[0] for row in rows]
            for start in range(0, len(ids), 500):
                chunk = ids[start:start + 500]
                marks = ", ".join("?" for _ in chunk)
                for found in self._db.execute(
                    f"SELECT event_id, fingerprint FROM events "
                    f"WHERE event_id IN ({marks})", chunk
                ):
                    existing[found["event_id"]] = found["fingerprint"]
            kept = []
            for row in rows:
                stored_fingerprint = existing.get(row[0])
                if (stored_fingerprint is not None
                        and stored_fingerprint != row[1]):
                    rejected.append(
                        f"event ID {row[0]!r} is already stored with "
                        "different content; the new record was not "
                        "stored (identical re-imports count as "
                        "duplicates, changed content does not)"
                    )
                    continue
                kept.append(row)
            rows = kept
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

    @_locked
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
        if source is not None and source not in SOURCES:
            raise ValueError(
                f"source must be one of {', '.join(SOURCES)} (got {source!r})"
            )
        for field, value in (("since", since), ("until", until)):
            if value is not None:
                try:
                    parsed = datetime.fromisoformat(
                        str(value).replace("Z", "+00:00"))
                except ValueError:
                    raise ValueError(
                        f"{field} must be an ISO 8601 timestamp "
                        f"(got {value!r})"
                    ) from None
                if parsed.tzinfo is None:
                    raise ValueError(
                        f"{field} must include a time zone offset"
                    )
        if text is not None and not isinstance(text, str):
            raise ValueError("text must be text")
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

    @_locked
    def get_event(self, event_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT record_json FROM events WHERE event_id = ?", (event_id,)
        ).fetchone()
        return json.loads(row["record_json"]) if row else None

    @_locked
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
        by_kind, by_severity, by_source = (
            counts("kind"), counts("severity"), counts("source"))
        incidents = {row["name"]: row["n"] for row in incident_rows}
        return {
            "total_events": total,
            "by_kind": by_kind,
            "by_severity": by_severity,
            "by_source": by_source,
            "incidents_by_status": incidents,
            # Raw codes above stay filterable; labels are for people.
            "kind_labels": {k: KIND_LABELS.get(k, k) for k in by_kind},
            "severity_labels": {
                k: SEVERITY_LABELS.get(k, k) for k in by_severity},
            "source_labels": {k: source_label(k) for k in by_source},
            "incident_status_labels": {
                k: STATUS_LABELS.get(k, k) for k in incidents},
        }

    # -- incremental pipeline helpers ------------------------------

    @_locked
    def max_rowid(self) -> int:
        """Largest events rowid, or 0 when the store is empty.

        Rowids increase with insertion order (not event time), which
        is what makes them a sound processing watermark: every record
        imported later gets a larger rowid, whatever its timestamp.
        """
        row = self._db.execute(
            "SELECT COALESCE(MAX(rowid), 0) AS n FROM events"
        ).fetchone()
        return int(row["n"])

    @_locked
    def count_events(
        self,
        *,
        instance_id: str | None = None,
        exercise_id: str | None = None,
        kind: str | None = None,
    ) -> int:
        clauses: list[str] = []
        params: list[Any] = []
        for column, value in (
            ("instance_id", instance_id),
            ("exercise_id", exercise_id),
            ("kind", kind),
        ):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        row = self._db.execute(
            f"SELECT COUNT(*) AS n FROM events {where}", params
        ).fetchone()
        return int(row["n"])

    @_locked
    def records_after(
        self,
        watermark: int = 0,
        *,
        lookback_seconds: float = 0,
        instance_id: str | None = None,
        exercise_id: str | None = None,
        until_rowid: int | None = None,
        lookback_anchor_filter: Callable[[dict], bool] | None = None,
    ) -> list[tuple[int, dict]]:
        """``(rowid, record)`` pairs newer than ``watermark``.

        With ``lookback_seconds`` > 0, older records (rowid at or
        below the watermark) whose timestamp is within that many
        seconds of any new record's timestamp are included as
        overlap (merged time intervals, so one old backfilled record
        does not refetch everything since its timestamp), so a
        time-window rule can still see the records a new record
        completes a window with, on either side of it (the
        network/endpoint rule is +/-5 minutes). Timestamps are
        compared as ISO text, the same
        convention as ``query(since=..., until=...)``; stored records
        are normalised to UTC by the parsers.

        ``lookback_anchor_filter`` optionally restricts which new
        records anchor lookback intervals (all new records are still
        returned). Pipelines pass it so records they ignore as
        evidence -- their own alerts, whose timestamps can be old --
        do not drag in a lookback neighbourhood.
        ``until_rowid`` caps the new records at a snapshot taken
        before processing, so records imported concurrently are left
        for the next run instead of being skipped by the watermark.
        Results are ordered by rowid.
        """
        if (
            not isinstance(watermark, int)
            or isinstance(watermark, bool)
            or watermark < 0
        ):
            raise ValueError("watermark must be a whole number, 0 or more")
        if lookback_seconds < 0:
            raise ValueError("lookback_seconds must be 0 or more")
        scope: list[str] = []
        params: list[Any] = []
        if instance_id is not None:
            scope.append("instance_id = ?")
            params.append(instance_id)
        if exercise_id is not None:
            scope.append("exercise_id = ?")
            params.append(exercise_id)
        scope_sql = (" AND " + " AND ".join(scope)) if scope else ""
        upper = ""
        upper_params: list[Any] = []
        if until_rowid is not None:
            upper = " AND rowid <= ?"
            upper_params.append(int(until_rowid))
        rows = self._db.execute(
            "SELECT rowid, timestamp, record_json FROM events "
            f"WHERE rowid > ?{upper}{scope_sql} ORDER BY rowid",
            (watermark, *upper_params, *params),
        ).fetchall()
        result = [
            (int(row["rowid"]), json.loads(row["record_json"]))
            for row in rows
        ]
        if lookback_seconds and rows and watermark > 0:
            # Overlap = older records within lookback of *any* new
            # record's timestamp, as merged time intervals. A single
            # earliest-timestamp cutoff would explode when one new
            # record is old (a backfill, or an alert whose timestamp
            # is its earliest evidence): it would refetch everything
            # since then. Intervals keep each old record's
            # neighbourhood bounded, and the +lookback side covers
            # symmetric windows and windows anchored at a new record.
            span = timedelta(seconds=float(lookback_seconds))
            intervals: list[tuple[datetime, datetime]] = []
            anchor_rows = rows
            if lookback_anchor_filter is not None:
                anchor_rows = [
                    row
                    for row, (_rowid, record) in zip(rows, result)
                    if lookback_anchor_filter(record)
                ]
            for row in anchor_rows:
                try:
                    moment = datetime.fromisoformat(
                        row["timestamp"].replace("Z", "+00:00")
                    )
                except ValueError:
                    continue
                if moment.tzinfo is None:
                    moment = moment.replace(tzinfo=timezone.utc)
                intervals.append((moment - span, moment + span))
            intervals.sort()
            merged: list[list[datetime]] = []
            for start, end in intervals:
                if merged and start <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], end)
                else:
                    merged.append([start, end])
            seen = {rowid for rowid, _record in result}
            overlap: list[tuple[int, dict]] = []
            for start, end in merged:
                older = self._db.execute(
                    "SELECT rowid, record_json FROM events "
                    "WHERE rowid <= ? AND timestamp >= ? "
                    "AND timestamp <= ?"
                    f"{scope_sql} ORDER BY rowid",
                    (
                        watermark,
                        start.isoformat(),
                        end.isoformat(),
                        *params,
                    ),
                ).fetchall()
                for row in older:
                    rowid = int(row["rowid"])
                    if rowid not in seen:
                        seen.add(rowid)
                        overlap.append(
                            (rowid, json.loads(row["record_json"]))
                        )
            result = overlap + result
            result.sort(key=lambda pair: pair[0])
        return result

    @_locked
    def get_watermark(self, pipeline: str) -> int:
        """Last processed rowid for ``pipeline`` (0 = nothing yet)."""
        record = self.get_watermark_record(pipeline)
        return int(record["last_rowid"]) if record else 0

    @_locked
    def get_watermark_record(self, pipeline: str) -> dict | None:
        if not isinstance(pipeline, str) or not pipeline.strip():
            raise ValueError("pipeline must be non-empty text")
        row = self._db.execute(
            "SELECT pipeline, last_rowid, updated_at FROM "
            "processing_watermarks WHERE pipeline = ?",
            (pipeline,),
        ).fetchone()
        if row is None:
            return None
        return {
            "pipeline": row["pipeline"],
            "last_rowid": int(row["last_rowid"]),
            "updated_at": row["updated_at"],
        }

    @_locked
    def set_watermark(self, pipeline: str, last_rowid: int) -> dict:
        """Record ``pipeline`` as processed up to ``last_rowid``.

        Setting a smaller value is allowed on purpose: it is how a
        pipeline is reset for a full reprocess after a rule change.
        Reset it too after any purge that deletes the newest events:
        SQLite may reuse a deleted maximum rowid, and a watermark
        above the reused rowid would skip that record.
        """
        if not isinstance(pipeline, str) or not pipeline.strip():
            raise ValueError("pipeline must be non-empty text")
        if (
            not isinstance(last_rowid, int)
            or isinstance(last_rowid, bool)
            or last_rowid < 0
        ):
            raise ValueError("last_rowid must be a whole number, 0 or more")
        now = _now()
        with self._db:
            self._db.execute(
                "INSERT INTO processing_watermarks "
                "(pipeline, last_rowid, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(pipeline) DO UPDATE SET "
                "last_rowid = excluded.last_rowid, "
                "updated_at = excluded.updated_at",
                (pipeline, last_rowid, now),
            )
        return {
            "pipeline": pipeline,
            "last_rowid": last_rowid,
            "updated_at": now,
        }

    @_locked
    def watermarks(self) -> list[dict]:
        rows = self._db.execute(
            "SELECT pipeline, last_rowid, updated_at FROM "
            "processing_watermarks ORDER BY pipeline"
        ).fetchall()
        return [
            {
                "pipeline": row["pipeline"],
                "last_rowid": int(row["last_rowid"]),
                "updated_at": row["updated_at"],
            }
            for row in rows
        ]

    # -- incidents -------------------------------------------------

    @_locked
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
        alert = self.get_event(alert_id)
        if alert is None:
            raise ValueError(
                f"alert {alert_id!r} is not in the store; import its "
                "log first, then open the incident"
            )
        if (alert.get("exercise_id") != exercise_id
                or alert.get("instance_id") != instance_id):
            raise ValueError(
                f"alert {alert_id!r} belongs to instance "
                f"{alert.get('instance_id')!r} exercise "
                f"{alert.get('exercise_id')!r}, not instance "
                f"{instance_id!r} exercise {exercise_id!r}; an "
                "incident must be opened in the alert's own scope"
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

    @_locked
    def get_incident(self, incident_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone()
        return self._incident_record(row) if row else None

    @_locked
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

    @_locked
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
