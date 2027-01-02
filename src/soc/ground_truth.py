"""Independent ground-truth records for evaluation only.

Ground truth is the reference an evaluation scores the platform
against: instructor-verified records, reference infrastructure
snapshots, and independent observations. It is only useful while it
stays independent of the system being measured, so this module is
built around leakage prevention:

* **Source allowlist.** A record's ``source`` must be one of
  ``ALLOWED_SOURCES`` (instructor, reference infrastructure,
  independent observer, exercise script, ...). Anything else --
  ``detection_engine``, ``correlation``, ``twin``, a rule engine, a
  model prediction, or an unrecognised label -- is refused, so the
  detection path can never write its own answer key. A forbidden
  ``source`` nested in the payload or its items is refused too.
* **Evaluation-only reads.** Every read (``get_record``,
  ``list_records``, ``summary``, ``access_log`` and
  ``compare_to_ground_truth``) requires ``purpose="evaluation"``.
  Any other purpose is refused *and logged*. Every read, allowed or
  refused, is appended to the access log with actor, purpose and
  timestamp; writes are logged as well.
* **No detection-usable surface.** This module imports nothing from
  the detection, correlation, twin or server modules, and exposes no
  function a detection path could call to obtain reference data
  without declaring an evaluation purpose. Detection code must not
  import this module at all (enforced by tests).
* **Flagged records.** Every record returned carries
  ``evaluation_only: True`` and ``usable_for_detection: False``.
* **Verification.** ``verification_status="verified"`` requires a
  named verifier acting in an instructor role (``instructor`` or
  ``faculty``); nobody else can mark a record verified. Comparison
  can require verified ground truth and refuses otherwise.
* **Integrity.** Each payload is stored with a SHA-256 hash of its
  canonical JSON, and each record with a ``record_hash`` over all
  of its metadata (kind, source, exercise/instance linkage,
  verification status, verifier, timestamps, item count) plus the
  payload hash. Both are re-checked on every read, list, summary,
  comparison and verification, so editing the stored source or
  marking a record instructor-verified behind the store's back is
  detected and refused, not laundered. The access log is
  append-only (SQLite triggers refuse update/delete/replace).
  Records written before ``record_hash`` existed have none and are
  refused as integrity-unverifiable rather than trusted.

Comparison returns confusion counts (TP/FP/FN, plus TN only when the
caller supplies the universe of possible items -- without a universe
TN is ``None`` with a reason, never invented) and precision/recall/F1
that are ``None`` with a reason when their denominator is zero,
matching ``soc.research_metrics``. Item-level detail (which items
matched/missed) is withheld unless ``include_item_detail=True``.

Storage is SQLite (a file path, or ``":memory:"`` by default).
Standard library only, offline. All example data is fictional.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import time
import tracemalloc
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

__all__ = [
    "ALLOWED_SOURCES",
    "DATA_KINDS",
    "EVALUATION_PURPOSE",
    "INSTRUCTOR_ROLES",
    "RECORD_KINDS",
    "VERIFICATION_STATUSES",
    "AccessRefusedError",
    "GroundTruthError",
    "GroundTruthStore",
    "measure_evaluation_call",
]

EVALUATION_PURPOSE = "evaluation"
RECORD_KINDS = (
    "instructor_verified",
    "reference_snapshot",
    "independent_observation",
)
VERIFICATION_STATUSES = ("unverified", "pending", "verified", "rejected")
INSTRUCTOR_ROLES = ("instructor", "faculty")
DATA_KINDS = ("lab", "synthetic")

# The only sources independent enough to be ground truth. An
# allowlist, not a denylist: a new detection component cannot slip
# in under a name nobody thought to forbid.
ALLOWED_SOURCES = (
    "instructor",
    "faculty",
    "reference_infrastructure",
    "infrastructure_inventory",
    "independent_observer",
    "exercise_script",
    "manual_observation",
    "external_reference",
)

# Markers that identify system-under-evaluation output wherever they
# appear as a nested payload/item source.
_FORBIDDEN_SOURCE_MARKERS = (
    "detection", "detector", "correlation", "classifier",
    "alert_engine", "rule_engine", "siem_rule", "twin",
    "model_prediction", "predicted", "inferred",
)

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ITEM_ID_FIELDS = ("id", "event_id", "alert_id", "key", "name")


class GroundTruthError(ValueError):
    """Invalid ground-truth record or request (HTTP 400)."""


class AccessRefusedError(GroundTruthError):
    """Read refused: purpose is not evaluation (HTTP 403).

    The refusal is written to the access log before this is raised.
    """


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalise_label(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return re.sub(r"[\s-]+", "_", value.strip().lower())


def _require_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GroundTruthError(f"{field} must be non-empty text")
    return value.strip()


def _optional_text(value: Any, field: str) -> str | None:
    if value is None:
        return None
    return _require_text(value, field)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def _payload_hash(payload: Any) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


_RECORD_HASH_FIELDS = (
    "gt_id", "kind", "source", "title", "exercise_id", "instance_id",
    "data_kind", "payload_hash", "item_count", "verification_status",
    "verifier", "verifier_role", "recorded_by", "created_at",
    "updated_at",
)


def _record_hash(fields: dict) -> str:
    """SHA-256 over every metadata field plus the payload hash."""
    canonical = {field: fields.get(field)
                 for field in _RECORD_HASH_FIELDS}
    return hashlib.sha256(
        _canonical_json(canonical).encode("utf-8")).hexdigest()


def _check_source(source: Any) -> str:
    label = _normalise_label(source)
    if label not in ALLOWED_SOURCES:
        raise GroundTruthError(
            f"source {source!r} is not an independent ground-truth "
            "source; allowed sources are: "
            + ", ".join(ALLOWED_SOURCES)
            + ". Output of the detection/correlation/twin path can "
              "never be ground truth for evaluating itself")
    return label


def _check_nested_sources(payload: dict) -> None:
    """Refuse payloads that embed system-under-evaluation output.

    Every ``source`` attribution anywhere in the payload -- nested
    objects and item sub-objects included -- is checked, so wrapping
    detection output one level deeper does not slip it past.
    """
    stack: list[Any] = [payload]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            candidate = current.get("source")
            label = _normalise_label(candidate)
            if label and any(marker in label
                             for marker in _FORBIDDEN_SOURCE_MARKERS):
                raise GroundTruthError(
                    f"payload embeds source {candidate!r}, which is "
                    "output of the system under evaluation; ground "
                    "truth must be independent of it")
            stack.extend(current.values())
        elif isinstance(current, (list, tuple)):
            stack.extend(current)


def _check_verification(status: Any, verifier: Any,
                        verifier_role: Any) -> tuple[str, str | None, str | None]:
    if status not in VERIFICATION_STATUSES:
        raise GroundTruthError(
            "verification_status must be one of: "
            + ", ".join(VERIFICATION_STATUSES))
    verifier_text = _optional_text(verifier, "verifier")
    role = _normalise_label(verifier_role) or None
    if status == "verified":
        if verifier_text is None:
            raise GroundTruthError(
                "a verified record requires a named verifier")
        if role not in INSTRUCTOR_ROLES:
            raise GroundTruthError(
                "only an instructor may verify ground truth: "
                "verifier_role must be 'instructor' or 'faculty', "
                f"got {verifier_role!r}")
    return status, verifier_text, role


def _item_identity(item: Any) -> str:
    """Stable identity for one ground-truth/observed item."""
    if isinstance(item, str):
        if not item.strip():
            raise GroundTruthError("items must not be empty text")
        return item.strip()
    if isinstance(item, dict):
        for field in _ITEM_ID_FIELDS:
            value = item.get(field)
            if isinstance(value, str) and value.strip():
                return value.strip()
            if isinstance(value, (int, float)) \
                    and not isinstance(value, bool):
                return str(value)
        return _canonical_json(item)
    if isinstance(item, (int, float)) and not isinstance(item, bool):
        return str(item)
    raise GroundTruthError(
        f"item {item!r} has no usable identity; items must be text "
        "or objects with an id/event_id/alert_id/key/name field")


def _item_set(value: Any, field: str) -> tuple[set[str], int]:
    """Normalise items to (identity set, duplicate count).

    Accepts a list/tuple of items, a single item, or an object with
    an ``items`` list (the stored payload shape).
    """
    if value is None:
        return set(), 0
    if isinstance(value, dict) and isinstance(value.get("items"), list):
        value = value["items"]
    elif isinstance(value, (str, dict, int, float)):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise GroundTruthError(f"{field} must be a list of items")
    identities = [_item_identity(item) for item in value]
    unique = set(identities)
    return unique, len(identities) - len(unique)


def _rate(numerator: int, denominator: int, reason: str) -> dict:
    if denominator == 0:
        return {"value": None, "numerator": numerator,
                "denominator": denominator, "undefined_reason": reason}
    return {"value": round(numerator / denominator, 4),
            "numerator": numerator, "denominator": denominator,
            "undefined_reason": None}


class GroundTruthStore:
    """SQLite-backed store of independent, evaluation-only records.

    ``db_path`` is a filesystem path or ``":memory:"`` (default).
    One store instance is safe to share between threads.
    """

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._lock = threading.Lock()
        self._closed = False
        self._conn = sqlite3.connect(str(db_path),
                                     check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS gt_records (
                    gt_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    source TEXT NOT NULL,
                    title TEXT NOT NULL DEFAULT '',
                    exercise_id TEXT,
                    instance_id TEXT,
                    data_kind TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    item_count INTEGER NOT NULL,
                    verification_status TEXT NOT NULL,
                    verifier TEXT,
                    verifier_role TEXT,
                    recorded_by TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    record_hash TEXT
                );
                CREATE TABLE IF NOT EXISTS gt_access_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    at TEXT NOT NULL,
                    actor TEXT NOT NULL DEFAULT '',
                    purpose TEXT,
                    action TEXT NOT NULL,
                    gt_id TEXT,
                    allowed INTEGER NOT NULL,
                    detail TEXT NOT NULL DEFAULT ''
                );
                CREATE TRIGGER IF NOT EXISTS gt_access_log_no_update
                BEFORE UPDATE ON gt_access_log
                BEGIN
                    SELECT RAISE(ABORT,
                        'ground-truth access log is append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS gt_access_log_no_delete
                BEFORE DELETE ON gt_access_log
                BEGIN
                    SELECT RAISE(ABORT,
                        'ground-truth access log is append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS gt_access_log_no_replace
                BEFORE INSERT ON gt_access_log
                WHEN NEW.id IS NOT NULL AND EXISTS (
                    SELECT 1 FROM gt_access_log WHERE id = NEW.id)
                BEGIN
                    SELECT RAISE(ABORT,
                        'ground-truth access log is append-only: replace refused');
                END;
                """)
            # Stores created before record_hash existed: add the
            # column; their rows keep NULL and are refused as
            # integrity-unverifiable on read, never trusted.
            columns = {row[1] for row in self._conn.execute(
                "PRAGMA table_info(gt_records)")}
            if "record_hash" not in columns:
                with self._conn:
                    self._conn.execute(
                        "ALTER TABLE gt_records"
                        " ADD COLUMN record_hash TEXT")

    # -- lifecycle -----------------------------------------------------

    def close(self) -> None:
        """Close the store. Safe to call more than once."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._conn.close()

    @property
    def closed(self) -> bool:
        return self._closed

    def _require_open(self) -> None:
        if self._closed:
            raise GroundTruthError(
                "ground-truth store is closed; no record can be "
                "written or read through it")

    def __enter__(self) -> "GroundTruthStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- internal helpers ----------------------------------------------

    def _log(self, *, actor: str, purpose: Any, action: str,
             gt_id: str | None, allowed: bool, detail: str = "") -> None:
        with self._conn:
            self._conn.execute(
                "INSERT INTO gt_access_log"
                " (at, actor, purpose, action, gt_id, allowed, detail)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (_now(), actor or "",
                 purpose if isinstance(purpose, str) else None,
                 action, gt_id, 1 if allowed else 0, detail))

    def _require_evaluation(self, *, purpose: Any, actor: str,
                            action: str, gt_id: str | None = None) -> None:
        """Gate every read; refusals are logged before raising."""
        if _normalise_label(purpose) != EVALUATION_PURPOSE:
            self._log(actor=actor, purpose=purpose, action=action,
                      gt_id=gt_id, allowed=False,
                      detail="refused: purpose is not 'evaluation'")
            raise AccessRefusedError(
                "ground truth is evaluation-only: reads require "
                f"purpose='evaluation', got {purpose!r}; the "
                "refusal has been logged")

    def _fetch_row(self, gt_id: str) -> sqlite3.Row:
        row = self._conn.execute(
            "SELECT * FROM gt_records WHERE gt_id = ?",
            (gt_id,)).fetchone()
        if row is None:
            raise GroundTruthError(f"no ground-truth record {gt_id!r}")
        return row

    @staticmethod
    def _metadata(row: sqlite3.Row) -> dict:
        """Metadata for one row, after its integrity check.

        The ``record_hash`` covers every metadata field and the
        payload hash, so a stored source, verification status or
        verifier edited behind the store's back is detected here --
        on list and summary reads too, not only full reads.
        """
        fields = {field: row[field] for field in _RECORD_HASH_FIELDS}
        stored_hash = row["record_hash"]
        if not isinstance(stored_hash, str) or not stored_hash:
            raise GroundTruthError(
                f"ground-truth record {row['gt_id']!r} has no "
                "record hash (it predates integrity hashing or the "
                "hash was removed); it is integrity-unverifiable "
                "and is refused, not trusted")
        if _record_hash(fields) != stored_hash:
            raise GroundTruthError(
                f"ground-truth record {row['gt_id']!r} failed its "
                "integrity check: stored metadata does not match "
                "its recorded hash; the record was altered outside "
                "the store")
        return {
            "gt_id": row["gt_id"],
            "kind": row["kind"],
            "source": row["source"],
            "title": row["title"],
            "exercise_id": row["exercise_id"],
            "instance_id": row["instance_id"],
            "data_kind": row["data_kind"],
            "item_count": row["item_count"],
            "payload_hash": row["payload_hash"],
            "record_hash": stored_hash,
            "verification_status": row["verification_status"],
            "verifier": row["verifier"],
            "verifier_role": row["verifier_role"],
            "recorded_by": row["recorded_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "evaluation_only": True,
            "usable_for_detection": False,
        }

    def _full_record(self, row: sqlite3.Row) -> dict:
        record = self._metadata(row)
        try:
            payload = json.loads(row["payload_json"])
        except (TypeError, ValueError) as exc:
            raise GroundTruthError(
                f"ground-truth record {row['gt_id']!r} failed its "
                "integrity check: stored payload is not valid JSON"
            ) from exc
        if not isinstance(payload, dict):
            raise GroundTruthError(
                f"ground-truth record {row['gt_id']!r} failed its "
                "integrity check: stored payload is not an object")
        if _payload_hash(payload) != row["payload_hash"]:
            raise GroundTruthError(
                f"ground-truth record {row['gt_id']!r} failed its "
                "integrity check: stored payload does not match "
                "its recorded hash")
        items, _duplicates = _item_set(payload, "payload items")
        if len(items) != row["item_count"]:
            raise GroundTruthError(
                f"ground-truth record {row['gt_id']!r} failed its "
                "integrity check: stored item_count "
                f"{row['item_count']!r} does not match the payload")
        record["payload"] = payload
        return record

    # -- writes ----------------------------------------------------------

    def add_record(
        self,
        *,
        kind: str,
        source: str,
        payload: dict,
        gt_id: str | None = None,
        title: str = "",
        exercise_id: str | None = None,
        instance_id: str | None = None,
        data_kind: str = "synthetic",
        recorded_by: str = "",
        verification_status: str = "unverified",
        verifier: str | None = None,
        verifier_role: str | None = None,
    ) -> dict:
        """Store one independent reference record; return metadata.

        ``payload`` is an object; its ``items`` list (text or objects
        with an id-like field) is what ``compare_to_ground_truth``
        scores against. The payload itself is not echoed back --
        reading it requires an evaluation-purpose ``get_record``.
        """
        self._require_open()
        if kind not in RECORD_KINDS:
            raise GroundTruthError(
                "kind must be one of: " + ", ".join(RECORD_KINDS))
        source_label = _check_source(source)
        if not isinstance(payload, dict):
            raise GroundTruthError("payload must be an object")
        _check_nested_sources(payload)
        try:
            payload_json = _canonical_json(payload)
        except (TypeError, ValueError) as exc:
            raise GroundTruthError(
                f"payload is not JSON-serialisable: {exc}") from exc
        if data_kind not in DATA_KINDS:
            raise GroundTruthError(
                "data_kind must be 'lab' or 'synthetic', "
                f"got {data_kind!r}")
        status, verifier_text, role = _check_verification(
            verification_status, verifier, verifier_role)
        if gt_id is None:
            gt_id = f"gt-{uuid.uuid4().hex[:12]}"
        elif not isinstance(gt_id, str) or not _ID_RE.match(gt_id):
            raise GroundTruthError(
                "gt_id must start alphanumeric and contain only "
                "letters, digits, '.', '_' or '-' (max 128 chars)")
        for field, value in (("title", title),
                             ("recorded_by", recorded_by)):
            if not isinstance(value, str):
                raise GroundTruthError(f"{field} must be text")
        items, _duplicates = _item_set(payload, "payload items")
        now = _now()
        fields = {
            "gt_id": gt_id, "kind": kind, "source": source_label,
            "title": title.strip(),
            "exercise_id": _optional_text(exercise_id, "exercise_id"),
            "instance_id": _optional_text(instance_id, "instance_id"),
            "data_kind": data_kind,
            "payload_hash": _payload_hash(payload),
            "item_count": len(items),
            "verification_status": status,
            "verifier": verifier_text, "verifier_role": role,
            "recorded_by": recorded_by.strip(),
            "created_at": now, "updated_at": now,
        }
        with self._lock:
            try:
                with self._conn:
                    self._conn.execute(
                        "INSERT INTO gt_records (gt_id, kind, source,"
                        " title, exercise_id, instance_id, data_kind,"
                        " payload_json, payload_hash, item_count,"
                        " verification_status, verifier, verifier_role,"
                        " recorded_by, created_at, updated_at,"
                        " record_hash)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,"
                        " ?, ?, ?, ?, ?)",
                        (gt_id, kind, source_label, fields["title"],
                         fields["exercise_id"], fields["instance_id"],
                         data_kind, payload_json,
                         fields["payload_hash"], len(items), status,
                         verifier_text, role, fields["recorded_by"],
                         now, now, _record_hash(fields)))
            except sqlite3.IntegrityError as exc:
                raise GroundTruthError(
                    f"ground-truth record {gt_id!r} already exists; "
                    "records are not overwritten") from exc
            self._log(actor=recorded_by or "", purpose=None,
                      action="add_record", gt_id=gt_id, allowed=True,
                      detail=f"kind={kind} source={source_label}")
            return self._metadata(self._fetch_row(gt_id))

    def add_instructor_verified(self, *, verifier: str, payload: dict,
                                **kwargs: Any) -> dict:
        """Add a record already verified by a named instructor."""
        kwargs.setdefault("source", "instructor")
        return self.add_record(
            kind="instructor_verified", payload=payload,
            verification_status="verified", verifier=verifier,
            verifier_role="instructor", **kwargs)

    def add_reference_snapshot(self, *, payload: dict,
                               **kwargs: Any) -> dict:
        """Add a reference infrastructure snapshot (unverified
        unless the caller also passes instructor verification)."""
        kwargs.setdefault("source", "reference_infrastructure")
        return self.add_record(kind="reference_snapshot",
                               payload=payload, **kwargs)

    def add_independent_observation(self, *, payload: dict,
                                    **kwargs: Any) -> dict:
        """Add an observation made independently of the platform."""
        kwargs.setdefault("source", "independent_observer")
        return self.add_record(kind="independent_observation",
                               payload=payload, **kwargs)

    def verify_record(self, gt_id: str, *, verifier: str,
                      verifier_role: str,
                      status: str = "verified") -> dict:
        """Set verification status; 'verified' needs an instructor.

        The stored record must pass its integrity checks first: a
        tampered payload or metadata is refused, never laundered
        into a verified record by re-hashing it. Returns metadata
        only. The change (or refusal) is access-logged.
        """
        self._require_open()
        checked, verifier_text, role = _check_verification(
            status, verifier, verifier_role)
        with self._lock:
            try:
                current = self._full_record(self._fetch_row(gt_id))
            except GroundTruthError as exc:
                self._log(actor=verifier_text or "", purpose=None,
                          action="verify_record", gt_id=gt_id,
                          allowed=False, detail=str(exc))
                raise
            now = _now()
            fields = {field: current[field]
                      for field in _RECORD_HASH_FIELDS}
            fields.update({
                "verification_status": checked,
                "verifier": verifier_text,
                "verifier_role": role,
                "updated_at": now,
            })
            with self._conn:
                self._conn.execute(
                    "UPDATE gt_records SET verification_status = ?,"
                    " verifier = ?, verifier_role = ?,"
                    " updated_at = ?, record_hash = ?"
                    " WHERE gt_id = ?",
                    (checked, verifier_text, role, now,
                     _record_hash(fields), gt_id))
            self._log(actor=verifier_text or "", purpose=None,
                      action="verify_record", gt_id=gt_id, allowed=True,
                      detail=f"status={checked} role={role}")
            return self._metadata(self._fetch_row(gt_id))

    # -- evaluation-only reads ------------------------------------------

    def get_record(self, gt_id: str, *, purpose: str,
                   actor: str = "") -> dict:
        """Full record including payload. Evaluation purpose only."""
        self._require_open()
        with self._lock:
            self._require_evaluation(purpose=purpose, actor=actor,
                                     action="get_record", gt_id=gt_id)
            try:
                record = self._full_record(self._fetch_row(gt_id))
            except GroundTruthError as exc:
                self._log(actor=actor, purpose=purpose,
                          action="get_record", gt_id=gt_id,
                          allowed=False, detail=str(exc))
                raise
            self._log(actor=actor, purpose=purpose, action="get_record",
                      gt_id=gt_id, allowed=True)
            return record

    def list_records(self, *, purpose: str, actor: str = "",
                     kind: str | None = None,
                     exercise_id: str | None = None,
                     verification_status: str | None = None) -> list[dict]:
        """Metadata for matching records (never payloads)."""
        self._require_open()
        with self._lock:
            self._require_evaluation(purpose=purpose, actor=actor,
                                     action="list_records")
            clauses, params = [], []
            for column, value in (("kind", kind),
                                  ("exercise_id", exercise_id),
                                  ("verification_status",
                                   verification_status)):
                if value is not None:
                    clauses.append(f"{column} = ?")
                    params.append(value)
            where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = self._conn.execute(
                f"SELECT * FROM gt_records{where}"
                " ORDER BY created_at, gt_id", params).fetchall()
            try:
                # Integrity-check every row before returning any:
                # forged metadata must not ride along in a list.
                records = [self._metadata(row) for row in rows]
            except GroundTruthError as exc:
                self._log(actor=actor, purpose=purpose,
                          action="list_records", gt_id=None,
                          allowed=False, detail=str(exc))
                raise
            self._log(actor=actor, purpose=purpose,
                      action="list_records", gt_id=None, allowed=True,
                      detail=f"returned={len(rows)}")
            return records

    def summary(self, *, purpose: str, actor: str = "") -> dict:
        """Counts by kind/verification status. Evaluation only."""
        self._require_open()
        with self._lock:
            self._require_evaluation(purpose=purpose, actor=actor,
                                     action="summary")
            rows = self._conn.execute(
                "SELECT * FROM gt_records").fetchall()
            try:
                # Counts over forged metadata would be fabricated
                # results; verify every record first.
                records = [self._metadata(row) for row in rows]
            except GroundTruthError as exc:
                self._log(actor=actor, purpose=purpose,
                          action="summary", gt_id=None,
                          allowed=False, detail=str(exc))
                raise
            by_kind: dict[str, int] = {}
            by_status: dict[str, int] = {}
            for record in records:
                by_kind[record["kind"]] = \
                    by_kind.get(record["kind"], 0) + 1
                by_status[record["verification_status"]] = \
                    by_status.get(record["verification_status"], 0) + 1
            self._log(actor=actor, purpose=purpose, action="summary",
                      gt_id=None, allowed=True)
            return {
                "record_count": sum(by_kind.values()),
                "by_kind": {k: by_kind.get(k, 0) for k in RECORD_KINDS},
                "by_verification_status": {
                    s: by_status.get(s, 0)
                    for s in VERIFICATION_STATUSES},
                "evaluation_only": True,
                "usable_for_detection": False,
            }

    def access_log(self, *, purpose: str, actor: str = "",
                   limit: int = 200) -> list[dict]:
        """Most recent access-log entries, newest first.

        Reading the log is itself an evaluation-purpose read and is
        logged (the entry for this read appears in later reads).
        """
        self._require_open()
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or not 1 <= limit <= 10000:
            raise GroundTruthError("limit must be an integer 1..10000")
        with self._lock:
            self._require_evaluation(purpose=purpose, actor=actor,
                                     action="access_log")
            rows = self._conn.execute(
                "SELECT * FROM gt_access_log ORDER BY id DESC"
                " LIMIT ?", (limit,)).fetchall()
            self._log(actor=actor, purpose=purpose, action="access_log",
                      gt_id=None, allowed=True,
                      detail=f"returned={len(rows)}")
            return [{
                "id": row["id"], "at": row["at"], "actor": row["actor"],
                "purpose": row["purpose"], "action": row["action"],
                "gt_id": row["gt_id"], "allowed": bool(row["allowed"]),
                "detail": row["detail"],
            } for row in rows]

    # -- evaluation comparison -------------------------------------------

    def compare_to_ground_truth(
        self,
        observed: Any,
        gt_id: str,
        *,
        purpose: str = EVALUATION_PURPOSE,
        actor: str = "",
        universe: Any = None,
        require_verified: bool = False,
        include_item_detail: bool = False,
        expected_exercise_id: str | None = None,
        expected_instance_id: str | None = None,
    ) -> dict:
        """Score observed items against one ground-truth record.

        ``observed`` is a list of item identities (text, or objects
        with an id/event_id/alert_id/key/name field) or an object
        with an ``items`` list. Returns TP/FP/FN counts, TN only if
        ``universe`` (every item that could have been observed) is
        supplied, and precision/recall/F1 as ``value``/``None`` +
        ``undefined_reason``. With ``require_verified=True`` an
        unverified record is refused (and the refusal logged).
        Item identities are returned only with
        ``include_item_detail=True``. With
        ``expected_exercise_id`` / ``expected_instance_id`` the
        record must be linked to that exercise/instance; an
        unlinked or differently linked record is mismatched ground
        truth for this experiment and comparison is refused (and
        logged). A ``universe`` that does not contain every truth
        and observed item is inconsistent and likewise refused,
        rather than producing a meaningless TN count.
        """
        self._require_open()
        with self._lock:
            self._require_evaluation(
                purpose=purpose, actor=actor,
                action="compare_to_ground_truth", gt_id=gt_id)
            try:
                record = self._full_record(self._fetch_row(gt_id))
                if require_verified and \
                        record["verification_status"] != "verified":
                    raise AccessRefusedError(
                        f"ground-truth record {gt_id!r} is "
                        f"{record['verification_status']}, not "
                        "instructor-verified; comparison with "
                        "require_verified=True is refused")
                for field, expected in (
                        ("exercise_id", expected_exercise_id),
                        ("instance_id", expected_instance_id)):
                    if expected is not None and \
                            record[field] != _require_text(
                                expected, f"expected_{field}"):
                        raise AccessRefusedError(
                            f"ground-truth record {gt_id!r} is "
                            f"linked to {field}={record[field]!r}, "
                            f"not {expected!r}; it is mismatched "
                            "ground truth for this experiment and "
                            "comparison is refused")
                truth, truth_dupes = _item_set(record["payload"],
                                               "ground truth items")
                seen, seen_dupes = _item_set(observed, "observed")
                universe_set = None
                if universe is not None:
                    universe_set, _ = _item_set(universe, "universe")
                    outside = (truth | seen) - universe_set
                    if outside:
                        raise GroundTruthError(
                            "universe does not contain "
                            f"{len(outside)} truth/observed item(s); "
                            "true negatives against an inconsistent "
                            "universe would be meaningless")
            except GroundTruthError as exc:
                self._log(actor=actor, purpose=purpose,
                          action="compare_to_ground_truth", gt_id=gt_id,
                          allowed=False, detail=str(exc))
                raise
            tp_items = seen & truth
            fp_items = seen - truth
            fn_items = truth - seen
            tp, fp, fn = len(tp_items), len(fp_items), len(fn_items)
            if universe_set is None:
                tn, tn_reason = None, (
                    "no universe of possible items was supplied, so "
                    "true negatives are not measurable")
            else:
                tn = len(universe_set - seen - truth)
                tn_reason = None
            precision = _rate(tp, tp + fp,
                              "nothing was observed, so precision is "
                              "undefined")
            recall = _rate(tp, tp + fn,
                           "ground truth contains no items, so "
                           "recall is undefined")
            if precision["value"] is None or recall["value"] is None:
                f1 = {"value": None, "numerator": None,
                      "denominator": None,
                      "undefined_reason": "precision or recall is "
                                          "undefined"}
            elif precision["value"] + recall["value"] == 0:
                f1 = {"value": None, "numerator": None,
                      "denominator": None,
                      "undefined_reason": "precision and recall are "
                                          "both zero"}
            else:
                p, r = precision["value"], recall["value"]
                f1 = {"value": round(2 * p * r / (p + r), 4),
                      "numerator": None, "denominator": None,
                      "undefined_reason": None}
            self._log(actor=actor, purpose=purpose,
                      action="compare_to_ground_truth", gt_id=gt_id,
                      allowed=True,
                      detail=f"tp={tp} fp={fp} fn={fn}")
            result = {
                "gt_id": gt_id,
                "kind": record["kind"],
                "data_kind": record["data_kind"],
                "verification_status": record["verification_status"],
                "verifier": record["verifier"],
                "ground_truth_count": len(truth),
                "observed_count": len(seen),
                "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "tn_undefined_reason": tn_reason,
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "duplicate_observed": seen_dupes,
                "duplicate_ground_truth": truth_dupes,
                "evaluation_only": True,
                "usable_for_detection": False,
            }
            if include_item_detail:
                result["matched_items"] = sorted(tp_items)
                result["missed_items"] = sorted(fn_items)
                result["unexpected_items"] = sorted(fp_items)
            return result


def measure_evaluation_call(fn: Callable[..., Any], *args: Any,
                            **kwargs: Any) -> dict:
    """Run ``fn`` once and measure wall time and traced memory.

    Returns ``{"result", "duration_seconds", "peak_memory_bytes",
    "memory_delta_bytes"}``. Memory is Python allocations traced by
    ``tracemalloc`` during the call (not process RSS); if tracing was
    already active it is left running and the peak is the traced
    peak since tracing began. Exceptions from ``fn`` propagate.
    """
    if not callable(fn):
        raise GroundTruthError("fn must be callable")
    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()
    try:
        before, _peak_before = tracemalloc.get_traced_memory()
        started = time.perf_counter()
        result = fn(*args, **kwargs)
        duration = time.perf_counter() - started
        after, peak = tracemalloc.get_traced_memory()
    finally:
        if not was_tracing:
            tracemalloc.stop()
    return {
        "result": result,
        "duration_seconds": duration,
        "peak_memory_bytes": peak,
        "memory_delta_bytes": after - before,
    }
