"""Independent evidence collector: write-once original telemetry.

This module is the collection boundary, kept separate from the
analytical layer (detection, correlation, adaptive components and
the framework database). Its rules are enforced in code:

* **Separate store.** Given a directory path, the collector creates
  its own two SQLite files inside it -- ``evidence_collector.sqlite3``
  for original telemetry and ``reference_observations.sqlite3`` for
  reference observations. It refuses an existing file as its path, so
  it cannot be pointed at the framework database by accident.
  ``":memory:"`` gives two separate in-memory databases, mainly for
  tests. Analytical results never live in either file.
* **Write once, append only.** Records are only ever appended.
  There is no update or delete method, and SQLite triggers abort
  any ``UPDATE`` or ``DELETE`` on the record tables, plus any
  ``INSERT`` (including ``REPLACE INTO``) whose sequence or
  record_id already exists, so even a direct SQL write through
  another connection cannot rewrite a stored original. (A party
  with file access could still drop the triggers; that is what the
  hash chain below detects.)
* **Originals preserved exactly.** Raw telemetry is stored as the
  exact bytes received. Text input is encoded as UTF-8 once and
  marked ``raw_kind="text"``; no newline, whitespace or encoding
  normalisation is applied. Each record carries its ``source``, the
  ``collector_id`` of the collecting instance, the received
  timestamp and a contiguous sequence number starting at 1.
* **Hash chain.** Every entry stores ``content_hash`` (SHA-256 of
  the raw bytes), ``prev_hash`` (the previous entry's hash, or the
  genesis value for sequence 1) and ``entry_hash`` (SHA-256 over
  the previous hash, the entry metadata and the raw bytes).
  :meth:`EvidenceCollector.verify_chain` recomputes all of it and
  reports the first sequence that does not check out, including
  gaps left by a removed record.
* **Read-only copies for analysis.** Reads return frozen dataclass
  instances holding immutable ``bytes``. Mutating a returned object
  is refused, and a dict from ``to_dict()`` is a copy, so the
  analytical layer cannot change stored evidence through what it
  was handed.
* **Reference observations are evaluation-only.** They live in the
  separate reference file/namespace. Appending returns metadata
  only, never the raw content. Every reference read requires
  ``purpose="evaluation"``; any other purpose is refused *and*
  written to the reference access log, as is every allowed read.
  Returned reference records are flagged ``evaluation_only`` and
  ``usable_for_detection=False``. Analytical modules must not
  import this module's reference store at all (checked by tests).

Overhead instrumentation (:meth:`EvidenceCollector.overhead_summary`)
reports evidence record/byte counts, append latency statistics,
throughput and process CPU/memory from the ``resource`` module
where the
platform provides it; anything not measurable is reported as
``unavailable`` with a reason, never as zero. Until this runs in
the lab, every overhead figure is labelled synthetic/development.

Standard library only, offline. All example data is fictional.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:  # Unix only; absent on some platforms.
    import resource
except ImportError:  # pragma: no cover - platform dependent
    resource = None  # type: ignore[assignment]

__all__ = [
    "DATA_KINDS",
    "EVALUATION_PURPOSE",
    "GENESIS_HASH",
    "AccessRefusedError",
    "EvidenceCollector",
    "EvidenceCollectorError",
    "EvidenceRecord",
    "ReferenceObservation",
]

EVALUATION_PURPOSE = "evaluation"
DATA_KINDS = ("lab", "synthetic")
GENESIS_HASH = "0" * 64

EVIDENCE_DB_NAME = "evidence_collector.sqlite3"
REFERENCE_DB_NAME = "reference_observations.sqlite3"

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class EvidenceCollectorError(ValueError):
    """Invalid collector record or request (HTTP 400)."""


class AccessRefusedError(EvidenceCollectorError):
    """Reference read refused: purpose is not evaluation (HTTP 403).

    The refusal is written to the reference access log before this
    is raised.
    """


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _require_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EvidenceCollectorError(f"{field} must be non-empty text")
    return value.strip()


def _normalise_label(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return re.sub(r"[\s-]+", "_", value.strip().lower())


def _received_at(value: Any) -> str:
    """Validate/normalise a received timestamp to ISO 8601 UTC text."""
    if value is None:
        return _now()
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(
                value.strip().replace("Z", "+00:00"))
        except ValueError as exc:
            raise EvidenceCollectorError(
                "received_at must be an ISO 8601 timestamp") from exc
    else:
        raise EvidenceCollectorError(
            "received_at must be an ISO 8601 timestamp or datetime")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _raw_bytes(raw: Any) -> tuple[bytes, str]:
    """Exact bytes for storage; text is UTF-8, nothing normalised."""
    if isinstance(raw, str):
        return raw.encode("utf-8"), "text"
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw), "bytes"  # copy: later mutation cannot leak in
    raise EvidenceCollectorError(
        "raw telemetry must be bytes or text, "
        f"got {type(raw).__name__}")


def _check_record_id(record_id: Any, prefix: str) -> str:
    if record_id is None:
        return f"{prefix}-{uuid.uuid4().hex[:12]}"
    if not isinstance(record_id, str) or not _ID_RE.match(record_id):
        raise EvidenceCollectorError(
            "record_id must start alphanumeric and contain only "
            "letters, digits, '.', '_' or '-' (max 128 chars)")
    return record_id


def _entry_hash(*, prev_hash: str, sequence: int, record_id: str,
                source: str, collector_id: str, received_at: str,
                raw_kind: str, content_hash: str, raw: bytes) -> str:
    """SHA-256 over prev hash, canonical metadata and raw bytes."""
    metadata = json.dumps(
        {
            "sequence": sequence,
            "record_id": record_id,
            "source": source,
            "collector_id": collector_id,
            "received_at": received_at,
            "raw_kind": raw_kind,
            "byte_count": len(raw),
            "content_hash": content_hash,
        },
        sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256()
    digest.update(prev_hash.encode("ascii"))
    digest.update(b"\x00")
    digest.update(metadata.encode("utf-8"))
    digest.update(b"\x00")
    digest.update(raw)
    return digest.hexdigest()


@dataclass(frozen=True)
class EvidenceRecord:
    """One collected original, as a read-only copy for analysis."""

    sequence: int
    record_id: str
    source: str
    collector_id: str
    received_at: str
    raw: bytes
    raw_kind: str
    byte_count: int
    content_hash: str
    prev_hash: str
    entry_hash: str

    @property
    def text(self) -> str | None:
        """Original text when collected as text, else ``None``."""
        if self.raw_kind != "text":
            return None
        return self.raw.decode("utf-8")

    def to_dict(self) -> dict:
        """A plain-dict copy; changing it cannot change the store."""
        return {
            "sequence": self.sequence,
            "record_id": self.record_id,
            "source": self.source,
            "collector_id": self.collector_id,
            "received_at": self.received_at,
            "raw": bytes(self.raw),
            "raw_kind": self.raw_kind,
            "text": self.text,
            "byte_count": self.byte_count,
            "content_hash": self.content_hash,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


@dataclass(frozen=True)
class ReferenceObservation:
    """One reference observation. Evaluation use only."""

    sequence: int
    record_id: str
    source: str
    collector_id: str
    received_at: str
    raw: bytes
    raw_kind: str
    byte_count: int
    content_hash: str
    prev_hash: str
    entry_hash: str
    evaluation_only: bool = True
    usable_for_detection: bool = False

    @property
    def text(self) -> str | None:
        if self.raw_kind != "text":
            return None
        return self.raw.decode("utf-8")

    def to_dict(self) -> dict:
        return {
            "sequence": self.sequence,
            "record_id": self.record_id,
            "source": self.source,
            "collector_id": self.collector_id,
            "received_at": self.received_at,
            "raw": bytes(self.raw),
            "raw_kind": self.raw_kind,
            "text": self.text,
            "byte_count": self.byte_count,
            "content_hash": self.content_hash,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "evaluation_only": True,
            "usable_for_detection": False,
        }


_RECORD_COLUMNS = (
    "sequence, record_id, source, collector_id, received_at, raw,"
    " raw_kind, byte_count, content_hash, prev_hash, entry_hash"
)


def _create_record_table(conn: sqlite3.Connection, table: str) -> None:
    """Append-only record table.

    Triggers refuse update/delete and any insert that reuses an
    existing sequence or record_id. The insert guard is what stops
    ``REPLACE INTO`` (and ``INSERT OR REPLACE``): SQLite resolves
    that conflict by deleting the old row without firing delete
    triggers unless ``recursive_triggers`` is on for that
    connection, which another connection need not set -- but the
    BEFORE INSERT guard fires regardless.
    """
    conn.executescript(
        f"""
        CREATE TABLE IF NOT EXISTS {table} (
            sequence INTEGER PRIMARY KEY,
            record_id TEXT NOT NULL UNIQUE,
            source TEXT NOT NULL,
            collector_id TEXT NOT NULL,
            received_at TEXT NOT NULL,
            raw BLOB NOT NULL,
            raw_kind TEXT NOT NULL,
            byte_count INTEGER NOT NULL,
            content_hash TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        );
        CREATE TRIGGER IF NOT EXISTS {table}_no_update
        BEFORE UPDATE ON {table}
        BEGIN
            SELECT RAISE(ABORT,
                'evidence records are write-once: update refused');
        END;
        CREATE TRIGGER IF NOT EXISTS {table}_no_delete
        BEFORE DELETE ON {table}
        BEGIN
            SELECT RAISE(ABORT,
                'evidence records are write-once: delete refused');
        END;
        CREATE TRIGGER IF NOT EXISTS {table}_no_replace
        BEFORE INSERT ON {table}
        WHEN EXISTS (SELECT 1 FROM {table}
                     WHERE sequence = NEW.sequence
                        OR record_id = NEW.record_id)
        BEGIN
            SELECT RAISE(ABORT,
                'evidence records are write-once: replace refused');
        END;
        """)


def _verify_rows(rows: list[sqlite3.Row]) -> dict:
    """Recompute a hash chain; name the first bad sequence, if any."""
    prev_hash = GENESIS_HASH
    for expected, row in enumerate(rows, start=1):
        raw = bytes(row["raw"])

        def bad(detail: str) -> dict:
            return {
                "valid": False,
                "checked": len(rows),
                "first_bad_sequence": row["sequence"],
                "expected_sequence": expected,
                "head_hash": rows[-1]["entry_hash"] if rows else GENESIS_HASH,
                "detail": detail,
            }

        if row["sequence"] != expected:
            return bad(
                f"sequence gap: expected {expected}, found "
                f"{row['sequence']}; a record is missing or the "
                "chain was reordered")
        if row["prev_hash"] != prev_hash:
            return bad(
                f"sequence {expected}: prev_hash does not match the "
                "previous entry hash; the chain is broken")
        if row["byte_count"] != len(raw):
            return bad(
                f"sequence {expected}: stored byte_count "
                f"{row['byte_count']} != actual {len(raw)}")
        content_hash = hashlib.sha256(raw).hexdigest()
        if row["content_hash"] != content_hash:
            return bad(
                f"sequence {expected}: raw content does not match "
                "its content_hash; the original was altered")
        entry_hash = _entry_hash(
            prev_hash=row["prev_hash"], sequence=row["sequence"],
            record_id=row["record_id"], source=row["source"],
            collector_id=row["collector_id"],
            received_at=row["received_at"], raw_kind=row["raw_kind"],
            content_hash=row["content_hash"], raw=raw)
        if row["entry_hash"] != entry_hash:
            return bad(
                f"sequence {expected}: entry_hash does not match "
                "the recomputed hash; metadata or content was altered")
        prev_hash = row["entry_hash"]
    return {
        "valid": True,
        "checked": len(rows),
        "first_bad_sequence": None,
        "expected_sequence": None,
        "head_hash": prev_hash,
        "detail": (f"hash chain verified over {len(rows)} record(s)"
                   if rows else "empty chain; nothing to verify"),
    }


def _process_usage() -> dict | None:
    """Process CPU seconds and peak RSS via ``resource``, or None."""
    if resource is None:
        return None
    try:
        usage = resource.getrusage(resource.RUSAGE_SELF)
    except (AttributeError, OSError, ValueError):
        return None
    # ru_maxrss is kilobytes on Linux, bytes on macOS.
    rss_bytes = usage.ru_maxrss if sys.platform == "darwin" \
        else usage.ru_maxrss * 1024
    return {
        "cpu_seconds": usage.ru_utime + usage.ru_stime,
        "user_cpu_seconds": usage.ru_utime,
        "system_cpu_seconds": usage.ru_stime,
        "max_rss_bytes": int(rss_bytes),
    }


class EvidenceCollector:
    """Append-only collector with a separate reference namespace.

    ``path`` is a directory the collector owns (created if needed)
    or ``":memory:"``. ``collector_id`` is stamped on every record.
    ``data_kind`` is ``"synthetic"`` (default) or ``"lab"`` and is
    carried into the overhead summary label. One instance is safe
    to share between threads.
    """

    def __init__(self, path: str | Path = ":memory:", *,
                 collector_id: str = "evidence-collector-1",
                 data_kind: str = "synthetic") -> None:
        self.collector_id = _require_text(collector_id, "collector_id")
        if data_kind not in DATA_KINDS:
            raise EvidenceCollectorError(
                "data_kind must be 'lab' or 'synthetic', "
                f"got {data_kind!r}")
        self.data_kind = data_kind
        self._lock = threading.Lock()
        self._opened_at = time.perf_counter()
        self._usage_at_open = _process_usage()
        self._append_latencies: list[float] = []
        self._reference_append_latencies: list[float] = []

        if str(path) == ":memory:":
            self.evidence_db_path: Path | None = None
            self.reference_db_path: Path | None = None
            evidence_target = reference_target = ":memory:"
        else:
            directory = Path(path)
            if directory.exists() and not directory.is_dir():
                raise EvidenceCollectorError(
                    f"{directory} is an existing file, not a "
                    "directory; the collector keeps its own store "
                    "and will not write into another database file "
                    "(such as the framework database)")
            directory.mkdir(parents=True, exist_ok=True)
            self.evidence_db_path = directory / EVIDENCE_DB_NAME
            self.reference_db_path = directory / REFERENCE_DB_NAME
            evidence_target = str(self.evidence_db_path)
            reference_target = str(self.reference_db_path)

        self._conn = sqlite3.connect(evidence_target,
                                     check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._ref_conn = sqlite3.connect(reference_target,
                                         check_same_thread=False)
        self._ref_conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            _create_record_table(self._conn, "ec_records")
        with self._lock, self._ref_conn:
            _create_record_table(self._ref_conn, "ref_observations")
            self._ref_conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS ref_access_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    at TEXT NOT NULL,
                    actor TEXT NOT NULL DEFAULT '',
                    purpose TEXT,
                    action TEXT NOT NULL,
                    record_id TEXT,
                    allowed INTEGER NOT NULL,
                    detail TEXT NOT NULL DEFAULT ''
                );
                CREATE TRIGGER IF NOT EXISTS ref_access_log_no_update
                BEFORE UPDATE ON ref_access_log
                BEGIN
                    SELECT RAISE(ABORT,
                        'reference access log is append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS ref_access_log_no_delete
                BEFORE DELETE ON ref_access_log
                BEGIN
                    SELECT RAISE(ABORT,
                        'reference access log is append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS ref_access_log_no_replace
                BEFORE INSERT ON ref_access_log
                WHEN NEW.id IS NOT NULL AND EXISTS (
                    SELECT 1 FROM ref_access_log WHERE id = NEW.id)
                BEGIN
                    SELECT RAISE(ABORT,
                        'reference access log is append-only: replace refused');
                END;
                """)

    # -- lifecycle -----------------------------------------------------

    def close(self) -> None:
        with self._lock:
            self._conn.close()
            self._ref_conn.close()

    def __enter__(self) -> "EvidenceCollector":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- appending (the only write) --------------------------------------

    def _append(self, conn: sqlite3.Connection, table: str,
                raw: Any, *, source: Any, received_at: Any,
                record_id: Any, prefix: str) -> sqlite3.Row:
        raw_bytes, raw_kind = _raw_bytes(raw)
        source_text = _require_text(source, "source")
        received = _received_at(received_at)
        new_id = _check_record_id(record_id, prefix)
        last = conn.execute(
            f"SELECT sequence, entry_hash FROM {table}"
            " ORDER BY sequence DESC LIMIT 1").fetchone()
        sequence = (last["sequence"] + 1) if last else 1
        prev_hash = last["entry_hash"] if last else GENESIS_HASH
        content_hash = hashlib.sha256(raw_bytes).hexdigest()
        entry_hash = _entry_hash(
            prev_hash=prev_hash, sequence=sequence, record_id=new_id,
            source=source_text, collector_id=self.collector_id,
            received_at=received, raw_kind=raw_kind,
            content_hash=content_hash, raw=raw_bytes)
        try:
            with conn:
                conn.execute(
                    f"INSERT INTO {table} ({_RECORD_COLUMNS})"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (sequence, new_id, source_text, self.collector_id,
                     received, sqlite3.Binary(raw_bytes), raw_kind,
                     len(raw_bytes), content_hash, prev_hash,
                     entry_hash))
        except sqlite3.IntegrityError as exc:
            raise EvidenceCollectorError(
                f"record {new_id!r} already exists; records are "
                "write-once and are never overwritten") from exc
        return conn.execute(
            f"SELECT {_RECORD_COLUMNS} FROM {table}"
            " WHERE sequence = ?", (sequence,)).fetchone()

    def append(self, raw: bytes | str, *, source: str,
               received_at: Any = None,
               record_id: str | None = None) -> EvidenceRecord:
        """Append one original telemetry record; return a read-only copy.

        ``raw`` is stored byte for byte. ``source`` names where the
        telemetry came from (a role name, never a real lab address).
        """
        started = time.perf_counter()
        with self._lock:
            row = self._append(
                self._conn, "ec_records", raw, source=source,
                received_at=received_at, record_id=record_id,
                prefix="ec")
        self._append_latencies.append(time.perf_counter() - started)
        return self._evidence_record(row)

    # -- read-only copies for the analytical layer ------------------------

    @staticmethod
    def _evidence_record(row: sqlite3.Row) -> EvidenceRecord:
        return EvidenceRecord(
            sequence=row["sequence"], record_id=row["record_id"],
            source=row["source"], collector_id=row["collector_id"],
            received_at=row["received_at"], raw=bytes(row["raw"]),
            raw_kind=row["raw_kind"], byte_count=row["byte_count"],
            content_hash=row["content_hash"],
            prev_hash=row["prev_hash"], entry_hash=row["entry_hash"])

    @staticmethod
    def _reference_record(row: sqlite3.Row) -> ReferenceObservation:
        return ReferenceObservation(
            sequence=row["sequence"], record_id=row["record_id"],
            source=row["source"], collector_id=row["collector_id"],
            received_at=row["received_at"], raw=bytes(row["raw"]),
            raw_kind=row["raw_kind"], byte_count=row["byte_count"],
            content_hash=row["content_hash"],
            prev_hash=row["prev_hash"], entry_hash=row["entry_hash"])

    @staticmethod
    def _fetch(conn: sqlite3.Connection, table: str,
               key: Any) -> sqlite3.Row:
        if isinstance(key, bool) or not isinstance(key, (int, str)):
            raise EvidenceCollectorError(
                "record key must be a sequence number or record_id")
        column = "sequence" if isinstance(key, int) else "record_id"
        row = conn.execute(
            f"SELECT {_RECORD_COLUMNS} FROM {table}"
            f" WHERE {column} = ?", (key,)).fetchone()
        if row is None:
            raise EvidenceCollectorError(f"no record {key!r}")
        return row

    def get(self, key: int | str) -> EvidenceRecord:
        """One record by sequence or record_id, as a read-only copy."""
        with self._lock:
            return self._evidence_record(
                self._fetch(self._conn, "ec_records", key))

    def list_records(self, *, source: str | None = None,
                     after_sequence: int = 0,
                     limit: int = 1000) -> tuple[EvidenceRecord, ...]:
        """Read-only copies in sequence order, optionally filtered."""
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or not 1 <= limit <= 100000:
            raise EvidenceCollectorError(
                "limit must be an integer 1..100000")
        if isinstance(after_sequence, bool) \
                or not isinstance(after_sequence, int) \
                or after_sequence < 0:
            raise EvidenceCollectorError(
                "after_sequence must be a whole number of 0 or more")
        clauses = ["sequence > ?"]
        params: list[Any] = [after_sequence]
        if source is not None:
            clauses.append("source = ?")
            params.append(_require_text(source, "source"))
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_RECORD_COLUMNS} FROM ec_records"
                f" WHERE {' AND '.join(clauses)}"
                " ORDER BY sequence LIMIT ?", params).fetchall()
        return tuple(self._evidence_record(row) for row in rows)

    # Names that say plainly what the analytical layer receives.
    analytical_copy = get
    analytical_copies = list_records

    def count(self) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM ec_records").fetchone()[0]

    def head_hash(self) -> str:
        """Entry hash of the latest record, or the genesis hash."""
        with self._lock:
            row = self._conn.execute(
                "SELECT entry_hash FROM ec_records"
                " ORDER BY sequence DESC LIMIT 1").fetchone()
        return row[0] if row else GENESIS_HASH

    def verify_chain(self) -> dict:
        """Recompute the evidence hash chain; report tampering.

        Returns ``valid``, ``checked``, ``first_bad_sequence``
        (``None`` when valid), ``head_hash`` and a plain ``detail``.
        """
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_RECORD_COLUMNS} FROM ec_records"
                " ORDER BY sequence").fetchall()
        return _verify_rows(rows)

    # -- reference observations: evaluation-only namespace ----------------

    def _log_reference(self, *, actor: str, purpose: Any, action: str,
                       record_id: str | None, allowed: bool,
                       detail: str = "") -> None:
        with self._ref_conn:
            self._ref_conn.execute(
                "INSERT INTO ref_access_log"
                " (at, actor, purpose, action, record_id, allowed,"
                " detail) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (_now(), actor or "",
                 purpose if isinstance(purpose, str) else None,
                 action, record_id, 1 if allowed else 0, detail))

    def _require_evaluation(self, *, purpose: Any, actor: str,
                            action: str,
                            record_id: str | None = None) -> None:
        """Gate every reference read; refusals are logged first."""
        if _normalise_label(purpose) != EVALUATION_PURPOSE:
            self._log_reference(
                actor=actor, purpose=purpose, action=action,
                record_id=record_id, allowed=False,
                detail="refused: purpose is not 'evaluation'")
            raise AccessRefusedError(
                "reference observations are evaluation-only: reads "
                f"require purpose='evaluation', got {purpose!r}; "
                "the refusal has been logged")

    def append_reference(self, raw: bytes | str, *, source: str,
                         received_at: Any = None,
                         record_id: str | None = None,
                         actor: str = "") -> dict:
        """Append a reference observation; return metadata only.

        The raw content is not echoed back: reading it requires an
        evaluation-purpose :meth:`get_reference`.
        """
        started = time.perf_counter()
        with self._lock:
            row = self._append(
                self._ref_conn, "ref_observations", raw,
                source=source, received_at=received_at,
                record_id=record_id, prefix="ref")
            self._log_reference(
                actor=actor, purpose=None, action="append_reference",
                record_id=row["record_id"], allowed=True,
                detail=f"source={row['source']}")
        self._reference_append_latencies.append(
            time.perf_counter() - started)
        return {
            "sequence": row["sequence"],
            "record_id": row["record_id"],
            "source": row["source"],
            "collector_id": row["collector_id"],
            "received_at": row["received_at"],
            "raw_kind": row["raw_kind"],
            "byte_count": row["byte_count"],
            "content_hash": row["content_hash"],
            "prev_hash": row["prev_hash"],
            "entry_hash": row["entry_hash"],
            "evaluation_only": True,
            "usable_for_detection": False,
        }

    def get_reference(self, key: int | str, *, purpose: str,
                      actor: str = "") -> ReferenceObservation:
        """One reference observation. Evaluation purpose only."""
        record_id = key if isinstance(key, str) else None
        with self._lock:
            self._require_evaluation(
                purpose=purpose, actor=actor, action="get_reference",
                record_id=record_id)
            try:
                row = self._fetch(self._ref_conn, "ref_observations", key)
            except EvidenceCollectorError as exc:
                self._log_reference(
                    actor=actor, purpose=purpose,
                    action="get_reference", record_id=record_id,
                    allowed=False, detail=str(exc))
                raise
            self._log_reference(
                actor=actor, purpose=purpose, action="get_reference",
                record_id=row["record_id"], allowed=True)
            return self._reference_record(row)

    def list_reference(self, *, purpose: str, actor: str = "",
                       source: str | None = None,
                       after_sequence: int = 0,
                       limit: int = 1000,
                       ) -> tuple[ReferenceObservation, ...]:
        """Reference observations in sequence order. Evaluation only."""
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or not 1 <= limit <= 100000:
            raise EvidenceCollectorError(
                "limit must be an integer 1..100000")
        with self._lock:
            self._require_evaluation(
                purpose=purpose, actor=actor, action="list_reference")
            clauses = ["sequence > ?"]
            params: list[Any] = [after_sequence]
            if source is not None:
                clauses.append("source = ?")
                params.append(_require_text(source, "source"))
            params.append(limit)
            rows = self._ref_conn.execute(
                f"SELECT {_RECORD_COLUMNS} FROM ref_observations"
                f" WHERE {' AND '.join(clauses)}"
                " ORDER BY sequence LIMIT ?", params).fetchall()
            self._log_reference(
                actor=actor, purpose=purpose, action="list_reference",
                record_id=None, allowed=True,
                detail=f"returned={len(rows)}")
        return tuple(self._reference_record(row) for row in rows)

    def verify_reference_chain(self, *, purpose: str,
                               actor: str = "") -> dict:
        """Recompute the reference hash chain. Evaluation only."""
        with self._lock:
            self._require_evaluation(
                purpose=purpose, actor=actor,
                action="verify_reference_chain")
            rows = self._ref_conn.execute(
                f"SELECT {_RECORD_COLUMNS} FROM ref_observations"
                " ORDER BY sequence").fetchall()
            result = _verify_rows(rows)
            self._log_reference(
                actor=actor, purpose=purpose,
                action="verify_reference_chain", record_id=None,
                allowed=True, detail=f"valid={result['valid']}")
        return result

    def reference_access_log(self, *, purpose: str, actor: str = "",
                             limit: int = 200) -> list[dict]:
        """Most recent reference access entries, newest first.

        Reading the log is itself an evaluation-purpose read and is
        logged (the entry for this read appears in later reads).
        """
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or not 1 <= limit <= 10000:
            raise EvidenceCollectorError(
                "limit must be an integer 1..10000")
        with self._lock:
            self._require_evaluation(
                purpose=purpose, actor=actor,
                action="reference_access_log")
            rows = self._ref_conn.execute(
                "SELECT * FROM ref_access_log ORDER BY id DESC"
                " LIMIT ?", (limit,)).fetchall()
            self._log_reference(
                actor=actor, purpose=purpose,
                action="reference_access_log", record_id=None,
                allowed=True, detail=f"returned={len(rows)}")
        return [{
            "id": row["id"], "at": row["at"], "actor": row["actor"],
            "purpose": row["purpose"], "action": row["action"],
            "record_id": row["record_id"],
            "allowed": bool(row["allowed"]), "detail": row["detail"],
        } for row in rows]

    # -- overhead instrumentation ------------------------------------------

    @staticmethod
    def _latency_stats(latencies: list[float]) -> dict:
        if not latencies:
            return {
                "status": "unavailable",
                "reason": "no appends measured in this process yet "
                          "(records appended by an earlier process "
                          "have no latency sample here)",
                "count": 0,
                "mean_seconds": None,
                "min_seconds": None,
                "max_seconds": None,
                "p95_seconds": None,
            }
        ordered = sorted(latencies)
        p95_index = max(0, math.ceil(0.95 * len(ordered)) - 1)
        return {
            "status": "ok",
            "reason": None,
            "count": len(ordered),
            "mean_seconds": sum(ordered) / len(ordered),
            "min_seconds": ordered[0],
            "max_seconds": ordered[-1],
            "p95_seconds": ordered[p95_index],
        }

    def overhead_summary(self, *, purpose: str | None = None,
                         actor: str = "") -> dict:
        """Collector overhead figures, honestly labelled.

        Counts and bytes come from the store (they survive a
        reopen); latency and throughput cover this process only.
        Process CPU/memory come from ``resource.getrusage`` where
        available, else ``unavailable`` with a reason. Until the
        collector runs in the lab these are synthetic/development
        figures, not lab overhead measurements.

        Reference-store figures (record count, byte total, append
        latency) are reference metadata, so they are gated like
        every other reference read: included only with
        ``purpose="evaluation"``, otherwise withheld as ``None``
        (evidence figures are still reported). Either way the
        reference access is written to the access log.
        """
        reference_allowed = \
            _normalise_label(purpose) == EVALUATION_PURPOSE
        with self._lock:
            records, total_bytes = self._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(byte_count), 0)"
                " FROM ec_records").fetchone()
            if reference_allowed:
                ref_records, ref_bytes = self._ref_conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(byte_count), 0)"
                    " FROM ref_observations").fetchone()
            else:
                ref_records = ref_bytes = None
            latencies = list(self._append_latencies)
            ref_latencies = list(self._reference_append_latencies)
            self._log_reference(
                actor=actor, purpose=purpose,
                action="overhead_summary", record_id=None,
                allowed=reference_allowed,
                detail=("reference counts included"
                        if reference_allowed else
                        "reference counts withheld: purpose is not "
                        "'evaluation'"))
        elapsed = time.perf_counter() - self._opened_at
        measured = len(latencies)
        if measured and elapsed > 0:
            throughput: dict[str, Any] = {
                "status": "ok",
                "reason": None,
                "window_seconds": elapsed,
                "records_per_second": measured / elapsed,
                "bytes_per_second": None,
            }
            # Bytes for this process's appends are not tracked
            # separately from the store total, so report the store
            # rate only when every record was appended here.
            throughput["bytes_per_second"] = (
                total_bytes / elapsed if measured == records else None)
            if throughput["bytes_per_second"] is None:
                throughput["bytes_reason"] = (
                    "store holds records from an earlier process, "
                    "so a bytes rate for this process alone is not "
                    "available")
        else:
            throughput = {
                "status": "unavailable",
                "reason": "no appends measured in this process yet",
                "window_seconds": elapsed,
                "records_per_second": None,
                "bytes_per_second": None,
            }
        usage_now = _process_usage()
        if usage_now is None:
            process: dict[str, Any] = {
                "status": "unavailable",
                "reason": "resource.getrusage is not available on "
                          "this platform",
                "cpu_seconds": None,
                "cpu_seconds_since_open": None,
                "max_rss_bytes": None,
            }
        else:
            since_open = None
            if self._usage_at_open is not None:
                since_open = max(
                    0.0, usage_now["cpu_seconds"]
                    - self._usage_at_open["cpu_seconds"])
            process = {
                "status": "ok",
                "reason": None,
                "cpu_seconds": usage_now["cpu_seconds"],
                "user_cpu_seconds": usage_now["user_cpu_seconds"],
                "system_cpu_seconds": usage_now["system_cpu_seconds"],
                "cpu_seconds_since_open": since_open,
                "max_rss_bytes": usage_now["max_rss_bytes"],
                "note": "whole-process figures, not collector-only; "
                        "max_rss_bytes is the process peak",
            }
        lab = self.data_kind == "lab"
        return {
            "collector_id": self.collector_id,
            "data_kind": self.data_kind,
            "measurement_label": (
                "lab measurement" if lab else
                "synthetic/development measurement; not a lab "
                "overhead figure"),
            "records": records,
            "total_bytes": total_bytes,
            "reference_records": ref_records,
            "reference_total_bytes": ref_bytes,
            "reference_counts_status": (
                "ok" if reference_allowed else
                "withheld: reference metadata requires "
                "purpose='evaluation'"),
            "append_latency_seconds": self._latency_stats(latencies),
            "reference_append_latency_seconds": (
                self._latency_stats(ref_latencies)
                if reference_allowed else None),
            "throughput": throughput,
            "process": process,
            "limitations": [
                "Latency covers the append call in this process "
                "(hashing plus the SQLite insert), not network or "
                "source-side cost.",
                "Process CPU/memory are whole-process figures; "
                "they include everything else the process did.",
                ("Figures were measured on lab data."
                 if lab else
                 "Figures were measured on synthetic/development "
                 "data and must not be quoted as lab overhead."),
            ],
        }
