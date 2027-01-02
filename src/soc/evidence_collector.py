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
where the platform provides it; anything not measurable is reported
as ``unavailable`` with a reason, never as zero.
:meth:`EvidenceCollector.measure_overhead_under_load` measures
append overhead under a synthetic load in a separate throwaway
store (never in this collector's evidence chain, so synthetic load
can never pollute lab evidence), against a no-collector baseline.
Until this runs in the lab, every overhead figure is labelled
synthetic/development.

Failure isolation: a failed append never disappears silently. The
failure is recorded as an explicit collection gap (persisted in an
append-only ``ec_gaps`` table when the store is reachable, kept in
memory with ``persisted=False`` when it is not).
:meth:`EvidenceCollector.append_isolated` returns the gap instead of
raising and still runs the analytical callback, so a collector
failure does not stop the analytical layer -- and an analytical
callback failure does not lose collected evidence. Direct
:meth:`EvidenceCollector.append` still raises (fail-closed), after
recording the same gap.

A hash chain alone cannot detect removal of the newest records
(the shortened chain still verifies). Callers that record the head
hash / record count outside the collector can pass them to
:meth:`EvidenceCollector.verify_chain` as ``expected_head_hash`` /
``expected_count``; truncation and extra forged records are then
detected as well.

Standard library only, offline. All example data is fictional.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import re
import sqlite3
import sys
import tempfile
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


def _decode_text(raw: bytes, raw_kind: str) -> str | None:
    if raw_kind != "text":
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EvidenceCollectorError(
            "stored text record no longer decodes as UTF-8; the "
            "original was altered after collection") from exc


def _text_or_error(raw: bytes,
                   raw_kind: str) -> tuple[str | None, str | None]:
    try:
        return _decode_text(raw, raw_kind), None
    except EvidenceCollectorError as exc:
        return None, str(exc)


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
        """Original text when collected as text, else ``None``.

        Text that no longer decodes as UTF-8 was altered after
        collection; that is an integrity error, not ``None``.
        """
        return _decode_text(self.raw, self.raw_kind)

    def to_dict(self) -> dict:
        """A plain-dict copy; changing it cannot change the store."""
        text, text_error = _text_or_error(self.raw, self.raw_kind)
        return {
            "sequence": self.sequence,
            "record_id": self.record_id,
            "source": self.source,
            "collector_id": self.collector_id,
            "received_at": self.received_at,
            "raw": bytes(self.raw),
            "raw_kind": self.raw_kind,
            "text": text,
            "text_error": text_error,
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
        return _decode_text(self.raw, self.raw_kind)

    def to_dict(self) -> dict:
        text, text_error = _text_or_error(self.raw, self.raw_kind)
        return {
            "sequence": self.sequence,
            "record_id": self.record_id,
            "source": self.source,
            "collector_id": self.collector_id,
            "received_at": self.received_at,
            "raw": bytes(self.raw),
            "raw_kind": self.raw_kind,
            "text": text,
            "text_error": text_error,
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


_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def _check_expected(expected_head_hash, expected_count):
    """Validate externally recorded chain expectations, if given."""
    if expected_head_hash is not None:
        if not isinstance(expected_head_hash, str) or not _HASH_RE.match(
                expected_head_hash.strip().lower()):
            raise EvidenceCollectorError(
                "expected_head_hash must be a 64-character hex digest")
        expected_head_hash = expected_head_hash.strip().lower()
    if expected_count is not None:
        if isinstance(expected_count, bool) or not isinstance(
                expected_count, int) or expected_count < 0:
            raise EvidenceCollectorError(
                "expected_count must be a whole number of 0 or more")
    return expected_head_hash, expected_count


def _verify_rows(rows, *, expected_head_hash=None,
                 expected_count=None) -> dict:
    """Recompute a hash chain; name the first bad sequence, if any.

    Tampered rows are reported, never crashed on: a raw value stored
    as TEXT/INTEGER, a non-text hash, an unknown raw_kind or an
    unparseable timestamp all mean the stored original was altered
    outside the collector. With ``expected_head_hash`` /
    ``expected_count`` (recorded outside the collector) removal of
    the newest records and extra forged records are detected too;
    without them a shortened chain still verifies internally, which
    the result says plainly via ``truncation_check``.
    """
    expected_head_hash, expected_count = _check_expected(
        expected_head_hash, expected_count)

    def result(valid, first_bad, expected_seq, head, detail):
        return {
            "valid": valid,
            "checked": len(rows),
            "first_bad_sequence": first_bad,
            "expected_sequence": expected_seq,
            "head_hash": head,
            "expected_head_hash": expected_head_hash,
            "expected_count": expected_count,
            "truncation_check": (
                "performed against externally recorded head/count"
                if expected_head_hash is not None
                or expected_count is not None else
                "not performed: no externally recorded head hash or "
                "count supplied, so removal of the newest records "
                "cannot be detected from the chain alone"),
            "detail": detail,
        }

    def stored_head():
        if not rows:
            return GENESIS_HASH
        head = rows[-1]["entry_hash"]
        return head if isinstance(head, str) else None

    prev_hash = GENESIS_HASH
    seen_ids = set()
    for expected, row in enumerate(rows, start=1):
        def bad(detail, first_bad=None):
            seq = row["sequence"]
            return result(
                False,
                first_bad if first_bad is not None else (
                    seq if isinstance(seq, int)
                    and not isinstance(seq, bool) else expected),
                expected, stored_head(), detail)

        if isinstance(row["sequence"], bool) or not isinstance(
                row["sequence"], int):
            return bad(
                f"sequence {expected}: stored sequence "
                f"{row['sequence']!r} is not a whole number; the "
                "record was altered outside the collector")
        if row["sequence"] != expected:
            return bad(
                f"sequence gap: expected {expected}, found "
                f"{row['sequence']}; a record is missing or the "
                "chain was reordered")
        for field in ("record_id", "source", "collector_id",
                      "received_at"):
            if not isinstance(row[field], str) or not row[field].strip():
                return bad(
                    f"sequence {expected}: stored {field} is not "
                    "non-empty text; metadata was altered")
        if row["record_id"] in seen_ids:
            return bad(
                f"sequence {expected}: record_id "
                f"{row['record_id']!r} appears more than once; "
                "records are write-once and ids are unique")
        seen_ids.add(row["record_id"])
        if row["raw_kind"] not in ("text", "bytes"):
            return bad(
                f"sequence {expected}: stored raw_kind "
                f"{row['raw_kind']!r} is unknown; metadata was altered")
        try:
            _received_at(row["received_at"])
        except EvidenceCollectorError:
            return bad(
                f"sequence {expected}: stored received_at "
                f"{row['received_at']!r} is not an ISO 8601 "
                "timestamp; metadata was altered")
        if not isinstance(row["raw"], (bytes, bytearray, memoryview)):
            return bad(
                f"sequence {expected}: stored raw value is "
                f"{type(row['raw']).__name__}, not bytes; the "
                "original was altered outside the collector")
        raw = bytes(row["raw"])
        for field in ("content_hash", "prev_hash", "entry_hash"):
            if not isinstance(row[field], str) or not _HASH_RE.match(
                    row[field]):
                return bad(
                    f"sequence {expected}: stored {field} is not a "
                    "SHA-256 hex digest; the chain was altered")
        if row["prev_hash"] != prev_hash:
            return bad(
                f"sequence {expected}: prev_hash does not match the "
                "previous entry hash; the chain is broken")
        if isinstance(row["byte_count"], bool) or not isinstance(
                row["byte_count"], int) or row["byte_count"] != len(raw):
            return bad(
                f"sequence {expected}: stored byte_count "
                f"{row['byte_count']!r} != actual {len(raw)}")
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

    # Internally consistent; now the external expectations, which
    # are the only way to see a truncated tail or forged extras.
    if expected_count is not None and len(rows) != expected_count:
        if len(rows) < expected_count:
            return result(
                False, len(rows) + 1, expected_count, prev_hash,
                f"chain truncated: {len(rows)} record(s) present, "
                f"{expected_count} expected; the newest "
                f"{expected_count - len(rows)} record(s) are missing")
        return result(
            False, expected_count + 1, expected_count, prev_hash,
            f"chain has extra records: {len(rows)} present, "
            f"{expected_count} expected; records after sequence "
            f"{expected_count} were not in the recorded chain")
    if expected_head_hash is not None and prev_hash != expected_head_hash:
        return result(
            False, len(rows) if rows else 1, expected_count, prev_hash,
            "head hash does not match the externally recorded head "
            "hash; the newest record(s) were removed, replaced or "
            "forged after the head was recorded")
    return result(
        True, None, None, prev_hash,
        f"hash chain verified over {len(rows)} record(s)"
        if rows else "empty chain; nothing to verify")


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


class _LatencyTracker:
    """Bounded append-latency statistics.

    Exact count/total/min/max are kept for every sample; the p95 is
    computed from a reservoir sample capped at ``CAP`` entries so a
    long lab run cannot grow memory without bound. When sampling
    kicked in, ``p95_is_estimate`` says so.
    """

    CAP = 10000

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._count = 0
        self._total = 0.0
        self._min: float | None = None
        self._max: float | None = None
        self._samples: list[float] = []
        self._rng = random.Random(20270102)

    def record(self, seconds: float) -> None:
        with self._lock:
            self._count += 1
            self._total += seconds
            self._min = seconds if self._min is None else min(
                self._min, seconds)
            self._max = seconds if self._max is None else max(
                self._max, seconds)
            if len(self._samples) < self.CAP:
                self._samples.append(seconds)
            else:
                slot = self._rng.randrange(self._count)
                if slot < self.CAP:
                    self._samples[slot] = seconds

    @property
    def count(self) -> int:
        return self._count

    def stats(self, unavailable_reason: str) -> dict:
        with self._lock:
            count, total = self._count, self._total
            minimum, maximum = self._min, self._max
            samples = sorted(self._samples)
        if not count:
            return {
                "status": "unavailable",
                "reason": unavailable_reason,
                "count": 0,
                "sample_count": 0,
                "mean_seconds": None,
                "min_seconds": None,
                "max_seconds": None,
                "p95_seconds": None,
                "p95_is_estimate": False,
            }
        p95_index = max(0, math.ceil(0.95 * len(samples)) - 1)
        return {
            "status": "ok",
            "reason": None,
            "count": count,
            "sample_count": len(samples),
            "mean_seconds": total / count,
            "min_seconds": minimum,
            "max_seconds": maximum,
            "p95_seconds": samples[p95_index],
            "p95_is_estimate": len(samples) < count,
        }


def _create_gap_table(conn: sqlite3.Connection) -> None:
    """Append-only collection-gap table (explicit missing evidence)."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS ec_gaps (
            gap_id TEXT PRIMARY KEY,
            at TEXT NOT NULL,
            source TEXT,
            attempted_record_id TEXT,
            error_type TEXT NOT NULL,
            error_detail TEXT NOT NULL,
            raw_byte_count INTEGER,
            raw_content_hash TEXT,
            last_known_sequence INTEGER,
            last_known_head_hash TEXT
        );
        CREATE TRIGGER IF NOT EXISTS ec_gaps_no_update
        BEFORE UPDATE ON ec_gaps
        BEGIN
            SELECT RAISE(ABORT, 'collection gaps are append-only');
        END;
        CREATE TRIGGER IF NOT EXISTS ec_gaps_no_delete
        BEFORE DELETE ON ec_gaps
        BEGIN
            SELECT RAISE(ABORT, 'collection gaps are append-only');
        END;
        CREATE TRIGGER IF NOT EXISTS ec_gaps_no_replace
        BEFORE INSERT ON ec_gaps
        WHEN EXISTS (SELECT 1 FROM ec_gaps
                     WHERE gap_id = NEW.gap_id)
        BEGIN
            SELECT RAISE(ABORT,
                'collection gaps are append-only: replace refused');
        END;
        """)


# Tables each collector file may contain. Anything else means the
# file is some other database (for example the framework database)
# and the collector must refuse it rather than write into it.
_EVIDENCE_TABLES = frozenset({"ec_records", "ec_gaps"})
_REFERENCE_TABLES = frozenset(
    {"ref_observations", "ref_access_log", "sqlite_sequence"})


def _check_store_file(path: Path, allowed_tables: frozenset) -> None:
    """Refuse symlinked or foreign database files, fail-closed."""
    if path.is_symlink():
        raise EvidenceCollectorError(
            f"{path} is a symbolic link; the collector keeps its "
            "own store and will not follow a link into another "
            "database file (such as the framework database)")
    if path.exists() and not path.is_file():
        raise EvidenceCollectorError(
            f"{path} exists and is not a regular file; the "
            "collector cannot use it as its store")
    if not path.exists() or path.stat().st_size == 0:
        return
    try:
        conn = sqlite3.connect(
            f"{path.resolve().as_uri()}?mode=ro", uri=True)
        try:
            tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise EvidenceCollectorError(
            f"{path} exists but is not a readable collector store "
            f"({exc}); refusing to write into it") from exc
    foreign = tables - allowed_tables
    if foreign:
        raise EvidenceCollectorError(
            f"{path} already contains unrelated table(s) "
            f"{', '.join(sorted(foreign))}; it is not a collector "
            "store (it may be the framework database) and the "
            "collector will not write into it")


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
        self._closed = False
        self._opened_at = time.perf_counter()
        self._usage_at_open = _process_usage()
        self._append_latencies = _LatencyTracker()
        self._failed_append_latencies = _LatencyTracker()
        self._reference_append_latencies = _LatencyTracker()
        self._append_bytes_this_process = 0
        self._first_append_started: float | None = None
        self._last_append_finished: float | None = None
        self._gaps: list[dict] = []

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
            # Refuse a planted symlink or a foreign database file
            # before opening anything for writing.
            _check_store_file(self.evidence_db_path, _EVIDENCE_TABLES)
            _check_store_file(self.reference_db_path,
                              _REFERENCE_TABLES)
            evidence_target = str(self.evidence_db_path)
            reference_target = str(self.reference_db_path)

        self._conn = sqlite3.connect(evidence_target,
                                     check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._ref_conn = sqlite3.connect(reference_target,
                                         check_same_thread=False)
        self._ref_conn.row_factory = sqlite3.Row
        for conn in (self._conn, self._ref_conn):
            # Bounded wait: a locked store becomes an explicit gap
            # quickly instead of stalling the analytical layer.
            conn.execute("PRAGMA busy_timeout = 1000")
        with self._lock, self._conn:
            _create_record_table(self._conn, "ec_records")
            _create_gap_table(self._conn)
        with self._lock:
            self._gaps = [self._gap_dict(row) for row in self._conn.execute(
                "SELECT * FROM ec_gaps ORDER BY at, gap_id").fetchall()]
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
        """Close both stores. Safe to call more than once."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._conn.close()
            finally:
                self._ref_conn.close()

    @property
    def closed(self) -> bool:
        return self._closed

    def _require_open(self) -> None:
        if self._closed:
            raise EvidenceCollectorError(
                "collector is closed; no evidence can be collected "
                "or read through it")

    @staticmethod
    def _gap_dict(row: sqlite3.Row) -> dict:
        return {
            "gap_id": row["gap_id"],
            "at": row["at"],
            "source": row["source"],
            "attempted_record_id": row["attempted_record_id"],
            "error_type": row["error_type"],
            "error_detail": row["error_detail"],
            "raw_byte_count": row["raw_byte_count"],
            "raw_content_hash": row["raw_content_hash"],
            "last_known_sequence": row["last_known_sequence"],
            "last_known_head_hash": row["last_known_head_hash"],
            "evidence_missing": True,
            "persisted": True,
            "persistence_error": None,
        }

    def _record_gap(self, *, raw: Any, source: Any, record_id: Any,
                    exc: BaseException) -> dict:
        """Record one explicit collection gap; never raises.

        The gap names what is missing (source, attempted id, raw
        size/hash when computable, chain position) without storing
        the raw telemetry itself. Persistence is attempted in the
        append-only gap table; if the store itself is the failure,
        the gap is kept in memory with ``persisted=False`` and the
        persistence error, so the loss is still explicit.
        """
        try:
            raw_bytes, _kind = _raw_bytes(raw)
            raw_byte_count: int | None = len(raw_bytes)
            raw_hash: str | None = hashlib.sha256(
                raw_bytes).hexdigest()
        except Exception:
            raw_byte_count = None
            raw_hash = None
        last_sequence: int | None = None
        last_head: str | None = None
        persisted = False
        persistence_error: str | None = None
        gap = {
            "gap_id": f"gap-{uuid.uuid4().hex[:12]}",
            "at": _now(),
            "source": source.strip() if isinstance(source, str)
                      and source.strip() else None,
            "attempted_record_id": record_id
                      if isinstance(record_id, str) else None,
            "error_type": type(exc).__name__,
            "error_detail": str(exc),
            "raw_byte_count": raw_byte_count,
            "raw_content_hash": raw_hash,
            "last_known_sequence": None,
            "last_known_head_hash": None,
            "evidence_missing": True,
            "persisted": False,
            "persistence_error": None,
        }
        with self._lock:
            if self._closed:
                persistence_error = "collector is closed"
            else:
                try:
                    row = self._conn.execute(
                        "SELECT sequence, entry_hash FROM ec_records"
                        " ORDER BY sequence DESC LIMIT 1").fetchone()
                    last_sequence = row["sequence"] if row else 0
                    last_head = row["entry_hash"] if row else GENESIS_HASH
                    gap["last_known_sequence"] = last_sequence
                    gap["last_known_head_hash"] = last_head
                    with self._conn:
                        self._conn.execute(
                            "INSERT INTO ec_gaps (gap_id, at, source,"
                            " attempted_record_id, error_type,"
                            " error_detail, raw_byte_count,"
                            " raw_content_hash, last_known_sequence,"
                            " last_known_head_hash)"
                            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (gap["gap_id"], gap["at"], gap["source"],
                             gap["attempted_record_id"],
                             gap["error_type"], gap["error_detail"],
                             raw_byte_count, raw_hash, last_sequence,
                             last_head))
                    persisted = True
                except Exception as persist_exc:  # store is the failure
                    persistence_error = (
                        f"{type(persist_exc).__name__}: {persist_exc}")
            gap["persisted"] = persisted
            gap["persistence_error"] = persistence_error
            self._gaps.append(gap)
        return dict(gap)

    def collection_gaps(self) -> tuple[dict, ...]:
        """Explicit gaps: evidence that failed to be collected.

        Includes gaps persisted by an earlier process on the same
        store. Works after :meth:`close` (in-memory copies), so the
        analytical layer can always account for missing evidence.
        """
        with self._lock:
            return tuple(dict(gap) for gap in self._gaps)

    def __enter__(self) -> "EvidenceCollector":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- appending (the only write) --------------------------------------

    def _append(self, conn: sqlite3.Connection, table: str,
                raw: Any, *, source: Any, received_at: Any,
                record_id: Any, prefix: str,
                log_entry: dict | None = None) -> sqlite3.Row:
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
                if log_entry is not None:
                    conn.execute(
                        "INSERT INTO ref_access_log"
                        " (at, actor, purpose, action, record_id,"
                        " allowed, detail)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (_now(), log_entry.get("actor") or "",
                         log_entry.get("purpose"),
                         log_entry["action"], new_id,
                         1 if log_entry.get("allowed") else 0,
                         log_entry.get("detail")
                         or f"source={source_text}"))
        except sqlite3.IntegrityError as exc:
            raise EvidenceCollectorError(
                f"record {new_id!r} already exists; records are "
                "write-once and are never overwritten") from exc
        return conn.execute(
            f"SELECT {_RECORD_COLUMNS} FROM {table}"
            " WHERE sequence = ?", (sequence,)).fetchone()

    def _append_evidence(self, raw, *, source, received_at,
                         record_id):
        """Append, or record an explicit gap. Returns a triple
        ``(record, gap, error)`` with exactly one of record/error."""
        started = time.perf_counter()
        try:
            self._require_open()
            with self._lock:
                row = self._append(
                    self._conn, "ec_records", raw, source=source,
                    received_at=received_at, record_id=record_id,
                    prefix="ec")
        except EvidenceCollectorError as exc:
            self._failed_append_latencies.record(
                time.perf_counter() - started)
            gap = self._record_gap(raw=raw, source=source,
                                   record_id=record_id, exc=exc)
            return None, gap, exc
        except sqlite3.Error as exc:
            self._failed_append_latencies.record(
                time.perf_counter() - started)
            gap = self._record_gap(raw=raw, source=source,
                                   record_id=record_id, exc=exc)
            return None, gap, EvidenceCollectorError(
                f"collector store failed and the record was not "
                f"collected (gap {gap['gap_id']}): {exc}")
        finished = time.perf_counter()
        if self._first_append_started is None:
            self._first_append_started = started
        self._append_latencies.record(finished - started)
        self._append_bytes_this_process += row["byte_count"]
        self._last_append_finished = finished
        return self._evidence_record(row), None, None

    def append(self, raw: bytes | str, *, source: str,
               received_at: Any = None,
               record_id: str | None = None) -> EvidenceRecord:
        """Append one original telemetry record; return a read-only copy.

        ``raw`` is stored byte for byte. ``source`` names where the
        telemetry came from (a role name, never a real lab address).
        On failure the loss is recorded as an explicit collection
        gap (see :meth:`collection_gaps`) and the error is raised:
        direct callers fail closed, never silently.
        """
        record, _gap, error = self._append_evidence(
            raw, source=source, received_at=received_at,
            record_id=record_id)
        if error is not None:
            raise error
        return record

    def append_isolated(self, raw: bytes | str, *, source: str,
                        received_at: Any = None,
                        record_id: str | None = None,
                        analytical_callback=None) -> dict:
        """Collect without letting a collector failure stop analysis.

        Returns ``{"status": "collected"|"gap", "record": ...,
        "gap": ..., "evidence_missing": bool, ...}`` instead of
        raising for collector failures. ``analytical_callback``, if
        given, is called as ``callback(record_or_None,
        gap_or_None)`` whether collection succeeded or not, so the
        analytical layer continues on the event either way; a
        callback failure is reported in ``analytical_error`` and
        does not lose or roll back collected evidence.
        """
        if analytical_callback is not None and not callable(
                analytical_callback):
            raise EvidenceCollectorError(
                "analytical_callback must be callable or None")
        record, gap, _error = self._append_evidence(
            raw, source=source, received_at=received_at,
            record_id=record_id)
        analytical_result = None
        analytical_error = None
        if analytical_callback is not None:
            try:
                analytical_result = analytical_callback(record, gap)
            except Exception as exc:  # analysis must not lose evidence
                analytical_error = {
                    "error_type": type(exc).__name__,
                    "error_detail": str(exc),
                }
        return {
            "status": "collected" if record is not None else "gap",
            "collected": record is not None,
            "evidence_missing": record is None,
            "record": record,
            "gap": gap,
            "analytical_ran": analytical_callback is not None,
            "analytical_result": analytical_result,
            "analytical_error": analytical_error,
        }

    # -- read-only copies for the analytical layer ------------------------

    @staticmethod
    def _validated_fields(row: sqlite3.Row) -> dict:
        """Row fields, or a typed integrity error if tampered.

        A stored raw value that is not bytes, or metadata of the
        wrong type, means the record was altered outside the
        collector; reads fail closed with that stated, instead of
        crashing with a bare TypeError or returning forged data.
        """
        if not isinstance(row["raw"], (bytes, bytearray, memoryview)):
            raise EvidenceCollectorError(
                f"record at sequence {row['sequence']!r} failed its "
                "integrity check: stored raw value is "
                f"{type(row['raw']).__name__}, not bytes")
        for field in ("record_id", "source", "collector_id",
                      "received_at", "raw_kind", "content_hash",
                      "prev_hash", "entry_hash"):
            if not isinstance(row[field], str):
                raise EvidenceCollectorError(
                    f"record at sequence {row['sequence']!r} failed "
                    f"its integrity check: stored {field} is not text")
        if isinstance(row["sequence"], bool) or not isinstance(
                row["sequence"], int) or isinstance(
                row["byte_count"], bool) or not isinstance(
                row["byte_count"], int):
            raise EvidenceCollectorError(
                "stored record failed its integrity check: sequence "
                "or byte_count is not a whole number")
        return {
            "sequence": row["sequence"], "record_id": row["record_id"],
            "source": row["source"],
            "collector_id": row["collector_id"],
            "received_at": row["received_at"],
            "raw": bytes(row["raw"]), "raw_kind": row["raw_kind"],
            "byte_count": row["byte_count"],
            "content_hash": row["content_hash"],
            "prev_hash": row["prev_hash"],
            "entry_hash": row["entry_hash"],
        }

    @staticmethod
    def _evidence_record(row: sqlite3.Row) -> EvidenceRecord:
        return EvidenceRecord(**EvidenceCollector._validated_fields(row))

    @staticmethod
    def _reference_record(row: sqlite3.Row) -> ReferenceObservation:
        return ReferenceObservation(
            **EvidenceCollector._validated_fields(row))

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
        self._require_open()
        with self._lock:
            return self._evidence_record(
                self._fetch(self._conn, "ec_records", key))

    def list_records(self, *, source: str | None = None,
                     after_sequence: int = 0,
                     limit: int = 1000) -> tuple[EvidenceRecord, ...]:
        """Read-only copies in sequence order, optionally filtered."""
        self._require_open()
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
        self._require_open()
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM ec_records").fetchone()[0]

    def head_hash(self) -> str:
        """Entry hash of the latest record, or the genesis hash."""
        self._require_open()
        with self._lock:
            row = self._conn.execute(
                "SELECT entry_hash FROM ec_records"
                " ORDER BY sequence DESC LIMIT 1").fetchone()
        return row[0] if row else GENESIS_HASH

    def verify_chain(self, *, expected_head_hash: str | None = None,
                     expected_count: int | None = None) -> dict:
        """Recompute the evidence hash chain; report tampering.

        Returns ``valid``, ``checked``, ``first_bad_sequence``
        (``None`` when valid), ``head_hash`` and a plain ``detail``.
        Pass ``expected_head_hash`` and/or ``expected_count``
        recorded outside the collector to also detect removal of
        the newest records or extra forged records; without them
        ``truncation_check`` in the result says that check was not
        performed.
        """
        self._require_open()
        _check_expected(expected_head_hash, expected_count)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_RECORD_COLUMNS} FROM ec_records"
                " ORDER BY sequence").fetchall()
        return _verify_rows(rows, expected_head_hash=expected_head_hash,
                            expected_count=expected_count)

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
        self._require_open()
        started = time.perf_counter()
        with self._lock:
            # Append and its access-log entry commit together: a
            # reference record must never exist unlogged, and a
            # failed log write must not leave a stored record the
            # caller believes was refused.
            row = self._append(
                self._ref_conn, "ref_observations", raw,
                source=source, received_at=received_at,
                record_id=record_id, prefix="ref",
                log_entry={"actor": actor, "purpose": None,
                           "action": "append_reference",
                           "allowed": True, "detail": None})
        self._reference_append_latencies.record(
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
        self._require_open()
        record_id = key if isinstance(key, str) else None
        with self._lock:
            self._require_evaluation(
                purpose=purpose, actor=actor, action="get_reference",
                record_id=record_id)
            try:
                row = self._fetch(self._ref_conn, "ref_observations", key)
                record = self._reference_record(row)
            except EvidenceCollectorError as exc:
                self._log_reference(
                    actor=actor, purpose=purpose,
                    action="get_reference", record_id=record_id,
                    allowed=False, detail=str(exc))
                raise
            self._log_reference(
                actor=actor, purpose=purpose, action="get_reference",
                record_id=row["record_id"], allowed=True)
            return record

    def list_reference(self, *, purpose: str, actor: str = "",
                       source: str | None = None,
                       after_sequence: int = 0,
                       limit: int = 1000,
                       ) -> tuple[ReferenceObservation, ...]:
        """Reference observations in sequence order. Evaluation only."""
        self._require_open()
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or not 1 <= limit <= 100000:
            raise EvidenceCollectorError(
                "limit must be an integer 1..100000")
        if isinstance(after_sequence, bool) \
                or not isinstance(after_sequence, int) \
                or after_sequence < 0:
            raise EvidenceCollectorError(
                "after_sequence must be a whole number of 0 or more")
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
                               actor: str = "",
                               expected_head_hash: str | None = None,
                               expected_count: int | None = None,
                               ) -> dict:
        """Recompute the reference hash chain. Evaluation only.

        ``expected_head_hash`` / ``expected_count`` work as in
        :meth:`verify_chain`.
        """
        self._require_open()
        _check_expected(expected_head_hash, expected_count)
        with self._lock:
            self._require_evaluation(
                purpose=purpose, actor=actor,
                action="verify_reference_chain")
            rows = self._ref_conn.execute(
                f"SELECT {_RECORD_COLUMNS} FROM ref_observations"
                " ORDER BY sequence").fetchall()
            result = _verify_rows(
                rows, expected_head_hash=expected_head_hash,
                expected_count=expected_count)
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
        self._require_open()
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

    def overhead_summary(self, *, purpose: str | None = None,
                         actor: str = "") -> dict:
        """Collector overhead figures, honestly labelled.

        Counts and bytes come from the store (they survive a
        reopen); latency and throughput cover this process only.
        Throughput is measured over the active append window (first
        append start to last append finish in this process), not
        since the collector was opened, so idle time does not dilute
        it. Failed appends and collection gaps are reported, never
        hidden inside the success figures. Process CPU/memory come
        from ``resource.getrusage`` where available, else
        ``unavailable`` with a reason. Until the collector runs in
        the lab these are synthetic/development figures, not lab
        overhead measurements.

        Reference-store figures (record count, byte total, append
        latency) are reference metadata, so they are gated like
        every other reference read: included only with
        ``purpose="evaluation"``, otherwise withheld as ``None``
        (evidence figures are still reported). The reference access
        is written to the access log; if that log write fails while
        reference figures were requested, the summary fails closed
        rather than disclosing unlogged reference metadata. If no
        reference figures were requested, a log failure is reported
        in ``reference_log_status`` and evidence figures still
        return (failure isolation).
        """
        self._require_open()
        reference_allowed = \
            _normalise_label(purpose) == EVALUATION_PURPOSE
        reference_log_status = "ok"
        with self._lock:
            records, total_bytes = self._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(byte_count), 0)"
                " FROM ec_records").fetchone()
            persisted_gaps = self._conn.execute(
                "SELECT COUNT(*) FROM ec_gaps").fetchone()[0]
            gaps_in_memory = len(self._gaps)
            unpersisted_gaps = sum(
                1 for gap in self._gaps if not gap["persisted"])
            if reference_allowed:
                ref_records, ref_bytes = self._ref_conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(byte_count), 0)"
                    " FROM ref_observations").fetchone()
            else:
                ref_records = ref_bytes = None
            try:
                self._log_reference(
                    actor=actor, purpose=purpose,
                    action="overhead_summary", record_id=None,
                    allowed=reference_allowed,
                    detail=("reference counts included"
                            if reference_allowed else
                            "reference counts withheld: purpose is "
                            "not 'evaluation'"))
            except sqlite3.Error as exc:
                if reference_allowed:
                    raise EvidenceCollectorError(
                        "reference figures were requested but the "
                        "access could not be logged, so they are "
                        f"withheld (fail-closed): {exc}") from exc
                reference_log_status = (
                    f"unavailable: access log write failed ({exc}); "
                    "no reference figures were disclosed")
        measured = self._append_latencies.count
        failed = self._failed_append_latencies.count
        if measured and self._first_append_started is not None \
                and self._last_append_finished is not None:
            window = max(
                self._last_append_finished
                - self._first_append_started, 0.0)
            if window > 0:
                throughput: dict[str, Any] = {
                    "status": "ok",
                    "reason": None,
                    "window_seconds": window,
                    "window_basis": "first append start to last "
                                    "append finish in this process",
                    "records_per_second": measured / window,
                    "bytes_per_second": (
                        self._append_bytes_this_process / window),
                }
            else:
                throughput = {
                    "status": "unavailable",
                    "reason": "append window measured as zero "
                              "seconds; a rate would be invented",
                    "window_seconds": window,
                    "records_per_second": None,
                    "bytes_per_second": None,
                }
        else:
            throughput = {
                "status": "unavailable",
                "reason": "no appends measured in this process yet",
                "window_seconds": None,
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
            "collection_gaps": {
                "count": gaps_in_memory,
                "persisted_count": persisted_gaps,
                "unpersisted_count": unpersisted_gaps,
                "detail": ("no collection gaps recorded"
                           if gaps_in_memory == 0 else
                           f"{gaps_in_memory} record(s) failed to "
                           "be collected; see collection_gaps()"),
            },
            "failed_appends_this_process": failed,
            "reference_records": ref_records,
            "reference_total_bytes": ref_bytes,
            "reference_counts_status": (
                "ok" if reference_allowed else
                "withheld: reference metadata requires "
                "purpose='evaluation'"),
            "reference_log_status": reference_log_status,
            "append_latency_seconds": self._append_latencies.stats(
                "no appends measured in this process yet "
                "(records appended by an earlier process have no "
                "latency sample here)"),
            "failed_append_latency_seconds":
                self._failed_append_latencies.stats(
                    "no failed appends measured in this process"),
            "reference_append_latency_seconds": (
                self._reference_append_latencies.stats(
                    "no reference appends measured in this process")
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

    def measure_overhead_under_load(
            self, *, records: int = 1000, record_bytes: int = 1024,
            source: str = "synthetic_load", store: str = "memory",
            baseline: bool = True) -> dict:
        """Measure collector overhead under a synthetic load.

        The load runs in a separate throwaway store (``"memory"``
        or ``"temporary_file"``), never in this collector's
        evidence chain: synthetic load records must not pollute lab
        evidence, and this collector's count/head are reported
        unchanged. Payloads are deterministic synthetic bytes and
        the result is labelled synthetic even when this collector
        holds lab data -- it is not a lab overhead figure.

        With ``baseline=True`` the same payload generation plus a
        SHA-256 of each payload is timed without the collector, and
        the overhead delta (collector minus baseline) is reported
        as measured, including if noise makes it negative; it is
        never clamped to zero. Collector failures during the load
        are isolated per record, counted, and returned as gaps;
        the load continues past them.
        """
        self._require_open()
        for name, value, low, high in (
                ("records", records, 1, 100000),
                ("record_bytes", record_bytes, 0, 262144)):
            if isinstance(value, bool) or not isinstance(value, int) \
                    or not low <= value <= high:
                raise EvidenceCollectorError(
                    f"{name} must be an integer {low}..{high}")
        if records * max(record_bytes, 1) > 64 * 1024 * 1024:
            raise EvidenceCollectorError(
                "synthetic load is capped at 64 MiB total; reduce "
                "records or record_bytes")
        if store not in ("memory", "temporary_file"):
            raise EvidenceCollectorError(
                "store must be 'memory' or 'temporary_file'")
        source_text = _require_text(source, "source")

        def payload(index: int) -> bytes:
            head = f"synthetic-load-{index:06d}-".encode("ascii")
            if record_bytes <= len(head):
                return head[:record_bytes]
            filler = bytes(
                (index * 31 + offset * 7) % 256
                for offset in range(record_bytes - len(head)))
            return head + filler

        before_count, before_head = self.count(), self.head_hash()

        baseline_result: dict[str, Any]
        if baseline:
            usage_before = _process_usage()
            started = time.perf_counter()
            for index in range(records):
                hashlib.sha256(payload(index)).hexdigest()
            baseline_seconds = time.perf_counter() - started
            usage_after = _process_usage()
            baseline_result = {
                "status": "ok",
                "reason": None,
                "basis": "payload generation plus SHA-256 per "
                         "record, without the collector",
                "duration_seconds": baseline_seconds,
                "cpu_seconds": (
                    max(0.0, usage_after["cpu_seconds"]
                        - usage_before["cpu_seconds"])
                    if usage_before and usage_after else None),
            }
        else:
            baseline_result = {
                "status": "unavailable",
                "reason": "baseline measurement not requested",
                "duration_seconds": None,
                "cpu_seconds": None,
            }

        latencies = _LatencyTracker()
        collected = 0
        gaps: list[dict] = []
        chain: dict[str, Any] = {
            "status": "unavailable",
            "reason": "load store was not verified",
            "valid": None,
        }

        def run_load(path: str) -> None:
            nonlocal collected, chain
            load_collector = EvidenceCollector(
                path, collector_id=f"{self.collector_id}-load-test",
                data_kind="synthetic")
            try:
                for index in range(records):
                    call_started = time.perf_counter()
                    outcome = load_collector.append_isolated(
                        payload(index), source=source_text,
                        record_id=f"load-{index:06d}")
                    latencies.record(
                        time.perf_counter() - call_started)
                    if outcome["collected"]:
                        collected += 1
                    else:
                        gaps.append(outcome["gap"])
                verified = load_collector.verify_chain(
                    expected_count=collected)
                chain = {
                    "status": "ok",
                    "reason": None,
                    "valid": verified["valid"],
                    "checked": verified["checked"],
                    "detail": verified["detail"],
                }
            finally:
                load_collector.close()

        usage_before = _process_usage()
        started = time.perf_counter()
        if store == "memory":
            run_load(":memory:")
        else:
            with tempfile.TemporaryDirectory(
                    prefix="evidence-load-") as tmp:
                run_load(tmp)
        duration = time.perf_counter() - started
        usage_after = _process_usage()

        failed = records - collected
        total_bytes = collected * record_bytes
        if duration > 0 and collected:
            throughput = {
                "status": "ok",
                "reason": None,
                "window_seconds": duration,
                "records_per_second": collected / duration,
                "bytes_per_second": total_bytes / duration,
            }
        else:
            throughput = {
                "status": "unavailable",
                "reason": ("no records were collected under load"
                           if not collected else
                           "load window measured as zero seconds"),
                "window_seconds": duration,
                "records_per_second": None,
                "bytes_per_second": None,
            }
        if baseline_result["status"] == "ok":
            delta = duration - baseline_result["duration_seconds"]
            overhead: dict[str, Any] = {
                "status": "ok",
                "reason": None,
                "delta_seconds": delta,
                "delta_per_record_seconds": delta / records,
                "collector_to_baseline_ratio": (
                    duration / baseline_result["duration_seconds"]
                    if baseline_result["duration_seconds"] > 0
                    else None),
                "note": "delta is collector load time minus the "
                        "no-collector baseline, reported as "
                        "measured (noise can make small deltas "
                        "negative; it is not clamped to zero)",
            }
            if overhead["collector_to_baseline_ratio"] is None:
                overhead["ratio_reason"] = (
                    "baseline duration measured as zero seconds")
        else:
            overhead = {
                "status": "unavailable",
                "reason": "no baseline was measured, so collector "
                          "overhead above payload generation and "
                          "hashing is not available",
                "delta_seconds": None,
                "delta_per_record_seconds": None,
                "collector_to_baseline_ratio": None,
            }
        return {
            "status": "ok" if failed == 0 else "degraded",
            "data_kind": "synthetic",
            "measurement_label": (
                "synthetic load measurement in an isolated "
                "throwaway store; not a lab overhead figure"),
            "collector_id": self.collector_id,
            "store": store,
            "source": source_text,
            "records_requested": records,
            "records_collected": collected,
            "records_failed": failed,
            "record_bytes": record_bytes,
            "total_bytes_collected": total_bytes,
            "duration_seconds": duration,
            "append_latency_seconds": latencies.stats(
                "no load appends were measured"),
            "throughput": throughput,
            "baseline": baseline_result,
            "overhead": overhead,
            "process_cpu_seconds": (
                max(0.0, usage_after["cpu_seconds"]
                    - usage_before["cpu_seconds"])
                if usage_before and usage_after else None),
            "process_max_rss_bytes": (
                usage_after["max_rss_bytes"] if usage_after else None),
            "process_status": (
                "ok" if usage_after else
                "unavailable: resource.getrusage is not available "
                "on this platform"),
            "gaps": gaps,
            "chain_verification": chain,
            "evidence_store_unchanged": (
                self.count() == before_count
                and self.head_hash() == before_head),
            "limitations": [
                "Synthetic payloads in a throwaway store; figures "
                "must not be quoted as lab overhead.",
                ("In-memory store: disk and fsync cost of the lab "
                 "store are not included."
                 if store == "memory" else
                 "Temporary file store on this filesystem: lab "
                 "disk behaviour may differ."),
                "Process CPU/memory are whole-process figures.",
                "Baseline covers payload generation and hashing "
                "only; source/network cost is in neither figure.",
            ],
        }
