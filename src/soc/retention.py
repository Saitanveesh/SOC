"""Retention policy, storage statistics and event archival.

The SOC database grows with every exercise. This module is the
controlled way to shrink it:

- A retention *policy* is a plain dict mapping a record kind to the
  number of days to keep it, or ``None`` to keep it forever.
  ``DEFAULT_POLICY`` keeps endpoint/network events for 180 days and
  security alerts for 365 days. Evidence, audit records and
  incidents are **never** auto-deleted: a policy that tries to give
  them a finite lifetime is refused, not silently applied.
- ``storage_stats`` reports database/WAL size, per-table row counts
  and free disk space, with warn/critical thresholds so the console
  or a health check can warn before the disk fills.
- ``archive_old_events`` exports events older than the policy into
  a gzipped JSONL archive with a manifest sidecar (counts, SHA-256,
  time range, schema), re-reads and verifies the archive, and only
  then deletes the archived rows. It is a dry run by default: the
  report says exactly what would happen and nothing is written or
  deleted until ``dry_run=False`` is passed explicitly.

Safety rules that are not configurable:

- Events referenced by an incident (``incidents.alert_id``) are
  never archived away from under that incident, whatever their age.
  They are counted as ``protected_by_incident`` in the report.
- Alert acknowledgement rows (``platform_alert_status``) for
  archived alerts are removed in the same transaction, so no
  orphan state is left behind.
- Deletion happens in one transaction, by exact event ID, after
  the archive file has been verified byte-for-byte against the
  manifest hash and line-by-line against the selected IDs. If
  verification fails, nothing is deleted.

Timestamps are compared as parsed datetimes, not text, so stored
offsets cannot shift a record across the cutoff. Records whose
timestamp cannot be parsed are never deleted; they are counted as
``unparseable_timestamp`` for a human to look at.

Standard library only, offline. All SQL values are bound
parameters; table names come from a fixed allowlist in this module
or from ``sqlite_master`` with quoted identifiers.
"""

from __future__ import annotations

import gzip
import math
import hashlib
import json
import os
import shutil
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ARCHIVE_SCHEMA = "soc-event-archive/1"
MANIFEST_SCHEMA = "soc-event-archive-manifest/1"

EVENT_KINDS = ("endpoint_event", "network_event", "security_alert")
# Kinds that must never be auto-deleted. They may appear in a policy
# only with value None ("keep forever"), which is also the default.
NEVER_DELETE_KINDS = ("evidence", "audit", "incidents")

DEFAULT_POLICY: dict[str, int | None] = {
    "endpoint_event": 180,
    "network_event": 180,
    "security_alert": 365,
    "evidence": None,
    "audit": None,
    "incidents": None,
}

DEFAULT_THRESHOLDS: dict[str, float] = {
    # Free-disk percentages: warn below the first, critical below
    # the second.
    "disk_free_warn_percent": 20.0,
    "disk_free_critical_percent": 10.0,
    # Database file size ceilings in bytes (1 GiB warn, 4 GiB
    # critical by default; a lab database should stay far below).
    "db_warn_bytes": float(1 << 30),
    "db_critical_bytes": float(4 << 30),
}

_BUSY_TIMEOUT_MS = 5000
_DELETE_BATCH = 500


def validate_policy(policy: dict | None) -> dict[str, int | None]:
    """Merge ``policy`` over the defaults, refusing unsafe values.

    Returns the effective policy. Raises ValueError for unknown
    kinds, non-positive day counts, or any attempt to auto-delete
    evidence, audit records or incidents.
    """
    effective = dict(DEFAULT_POLICY)
    if policy is None:
        return effective
    if not isinstance(policy, dict):
        raise ValueError("retention policy must be a dict of kind -> days")
    for kind, days in policy.items():
        if kind not in DEFAULT_POLICY:
            raise ValueError(
                f"unknown retention kind {kind!r}; known kinds: "
                + ", ".join(sorted(DEFAULT_POLICY))
            )
        if days is None:
            effective[kind] = None
            continue
        if isinstance(days, bool) or not isinstance(days, int) or days < 1:
            raise ValueError(
                f"retention days for {kind!r} must be a positive whole "
                "number of days, or None to keep forever"
            )
        if kind in NEVER_DELETE_KINDS:
            raise ValueError(
                f"{kind} records are never auto-deleted; the policy "
                f"for {kind!r} must stay None"
            )
        effective[kind] = days
    return effective


def _parse_now(now: datetime | str | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, str):
        try:
            now = datetime.fromisoformat(now.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"now is not an ISO timestamp: {now!r}") from None
    if not isinstance(now, datetime):
        raise ValueError("now must be a datetime or ISO timestamp text")
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _require_db(db_path: str | Path) -> Path:
    path = Path(db_path)
    if str(path) == ":memory:":
        raise ValueError("retention needs a database file, not :memory:")
    if not path.is_file():
        raise ValueError(f"database file not found: {path}")
    return path


def _connect(path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    if read_only:
        db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    else:
        db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
    return db


def _table_names(db: sqlite3.Connection) -> list[str]:
    return [
        row[0]
        for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
    ]


def _table_counts(db: sqlite3.Connection) -> dict[str, int]:
    counts: dict[str, int] = {}
    for name in _table_names(db):
        quoted = '"' + name.replace('"', '""') + '"'
        counts[name] = int(
            db.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0]
        )
    return counts


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def storage_stats(
    db_path: str | Path, thresholds: dict | None = None
) -> dict:
    """Database size, table counts, disk space and threshold level.

    ``level`` is ``"ok"``, ``"warn"`` or ``"critical"``; ``reasons``
    explains every threshold that fired, in plain words.
    """
    path = _require_db(db_path)
    limits = dict(DEFAULT_THRESHOLDS)
    if thresholds is not None:
        if not isinstance(thresholds, dict):
            raise ValueError("thresholds must be a dict")
        for key, value in thresholds.items():
            if key not in DEFAULT_THRESHOLDS:
                raise ValueError(f"unknown storage threshold {key!r}")
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"threshold {key!r} must be a number")
            if not math.isfinite(value) or value < 0:
                raise ValueError(
                    f"threshold {key!r} must be a finite number, 0 or more"
                )
            limits[key] = float(value)
    try:
        db = _connect(path, read_only=True)
        try:
            tables = _table_counts(db)
            page_count = int(db.execute("PRAGMA page_count").fetchone()[0])
            page_size = int(db.execute("PRAGMA page_size").fetchone()[0])
            freelist = int(db.execute("PRAGMA freelist_count").fetchone()[0])
            journal_mode = str(
                db.execute("PRAGMA journal_mode").fetchone()[0]
            ).lower()
            user_version = int(db.execute("PRAGMA user_version").fetchone()[0])
        finally:
            db.close()
    except sqlite3.Error as exc:
        raise ValueError(
            f"{path} is not a readable SQLite database ({exc})"
        ) from None

    db_bytes = _file_size(path)
    wal_bytes = _file_size(Path(str(path) + "-wal"))
    shm_bytes = _file_size(Path(str(path) + "-shm"))
    usage = shutil.disk_usage(path.resolve().parent)
    free_percent = (100.0 * usage.free / usage.total) if usage.total else 0.0

    reasons: list[str] = []
    level = "ok"

    def escalate(new_level: str, reason: str) -> None:
        nonlocal level
        reasons.append(reason)
        if new_level == "critical" or level == "ok":
            level = new_level

    if free_percent < limits["disk_free_critical_percent"]:
        escalate(
            "critical",
            f"only {free_percent:.1f}% of the disk is free "
            f"(critical below {limits['disk_free_critical_percent']:.0f}%)",
        )
    elif free_percent < limits["disk_free_warn_percent"]:
        escalate(
            "warn",
            f"only {free_percent:.1f}% of the disk is free "
            f"(warn below {limits['disk_free_warn_percent']:.0f}%)",
        )
    if db_bytes >= limits["db_critical_bytes"]:
        escalate(
            "critical",
            f"database file is {db_bytes} bytes "
            f"(critical at {int(limits['db_critical_bytes'])} bytes)",
        )
    elif db_bytes >= limits["db_warn_bytes"]:
        escalate(
            "warn",
            f"database file is {db_bytes} bytes "
            f"(warn at {int(limits['db_warn_bytes'])} bytes)",
        )

    return {
        "db_path": str(path),
        "db_bytes": db_bytes,
        "wal_bytes": wal_bytes,
        "shm_bytes": shm_bytes,
        "total_db_bytes": db_bytes + wal_bytes + shm_bytes,
        "page_count": page_count,
        "page_size": page_size,
        "freelist_pages": freelist,
        "reclaimable_bytes": freelist * page_size,
        "journal_mode": journal_mode,
        "user_version": user_version,
        "tables": tables,
        "total_rows": sum(tables.values()),
        "disk_total_bytes": usage.total,
        "disk_free_bytes": usage.free,
        "disk_free_percent": round(free_percent, 2),
        "thresholds": limits,
        "level": level,
        "reasons": reasons,
    }


def _fsync(path: Path) -> None:
    """Flush a file (or directory) so a power loss after the rows
    are deleted cannot also lose the archive that replaced them."""
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_archive(
    archive_path: str | Path,
    manifest_path: str | Path | None = None,
) -> dict:
    """Re-read an archive and check it against its manifest.

    Returns a report with ``ok``/``errors`` plus the event IDs found
    (``event_ids``), so the caller can prove the archive holds
    exactly the rows it is about to delete.
    """
    path = Path(archive_path)
    if not path.is_file():
        raise ValueError(f"archive file not found: {path}")
    sidecar = (
        Path(manifest_path) if manifest_path is not None
        else path.with_name(path.name + ".manifest.json")
    )
    errors: list[str] = []
    event_ids: list[str] = []
    by_kind: dict[str, int] = {}
    try:
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                entry = json.loads(line)
                if not isinstance(entry, dict) or entry.get("schema") != ARCHIVE_SCHEMA:
                    errors.append("archive line has an unknown schema")
                    break
                record = entry.get("record")
                if not isinstance(record, dict):
                    record = {}
                event_id = record.get("event_id") or record.get("alert_id")
                if not event_id:
                    errors.append("archive line has no event/alert id")
                    break
                event_ids.append(str(event_id))
                kind = str(entry.get("kind") or record.get("kind") or "")
                by_kind[kind] = by_kind.get(kind, 0) + 1
    except (OSError, ValueError) as exc:
        errors.append(f"archive cannot be read back: {exc}")
    manifest: dict | None = None
    if sidecar.is_file():
        try:
            manifest = json.loads(sidecar.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            errors.append(f"archive manifest is unreadable: {exc}")
    else:
        errors.append(f"archive manifest not found: {sidecar}")
    if manifest is not None and not isinstance(manifest, dict):
        errors.append("archive manifest is not a JSON object")
    if isinstance(manifest, dict):
        if manifest.get("schema") != MANIFEST_SCHEMA:
            errors.append("archive manifest has an unknown schema")
        if manifest.get("sha256") != _sha256_file(path):
            errors.append("archive hash does not match its manifest")
        if manifest.get("total") != len(event_ids):
            errors.append("archive line count does not match its manifest")
        if manifest.get("by_kind") != by_kind:
            errors.append("archive per-kind counts do not match its manifest")
    return {
        "ok": not errors,
        "archive": str(path),
        "manifest": str(sidecar),
        "total": len(event_ids),
        "by_kind": by_kind,
        "event_ids": event_ids,
        "errors": errors,
    }


def archive_old_events(
    db_path: str | Path,
    policy: dict | None = None,
    archive_dir: str | Path | None = None,
    *,
    dry_run: bool = True,
    now: datetime | str | None = None,
) -> dict:
    """Archive (then delete) events older than the retention policy.

    Dry run by default: returns the report and touches nothing.
    With ``dry_run=False`` and at least one candidate, writes
    ``soc-events-archive-<timestamp>.jsonl.gz`` plus its manifest
    into ``archive_dir``, verifies the archive, and only then
    deletes the archived rows in one transaction.
    """
    path = _require_db(db_path)
    effective = validate_policy(policy)
    moment = _parse_now(now)
    cutoffs = {
        kind: (moment - timedelta(days=days)).isoformat()
        for kind, days in effective.items()
        if kind in EVENT_KINDS and days is not None
    }
    report: dict[str, Any] = {
        "ok": True,
        "dry_run": bool(dry_run),
        "db_path": str(path),
        "now": moment.isoformat(),
        "policy": effective,
        "cutoffs": cutoffs,
        "candidates": 0,
        "by_kind": {},
        "time_range": {"earliest": None, "latest": None},
        "protected_by_incident": 0,
        "unparseable_timestamp": 0,
        "archived": 0,
        "deleted": 0,
        "alert_status_rows_deleted": 0,
        "archive": None,
        "manifest": None,
        "sha256": None,
    }
    if not cutoffs:
        report["note"] = "policy keeps every event kind forever; nothing to do"
        return report

    db = _connect(path, read_only=dry_run)
    try:
        tables = set(_table_names(db))
        if "events" not in tables:
            raise ValueError(f"{path} has no events table; not a SOC database")
        protected: set[str] = set()
        if "incidents" in tables:
            protected = {
                str(row[0])
                for row in db.execute(
                    "SELECT DISTINCT alert_id FROM incidents"
                ).fetchall()
            }
        kinds = sorted(cutoffs)
        placeholders = ", ".join("?" for _ in kinds)
        # Stream id/kind/timestamp only. Loading record_json for
        # every event (the old fetchall) made a dry run over a large
        # database hold the whole table in memory; record bodies are
        # fetched below for old candidates only.
        candidates: list[dict] = []
        # Safe SQL pre-filter so the (kind, timestamp) index does a
        # range scan instead of parsing every row in Python: a
        # candidate's instant is before the latest cutoff, and its
        # written date is at most a day ahead of that instant
        # (UTC offset < 24h), so a bound two days past the latest
        # cutoff cannot exclude a candidate. Exact cutoff/offset
        # handling still happens per row below. Non-date text is
        # included so unparseable rows are still counted.
        latest_cutoff = moment - timedelta(
            days=min(effective[kind] for kind in kinds))
        bound = (latest_cutoff + timedelta(days=2)).date().isoformat()
        cursor = db.execute(
            "SELECT event_id, kind, timestamp FROM events "
            f"WHERE kind IN ({placeholders}) "
            "AND (timestamp < ? OR timestamp NOT GLOB '[0-9]*') "
            "ORDER BY timestamp, event_id",
            [*kinds, bound],
        )
        for row in cursor:
            stamp = _parse_timestamp(row["timestamp"])
            if stamp is None:
                report["unparseable_timestamp"] += 1
                continue
            cutoff = moment - timedelta(days=effective[row["kind"]])
            if stamp >= cutoff:
                continue
            if row["event_id"] in protected:
                report["protected_by_incident"] += 1
                continue
            candidates.append(
                {"event_id": row["event_id"], "kind": row["kind"],
                 "timestamp": stamp}
            )
        selected: list[dict] = []
        for start in range(0, len(candidates), _DELETE_BATCH):
            batch = candidates[start:start + _DELETE_BATCH]
            marks = ", ".join("?" for _ in batch)
            bodies = {
                row["event_id"]: row["record_json"]
                for row in db.execute(
                    "SELECT event_id, record_json FROM events "
                    f"WHERE event_id IN ({marks})",
                    [item["event_id"] for item in batch],
                )
            }
            for item in batch:
                try:
                    record = json.loads(bodies[item["event_id"]])
                except (KeyError, ValueError):
                    report["unparseable_timestamp"] += 1
                    continue
                selected.append({**item, "record": record})
        by_kind: dict[str, int] = {}
        for item in selected:
            by_kind[item["kind"]] = by_kind.get(item["kind"], 0) + 1
        report["candidates"] = len(selected)
        report["by_kind"] = by_kind
        if selected:
            stamps = [item["timestamp"] for item in selected]
            report["time_range"] = {
                "earliest": min(stamps).isoformat(),
                "latest": max(stamps).isoformat(),
            }
        if dry_run or not selected:
            if not dry_run and not selected:
                report["note"] = "no events older than the policy; nothing archived"
            return report
        if archive_dir is None:
            raise ValueError(
                "archive_dir is required when dry_run=False; "
                "refusing to delete without an archive"
            )
        directory = Path(archive_dir)
        directory.mkdir(parents=True, exist_ok=True)
        stamp_text = moment.strftime("%Y%m%dT%H%M%SZ")
        archive = directory / (
            f"soc-events-archive-{stamp_text}-{uuid.uuid4().hex[:8]}.jsonl.gz"
        )
        if archive.resolve() == path.resolve():
            raise ValueError("archive path must differ from the database")
        tmp = archive.with_name(archive.name + ".tmp")
        manifest_path = archive.with_name(archive.name + ".manifest.json")
        manifest_tmp = manifest_path.with_name(manifest_path.name + ".tmp")
        try:
            with gzip.open(tmp, "wt", encoding="utf-8") as handle:
                for item in selected:
                    handle.write(
                        json.dumps(
                            {
                                "schema": ARCHIVE_SCHEMA,
                                "kind": item["kind"],
                                "timestamp": item["timestamp"].isoformat(),
                                "record": item["record"],
                            },
                            sort_keys=True,
                        )
                        + "\n"
                    )
            if os.name == "posix":
                os.chmod(tmp, 0o600)
            _fsync(tmp)
            os.replace(tmp, archive)
            manifest = {
                "schema": MANIFEST_SCHEMA,
                "created_at": moment.isoformat(),
                "archive_file": archive.name,
                "archive_schema": ARCHIVE_SCHEMA,
                "sha256": _sha256_file(archive),
                "size_bytes": archive.stat().st_size,
                "total": len(selected),
                "by_kind": by_kind,
                "time_range": report["time_range"],
                "policy": effective,
                "cutoffs": cutoffs,
                "source_file": path.name,
            }
            manifest_tmp.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(manifest_tmp, 0o600)
            _fsync(manifest_tmp)
            os.replace(manifest_tmp, manifest_path)
            _fsync(directory)
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            manifest_tmp.unlink(missing_ok=True)
            raise ValueError(f"writing the archive failed: {exc}") from None

        check = verify_archive(archive, manifest_path)
        selected_ids = [item["event_id"] for item in selected]
        if not check["ok"] or sorted(check["event_ids"]) != sorted(selected_ids):
            raise ValueError(
                "archive verification failed, nothing was deleted: "
                + ("; ".join(check["errors"]) or "archived IDs differ")
            )

        deleted = 0
        status_deleted = 0
        with db:  # one transaction: all rows or none
            for start in range(0, len(selected_ids), _DELETE_BATCH):
                batch = selected_ids[start:start + _DELETE_BATCH]
                marks = ", ".join("?" for _ in batch)
                if "platform_alert_status" in tables:
                    cursor = db.execute(
                        "DELETE FROM platform_alert_status "
                        f"WHERE alert_id IN ({marks})",
                        batch,
                    )
                    status_deleted += cursor.rowcount
                cursor = db.execute(
                    f"DELETE FROM events WHERE event_id IN ({marks})", batch
                )
                deleted += cursor.rowcount
        report.update(
            archived=len(selected),
            deleted=deleted,
            alert_status_rows_deleted=status_deleted,
            archive=str(archive),
            manifest=str(manifest_path),
            sha256=manifest["sha256"],
        )
        return report
    except sqlite3.Error as exc:
        raise ValueError(f"retention failed on {path}: {exc}") from None
    finally:
        db.close()
