"""Continuous ingestion of exported log files.

Real tools (Wazuh manager, Suricata, Sysmon/Winlogbeat, Zeek, Linux
auth logs, firewall, Windows Events, Proxmox telemetry exports)
write or export log files; this service tails those files
and imports new entries into the event store through the existing
parsers in :mod:`soc.ingest`. It opens no network connection.

Behaviour that matters in a lab:

- Offsets are stored in SQLite per source, so a restart resumes
  where it stopped instead of re-importing everything (the store
  would dedupe anyway, but offsets keep it cheap).
- A missing file is ``unavailable`` with a plain reason. It is never
  reported as healthy and no data is invented for it.
- ``ok`` requires a fresh heartbeat: a recent poll AND a source
  file modified (or records imported) within
  ``heartbeat_max_age_seconds``. A merely readable but long-quiet
  file is ``stale``, and a future file timestamp is clock skew,
  not health.
- Rotation is detected by inode change or the file shrinking below
  the stored offset; reading then restarts from the beginning.
- A partial last line is held until its newline arrives, so a
  half-written entry is never parsed. Each poll reads at most
  ``max_chunk_bytes`` (8 MB by default); the rest waits for the next
  poll, which is the backpressure mechanism.
- Sysmon/Windows Event XML exports are whole documents, not
  append-only lines: when the file changes it is re-parsed in
  full and the store dedupes records already seen.
- Zeek TSV chunks after the first get the file's ``#`` header lines
  prepended, because the ``#fields`` header only exists at the top.
- In laboratory mode, records marked synthetic -- or a whole source
  marked synthetic -- are rejected and counted, never stored.
- Sources must be append-only line formats (JSON lines, EVE JSON,
  Zeek TSV/JSON, auth.log lines) or Sysmon XML. A JSON *array* file
  that is rewritten wholesale is not a tail-able source.
"""

from __future__ import annotations

import inspect
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .ingest import FORMATS, IngestContext, parse_log_text
from .mode import LABORATORY
from .monitoring import source_label, status_label

MAX_CHUNK_BYTES = 8 * 1024 * 1024
_MAX_XML_BYTES = 64 * 1024 * 1024

_SCHEMA = """
CREATE TABLE IF NOT EXISTS ingestion_offsets (
    source_name TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    inode INTEGER,
    offset INTEGER NOT NULL DEFAULT 0,
    updated TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ingestion_status (
    source_name TEXT PRIMARY KEY,
    format TEXT NOT NULL,
    path TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'unavailable',
    offset INTEGER NOT NULL DEFAULT 0,
    last_poll TEXT,
    last_imported INTEGER NOT NULL DEFAULT 0,
    total_imported INTEGER NOT NULL DEFAULT 0,
    total_duplicates INTEGER NOT NULL DEFAULT 0,
    total_rejected INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT '',
    updated TEXT NOT NULL
);
"""


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_time(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _source_dict(source: Any) -> dict:
    if isinstance(source, dict):
        data = dict(source)
    else:
        data = {
            key: getattr(source, key, None)
            for key in ("name", "format", "path", "instance_id",
                        "exercise_id", "synthetic")
        }
    name = str(data.get("name") or "").strip()
    fmt = str(data.get("format") or "").strip().lower()
    path = str(data.get("path") or "").strip()
    if not name:
        raise ValueError("ingestion source needs a name")
    if fmt not in FORMATS:
        raise ValueError(
            f"ingestion source {name!r} format must be one of "
            + ", ".join(FORMATS)
        )
    if not path:
        raise ValueError(f"ingestion source {name!r} needs a file path")
    return {
        "name": name,
        "format": fmt,
        "path": path,
        "instance_id": (str(data["instance_id"]).strip()
                        if data.get("instance_id") else None),
        "exercise_id": (str(data["exercise_id"]).strip()
                        if data.get("exercise_id") else None),
        "synthetic": bool(data.get("synthetic", False)),
    }


class IngestionService:
    """Tail configured log files into the event store."""

    name = "ingestion"
    mock = False

    def __init__(
        self,
        db_path: str | Path,
        store: Any,
        sources: Any,
        mode: Any = "development",
        role_map_provider: Any = None,
        correlation: Any = None,
        default_instance_id: str | None = None,
        default_exercise_id: str | None = None,
        max_chunk_bytes: int = MAX_CHUNK_BYTES,
        heartbeat_max_age_seconds: float = 900,
    ) -> None:
        if store is None or not hasattr(store, "insert_many"):
            raise ValueError(
                "ingestion needs an event store with insert_many()"
            )
        if (
            isinstance(max_chunk_bytes, bool)
            or not isinstance(max_chunk_bytes, int)
            or max_chunk_bytes < 1024
        ):
            raise ValueError("max_chunk_bytes must be at least 1024")
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.store = store
        self.mode = getattr(mode, "mode", mode) or "development"
        self.sources = [_source_dict(source) for source in (sources or [])]
        names = [source["name"] for source in self.sources]
        if len(names) != len(set(names)):
            raise ValueError("ingestion source names must be unique")
        self.role_map_provider = role_map_provider
        self.correlation = correlation
        self.default_instance_id = default_instance_id
        self.default_exercise_id = default_exercise_id
        if (isinstance(heartbeat_max_age_seconds, bool)
                or not isinstance(heartbeat_max_age_seconds, (int, float))
                or heartbeat_max_age_seconds <= 0):
            raise ValueError(
                "heartbeat_max_age_seconds must be a positive number")
        self.heartbeat_max_age_seconds = float(heartbeat_max_age_seconds)
        self.max_chunk_bytes = max_chunk_bytes
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.executescript(_SCHEMA)
        self._db.commit()
        self._status: dict[str, dict] = {}
        for source in self.sources:
            self._status[source["name"]] = self._load_status(source)
        self._thread: threading.Thread | None = None
        self._last_loop_error: str | None = None
        self._stop_event = threading.Event()
        self._thread_stores: dict[int, Any] = {}

    def _store(self) -> Any:
        """Event store usable from the current thread.

        ``EventStore`` connections are bound to their creating
        thread, and ingestion polls from a background thread, so a
        file-backed store gets one connection per thread here.
        In-memory stores and test doubles are used as given.
        """
        path = getattr(self.store, "path", None)
        if path is None or str(path) == ":memory:":
            return self.store
        ident = threading.get_ident()
        with self._lock:
            store = self._thread_stores.get(ident)
            if store is None:
                from .storage import EventStore

                store = EventStore(path)
                self._thread_stores[ident] = store
            return store

    def close(self) -> None:
        self.stop()
        with self._lock:
            for store in self._thread_stores.values():
                try:
                    store.close()
                except Exception:
                    pass
            self._thread_stores.clear()
            self._db.close()

    def __enter__(self) -> "IngestionService":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- status persistence -----------------------------------------

    def _load_status(self, source: dict) -> dict:
        row = self._db.execute(
            "SELECT * FROM ingestion_status WHERE source_name = ?",
            (source["name"],),
        ).fetchone()
        offset_row = self._db.execute(
            "SELECT offset FROM ingestion_offsets WHERE source_name = ?",
            (source["name"],),
        ).fetchone()
        status = {
            "name": source["name"],
            "format": source["format"],
            "path": source["path"],
            "state": "unavailable",
            "offset": int(offset_row["offset"]) if offset_row else 0,
            "last_poll": None,
            "last_imported": 0,
            "total_imported": 0,
            "total_duplicates": 0,
            "total_rejected": 0,
            "detail": "not polled yet",
            "mock": False,
            "last_heartbeat": None,
            "heartbeat_age_seconds": None,
            "clock_skew": False,
        }
        if row is not None:
            status.update({
                "state": row["state"],
                "last_poll": row["last_poll"],
                "last_imported": int(row["last_imported"]),
                "total_imported": int(row["total_imported"]),
                "total_duplicates": int(row["total_duplicates"]),
                "total_rejected": int(row["total_rejected"]),
                "detail": row["detail"],
            })
        return status

    def _save(self, source: dict, inode: int | None) -> None:
        status = self._status[source["name"]]
        now = _now_text()
        with self._db:
            self._db.execute(
                "INSERT INTO ingestion_offsets (source_name, path, "
                "inode, offset, updated) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(source_name) DO UPDATE SET path = "
                "excluded.path, inode = excluded.inode, offset = "
                "excluded.offset, updated = excluded.updated",
                (source["name"], source["path"], inode,
                 status["offset"], now),
            )
            self._db.execute(
                "INSERT INTO ingestion_status (source_name, format, "
                "path, state, offset, last_poll, last_imported, "
                "total_imported, total_duplicates, total_rejected, "
                "detail, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, "
                "?, ?, ?) ON CONFLICT(source_name) DO UPDATE SET "
                "format = excluded.format, path = excluded.path, "
                "state = excluded.state, offset = excluded.offset, "
                "last_poll = excluded.last_poll, last_imported = "
                "excluded.last_imported, total_imported = "
                "excluded.total_imported, total_duplicates = "
                "excluded.total_duplicates, total_rejected = "
                "excluded.total_rejected, detail = excluded.detail, "
                "updated = excluded.updated",
                (
                    source["name"], source["format"], source["path"],
                    status["state"], status["offset"], status["last_poll"],
                    status["last_imported"], status["total_imported"],
                    status["total_duplicates"], status["total_rejected"],
                    status["detail"], now,
                ),
            )

    def _effective_status(self, source: dict) -> dict:
        """Stored status with heartbeat freshness applied now."""
        status = dict(self._status[source["name"]])
        now = datetime.now(timezone.utc)
        heartbeat = _parse_time(status.get("last_heartbeat"))
        try:
            mtime = datetime.fromtimestamp(
                Path(source["path"]).stat().st_mtime, tz=timezone.utc)
        except FileNotFoundError:
            # Deleted/rotated away since the last poll: disconnected
            # now, not "ok" until the next poll notices.
            mtime = None
            if status["state"] != "unavailable":
                status["state"] = "unavailable"
                status["detail"] = (
                    f"log file not found: {source['path']} "
                    "(disconnected; it was present at the last poll)"
                )
        except OSError as exc:
            mtime = None
            if status["state"] in ("ok", "stale", "degraded"):
                status["state"] = "error"
                status["detail"] = f"cannot check log file: {exc.strerror}"
        if mtime is not None and (heartbeat is None or mtime > heartbeat):
            heartbeat = mtime
        status["last_heartbeat"] = (
            heartbeat.isoformat() if heartbeat else None)
        status["heartbeat_age_seconds"] = (
            round((now - heartbeat).total_seconds(), 1)
            if heartbeat else None)
        status["clock_skew"] = bool(heartbeat and heartbeat > now)
        if status["state"] == "ok":
            poll_at = _parse_time(status.get("last_poll"))
            stale_reasons = []
            if poll_at is None or (now - poll_at).total_seconds() \
                    > self.heartbeat_max_age_seconds:
                stale_reasons.append("no fresh poll heartbeat")
            if heartbeat is None:
                stale_reasons.append("no source heartbeat")
            elif heartbeat > now:
                stale_reasons.append(
                    "source timestamp is in the future (clock skew)")
            elif (now - heartbeat).total_seconds() \
                    > self.heartbeat_max_age_seconds:
                stale_reasons.append(
                    "source file has not changed within "
                    f"{self.heartbeat_max_age_seconds:g} seconds")
            if stale_reasons:
                status["state"] = "stale"
                status["detail"] = (
                    status.get("detail", "")
                    + "; stale: " + "; ".join(stale_reasons)).strip("; ")
        status["connected"] = status["state"] in ("ok", "stale", "degraded")
        status["state_label"] = status_label(status["state"])
        status["status"] = status["state"]
        status["status_label"] = status["state_label"]
        status["source"] = source["format"]
        status["source_label"] = source_label(source["format"])
        status["category"] = source["format"]
        status["category_label"] = (
            f"{source_label(source['format'])} log ingestion")
        return status

    def status(self) -> list[dict]:
        """Per-source status; safe to call from an API handler."""
        with self._lock:
            return [self._effective_status(s) for s in self.sources]

    def health(self) -> dict:
        """Aggregate health; never raises, never claims mock data."""
        sources = self.status()
        if not sources:
            return {
                "name": self.name,
                "status": "unavailable",
                "detail": "No ingestion sources are configured.",
                "mock": False,
                "connected": False,
                "status_label": "Unavailable",
                "source": "ingestion",
                "source_label": "Log ingestion",
                "sources": [],
            }
        states = {source["state"] for source in sources}
        if states == {"ok"} and not self._last_loop_error:
            status, connected = "healthy", True
        elif states & {"ok", "stale", "degraded"}:
            # Readable but stale heartbeat is degraded, not healthy
            # and not fully down.
            status, connected = "degraded", True
        else:
            status, connected = "down", False
        detail = "; ".join(
            f"{s['name']}: {s['state']} ({s['detail']})" for s in sources
        )
        if self._last_loop_error:
            detail += f"; ingestion loop error: {self._last_loop_error}"
            if status == "healthy":
                status = "degraded"
        return {
            "name": self.name,
            "status": status,
            "status_label": status_label(status),
            "source": "ingestion",
            "source_label": "Log ingestion",
            "last_loop_error": self._last_loop_error,
            "detail": detail,
            "mock": False,
            "connected": connected,
            "sources": sources,
        }

    def blind_spots(self) -> dict:
        """Configured sources with no fresh heartbeat right now.

        Derived only from per-source ingestion state: a source is
        a blind spot unless its effective state is ``ok`` (fresh
        poll and fresh file heartbeat). ``never_seen`` means it
        has imported nothing and has no heartbeat; other blind
        spots keep their state (``stale``/``unavailable``/
        ``degraded``/``error``) so the reason stays visible.
        Unconfigured telemetry sources are not listed here -- use
        ``soc.monitoring.detect_blind_spots`` over stored records
        with an explicit expected-source list for that question.
        """
        sources = self.status()
        entries = []
        for source in sources:
            state = source["state"]
            if state == "ok":
                spot_status = "reporting"
            elif not source.get("total_imported") \
                    and not source.get("last_poll"):
                # File mtime alone is not evidence anything was
                # ever imported from this source.
                spot_status = "never_seen"
            else:
                spot_status = state
            entries.append({
                "name": source["name"],
                "source": source["format"],
                "source_label": source["source_label"],
                "status": spot_status,
                "state": state,
                "blind_spot": spot_status != "reporting",
                "last_seen": source.get("last_heartbeat"),
                "age_seconds": source.get("heartbeat_age_seconds"),
                "record_count": source.get("total_imported", 0),
                "detail": source.get("detail", ""),
            })
        blind = [entry for entry in entries if entry["blind_spot"]]
        return {
            "checked_at": _now_text(),
            "max_age_seconds": self.heartbeat_max_age_seconds,
            "sources": entries,
            "blind_spots": blind,
            "blind_spot_count": len(blind),
            "reporting_count": len(entries) - len(blind),
        }

    def infrastructure_health(self) -> dict:
        """Health summary shape for the ingestion infrastructure.

        Same status vocabulary as
        ``soc.monitoring.infrastructure_health_summary``:
        ``healthy`` only when every configured source reports,
        ``degraded`` when some do, ``down`` when configured
        sources exist but none report, ``unknown`` when no
        sources are configured at all.
        """
        health = self.health()
        blind = self.blind_spots()
        if not self.sources:
            status = "unknown"
        elif blind["blind_spot_count"] == 0:
            status = "healthy"
        elif blind["reporting_count"] > 0:
            status = "degraded"
        else:
            status = "down"
        return {
            "status": status,
            "status_label": status_label(status),
            "checked_at": blind["checked_at"],
            "max_age_seconds": blind["max_age_seconds"],
            "configured_source_count": len(self.sources),
            "reporting_count": blind["reporting_count"],
            "blind_spot_count": blind["blind_spot_count"],
            "sources": blind["sources"],
            "blind_spots": blind["blind_spots"],
            "ingestion": health,
            "detail": health["detail"],
            "mock": False,
        }

    # -- role map / correlation helpers ------------------------------

    def _role_map(self, instance_id: str) -> dict:
        provider = self.role_map_provider
        if provider is None:
            return {}
        if isinstance(provider, dict):
            return dict(provider)
        if callable(provider):
            try:
                params = inspect.signature(provider).parameters
                takes_arg = any(
                    p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD,
                               p.VAR_POSITIONAL)
                    for p in params.values()
                )
            except (TypeError, ValueError):
                takes_arg = True
            result = provider(instance_id) if takes_arg else provider()
            if result is None:
                return {}
            if not isinstance(result, dict):
                raise ValueError(
                    "role_map_provider must return an object mapping "
                    "addresses/hostnames to roles"
                )
            return dict(result)
        raise ValueError(
            "role_map_provider must be an object or a callable; "
            f"got {type(provider).__name__}"
        )

    def _run_correlation(self, instance_id: str, exercise_id: str) -> Any:
        correlation = self.correlation
        if correlation is None or correlation is False:
            return None
        if correlation is True:
            from .correlation import run_correlation_incremental

            return run_correlation_incremental(
                self._store(), instance_id, exercise_id)
        runner = getattr(correlation, "run_correlation", None)
        if callable(runner):
            return runner(self._store(), instance_id, exercise_id)
        if callable(correlation):
            return correlation(self._store(), instance_id, exercise_id)
        return None

    # -- polling ------------------------------------------------------

    def _stored_offset(self, source: dict) -> tuple[int, int | None]:
        row = self._db.execute(
            "SELECT inode, offset FROM ingestion_offsets "
            "WHERE source_name = ?",
            (source["name"],),
        ).fetchone()
        if row is None:
            return 0, None
        return int(row["offset"]), row["inode"]

    def _import_text(
        self, source: dict, text: str, instance_id: str, exercise_id: str
    ) -> dict:
        """Parse and store one chunk; returns counts and reasons."""
        laboratory = self.mode == LABORATORY
        ctx = IngestContext(
            instance_id=instance_id,
            exercise_id=exercise_id,
            role_map=self._role_map(instance_id),
            synthetic=bool(source["synthetic"]) and not laboratory,
        )
        result = parse_log_text(text, source["format"], ctx)
        reasons = [
            f"line {entry.line}: {entry.reason}"
            for entry in result.rejected
        ]
        rejected = len(result.rejected)
        records = []
        for record in result.records:
            if laboratory and (
                source["synthetic"] or record.get("synthetic") is True
            ):
                rejected += 1
                if len(reasons) < 5:
                    reasons.append(
                        "synthetic record rejected in laboratory mode"
                    )
                continue
            records.append(record)
        outcome = (
            self._store().insert_many(records)
            if records
            else {"imported": 0, "duplicates": 0, "rejected": []}
        )
        store_rejected = list(outcome.get("rejected") or [])
        rejected += len(store_rejected)
        reasons.extend(store_rejected[: max(0, 5 - len(reasons))])
        return {
            "imported": int(outcome.get("imported", 0)),
            "duplicates": int(outcome.get("duplicates", 0)),
            "rejected": rejected,
            "rejected_reasons": reasons[:5],
            "rejected_reasons_truncated": rejected > len(reasons[:5]),
        }

    def _poll_source(self, source: dict) -> dict:
        status = self._status[source["name"]]
        status["last_poll"] = _now_text()
        status["last_imported"] = 0
        result = {
            "name": source["name"],
            "format": source["format"],
            "path": source["path"],
            "state": "unavailable",
            "imported": 0,
            "duplicates": 0,
            "rejected": 0,
            "rejected_reasons": [],
            "detail": "",
            "mock": False,
        }
        instance_id = source["instance_id"] or self.default_instance_id
        exercise_id = source["exercise_id"] or self.default_exercise_id
        path = Path(source["path"])
        try:
            stat = path.stat()
        except FileNotFoundError:
            status["state"] = "unavailable"
            status["detail"] = (
                f"log file not found: {source['path']} (the source "
                "tool has not written it yet, or the path is wrong)"
            )
            result.update(state="unavailable", detail=status["detail"])
            self._save(source, None)
            return result
        except OSError as exc:
            status["state"] = "error"
            status["detail"] = f"cannot check log file: {exc.strerror}"
            result.update(state="error", detail=status["detail"])
            self._save(source, None)
            return result
        if not path.is_file():
            status["state"] = "error"
            status["detail"] = f"{source['path']} is not a regular file"
            result.update(state="error", detail=status["detail"])
            self._save(source, stat.st_ino)
            return result
        if not instance_id or not exercise_id:
            status["state"] = "error"
            status["detail"] = (
                "instance_id and exercise_id are required (on the "
                "source or as service defaults) before records can "
                "be imported"
            )
            result.update(state="error", detail=status["detail"])
            self._save(source, stat.st_ino)
            return result

        offset, inode = self._stored_offset(source)
        if inode is not None and inode != stat.st_ino:
            offset = 0  # rotated: a new file replaced the old one
        if stat.st_size < offset:
            offset = 0  # truncated or rotated in place

        try:
            counts, new_offset, detail = self._read_and_import(
                source, path, stat.st_size, offset,
                instance_id, exercise_id,
            )
        except Exception as exc:
            status["state"] = "error"
            status["detail"] = f"ingestion failed: {exc}"
            status["offset"] = offset
            result.update(state="error", detail=status["detail"])
            self._save(source, stat.st_ino)
            return result

        now = datetime.now(timezone.utc)
        heartbeat = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
        if counts["imported"]:
            heartbeat = max(heartbeat, now)
        status["last_heartbeat"] = heartbeat.isoformat()
        status["clock_skew"] = heartbeat > now
        heartbeat_age = (now - heartbeat).total_seconds()
        if heartbeat > now:
            state = "stale"
            detail += ("; source timestamp is in the future "
                       "(clock skew), so health is not claimed")
        elif heartbeat_age > self.heartbeat_max_age_seconds:
            state = "stale"
            detail += (
                "; file is readable but its heartbeat is stale "
                f"({int(heartbeat_age)}s old, limit "
                f"{self.heartbeat_max_age_seconds:g}s)")
        else:
            state = "ok"
        status["state"] = state
        status["offset"] = new_offset
        status["detail"] = detail
        status["last_imported"] = counts["imported"]
        status["total_imported"] += counts["imported"]
        status["total_duplicates"] += counts["duplicates"]
        status["total_rejected"] += counts["rejected"]
        result.update(
            state=state, detail=detail, offset=new_offset, **counts
        )

        if counts["rejected"] and status["state"] == "ok":
            # Lines were dropped: readable is not the same as clean.
            status["state"] = "degraded"
            result["state"] = "degraded"
            status["detail"] += (
                "; degraded: rejected line(s) were not imported, "
                "see rejected_reasons")
            result["detail"] = status["detail"]
        if counts["imported"] and self.correlation:
            try:
                correlation = self._run_correlation(
                    instance_id, exercise_id
                )
                if isinstance(correlation, dict):
                    result["correlation"] = {
                        key: correlation.get(key)
                        for key in ("alerts_created", "duplicates",
                                    "status", "detail", "rejected")
                        if key in correlation
                    }
                    if correlation.get("rejected"):
                        raise RuntimeError(
                            "correlation alerts were rejected by the "
                            "store; see correlation.rejected")
                elif correlation is None:
                    raise RuntimeError(
                        "correlation is configured but produced no "
                        "result")
            except Exception as exc:
                # Imported but not correlated is degraded, not ok:
                # alerts a person expects may simply not exist.
                result["correlation_error"] = str(exc)
                if status["state"] in ("ok", "degraded"):
                    status["state"] = "degraded"
                    result["state"] = "degraded"
                status["detail"] += f"; correlation failed: {exc}"
                result["detail"] = status["detail"]
        result["connected"] = result["state"] in ("ok", "stale", "degraded")
        result["state_label"] = status_label(result["state"])
        result["status"] = result["state"]
        result["status_label"] = result["state_label"]
        result["source"] = source["format"]
        result["source_label"] = source_label(source["format"])
        self._save(source, stat.st_ino)
        return result

    def _read_and_import(
        self,
        source: dict,
        path: Path,
        size: int,
        offset: int,
        instance_id: str,
        exercise_id: str,
    ) -> tuple[dict, int, str]:
        empty = {"imported": 0, "duplicates": 0, "rejected": 0,
                 "rejected_reasons": []}
        with path.open("rb") as handle:
            if source["format"] in ("sysmon", "windows"):
                head = handle.read(512)
                if head.lstrip().startswith(b"<"):
                    return self._import_xml_export(
                        source, handle, size, offset,
                        instance_id, exercise_id,
                    )
                handle.seek(0)
            if size == offset:
                return empty, offset, "up to date; no new log data"
            handle.seek(offset)
            chunk = handle.read(self.max_chunk_bytes)
        if not chunk:
            return empty, offset, "up to date; no new log data"
        last_newline = chunk.rfind(b"\n")
        if last_newline < 0:
            if len(chunk) >= self.max_chunk_bytes:
                raise ValueError(
                    "a single log line is longer than "
                    f"{self.max_chunk_bytes} bytes; refusing to parse "
                    "a partial entry"
                )
            return (
                empty, offset,
                "waiting for a complete line (partial line held)",
            )
        consumed = chunk[: last_newline + 1]
        text = consumed.decode("utf-8", errors="replace")
        if source["format"] == "zeek" and offset > 0 \
                and not text.lstrip().startswith("#"):
            header = self._zeek_header(path)
            if header:
                text = header + text
        counts = self._import_text(source, text, instance_id, exercise_id)
        new_offset = offset + len(consumed)
        remaining = size - new_offset
        detail = (
            f"imported {counts['imported']} new record(s), "
            f"{counts['duplicates']} duplicate(s), "
            f"{counts['rejected']} rejected"
        )
        if remaining > 0:
            detail += f"; {remaining} byte(s) left for the next poll"
        return counts, new_offset, detail

    def _zeek_header(self, path: Path) -> str:
        try:
            with path.open("rb") as handle:
                head = handle.read(65536).decode("utf-8", errors="replace")
        except OSError:
            return ""
        lines = []
        for line in head.splitlines():
            if line.startswith("#"):
                lines.append(line)
            else:
                break
        return "\n".join(lines) + "\n" if lines else ""

    def _import_xml_export(
        self,
        source: dict,
        handle: Any,
        size: int,
        offset: int,
        instance_id: str,
        exercise_id: str,
    ) -> tuple[dict, int, str]:
        empty = {"imported": 0, "duplicates": 0, "rejected": 0,
                 "rejected_reasons": []}
        if size == offset:
            return empty, offset, "up to date; XML export unchanged"
        if size > _MAX_XML_BYTES:
            raise ValueError(
                "XML event export is larger than 64 MB; split it "
                "and import in parts"
            )
        handle.seek(0)
        text = handle.read().decode("utf-8", errors="replace")
        counts = self._import_text(source, text, instance_id, exercise_id)
        detail = (
            "re-parsed changed XML export: "
            f"{counts['imported']} new record(s), "
            f"{counts['duplicates']} duplicate(s), "
            f"{counts['rejected']} rejected"
        )
        return counts, size, detail

    def poll_once(self) -> dict:
        """Poll every source once; returns per-source and total counts."""
        with self._lock:
            results = [self._poll_source(source) for source in self.sources]
        for result in results:
            result.setdefault(
                "connected",
                result["state"] in ("ok", "stale", "degraded"))
            result.setdefault("state_label", status_label(result["state"]))
            result.setdefault("status", result["state"])
            result.setdefault("status_label", result["state_label"])
            result.setdefault("source", result["format"])
            result.setdefault(
                "source_label", source_label(result["format"]))
        return {
            "sources": results,
            "imported": sum(r["imported"] for r in results),
            "duplicates": sum(r["duplicates"] for r in results),
            "rejected": sum(r["rejected"] for r in results),
            "mock": False,
        }

    # -- background loop ----------------------------------------------

    def run_forever(
        self,
        stop_event: threading.Event | None = None,
        poll_seconds: float = 5.0,
    ) -> None:
        """Poll until ``stop_event`` is set. Blocks the calling thread."""
        if poll_seconds <= 0:
            raise ValueError("poll_seconds must be above zero")
        stop = stop_event if stop_event is not None else self._stop_event
        while not stop.is_set():
            try:
                self.poll_once()
                self._last_loop_error = None
            except Exception as exc:
                # Per-source failures are recorded in status; the
                # loop itself must survive one bad poll, but the
                # failure is surfaced in health(), never swallowed.
                self._last_loop_error = str(exc)
            stop.wait(poll_seconds)

    def start(self, poll_seconds: float = 5.0) -> threading.Thread:
        """Start polling in a background thread (for API use)."""
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        self._stop_event = threading.Event()
        self._thread = threading.Thread(
            target=self.run_forever,
            args=(self._stop_event, poll_seconds),
            name="soc-ingestion",
            daemon=True,
        )
        self._thread.start()
        return self._thread

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)
        self._thread = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()
