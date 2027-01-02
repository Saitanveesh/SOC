"""Verified backup and restore of the SOC SQLite database.

This module is the file-level companion to ``Platform.backup`` /
``Platform.restore`` (which stay as they are for the running server).
It adds what an operator needs before trusting a backup:

- ``create_backup`` copies the database with the SQLite backup API
  (safe while the database is in WAL mode and while writers are
  active), writes it beside the destination first, verifies it, and
  only then renames it into place. A JSON manifest sidecar
  (``<backup>.manifest.json``) records the SHA-256 of the backup
  file, the row count of every table, the schema fingerprint, the
  SQLite ``user_version`` and the application version.
- ``verify_backup`` re-checks a backup file: SQLite integrity,
  foreign keys, and -- when the manifest sidecar is present -- the
  file hash, table counts, schema fingerprint and ``user_version``
  recorded at backup time. It returns a report; it never raises for
  a merely-corrupt file, so callers can show the plain reason.
- ``restore_backup`` verifies first and refuses a bad backup without
  touching the destination. It requires the manifest sidecar by
  default (``require_manifest=True``); deleting the manifest must
  not make a tampered file restorable. The restore itself goes through the
  SQLite backup API into a temporary file beside the destination,
  is verified again (integrity plus counts must match the backup),
  and is then renamed over the destination. Stale ``-wal``/``-shm``/
  ``-journal`` sidecars of the old database are removed so they can
  never be replayed over the restored file.

Stop the SOC server and the ingestion service before restoring over
a live database. ``restore_backup`` probes for an exclusive lock and
refuses while another connection holds the destination, but a
process that merely has the file open (the normal server state)
cannot be detected reliably -- the operator rule stands.

Everything is standard library only and offline. All SQL that names
a table uses a quoted identifier taken from ``sqlite_master``; values
are never interpolated.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MANIFEST_SUFFIX = ".manifest.json"
MANIFEST_SCHEMA = "soc-backup-manifest/1"
_BUSY_TIMEOUT_MS = 5000
MAX_MANIFEST_BYTES = 1024 * 1024


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _app_version() -> str | None:
    try:
        from . import __version__

        return str(__version__)
    except Exception:
        return None


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _connect(path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    if read_only:
        # as_uri() percent-encodes the path, so '?'/'#' in a file
        # name cannot smuggle URI parameters.
        db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    else:
        db = sqlite3.connect(path)
    db.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
    return db


def _table_counts(db: sqlite3.Connection) -> dict[str, int]:
    names = [
        row[0]
        for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
    ]
    counts: dict[str, int] = {}
    for name in names:
        quoted = '"' + name.replace('"', '""') + '"'
        counts[name] = int(
            db.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0]
        )
    return counts


def _schema_fingerprint(db: sqlite3.Connection) -> str:
    rows = db.execute(
        "SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()
    canonical = "\n".join("\x1f".join(str(part) for part in row) for row in rows)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _inspect(path: Path) -> dict:
    """Integrity, counts and schema facts about one database file.

    Raises ValueError with a plain message when the file is missing
    or is not a readable SQLite database at all. A readable database
    that fails integrity is reported in the returned dict instead.
    """
    if not path.is_file():
        raise ValueError(f"database file not found: {path}")
    try:
        db = _connect(path, read_only=True)
        try:
            rows = db.execute("PRAGMA integrity_check").fetchall()
            problems = [str(row[0]) for row in rows if row[0] != "ok"]
            fk_rows = db.execute("PRAGMA foreign_key_check").fetchall()
            if fk_rows:
                problems.append(f"{len(fk_rows)} foreign key violation(s)")
            counts = _table_counts(db)
            fingerprint = _schema_fingerprint(db)
            user_version = int(db.execute("PRAGMA user_version").fetchone()[0])
            journal_mode = str(
                db.execute("PRAGMA journal_mode").fetchone()[0]
            ).lower()
        finally:
            db.close()
    except sqlite3.Error as exc:
        raise ValueError(
            f"{path} is not a readable SQLite database ({exc})"
        ) from None
    return {
        "integrity_ok": not problems,
        "integrity_problems": problems[:10],
        "tables": counts,
        "total_rows": sum(counts.values()),
        "schema_sha256": fingerprint,
        "user_version": user_version,
        "journal_mode": journal_mode,
    }


def manifest_path_for(backup_path: str | Path) -> Path:
    path = Path(backup_path)
    return path.with_name(path.name + MANIFEST_SUFFIX)


def _fsync_file(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _restrict(path: Path) -> None:
    """Owner-only: a backup holds password hashes and MFA secrets,
    so it must not inherit a permissive umask (0644 by default)."""
    if os.name == "posix":
        os.chmod(path, 0o600)


def _fsync_dir(path: Path) -> None:
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create_backup(
    db_path: str | Path, dest: str | Path, *, overwrite: bool = False
) -> dict:
    """Back up ``db_path`` to ``dest`` plus a manifest sidecar.

    Refuses to overwrite an existing destination unless
    ``overwrite=True``. Returns the manifest dict (with ``backup``
    and ``manifest`` paths added).
    """
    source = Path(db_path)
    destination = Path(dest)
    if str(source) == ":memory:":
        raise ValueError("an in-memory database cannot be backed up")
    if not source.is_file():
        raise ValueError(f"database file not found: {source}")
    if destination.resolve() == source.resolve():
        raise ValueError("backup destination must differ from the database")
    if destination.exists() and not overwrite:
        raise ValueError(
            f"backup destination already exists: {destination} "
            "(pass overwrite=True to replace it)"
        )
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError(f"backup failed: {exc}") from None
    tmp = destination.with_name(
        destination.name + f".tmp-{uuid.uuid4().hex[:8]}"
    )
    manifest_tmp = tmp.with_name(tmp.name + MANIFEST_SUFFIX)
    try:
        src_db = _connect(source)
        try:
            target = _connect(tmp)
            try:
                # The backup API takes a consistent snapshot even in
                # WAL mode with active writers; a plain file copy
                # would not.
                src_db.backup(target)
                # A backup must be one self-contained file: fold any
                # WAL content in and leave journal mode at DELETE.
                target.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                target.execute("PRAGMA journal_mode = DELETE")
                target.commit()
            finally:
                target.close()
        finally:
            src_db.close()
        _restrict(tmp)
        _fsync_file(tmp)
        facts = _inspect(tmp)
        if not facts["integrity_ok"]:
            raise ValueError(
                "backup failed its own integrity check: "
                + "; ".join(facts["integrity_problems"])
            )
        manifest = {
            "schema": MANIFEST_SCHEMA,
            "created_at": _now_text(),
            "app_version": _app_version(),
            "source_file": source.name,
            "backup_file": destination.name,
            "sha256": _sha256_file(tmp),
            "size_bytes": tmp.stat().st_size,
            "user_version": facts["user_version"],
            "schema_sha256": facts["schema_sha256"],
            "tables": facts["tables"],
            "total_rows": facts["total_rows"],
            "integrity": "ok",
        }
        manifest_tmp.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        _restrict(manifest_tmp)
        _fsync_file(manifest_tmp)
        # Backup first, then its manifest: a crash between the two
        # leaves a backup without a manifest (verify still checks
        # integrity), never a manifest describing the wrong file.
        os.replace(tmp, destination)
        os.replace(manifest_tmp, manifest_path_for(destination))
        _fsync_dir(destination.parent)
    except ValueError:
        tmp.unlink(missing_ok=True)
        manifest_tmp.unlink(missing_ok=True)
        raise
    except (OSError, sqlite3.Error) as exc:
        tmp.unlink(missing_ok=True)
        manifest_tmp.unlink(missing_ok=True)
        raise ValueError(f"backup failed: {exc}") from None
    return {
        **manifest,
        "ok": True,
        "backup": str(destination),
        "manifest": str(manifest_path_for(destination)),
    }


def verify_backup(
    backup_path: str | Path,
    manifest_path: str | Path | None = None,
    *,
    require_manifest: bool = False,
) -> dict:
    """Check a backup file (and its manifest, when present).

    Returns a report dict with ``ok`` and ``errors``; a corrupt or
    mismatched backup is a report, not an exception. Only a missing
    file raises ValueError.
    """
    path = Path(backup_path)
    if not path.is_file():
        raise ValueError(f"backup file not found: {path}")
    errors: list[str] = []
    report: dict[str, Any] = {
        "ok": False,
        "backup": str(path),
        "size_bytes": path.stat().st_size,
        "sha256": _sha256_file(path),
        "manifest_present": False,
        "manifest": None,
        "integrity_ok": False,
        "tables": {},
        "total_rows": 0,
        "user_version": None,
        "schema_sha256": None,
        "errors": errors,
    }
    try:
        facts = _inspect(path)
    except ValueError as exc:
        errors.append(str(exc))
        return report
    report.update(
        integrity_ok=facts["integrity_ok"],
        tables=facts["tables"],
        total_rows=facts["total_rows"],
        user_version=facts["user_version"],
        schema_sha256=facts["schema_sha256"],
    )
    if not facts["integrity_ok"]:
        errors.append(
            "integrity check failed: "
            + "; ".join(facts["integrity_problems"])
        )
    if not facts["tables"]:
        errors.append("backup contains no tables; it is not a SOC database")

    sidecar = (
        Path(manifest_path) if manifest_path is not None
        else manifest_path_for(path)
    )
    if sidecar.is_file():
        report["manifest_present"] = True
        report["manifest"] = str(sidecar)
        if sidecar.stat().st_size > MAX_MANIFEST_BYTES:
            errors.append("manifest sidecar is implausibly large; "
                          "refusing to parse it")
            return report
        try:
            manifest = json.loads(sidecar.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                raise ValueError("manifest is not a JSON object")
        except (OSError, ValueError) as exc:
            errors.append(f"manifest is unreadable: {exc}")
            return report
        report["manifest_data"] = manifest
        if manifest.get("schema") != MANIFEST_SCHEMA:
            errors.append(
                f"manifest schema {manifest.get('schema')!r} is not "
                f"{MANIFEST_SCHEMA!r}"
            )
        if manifest.get("sha256") != report["sha256"]:
            errors.append(
                "backup file hash does not match the manifest "
                "(file changed or corrupted since backup)"
            )
        if manifest.get("size_bytes") not in (None, report["size_bytes"]):
            errors.append("backup file size does not match the manifest")
        tables = manifest.get("tables")
        if not isinstance(tables, dict) or not all(
                isinstance(k, str) and isinstance(v, int)
                and not isinstance(v, bool) and v >= 0
                for k, v in tables.items()):
            errors.append("manifest table counts are malformed")
        elif tables != facts["tables"]:
            errors.append("table row counts do not match the manifest")
        if manifest.get("total_rows") not in (None, facts["total_rows"]):
            errors.append("manifest total_rows does not match the backup")
        created = manifest.get("created_at")
        if created is not None:
            try:
                parsed = datetime.fromisoformat(
                    str(created).replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    raise ValueError("naive")
            except ValueError:
                errors.append("manifest created_at is not a "
                              "time-zone-aware ISO timestamp")
        if manifest.get("user_version") != facts["user_version"]:
            errors.append("user_version does not match the manifest")
        if manifest.get("schema_sha256") != facts["schema_sha256"]:
            errors.append("database schema does not match the manifest")
    elif require_manifest:
        errors.append(f"manifest sidecar not found: {sidecar}")
    report["ok"] = not errors
    return report


def restore_backup(
    backup_path: str | Path,
    dest: str | Path,
    *,
    overwrite: bool = False,
    require_manifest: bool = True,
) -> dict:
    """Restore ``backup_path`` onto ``dest`` after full verification.

    Refuses (leaving ``dest`` untouched) when the backup fails
    verification, when ``dest`` exists and ``overwrite`` is false, or
    when another connection holds an exclusive lock on ``dest``.
    Strict by default: ``require_manifest=True`` refuses a backup
    whose manifest sidecar is missing, so a tampered file cannot be
    restored by deleting its manifest. This is the path the CLI
    (``python3 -m soc restore``) and ``deployment/restore.sh`` use.
    Pass ``require_manifest=False`` only as an explicit opt-out for
    a file whose provenance is already established another way.
    """
    source = Path(backup_path)
    destination = Path(dest)
    if str(destination) == ":memory:":
        raise ValueError("cannot restore onto an in-memory database")
    if source.resolve() == destination.resolve():
        raise ValueError("restore destination must differ from the backup")
    check = verify_backup(source, require_manifest=require_manifest)
    if not check["ok"]:
        raise ValueError(
            "backup failed verification, restore refused and the "
            "destination was left untouched: " + "; ".join(check["errors"])
        )
    if destination.exists() and not overwrite:
        raise ValueError(
            f"destination already exists: {destination} "
            "(pass overwrite=True to replace it; stop the server first)"
        )
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError(f"restore failed: {exc}") from None
    if destination.exists():
        # A held write lock means something is actively using the
        # destination; replacing the file under it would corrupt
        # both copies. (An idle open connection cannot be detected;
        # see the module docstring.)
        try:
            probe = sqlite3.connect(destination, timeout=0.5)
            try:
                probe.execute("BEGIN EXCLUSIVE")
                probe.execute("ROLLBACK")
            finally:
                probe.close()
        except sqlite3.Error:
            raise ValueError(
                f"destination {destination} is locked by another "
                "process; stop the SOC server and ingestion service, "
                "then restore again"
            ) from None
    tmp = destination.with_name(
        destination.name + f".restore-{uuid.uuid4().hex[:8]}"
    )
    # TOCTOU guard: the file verified above must be the file copied.
    if _sha256_file(source) != check["sha256"]:
        raise ValueError(
            "backup file changed after verification; restore refused")
    try:
        src_db = _connect(source, read_only=True)
        try:
            target = _connect(tmp)
            try:
                src_db.backup(target)
                target.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                target.execute("PRAGMA journal_mode = DELETE")
                target.commit()
            finally:
                target.close()
        finally:
            src_db.close()
        _restrict(tmp)
        _fsync_file(tmp)
        facts = _inspect(tmp)
        if not facts["integrity_ok"]:
            raise ValueError(
                "restored copy failed its integrity check: "
                + "; ".join(facts["integrity_problems"])
            )
        if facts["tables"] != check["tables"]:
            raise ValueError(
                "restored copy row counts do not match the backup; "
                "destination left untouched"
            )
        if (facts["schema_sha256"] != check["schema_sha256"]
                or facts["user_version"] != check["user_version"]):
            raise ValueError(
                "restored copy schema/version does not match the "
                "backup; destination left untouched"
            )
        # Move sidecars of the replaced database aside *before* the
        # rename: removing them afterwards leaves a crash window in
        # which a stale WAL could be replayed over the restored
        # file. Renamed sidecars are inert; delete them once the
        # restored file is in place, put them back if it fails.
        moved: list[tuple[Path, Path]] = []
        try:
            for suffix in ("-wal", "-shm", "-journal"):
                sidecar = Path(str(destination) + suffix)
                if sidecar.exists():
                    aside = Path(
                        str(sidecar) + f".restore-old-{uuid.uuid4().hex[:8]}"
                    )
                    os.replace(sidecar, aside)
                    moved.append((sidecar, aside))
            os.replace(tmp, destination)
        except BaseException:
            for sidecar, aside in moved:
                if aside.exists() and not sidecar.exists():
                    os.replace(aside, sidecar)
            raise
        for _sidecar, aside in moved:
            try:
                aside.unlink(missing_ok=True)
            except OSError:
                pass  # inert renamed sidecar; restore already done
        _fsync_dir(destination.parent)
    except ValueError:
        tmp.unlink(missing_ok=True)
        raise
    except (OSError, sqlite3.Error) as exc:
        tmp.unlink(missing_ok=True)
        raise ValueError(f"restore failed: {exc}") from None
    return {
        "ok": True,
        "restored_from": str(source),
        "destination": str(destination),
        "manifest_present": check["manifest_present"],
        "tables": check["tables"],
        "total_rows": check["total_rows"],
        "user_version": check["user_version"],
        "integrity": "ok",
    }
