"""Platform domain records: users, assets, services, evidence, audit.

This module owns the non-event records of the SOC platform in the
same local SQLite file the event store (:mod:`soc.storage`) uses:
local user accounts with salted password hashes, login sessions,
assets and their role assignments, the service registry, settings,
alert acknowledgement state, evidence registration with a custody
log, an audit log, and backup/restore of the database file.

Everything is local and offline. External tools (Wazuh, Suricata,
Zeek, Proxmox, a local AI model) are connected through the adapter
layer (:mod:`soc.adapters`): in laboratory mode an unconfigured or
unreachable tool is reported down/unavailable, never as a healthy
mock; mock labelling exists only for development mode and tests.

Passwords are never stored or returned in plain text. Session
tokens are returned to the caller once; only their SHA-256 hash is
stored. All SQL uses bound parameters.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any

from .monitoring import ROLES

USER_ROLES = ("admin", "analyst", "viewer", "faculty", "student")
# Session lifetime: a session ends after this much inactivity, and
# always ends this long after login however active it stays. Callers
# may pass different values to user_for_token; these are the defaults.
SESSION_IDLE_MINUTES = 30
SESSION_ABSOLUTE_HOURS = 12
ASSET_STATUSES = ("planned", "active", "offline", "retired", "unknown")
ALERT_STATUSES = ("open", "acknowledged", "closed")
EXTERNAL_SERVICES = (
    "wazuh-manager",
    "wazuh-indexer",
    "wazuh-dashboard",
    "suricata",
    "zeek",
    "proxmox",
    "ai-model",
)
SERVICES = (
    "wazuh-manager",
    "wazuh-indexer",
    "wazuh-dashboard",
    "suricata",
    "zeek",
    "proxmox",
    "database",
    "ai-model",
)

_PBKDF2_ITERATIONS = 200_000
_SESSION_HOURS = SESSION_ABSOLUTE_HOURS
_USERNAME = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_SHA256_HEX = re.compile(r"^[0-9a-fA-F]{64}$")
_MAX_TEXT = 2000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS platform_users (
    username TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    iterations INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS platform_sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT
);
CREATE TABLE IF NOT EXISTS platform_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS platform_assets (
    asset_id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL,
    role TEXT NOT NULL,
    name TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    operating_system TEXT NOT NULL DEFAULT 'unknown',
    address TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'planned',
    synthetic INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_platform_assets_instance
    ON platform_assets (instance_id, role);
CREATE TABLE IF NOT EXISTS platform_services (
    name TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    mock INTEGER NOT NULL DEFAULT 1,
    last_checked TEXT
);
CREATE TABLE IF NOT EXISTS platform_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS platform_alert_status (
    alert_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS platform_evidence (
    evidence_id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL DEFAULT '',
    exercise_id TEXT NOT NULL DEFAULT '',
    incident_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    synthetic INTEGER NOT NULL DEFAULT 0,
    size_bytes INTEGER,
    registered_by TEXT NOT NULL DEFAULT 'system',
    registered_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS platform_evidence_custody (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    result TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_platform_custody_evidence
    ON platform_evidence_custody (evidence_id, id);
"""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_text() -> str:
    return _now().isoformat()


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


def _locked(method):
    """Serialize access: the web server shares one Platform object."""

    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


class Platform:
    """Users, assets, services, settings, evidence and audit records."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = self._connect()
        self._ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.db_path, check_same_thread=False)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout = 5000")
        return db

    def _ensure_schema(self) -> None:
        self._db.executescript(_SCHEMA)
        # Migration for databases created before last_seen_at existed:
        # add the column and treat creation time as last activity.
        columns = {
            row["name"]
            for row in self._db.execute(
                "PRAGMA table_info(platform_sessions)"
            ).fetchall()
        }
        if "last_seen_at" not in columns:
            self._db.execute(
                "ALTER TABLE platform_sessions ADD COLUMN last_seen_at TEXT"
            )
        self._db.execute(
            "UPDATE platform_sessions SET last_seen_at = created_at "
            "WHERE last_seen_at IS NULL"
        )
        for name in SERVICES:
            if name == "database":
                status, detail, mock, checked = (
                    "healthy",
                    "Local SQLite database is reachable.",
                    0,
                    _now_text(),
                )
            else:
                status = "not_connected"
                detail = (
                    f"No live {name} connection exists in this build; "
                    "this registry entry is a labelled mock."
                )
                mock, checked = 1, None
            self._db.execute(
                "INSERT OR IGNORE INTO platform_services "
                "(name, status, detail, mock, last_checked) "
                "VALUES (?, ?, ?, ?, ?)",
                (name, status, detail, mock, checked),
            )
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> Platform:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- users and sessions ----------------------------------------

    @_locked
    def create_user(
        self, username: str, password: str, role: str,
        *, strong_password: bool = False,
    ) -> dict:
        """Create a local user; only a salted hash is stored."""
        username = _text(username, "username")
        if not _USERNAME.match(username):
            raise ValueError(
                "username may use letters, digits, dots, dashes and "
                "underscores (up to 64 characters)"
            )
        if not isinstance(password, str) or not password:
            raise ValueError("password must not be empty")
        if len(password) > 1024:
            raise ValueError("password is too long")
        if strong_password:
            from .mode import password_policy_errors

            problems = password_policy_errors(password, username)
            if problems:
                raise ValueError("; ".join(problems))
        if role not in USER_ROLES:
            raise ValueError(f"role must be one of {', '.join(USER_ROLES)}")
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), salt, _PBKDF2_ITERATIONS
        )
        created_at = _now_text()
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO platform_users (username, role, "
                    "password_hash, salt, iterations, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        username,
                        role,
                        digest.hex(),
                        salt.hex(),
                        _PBKDF2_ITERATIONS,
                        created_at,
                    ),
                )
        except sqlite3.IntegrityError:
            raise ValueError(f"user {username!r} already exists") from None
        return {"username": username, "role": role, "created_at": created_at}

    @_locked
    def authenticate(self, username: str, password: str) -> str | None:
        """Return a new session token, or None when login fails.

        Every login mints a fresh random token (rotation on login);
        earlier sessions stay valid until they expire, are logged
        out, or are revoked with :meth:`revoke_all_sessions`.
        """
        if not isinstance(username, str) or not isinstance(password, str):
            return None
        row = self._db.execute(
            "SELECT * FROM platform_users WHERE username = ?", (username,)
        ).fetchone()
        if row is None:
            # Hash anyway so unknown users take about as long as
            # known ones; do not reveal which usernames exist.
            hashlib.pbkdf2_hmac(
                "sha256", password.encode(), b"\0" * 16, _PBKDF2_ITERATIONS
            )
            return None
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            bytes.fromhex(row["salt"]),
            row["iterations"],
        )
        if not hmac.compare_digest(digest.hex(), row["password_hash"]):
            return None
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        now = _now()
        with self._db:
            self._db.execute(
                "INSERT INTO platform_sessions (token_hash, username, "
                "created_at, expires_at, last_seen_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    token_hash,
                    username,
                    now.isoformat(),
                    (now + timedelta(hours=_SESSION_HOURS)).isoformat(),
                    now.isoformat(),
                ),
            )
        return token

    @staticmethod
    def _parse_time(value: Any) -> datetime | None:
        """Parse an ISO timestamp or datetime; naive means UTC."""
        if isinstance(value, datetime):
            moment = value
        elif isinstance(value, str) and value.strip():
            try:
                moment = datetime.fromisoformat(value.strip())
            except ValueError:
                return None
        else:
            return None
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment

    @_locked
    def user_for_token(
        self,
        token: str,
        *,
        idle_minutes: float | None = SESSION_IDLE_MINUTES,
        absolute_hours: float | None = SESSION_ABSOLUTE_HOURS,
        now: datetime | str | None = None,
    ) -> dict | None:
        """The user behind a session token, or None if invalid/expired.

        A session expires when it has been idle for ``idle_minutes``
        (default 30) or when it is older than ``absolute_hours``
        (default 12), whichever comes first; the stored
        ``expires_at`` is also honoured. Pass ``None`` for a limit to
        disable that check. A successful check records the activity
        time (``last_seen_at``). ``now`` is injectable for tests.
        Expired sessions are deleted.
        """
        if not isinstance(token, str) or not token:
            return None
        for name, limit in (
            ("idle_minutes", idle_minutes),
            ("absolute_hours", absolute_hours),
        ):
            if limit is not None and (
                isinstance(limit, bool)
                or not isinstance(limit, (int, float))
                or limit <= 0
            ):
                raise ValueError(f"{name} must be a positive number or None")
        moment = self._parse_time(now) if now is not None else _now()
        if moment is None:
            raise ValueError("now must be a datetime or ISO timestamp")
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        row = self._db.execute(
            "SELECT s.username AS username, s.created_at AS created_at, "
            "s.expires_at AS expires_at, s.last_seen_at AS last_seen_at, "
            "u.role AS role FROM platform_sessions s "
            "JOIN platform_users u ON u.username = s.username "
            "WHERE s.token_hash = ?",
            (token_hash,),
        ).fetchone()
        if row is None:
            return None
        created = self._parse_time(row["created_at"])
        expires = self._parse_time(row["expires_at"])
        last_seen = self._parse_time(row["last_seen_at"]) or created
        expired = expires is None or created is None
        if not expired and moment >= expires:
            expired = True
        if (
            not expired
            and absolute_hours is not None
            and moment >= created + timedelta(hours=absolute_hours)
        ):
            expired = True
        if (
            not expired
            and idle_minutes is not None
            and last_seen is not None
            and moment >= last_seen + timedelta(minutes=idle_minutes)
        ):
            expired = True
        if expired:
            with self._db:
                self._db.execute(
                    "DELETE FROM platform_sessions WHERE token_hash = ?",
                    (token_hash,),
                )
            return None
        with self._db:
            self._db.execute(
                "UPDATE platform_sessions SET last_seen_at = ? "
                "WHERE token_hash = ?",
                (moment.isoformat(), token_hash),
            )
        return {"username": row["username"], "role": row["role"]}

    @_locked
    def list_sessions(self, username: str) -> list[dict]:
        """Session metadata for a user; never token hashes."""
        rows = self._db.execute(
            "SELECT username, created_at, expires_at, last_seen_at "
            "FROM platform_sessions WHERE username = ? "
            "ORDER BY created_at, token_hash",
            (username,),
        ).fetchall()
        return [dict(row) for row in rows]

    @_locked
    def revoke_all_sessions(
        self, username: str, except_token: str | None = None
    ) -> int:
        """Delete a user's sessions; returns how many were removed.

        Pass ``except_token`` to keep the caller's current session
        (for example after a password change or MFA reset).
        """
        with self._db:
            if except_token:
                keep = hashlib.sha256(except_token.encode()).hexdigest()
                cursor = self._db.execute(
                    "DELETE FROM platform_sessions WHERE username = ? "
                    "AND token_hash != ?",
                    (username, keep),
                )
            else:
                cursor = self._db.execute(
                    "DELETE FROM platform_sessions WHERE username = ?",
                    (username,),
                )
        return cursor.rowcount

    @_locked
    def logout(self, token: str) -> bool:
        """End a session. True when a session was actually removed."""
        if not isinstance(token, str) or not token:
            return False
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self._db:
            cursor = self._db.execute(
                "DELETE FROM platform_sessions WHERE token_hash = ?",
                (token_hash,),
            )
        return cursor.rowcount > 0

    @_locked
    def list_users(self) -> list[dict]:
        """All users with roles; never any password material."""
        rows = self._db.execute(
            "SELECT username, role, created_at FROM platform_users "
            "ORDER BY username"
        ).fetchall()
        return [dict(row) for row in rows]

    @_locked
    def verify_password(self, username: str, password: str) -> bool:
        """True when the password matches, without creating a session."""
        if not isinstance(username, str) or not isinstance(password, str):
            return False
        row = self._db.execute(
            "SELECT * FROM platform_users WHERE username = ?", (username,)
        ).fetchone()
        if row is None:
            hashlib.pbkdf2_hmac(
                "sha256", password.encode(), b"\0" * 16, _PBKDF2_ITERATIONS
            )
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(),
            bytes.fromhex(row["salt"]), row["iterations"],
        )
        return hmac.compare_digest(digest.hex(), row["password_hash"])

    @_locked
    def has_demo_credentials(self) -> list[str]:
        """Usernames still using a known public demo password."""
        from .mode import DEMO_CREDENTIALS

        found = []
        for username, password in DEMO_CREDENTIALS.items():
            if self.verify_password(username, password):
                found.append(username)
        return found

    @_locked
    def delete_user(self, username: str) -> bool:
        """Delete a user and their sessions (demo cleanup, admin use)."""
        with self._db:
            self._db.execute(
                "DELETE FROM platform_sessions WHERE username = ?",
                (username,),
            )
            # Remove MFA enrolment too: a recreated username must
            # never inherit the old TOTP secret or recovery codes.
            for table in ("mfa_enrolments", "mfa_recovery_codes",
                          "mfa_used_counters"):
                exists = self._db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' "
                    "AND name = ?", (table,)).fetchone()
                if exists:
                    self._db.execute(
                        f"DELETE FROM {table} WHERE username = ?",
                        (username,))
            cursor = self._db.execute(
                "DELETE FROM platform_users WHERE username = ?", (username,)
            )
        return cursor.rowcount > 0

    @_locked
    def has_admin(self) -> bool:
        row = self._db.execute(
            "SELECT COUNT(*) AS n FROM platform_users WHERE role = 'admin'"
        ).fetchone()
        return bool(row and row["n"])

    # -- audit ------------------------------------------------------

    @_locked
    def audit(
        self,
        actor: str,
        action: str,
        target: str,
        result: str,
        detail: str = "",
    ) -> dict:
        """Append one audit entry and return it."""
        entry = {
            "timestamp": _now_text(),
            "actor": _text(actor, "actor"),
            "action": _text(action, "action"),
            "target": _text(target, "target", required=False),
            "result": _text(result, "result"),
            "detail": _text(detail, "detail", required=False),
        }
        with self._db:
            cursor = self._db.execute(
                "INSERT INTO platform_audit (timestamp, actor, action, "
                "target, result, detail) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    entry["timestamp"],
                    entry["actor"],
                    entry["action"],
                    entry["target"],
                    entry["result"],
                    entry["detail"],
                ),
            )
        entry["id"] = cursor.lastrowid
        return entry

    @_locked
    def list_audit(self, limit: int = 100) -> list[dict]:
        """Newest audit entries first."""
        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or not 1 <= limit <= 1000
        ):
            raise ValueError("limit must be a whole number from 1 to 1000")
        rows = self._db.execute(
            "SELECT id, timestamp, actor, action, target, result, detail "
            "FROM platform_audit ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    # -- assets -----------------------------------------------------

    @staticmethod
    def _clean_role(value: Any) -> str:
        role = _text(value, "role").replace("-", "_").lower()
        if role not in ROLES:
            raise ValueError(f"role must be one of {', '.join(ROLES)}")
        return role

    @staticmethod
    def _asset_record(row: sqlite3.Row) -> dict:
        return {
            "asset_id": row["asset_id"],
            "id": row["asset_id"],
            "instance_id": row["instance_id"],
            "role": row["role"],
            "name": row["name"],
            "host": row["host"],
            "operating_system": row["operating_system"],
            "address": row["address"],
            "status": row["status"],
            "synthetic": bool(row["synthetic"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _get_asset(self, asset_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT * FROM platform_assets WHERE asset_id = ?", (asset_id,)
        ).fetchone()
        return self._asset_record(row) if row else None

    @_locked
    def create_asset(self, data: dict) -> dict:
        """Register one asset (a machine or VM and the role it plays)."""
        if not isinstance(data, dict):
            raise ValueError("asset data must be an object")
        asset_id = _text(
            data.get("asset_id") or data.get("id") or "", "asset_id",
            required=False,
        ) or f"ASSET-{uuid.uuid4().hex[:12].upper()}"
        instance_id = _text(
            data.get("instance_id") or "PTI-01", "instance_id"
        )
        role = self._clean_role(data.get("role"))
        name = _text(data.get("name"), "name")
        host = _text(data.get("host") or "", "host", required=False)
        operating_system = _text(
            data.get("operating_system") or data.get("os") or "unknown",
            "operating_system",
        )
        address = _text(data.get("address") or "", "address", required=False)
        if len(address) > 256:
            raise ValueError("address is too long")
        status = _text(data.get("status") or "planned", "status").lower()
        if status not in ASSET_STATUSES:
            raise ValueError(
                f"status must be one of {', '.join(ASSET_STATUSES)}"
            )
        synthetic = data.get("synthetic", False)
        if not isinstance(synthetic, bool):
            raise ValueError("synthetic must be true or false")
        now = _now_text()
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO platform_assets (asset_id, instance_id, "
                    "role, name, host, operating_system, address, status, "
                    "synthetic, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        asset_id,
                        instance_id,
                        role,
                        name,
                        host,
                        operating_system,
                        address,
                        status,
                        1 if synthetic else 0,
                        now,
                        now,
                    ),
                )
        except sqlite3.IntegrityError:
            raise ValueError(f"asset {asset_id!r} already exists") from None
        return self._get_asset(asset_id)

    @_locked
    def list_assets(self, instance_id: str | None = None) -> list[dict]:
        if instance_id:
            rows = self._db.execute(
                "SELECT * FROM platform_assets WHERE instance_id = ? "
                "ORDER BY role, name, asset_id",
                (instance_id,),
            ).fetchall()
        else:
            rows = self._db.execute(
                "SELECT * FROM platform_assets "
                "ORDER BY instance_id, role, name, asset_id"
            ).fetchall()
        return [self._asset_record(row) for row in rows]

    @_locked
    def update_asset(self, asset_id: str, fields: dict) -> dict:
        """Update the given asset fields; unknown fields are ignored."""
        current = self._get_asset(asset_id)
        if current is None:
            raise ValueError(f"asset {asset_id!r} does not exist")
        if not isinstance(fields, dict):
            raise ValueError("fields must be an object")
        merged = dict(current)
        for key in (
            "instance_id",
            "role",
            "name",
            "host",
            "operating_system",
            "address",
            "status",
            "synthetic",
        ):
            if key in fields:
                merged[key] = fields[key]
        if "os" in fields and "operating_system" not in fields:
            merged["operating_system"] = fields["os"]
        role = self._clean_role(merged["role"])
        status = _text(merged["status"], "status").lower()
        if status not in ASSET_STATUSES:
            raise ValueError(
                f"status must be one of {', '.join(ASSET_STATUSES)}"
            )
        if not isinstance(merged["synthetic"], bool):
            raise ValueError("synthetic must be true or false")
        with self._db:
            self._db.execute(
                "UPDATE platform_assets SET instance_id = ?, role = ?, "
                "name = ?, host = ?, operating_system = ?, address = ?, "
                "status = ?, synthetic = ?, updated_at = ? "
                "WHERE asset_id = ?",
                (
                    _text(merged["instance_id"], "instance_id"),
                    role,
                    _text(merged["name"], "name"),
                    _text(merged["host"] or "", "host", required=False),
                    _text(merged["operating_system"], "operating_system"),
                    _text(merged["address"] or "", "address", required=False),
                    status,
                    1 if merged["synthetic"] else 0,
                    _now_text(),
                    asset_id,
                ),
            )
        return self._get_asset(asset_id)

    @_locked
    def delete_asset(self, asset_id: str) -> bool:
        with self._db:
            cursor = self._db.execute(
                "DELETE FROM platform_assets WHERE asset_id = ?", (asset_id,)
            )
        return cursor.rowcount > 0

    @_locked
    def assign_roles_from_config(self, config: dict) -> dict:
        """Upsert one asset per role from a lab configuration dict.

        Idempotent: running it again with the same configuration
        updates the same assets instead of creating duplicates.
        Returns the assets and the address/hostname to role map the
        log importers need.
        """
        if not isinstance(config, dict):
            raise ValueError("configuration must be an object")
        instance_id = _text(
            config.get("instance_id") or "PTI-01", "instance_id"
        )
        roles = config.get("roles")
        if not isinstance(roles, dict):
            raise ValueError(
                "configuration needs a 'roles' object with attacker, "
                "victim, monitor and blue_team entries"
            )
        target = config.get("training_target")
        target = target if isinstance(target, dict) else {}
        victim_os = " ".join(
            part
            for part in (
                str(target.get("platform") or "").strip(),
                str(target.get("os_version") or "").strip(),
            )
            if part
        ) or "unknown"
        assets: list[dict] = []
        for role in ROLES:
            entry = roles.get(role)
            if not isinstance(entry, dict):
                continue
            host = str(entry.get("host") or "").strip()
            address = str(
                entry.get("address")
                or entry.get("management_address")
                or ""
            ).strip()
            vm_name = str(entry.get("vm_name") or "").strip()
            name = vm_name or host
            if not name and not address:
                continue  # blank template placeholder; nothing to assign
            fields = {
                "instance_id": instance_id,
                "role": role,
                "name": name or f"{role}-host",
                "host": host,
                "operating_system": victim_os if role == "victim" else "unknown",
                "address": address,
                "status": "planned",
            }
            row = self._db.execute(
                "SELECT asset_id FROM platform_assets WHERE instance_id = ? "
                "AND role = ? ORDER BY created_at, asset_id LIMIT 1",
                (instance_id, role),
            ).fetchone()
            if row is None:
                fields["asset_id"] = f"ASSET-{instance_id}-{role}"
                try:
                    asset = self.create_asset(fields)
                except ValueError:
                    # The deterministic ID is taken by another asset;
                    # fall back to a generated ID.
                    fields.pop("asset_id")
                    asset = self.create_asset(fields)
            else:
                asset = self.update_asset(row["asset_id"], fields)
            assets.append(asset)
        if not assets:
            raise ValueError(
                "no role in the configuration has a host or address yet; "
                "fill in the configuration first"
            )
        return {
            "instance_id": instance_id,
            "assets": assets,
            "role_map": self.role_map(instance_id),
        }

    @_locked
    def role_map(self, instance_id: str) -> dict:
        """Address/hostname/name to role, for the log importers."""
        mapping: dict[str, str] = {}
        for asset in self.list_assets(instance_id):
            for key in (asset["address"], asset["name"], asset["host"]):
                if key and key not in mapping:
                    mapping[key] = asset["role"]
        return mapping

    # -- services and health ----------------------------------------

    @staticmethod
    def _service_record(row: sqlite3.Row) -> dict:
        return {
            "name": row["name"],
            "status": row["status"],
            "detail": row["detail"],
            "mock": bool(row["mock"]),
            "last_checked": row["last_checked"],
        }

    @_locked
    def list_services(self) -> list[dict]:
        """The seeded service registry, in registry order."""
        rows = self._db.execute("SELECT * FROM platform_services").fetchall()
        by_name = {row["name"]: self._service_record(row) for row in rows}
        return [by_name[name] for name in SERVICES if name in by_name]

    @_locked
    def update_service(self, name: str, status: str, detail: str,
                       mock: bool) -> dict:
        """Record one service state from the adapter layer."""
        if name not in SERVICES:
            raise ValueError(f"unknown service {name!r}")
        with self._db:
            self._db.execute(
                "UPDATE platform_services SET status = ?, detail = ?, "
                "mock = ?, last_checked = ? WHERE name = ?",
                (status, detail[:_MAX_TEXT], 1 if mock else 0,
                 _now_text(), name),
            )
        return {s['name']: s for s in self.list_services()}[name]

    @_locked
    def check_health(self, external: dict | None = None) -> list[dict]:
        """Refresh service states and return them.

        The database is really checked. External tool states come
        from the adapter layer when supplied (``external`` maps a
        service name to a health dict); without it they stay
        ``not_connected`` — in laboratory mode the server always
        supplies adapter states, so unavailable tools read as down,
        never as healthy mocks.
        """
        now = _now_text()
        integrity = self.integrity_check()
        with self._db:
            self._db.execute(
                "UPDATE platform_services SET status = ?, detail = ?, "
                "mock = 0, last_checked = ? WHERE name = 'database'",
                (
                    "healthy" if integrity["ok"] else "down",
                    "Local SQLite database integrity check: "
                    + integrity["detail"],
                    now,
                ),
            )
            for name in EXTERNAL_SERVICES:
                state = (external or {}).get(name)
                if isinstance(state, dict):
                    self._db.execute(
                        "UPDATE platform_services SET status = ?, "
                        "detail = ?, mock = ?, last_checked = ? "
                        "WHERE name = ?",
                        (
                            str(state.get("status", "down"))[:64],
                            str(state.get("detail", ""))[:_MAX_TEXT],
                            1 if state.get("mock") else 0,
                            now, name,
                        ),
                    )
                else:
                    self._db.execute(
                        "UPDATE platform_services SET "
                        "status = 'not_connected', mock = 1, "
                        "last_checked = ? WHERE name = ?",
                        (now, name),
                    )
        return self.list_services()

    # -- settings ----------------------------------------------------

    @_locked
    def get_setting(self, key: str, default: Any = None) -> Any:
        row = self._db.execute(
            "SELECT value_json FROM platform_settings WHERE key = ?", (key,)
        ).fetchone()
        if row is None:
            return default
        return json.loads(row["value_json"])

    @_locked
    def set_setting(self, key: str, value: Any) -> Any:
        key = _text(key, "setting key")
        if len(key) > 128:
            raise ValueError("setting key is too long")
        try:
            encoded = json.dumps(value)
        except (TypeError, ValueError):
            raise ValueError(
                "setting value must be JSON data (text, number, true/false, "
                "list or object)"
            ) from None
        with self._db:
            self._db.execute(
                "INSERT INTO platform_settings (key, value_json) "
                "VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET "
                "value_json = excluded.value_json",
                (key, encoded),
            )
        return json.loads(encoded)

    @_locked
    def list_settings(self) -> dict:
        rows = self._db.execute(
            "SELECT key, value_json FROM platform_settings ORDER BY key"
        ).fetchall()
        return {row["key"]: json.loads(row["value_json"]) for row in rows}

    # -- alert status -------------------------------------------------

    @_locked
    def set_alert_status(self, alert_id: str, status: str, actor: str) -> dict:
        alert_id = _text(alert_id, "alert_id")
        if status not in ALERT_STATUSES:
            raise ValueError(
                f"status must be one of {', '.join(ALERT_STATUSES)}"
            )
        actor = _text(actor, "actor")
        now = _now_text()
        with self._db:
            self._db.execute(
                "INSERT INTO platform_alert_status (alert_id, status, "
                "updated_by, updated_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(alert_id) DO UPDATE SET status = excluded.status, "
                "updated_by = excluded.updated_by, "
                "updated_at = excluded.updated_at",
                (alert_id, status, actor, now),
            )
        self.audit(actor, "alert_status", alert_id, "success", status)
        return {
            "alert_id": alert_id,
            "status": status,
            "updated_by": actor,
            "updated_at": now,
        }

    @_locked
    def alert_status(self, alert_id: str) -> str:
        """Stored alert status; alerts start life as ``open``."""
        row = self._db.execute(
            "SELECT status FROM platform_alert_status WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()
        return row["status"] if row else "open"

    # -- evidence ------------------------------------------------------

    @staticmethod
    def _evidence_record(row: sqlite3.Row) -> dict:
        return {
            "evidence_id": row["evidence_id"],
            "id": row["evidence_id"],
            "instance_id": row["instance_id"],
            "exercise_id": row["exercise_id"],
            "incident_id": row["incident_id"] or None,
            "name": row["name"],
            "sha256": row["sha256"],
            "description": row["description"],
            "synthetic": bool(row["synthetic"]),
            "size_bytes": row["size_bytes"],
            "registered_by": row["registered_by"],
            "registered_at": row["registered_at"],
        }

    def _custody(
        self, evidence_id: str, actor: str, action: str, result: str,
        detail: str = "",
    ) -> None:
        with self._db:
            self._db.execute(
                "INSERT INTO platform_evidence_custody (evidence_id, "
                "timestamp, actor, action, result, detail) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (evidence_id, _now_text(), actor, action, result, detail),
            )

    @_locked
    def register_evidence(self, data: dict) -> dict:
        """Register evidence by name and SHA-256; content stays outside."""
        if not isinstance(data, dict):
            raise ValueError("evidence data must be an object")
        evidence_id = _text(
            data.get("evidence_id") or data.get("id") or "", "evidence_id",
            required=False,
        ) or f"EVD-{uuid.uuid4().hex[:12].upper()}"
        name = _text(data.get("name") or data.get("title"), "name")
        sha256 = _text(data.get("sha256"), "sha256").lower()
        if not _SHA256_HEX.match(sha256):
            raise ValueError(
                "sha256 must be 64 hexadecimal characters; hash the "
                "evidence file first, then register the hash"
            )
        synthetic = data.get("synthetic", False)
        if not isinstance(synthetic, bool):
            raise ValueError("synthetic must be true or false")
        size_bytes = data.get("size_bytes")
        if size_bytes is not None and (
            not isinstance(size_bytes, int)
            or isinstance(size_bytes, bool)
            or size_bytes < 0
        ):
            raise ValueError("size_bytes must be a whole number, 0 or more")
        registered_by = _text(
            data.get("registered_by") or data.get("actor") or "system",
            "registered_by",
        )
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO platform_evidence (evidence_id, "
                    "instance_id, exercise_id, incident_id, name, sha256, "
                    "description, synthetic, size_bytes, registered_by, "
                    "registered_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        evidence_id,
                        _text(data.get("instance_id") or "PTI-01", "instance_id"),
                        _text(
                            data.get("exercise_id") or "", "exercise_id",
                            required=False,
                        ),
                        _text(
                            data.get("incident_id") or "", "incident_id",
                            required=False,
                        ),
                        name,
                        sha256,
                        _text(
                            data.get("description") or "", "description",
                            required=False,
                        ),
                        1 if synthetic else 0,
                        size_bytes,
                        registered_by,
                        _now_text(),
                    ),
                )
        except sqlite3.IntegrityError:
            raise ValueError(
                f"evidence {evidence_id!r} already exists"
            ) from None
        self._custody(
            evidence_id, registered_by, "registered", "success",
            "evidence registered by hash; content is stored outside "
            "the database",
        )
        return self._get_evidence(evidence_id)

    def _get_evidence(self, evidence_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT * FROM platform_evidence WHERE evidence_id = ?",
            (evidence_id,),
        ).fetchone()
        return self._evidence_record(row) if row else None

    @_locked
    def list_evidence(
        self,
        instance_id: str | None = None,
        exercise_id: str | None = None,
        incident_id: str | None = None,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[Any] = []
        for column, value in (
            ("instance_id", instance_id),
            ("exercise_id", exercise_id),
            ("incident_id", incident_id),
        ):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._db.execute(
            f"SELECT * FROM platform_evidence {where} "
            "ORDER BY registered_at, evidence_id",
            params,
        ).fetchall()
        return [self._evidence_record(row) for row in rows]

    @_locked
    def verify_evidence(
        self, evidence_id: str, content: bytes, actor: str = "system"
    ) -> bool:
        """Check content against the registered hash; log the attempt."""
        record = self._get_evidence(evidence_id)
        if record is None:
            raise ValueError(f"evidence {evidence_id!r} does not exist")
        if not isinstance(content, (bytes, bytearray)):
            raise ValueError("content must be bytes")
        actor = _text(actor, "actor")
        matches = hmac.compare_digest(
            hashlib.sha256(bytes(content)).hexdigest(), record["sha256"]
        )
        self._custody(
            evidence_id,
            actor,
            "verified" if matches else "verify_failed",
            "success" if matches else "failure",
            "content hash matches the registered hash"
            if matches
            else "content hash does not match the registered hash",
        )
        return matches

    @_locked
    def evidence_custody(self, evidence_id: str) -> list[dict]:
        """Chain-of-custody entries for one evidence item, in order."""
        if self._get_evidence(evidence_id) is None:
            raise ValueError(f"evidence {evidence_id!r} does not exist")
        rows = self._db.execute(
            "SELECT id, evidence_id, timestamp, actor, action, result, "
            "detail FROM platform_evidence_custody WHERE evidence_id = ? "
            "ORDER BY id",
            (evidence_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    # -- backup, restore, integrity ------------------------------------

    @_locked
    def integrity_check(self) -> dict:
        """SQLite integrity and foreign-key checks on the live file."""
        try:
            rows = self._db.execute("PRAGMA integrity_check").fetchall()
            problems = [row[0] for row in rows if row[0] != "ok"]
            fk_rows = self._db.execute("PRAGMA foreign_key_check").fetchall()
            if fk_rows:
                problems.append(
                    f"{len(fk_rows)} foreign key violation(s)"
                )
        except sqlite3.Error as exc:
            return {"ok": False, "detail": f"integrity check failed: {exc}"}
        if problems:
            return {"ok": False, "detail": "; ".join(problems[:5])}
        return {"ok": True, "detail": "ok"}

    @_locked
    def backup(self, dest_path: str | Path) -> dict:
        """Copy the database to ``dest_path`` using SQLite backup."""
        dest = Path(dest_path)
        if str(self.db_path) == ":memory:":
            raise ValueError("an in-memory database cannot be backed up")
        if dest.resolve() == self.db_path.resolve():
            raise ValueError("backup destination must differ from the database")
        dest.parent.mkdir(parents=True, exist_ok=True)
        # Write beside the destination, then rename, so an interrupted
        # backup never leaves a half-written file at the real path.
        tmp = dest.with_name(dest.name + f".tmp-{uuid.uuid4().hex[:8]}")
        try:
            target = sqlite3.connect(tmp)
            try:
                self._db.backup(target)
            finally:
                target.close()
            os.replace(tmp, dest)
        except (OSError, sqlite3.Error) as exc:
            tmp.unlink(missing_ok=True)
            raise ValueError(f"backup failed: {exc}") from None
        return {
            "ok": True,
            "backup": str(dest),
            "path": str(dest),
            "size_bytes": dest.stat().st_size,
        }

    @_locked
    def restore(self, src_path: str | Path) -> dict:
        """Replace the database with a backup, after validating it.

        The source must be a readable SQLite file whose integrity
        check passes. A corrupt source is refused and the current
        database is left untouched. Other open connections to the
        same file (for example an EventStore) keep reading the old
        file until they are reopened.
        """
        src = Path(src_path)
        if str(self.db_path) == ":memory:":
            raise ValueError("an in-memory database cannot be restored")
        if not src.is_file():
            raise ValueError(f"backup file not found: {src}")
        if src.resolve() == self.db_path.resolve():
            raise ValueError("restore source must differ from the database")
        try:
            check = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
            try:
                rows = check.execute("PRAGMA integrity_check").fetchall()
                tables = check.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'"
                ).fetchone()[0]
            finally:
                check.close()
        except sqlite3.Error:
            raise ValueError(
                f"{src} is not a readable SQLite database; restore refused"
            ) from None
        if not rows or any(row[0] != "ok" for row in rows) or tables == 0:
            raise ValueError(
                f"{src} failed its integrity check; restore refused and "
                "the current database was left untouched"
            )
        tmp = self.db_path.with_name(
            self.db_path.name + f".restore-{uuid.uuid4().hex[:8]}"
        )
        try:
            shutil.copyfile(src, tmp)
            self._db.close()
            try:
                os.replace(tmp, self.db_path)
            finally:
                self._db = self._connect()
                self._ensure_schema()
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            raise ValueError(f"restore failed: {exc}") from None
        return {"ok": True, "restored_from": str(src), "path": str(src)}
