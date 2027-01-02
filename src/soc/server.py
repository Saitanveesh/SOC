"""Local web server and REST JSON API for the SOC platform.

This is the only module allowed to import ``http.server``. It binds
to 127.0.0.1 by default: the platform is a local lab tool, not an
internet service. ``SOCApplication.handle`` is deliberately testable
without sockets; ``make_server`` wraps it in a ThreadingHTTPServer.

Domain logic lives in the platform modules (``platform``, ``vm``,
``exercises``, ``automation``, ``correlation``) and the existing
event store. Real infrastructure adapters (Proxmox, Wazuh,
continuous ingestion) come from ``soc.adapters`` selected by mode:
development mode may use labelled mocks for tests/demo;
laboratory mode is fail-closed — unavailable infrastructure is
reported down, demo credentials and synthetic records are refused,
and state-changing VM operations need admin approval.

Security rules enforced here: session cookie (HttpOnly,
SameSite=Strict), role-based access (viewer read-only, analyst may
mutate except users/settings/backup/restore, admin may do all),
audit record for every mutation and login attempt, 1 MB request
limit, JSON content-type check on writes, consistent
``{"error": ...}`` failures, and a static-file whitelist so path
traversal cannot reach files outside the web directory.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from . import ai_service
from .ingest import FORMATS, IngestContext, parse_log_text
from .storage import EventStore

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_BODY_BYTES = 1_000_000
SESSION_COOKIE = "soc_session"
ROLE_RANK = {"student": 0, "viewer": 1, "analyst": 2, "faculty": 2, "admin": 3}
ALL_ROLES = ("admin", "analyst", "viewer", "faculty", "student")
_REPO_ROOT = Path(__file__).resolve().parents[2]
_STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "on")
    return bool(value)


# ---------------------------------------------------------------------------
# Fallback domain layer (used only while a part A module is absent).
# Same contract as the real modules; every fallback is reported in
# mock_services. Records are JSON blobs in the same SQLite file.
# ---------------------------------------------------------------------------


class _FallbackStore:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS fb_records (
                collection TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL,
                PRIMARY KEY (collection, id));
            CREATE TABLE IF NOT EXISTS fb_users (
                username TEXT PRIMARY KEY, role TEXT NOT NULL,
                salt TEXT NOT NULL, password_hash TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS fb_sessions (
                token TEXT PRIMARY KEY, username TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS fb_settings (
                key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS fb_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
                actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
                result TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
            """
        )
        self._db.commit()

    def put(self, collection: str, record_id: str, record: dict) -> dict:
        with self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO fb_records VALUES (?, ?, ?)",
                (collection, record_id, json.dumps(record, sort_keys=True)),
            )
        return dict(record)

    def get(self, collection: str, record_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT body FROM fb_records WHERE collection = ? AND id = ?",
            (collection, record_id),
        ).fetchone()
        return json.loads(row["body"]) if row else None

    def list(self, collection: str) -> list[dict]:
        rows = self._db.execute(
            "SELECT body FROM fb_records WHERE collection = ? ORDER BY id",
            (collection,),
        ).fetchall()
        return [json.loads(row["body"]) for row in rows]

    def delete(self, collection: str, record_id: str) -> bool:
        with self._db:
            cursor = self._db.execute(
                "DELETE FROM fb_records WHERE collection = ? AND id = ?",
                (collection, record_id),
            )
        return cursor.rowcount > 0


def _hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), 120_000
    ).hex()


class _FallbackPlatform:
    """Contract-compatible stand-in for soc.platform.Platform."""

    mock = True

    def __init__(self, store: _FallbackStore) -> None:
        self._store = store
        self.db_path = store.db_path

    # users / sessions
    def create_user(self, username: str, password: str, role: str) -> dict:
        if role not in ROLE_RANK:
            raise ValueError(f"role must be one of {', '.join(ROLE_RANK)}")
        if not username.strip() or not password:
            raise ValueError("username and password must be non-empty")
        salt = secrets.token_hex(16)
        try:
            with self._store._db:
                self._store._db.execute(
                    "INSERT INTO fb_users VALUES (?, ?, ?, ?)",
                    (username, role, salt, _hash_password(password, salt)),
                )
        except sqlite3.IntegrityError:
            raise ValueError(f"user {username!r} already exists") from None
        return {"username": username, "role": role}

    def authenticate(self, username: str, password: str) -> str | None:
        row = self._store._db.execute(
            "SELECT * FROM fb_users WHERE username = ?", (username,)
        ).fetchone()
        if row is None:
            return None
        candidate = _hash_password(password, row["salt"])
        if not hmac.compare_digest(candidate, row["password_hash"]):
            return None
        token = secrets.token_urlsafe(32)
        with self._store._db:
            self._store._db.execute(
                "INSERT INTO fb_sessions VALUES (?, ?)", (token, username)
            )
        return token

    def user_for_token(self, token: str) -> dict | None:
        row = self._store._db.execute(
            "SELECT u.username AS username, u.role AS role FROM fb_sessions s "
            "JOIN fb_users u ON u.username = s.username WHERE s.token = ?",
            (token,),
        ).fetchone()
        return dict(row) if row else None

    def logout(self, token: str) -> None:
        with self._store._db:
            self._store._db.execute(
                "DELETE FROM fb_sessions WHERE token = ?", (token,)
            )

    def list_users(self) -> list[dict]:
        rows = self._store._db.execute(
            "SELECT username, role FROM fb_users ORDER BY username"
        ).fetchall()
        return [dict(row) for row in rows]

    # audit
    def audit(self, actor, action, target, result, detail="") -> None:
        with self._store._db:
            self._store._db.execute(
                "INSERT INTO fb_audit (timestamp, actor, action, target, "
                "result, detail) VALUES (?, ?, ?, ?, ?, ?)",
                (_now(), actor, action, target, result, detail),
            )

    def list_audit(self, limit: int = 100) -> list[dict]:
        rows = self._store._db.execute(
            "SELECT * FROM fb_audit ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]

    # assets
    def create_asset(self, data: dict) -> dict:
        record = dict(data)
        record.setdefault("id", record.get("asset_id") or f"ASSET-{uuid.uuid4().hex[:8]}")
        record["asset_id"] = record["id"]
        record.setdefault("instance_id", "PTI-01")
        record.setdefault("status", "known")
        record["mock"] = True
        return self._store.put("assets", record["id"], record)

    def list_assets(self, instance_id: str | None = None) -> list[dict]:
        assets = self._store.list("assets")
        if instance_id:
            assets = [a for a in assets if a.get("instance_id") == instance_id]
        return assets

    def update_asset(self, asset_id: str, fields: dict) -> dict:
        current = self._store.get("assets", asset_id)
        if current is None:
            raise ValueError(f"asset {asset_id!r} does not exist")
        current.update({k: v for k, v in fields.items() if k not in ("id",)})
        return self._store.put("assets", asset_id, current)

    def delete_asset(self, asset_id: str) -> dict:
        if not self._store.delete("assets", asset_id):
            raise ValueError(f"asset {asset_id!r} does not exist")
        return {"deleted": asset_id}

    def assign_roles_from_config(self, config: dict) -> dict:
        instance_id = config.get("instance_id", "PTI-01")
        roles = config.get("roles", {})
        created = []
        existing = {
            (a.get("instance_id"), a.get("role")) for a in self.list_assets()
        }
        for role, info in roles.items():
            if not isinstance(info, dict) or (instance_id, role) in existing:
                continue
            created.append(
                self.create_asset(
                    {
                        "name": info.get("host") or f"{role} host",
                        "role": role,
                        "instance_id": instance_id,
                        "address": info.get("address")
                        or info.get("management_address")
                        or "",
                        "operating_system": info.get("os") or "unknown",
                    }
                )
            )
        return {
            "assets": self.list_assets(instance_id),
            "created": created,
            "role_map": self.role_map(instance_id),
        }

    def role_map(self, instance_id: str) -> dict:
        mapping = {}
        for asset in self.list_assets(instance_id):
            role = asset.get("role")
            for key in (asset.get("address"), asset.get("name")):
                if key and role:
                    mapping[str(key)] = role
        return mapping

    # services / settings / alerts / evidence / backup
    def list_services(self) -> list[dict]:
        return [
            {"name": name, "status": "mock", "mock": True}
            for name in ("platform", "vm", "exercises", "automation")
        ]

    def check_health(self) -> dict:
        return {"status": "mock", "mock": True, "integrity": self.integrity_check()}

    def get_setting(self, key: str, default: Any = None) -> Any:
        row = self._store._db.execute(
            "SELECT value FROM fb_settings WHERE key = ?", (key,)
        ).fetchone()
        return json.loads(row["value"]) if row else default

    def set_setting(self, key: str, value: Any) -> Any:
        with self._store._db:
            self._store._db.execute(
                "INSERT OR REPLACE INTO fb_settings VALUES (?, ?)",
                (key, json.dumps(value)),
            )
        return value

    def list_settings(self) -> dict:
        rows = self._store._db.execute("SELECT * FROM fb_settings").fetchall()
        return {row["key"]: json.loads(row["value"]) for row in rows}

    def set_alert_status(self, alert_id: str, status: str, actor: str) -> dict:
        return self._store.put(
            "alert_status",
            alert_id,
            {"alert_id": alert_id, "status": status, "actor": actor,
             "updated_at": _now()},
        )

    def alert_status(self, alert_id: str) -> str | None:
        record = self._store.get("alert_status", alert_id)
        return record["status"] if record else None

    def register_evidence(self, data: dict) -> dict:
        record = dict(data)
        record.setdefault("id", f"EVD-{uuid.uuid4().hex[:8]}")
        record.setdefault("registered_at", _now())
        record["mock"] = True
        return self._store.put("evidence", record["id"], record)

    def list_evidence(self, **filters: Any) -> list[dict]:
        items = self._store.list("evidence")
        for key, value in filters.items():
            if value is not None:
                items = [i for i in items if i.get(key) == value]
        return items

    def verify_evidence(self, evidence_id: str, content: bytes) -> dict:
        record = self._store.get("evidence", evidence_id)
        if record is None:
            raise ValueError(f"evidence {evidence_id!r} does not exist")
        digest = hashlib.sha256(content).hexdigest()
        return {
            "id": evidence_id,
            "sha256": digest,
            "matches": record.get("sha256") in (None, digest),
        }

    def backup(self, dest: str) -> dict:
        target = sqlite3.connect(dest)
        try:
            self._store._db.backup(target)
        finally:
            target.close()
        return {"backup": dest}

    def restore(self, src: str) -> dict:
        source = sqlite3.connect(src)
        try:
            source.backup(self._store._db)
        finally:
            source.close()
        return {"restored_from": src}

    def integrity_check(self) -> dict:
        row = self._store._db.execute("PRAGMA integrity_check").fetchone()
        result = row[0] if row else "unknown"
        return {"ok": result == "ok", "result": result}


class _FallbackVMs:
    mock = True

    def __init__(self, store: _FallbackStore) -> None:
        self._store = store

    def templates(self) -> list[dict]:
        return [
            {"id": "windows-victim", "name": "Windows victim", "role": "victim",
             "os": "Windows", "mock": True},
            {"id": "linux-victim", "name": "Linux victim", "role": "victim",
             "os": "Linux", "mock": True},
            {"id": "monitor", "name": "Monitor", "role": "monitor",
             "os": "Linux", "mock": True},
        ]

    def create_vm(self, spec: dict, actor: str = "") -> dict:
        record = dict(spec)
        record.setdefault("id", record.get("vm_id") or f"VM-{uuid.uuid4().hex[:8]}")
        record["vm_id"] = record["id"]
        record.setdefault("name", record["id"])
        record.setdefault("instance_id", "PTI-01")
        record.setdefault("status", "stopped")
        record["mock"] = True
        return self._store.put("vms", record["id"], record)

    def list_vms(self, instance_id: str | None = None) -> list[dict]:
        vms = self._store.list("vms")
        if instance_id:
            vms = [v for v in vms if v.get("instance_id") == instance_id]
        return vms

    def get_vm(self, vm_id: str) -> dict | None:
        return self._store.get("vms", vm_id)

    def _set_status(self, vm_id: str, status: str) -> dict:
        vm = self.get_vm(vm_id)
        if vm is None:
            raise ValueError(f"VM {vm_id!r} does not exist")
        vm["status"] = status
        return self._store.put("vms", vm_id, vm)

    def start_vm(self, vm_id: str, actor: str = "") -> dict:
        return self._set_status(vm_id, "running")

    def stop_vm(self, vm_id: str, actor: str = "") -> dict:
        return self._set_status(vm_id, "stopped")

    def delete_vm(self, vm_id: str, actor: str = "") -> dict:
        if not self._store.delete("vms", vm_id):
            raise ValueError(f"VM {vm_id!r} does not exist")
        return {"deleted": vm_id}

    def create_snapshot(self, vm_id: str, name: str, actor: str = "") -> dict:
        if self.get_vm(vm_id) is None:
            raise ValueError(f"VM {vm_id!r} does not exist")
        record = {
            "id": f"SNAP-{uuid.uuid4().hex[:8]}",
            "vm_id": vm_id,
            "name": name,
            "created_at": _now(),
            "mock": True,
        }
        return self._store.put("snapshots", record["id"], record)

    def list_snapshots(self, vm_id: str) -> list[dict]:
        return [s for s in self._store.list("snapshots") if s.get("vm_id") == vm_id]

    def restore_snapshot(self, vm_id: str, snap_id: str, actor: str = "") -> dict:
        snap = self._store.get("snapshots", snap_id)
        if snap is None or snap.get("vm_id") != vm_id:
            raise ValueError(f"snapshot {snap_id!r} does not exist for VM {vm_id!r}")
        vm = self._set_status(vm_id, "stopped")
        return {"vm": vm, "restored_snapshot": snap}

    def isolation_check(self, vm_id: str) -> dict:
        if self.get_vm(vm_id) is None:
            raise ValueError(f"VM {vm_id!r} does not exist")
        return {
            "vm_id": vm_id,
            "isolated": True,
            "mock": True,
            "checks": [
                {"name": "external_network", "ok": True,
                 "detail": "mock check; no hypervisor connected"},
                {"name": "snapshot_available", "ok": bool(self.list_snapshots(vm_id)),
                 "detail": "baseline snapshot presence"},
            ],
        }

    def guest_config(self, vm_id: str) -> dict:
        vm = self.get_vm(vm_id)
        if vm is None:
            raise ValueError(f"VM {vm_id!r} does not exist")
        return {"vm_id": vm_id, "role": vm.get("role"), "mock": True,
                "note": "mock guest configuration; no hypervisor connected"}


class _FallbackExercises:
    mock = True

    def __init__(self, store: _FallbackStore, event_store: EventStore) -> None:
        self._store = store
        self._events = event_store

    def catalogue(self) -> list[dict]:
        return [
            {"id": entry["id"], "scenario_id": entry["id"], "name": entry["name"],
             "expected_signal": entry["expected_signal"], "mock": True}
            for entry in ai_service.simulation_suggestions()
        ]

    def create_exercise(self, data: dict) -> dict:
        record = dict(data)
        record.setdefault(
            "id", record.get("exercise_id") or f"EX-{uuid.uuid4().hex[:8]}"
        )
        record["exercise_id"] = record["id"]
        record.setdefault("name", record.get("title") or record["id"])
        record.setdefault("instance_id", "PTI-01")
        record.setdefault("scenario_id", "SIM-001")
        record.setdefault("status", "planned")
        record["mock"] = True
        if self._store.get("exercises", record["id"]) is not None:
            raise ValueError(f"exercise {record['id']!r} already exists")
        return self._store.put("exercises", record["id"], record)

    def list_exercises(self, instance_id: str | None = None) -> list[dict]:
        items = self._store.list("exercises")
        if instance_id:
            items = [e for e in items if e.get("instance_id") == instance_id]
        return items

    def get_exercise(self, exercise_id: str) -> dict | None:
        return self._store.get("exercises", exercise_id)

    def _require(self, exercise_id: str) -> dict:
        exercise = self.get_exercise(exercise_id)
        if exercise is None:
            raise ValueError(f"exercise {exercise_id!r} does not exist")
        return exercise

    def _set_status(self, exercise_id: str, status: str) -> dict:
        exercise = self._require(exercise_id)
        exercise["status"] = status
        exercise[f"{status}_at"] = _now()
        return self._store.put("exercises", exercise_id, exercise)

    def start_exercise(self, exercise_id, snapshot_confirmed=False, actor=""):
        if not snapshot_confirmed:
            raise ValueError(
                "a clean victim snapshot must be confirmed before starting"
            )
        return self._set_status(exercise_id, "running")

    def stop_exercise(self, exercise_id: str, actor: str = "") -> dict:
        return self._set_status(exercise_id, "stopped")

    def complete_exercise(self, exercise_id: str, actor: str = "") -> dict:
        return self._set_status(exercise_id, "completed")

    def status(self, exercise_id: str) -> dict:
        exercise = self._require(exercise_id)
        return {"exercise_id": exercise_id, "status": exercise.get("status")}

    def add_response(self, exercise_id: str, data: dict) -> dict:
        self._require(exercise_id)
        record = dict(data)
        record.setdefault("id", f"RESP-{uuid.uuid4().hex[:8]}")
        record["exercise_id"] = exercise_id
        record.setdefault("created_at", _now())
        return self._store.put("exercise_responses", record["id"], record)

    def list_responses(self, exercise_id: str) -> list[dict]:
        return [
            r for r in self._store.list("exercise_responses")
            if r.get("exercise_id") == exercise_id
        ]

    def create_retest(self, exercise_id: str, actor: str = "") -> dict:
        original = self._require(exercise_id)
        retest = dict(original)
        retest["id"] = f"{exercise_id}-RETEST-{uuid.uuid4().hex[:6]}"
        retest["exercise_id"] = retest["id"]
        retest["retest_of"] = exercise_id
        retest["status"] = "planned"
        return self._store.put("exercises", retest["id"], retest)

    def report(self, exercise_id: str) -> dict:
        exercise = self._require(exercise_id)
        events = self._events.query(exercise_id=exercise_id, limit=1000)
        alerts = [e for e in events if e.get("kind") == "security_alert"]
        incidents = self._events.list_incidents(exercise_id=exercise_id)
        return {
            "exercise": exercise,
            "exercise_id": exercise_id,
            "instance_id": exercise.get("instance_id"),
            "event_count": len(events),
            "alert_count": len(alerts),
            "alerts": alerts,
            "incidents": incidents,
            "responses": self.list_responses(exercise_id),
            "synthetic": bool(exercise.get("synthetic")),
            "mock": True,
        }

    def report_markdown(self, exercise_id: str) -> str:
        report = self.report(exercise_id)
        lines = [
            f"# Exercise report {exercise_id}",
            "",
            f"- Status: {report['exercise'].get('status')}",
            f"- Events: {report['event_count']}",
            f"- Alerts: {report['alert_count']}",
            f"- Incidents: {len(report['incidents'])}",
            f"- Responses recorded: {len(report['responses'])}",
        ]
        if report["synthetic"]:
            lines.append("- Data: synthetic/demo")
        return "\n".join(lines) + "\n"


class _FallbackWorkflow:
    mock = True

    def __init__(self, store: _FallbackStore) -> None:
        self._store = store

    def request(self, data: dict, requester: str = "") -> dict:
        record = dict(data)
        record.setdefault("id", f"REQ-{uuid.uuid4().hex[:8]}")
        record["requester"] = requester or record.get("requester", "")
        record["status"] = "pending"
        record.setdefault("created_at", _now())
        return self._store.put("response_requests", record["id"], record)

    def _decide(self, request_id: str, status: str, actor: str) -> dict:
        record = self._store.get("response_requests", request_id)
        if record is None:
            raise ValueError(f"response request {request_id!r} does not exist")
        if record.get("requester") and record["requester"] == actor:
            raise ValueError("the requester cannot approve their own request")
        record["status"] = status
        record["decided_by"] = actor
        record["decided_at"] = _now()
        return self._store.put("response_requests", request_id, record)

    def approve(self, request_id: str, actor: str = "") -> dict:
        return self._decide(request_id, "approved", actor)

    def reject(self, request_id: str, actor: str = "") -> dict:
        return self._decide(request_id, "rejected", actor)

    def record_result(self, request_id: str, result: Any, actor: str = "") -> dict:
        record = self._store.get("response_requests", request_id)
        if record is None:
            raise ValueError(f"response request {request_id!r} does not exist")
        record["result"] = result
        record["status"] = "completed"
        record["result_by"] = actor
        return self._store.put("response_requests", request_id, record)

    def list_requests(self, **filters: Any) -> list[dict]:
        items = self._store.list("response_requests")
        for key, value in filters.items():
            if value is not None:
                items = [i for i in items if i.get(key) == value]
        return items


@dataclass
class Domain:
    """Everything the API needs, real part A modules or fallbacks."""

    db_path: str
    store: EventStore
    platform: Any
    vms: Any
    exercises: Any
    automation: Any = None
    correlation: Callable | None = None
    workflow: Any = None
    detection: Any = None
    threat_intel: Any = None
    soar: Any = None
    faculty: Any = None
    mfa: Any = None
    twin_store: Any = None
    validation_store: Any = None
    adaptive: Any = None
    replay_annotations: Any = None
    campaign_store: Any = None
    rule_lifecycle: Any = None
    autonomous: Any = None
    redteam: Any = None
    blueteam: Any = None
    exercise_runs: Any = None
    experiments: Any = None
    ground_truth: Any = None
    methodology: Any = None
    mock_services: list[str] = field(default_factory=list)
    mode: str = "development"
    lab_config: Any = None
    adapters: Any = None


def _try_import(name: str) -> Any:
    try:
        return __import__(f"soc.{name}", fromlist=[name])
    except ImportError:
        return None


def load_domain(
    db_path: str | Path,
    mode: str | None = None,
    config_path: str | Path | None = None,
    config: Any = None,
) -> Domain:
    """Build the domain and mode-selected infrastructure adapters."""
    db_path = str(db_path)
    store = EventStore(db_path)
    if db_path != ":memory:":
        # Handler threads differ from the creating thread; requests
        # are serialized by SOCApplication's lock, so sharing the
        # connection across threads is safe here.
        connection = sqlite3.connect(db_path, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        store._db.close()
        store._db = connection
    fallback = _FallbackStore(db_path)
    mocks: list[str] = []

    platform_module = _try_import("platform")
    if platform_module is not None:
        platform = platform_module.Platform(db_path)
    else:
        platform = _FallbackPlatform(fallback)
        mocks.append("platform")

    vm_module = _try_import("vm")
    if vm_module is not None:
        vms = vm_module.VMManager(db_path)
    else:
        vms = _FallbackVMs(fallback)
        mocks.append("vm")

    exercises_module = _try_import("exercises")
    if exercises_module is not None:
        exercises = exercises_module.ExerciseManager(db_path, store)
    else:
        exercises = _FallbackExercises(fallback, store)
        mocks.append("exercises")

    automation = _try_import("automation")
    if automation is None:
        mocks.append("automation")
        workflow = _FallbackWorkflow(fallback)
    else:
        workflow = automation.ResponseWorkflow(db_path)

    correlation_module = _try_import("correlation")
    correlation = None
    if correlation_module is not None:
        correlation = correlation_module.run_correlation_incremental
    else:
        mocks.append("correlation")

    from .detection import DetectionEngine
    from .faculty import FacultyService
    from .mfa import MfaStore
    from .soar import SoarEngine
    from .threat_intel import ThreatIntel

    detection = DetectionEngine(db_path)
    detection.seed_builtin_rules()
    threat_intel = ThreatIntel(db_path)
    soar = SoarEngine(db_path)
    faculty = FacultyService(db_path, platform=platform)
    mfa = MfaStore(db_path)

    from .adaptive import AdaptiveService
    from .replay import ReplayAnnotations
    from .rule_validation import ValidationStore
    from .twin import TwinStore

    twin_store = TwinStore(db_path)
    validation_store = ValidationStore(db_path)
    adaptive = AdaptiveService(db_path)
    replay_annotations = ReplayAnnotations(db_path)

    from .rule_lifecycle import RuleLifecycle
    from .validation_engine import CampaignStore

    campaign_store = CampaignStore(db_path)
    rule_lifecycle = RuleLifecycle(db_path, detection)
    rule_lifecycle.seed_builtin_lifecycle()
    autonomous = None
    autonomous_module = _try_import("autonomous_validation")
    if autonomous_module is not None:
        autonomous = autonomous_module.AutonomousValidation(db_path)

    from .blueteam import BlueTeamService
    from .exercise_run import ExerciseRunService
    from .redteam import RedTeamService

    redteam = RedTeamService(db_path)
    blueteam = BlueTeamService(db_path, event_store=store,
                               platform=platform)
    from .adapters import build_adapters
    from .mode import resolve_config

    lab_config = config or resolve_config(cli_mode=mode, config_path=config_path)
    exercise_runs = ExerciseRunService(db_path, mode=lab_config.mode)
    from .experiment_engine import ExperimentEngine
    from .ground_truth import GroundTruthStore

    experiments = ExperimentEngine(db_path)
    ground_truth = GroundTruthStore(db_path)
    from .methodology_store import MethodologyStore

    methodology = MethodologyStore(
        db_path, laboratory=lab_config.mode == "laboratory")
    adapters = build_adapters(
        lab_config, db_path, platform=platform, store=store
    )
    return Domain(
        db_path=db_path,
        mode=lab_config.mode,
        lab_config=lab_config,
        adapters=adapters,
        store=store,
        platform=platform,
        vms=vms,
        exercises=exercises,
        automation=automation,
        correlation=correlation,
        workflow=workflow,
        detection=detection,
        threat_intel=threat_intel,
        soar=soar,
        faculty=faculty,
        mfa=mfa,
        twin_store=twin_store,
        validation_store=validation_store,
        adaptive=adaptive,
        replay_annotations=replay_annotations,
        campaign_store=campaign_store,
        rule_lifecycle=rule_lifecycle,
        autonomous=autonomous,
        redteam=redteam,
        blueteam=blueteam,
        exercise_runs=exercise_runs,
        experiments=experiments,
        ground_truth=ground_truth,
        methodology=methodology,
        mock_services=mocks,
    )


# ---------------------------------------------------------------------------
# HTTP application (testable without sockets)
# ---------------------------------------------------------------------------


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _unquote(text: str) -> str:
    return re.sub(
        r"%([0-9a-fA-F]{2})",
        lambda match: chr(int(match.group(1), 16)),
        text.replace("+", " "),
    )


def _parse_query(query_string: str) -> dict[str, str]:
    query: dict[str, str] = {}
    for pair in query_string.split("&"):
        if not pair:
            continue
        key, _, value = pair.partition("=")
        query[_unquote(key)] = _unquote(value)
    return query


@dataclass
class _Context:
    user: dict | None
    params: dict[str, str]
    query: dict[str, str]
    body: dict
    token: str = ""

    @property
    def actor(self) -> str:
        return self.user["username"] if self.user else "anonymous"


def _pagination(query: dict[str, str]) -> tuple[int, int]:
    try:
        limit = int(query.get("limit", "100"))
        offset = int(query.get("offset", "0"))
    except ValueError:
        raise ApiError(400, "limit and offset must be whole numbers") from None
    if limit < 1 or offset < 0:
        raise ApiError(400, "limit must be at least 1 and offset at least 0")
    return min(limit, 1000), offset


def _page(items: list, query: dict[str, str]) -> dict:
    limit, offset = _pagination(query)
    return {
        "items": items[offset : offset + limit],
        "total": len(items),
        "limit": limit,
        "offset": offset,
    }


class SOCApplication:
    """REST JSON API over the domain; see module docstring for rules."""

    def __init__(
        self,
        db_path: str | Path,
        web_dir: str | Path | None = None,
        domain: Domain | None = None,
        mode: str | None = None,
        config_path: str | Path | None = None,
        config: Any = None,
        host: str = DEFAULT_HOST,
    ) -> None:
        self.db_path = str(db_path)
        self.domain = domain or load_domain(
            db_path, mode=mode, config_path=config_path, config=config
        )
        self.mode = getattr(self.domain, "mode", "development")
        self._login_failures: dict[str, list[float]] = {}
        if self.mode == "laboratory":
            from .mode import lab_start_errors

            errors = lab_start_errors(
                self.domain.platform, self.domain.lab_config, host
            )
            if errors:
                raise ValueError(
                    "laboratory mode refused to start: "
                    + "; ".join(errors)
                )
        if web_dir is not None:
            self.web_dir = Path(web_dir)
        elif os.environ.get("SOC_WEB_DIR"):
            self.web_dir = Path(os.environ["SOC_WEB_DIR"])
        else:
            self.web_dir = _REPO_ROOT / "web"
        # No global dispatch lock: platform/store/twin stores hold
        # their own locks, so a slow request (research evaluation,
        # twin build) must not block login or health. Only the
        # in-memory login-throttle map and twin cache need guards.
        self._login_lock = threading.Lock()
        self._twin_cache: dict = {}
        self._twin_cache_lock = threading.Lock()
        self._routes = self._build_routes()

    # -- plumbing ---------------------------------------------------

    def handle(
        self,
        method: str,
        path: str,
        headers: dict | None = None,
        body: bytes | str | None = None,
    ) -> tuple[int, dict, bytes]:
        """Dispatch one request; returns (status, headers, body)."""
        try:
            return self._dispatch(method.upper(), path, headers or {}, body)
        except ApiError as exc:
            return self._json(exc.status, {"error": exc.message})
        except PermissionError as exc:
            return self._json(403, {"error": str(exc) or "forbidden"})
        except ValueError as exc:
            return self._json(400, {"error": str(exc)})
        except Exception:  # never leak internals to the client
            return self._json(500, {"error": "internal server error"})

    @staticmethod
    def _json(status: int, payload: Any, extra_headers: dict | None = None):
        data = json.dumps(payload, sort_keys=True, default=str).encode()
        headers = {"Content-Type": "application/json",
                   "X-Content-Type-Options": "nosniff",
                   "Referrer-Policy": "no-referrer",
                   "Content-Security-Policy": "default-src 'self'"}
        if extra_headers:
            headers.update(extra_headers)
        return status, headers, data

    def _dispatch(self, method, raw_path, headers, body):
        headers = {str(k).lower(): str(v) for k, v in headers.items()}
        path, _, query_string = raw_path.partition("?")
        path = _unquote(path)
        if ".." in path.split("/"):
            raise ApiError(400, "path traversal is not allowed")
        query = _parse_query(query_string)

        if isinstance(body, str):
            body = body.encode()
        body = body or b""
        if len(body) > MAX_BODY_BYTES:
            raise ApiError(413, "request body is larger than 1 MB")
        payload: dict = {}
        if body:
            content_type = headers.get("content-type", "")
            if method in ("POST", "PUT") and not content_type.lower().startswith(
                "application/json"
            ):
                raise ApiError(415, "request body must be application/json")
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise ApiError(400, "request body is not valid JSON") from None
            if not isinstance(payload, dict):
                raise ApiError(400, "request body must be a JSON object")

        if method == "GET" and path in _STATIC_FILES:
            return self._static(path)

        token = self._session_token(headers)
        user = None
        if token:
            config = getattr(self.domain, "lab_config", None)
            security = getattr(config, "security", None)
            idle = getattr(security, "session_idle_minutes", None)
            absolute = getattr(security, "session_absolute_hours", None)
            kwargs = {}
            if idle:
                kwargs["idle_minutes"] = idle
            if absolute:
                kwargs["absolute_hours"] = absolute
            try:
                user = self.domain.platform.user_for_token(token, **kwargs)
            except TypeError:
                user = self.domain.platform.user_for_token(token)
        ctx = _Context(user=user, params={}, query=query, body=payload, token=token)

        for route_method, pattern, min_role, handler, allowed in self._routes:
            if route_method != method:
                continue
            match = pattern.match(path)
            if match is None:
                continue
            ctx.params = match.groupdict()
            if min_role is not None or allowed is not None:
                if user is None:
                    raise ApiError(401, "login required")
                if allowed is not None:
                    if user.get("role") not in allowed:
                        raise ApiError(
                            403,
                            "this action needs one of these roles: "
                            + ", ".join(allowed),
                        )
                elif ROLE_RANK.get(user.get("role"), 0) < ROLE_RANK[min_role]:
                    raise ApiError(
                        403, f"this action needs the {min_role} role or above"
                    )
            status, result, extra = handler(ctx)
            if isinstance(result, bytes):
                return status, extra, result
            return self._json(status, result, extra)
        raise ApiError(404, "no such route")

    @staticmethod
    def _session_token(headers: dict) -> str:
        cookie = headers.get("cookie", "")
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE:
                return value
        return ""

    def _static(self, path: str):
        filename, content_type = _STATIC_FILES[path]
        target = (self.web_dir / filename).resolve()
        if self.web_dir.resolve() not in target.parents or not target.is_file():
            raise ApiError(404, "web interface files are not installed")
        return 200, {"Content-Type": content_type,
                     "X-Content-Type-Options": "nosniff",
                     "Referrer-Policy": "no-referrer",
                     "Content-Security-Policy":
                         "default-src 'self'; script-src 'self'; "
                         "style-src 'self'; img-src 'self' data:"}, \
            target.read_bytes()

    def _audit(self, ctx: _Context, action: str, target: str, result: str,
               detail: str = "") -> None:
        try:
            self.domain.platform.audit(ctx.actor, action, target, result, detail)
        except Exception as exc:
            # Audit must never break the request it records, but a
            # failed audit write is never silent.
            print(f"WARNING: audit write failed for {action} "
                  f"by {ctx.actor}: {exc}", file=sys.stderr)

    def _mutate(self, ctx, action, target, operation):
        """Run a mutation, audit success or failure, return its result."""
        try:
            result = operation()
        except Exception as exc:
            self._audit(ctx, action, target, "failure", str(exc))
            raise
        self._audit(ctx, action, target, "success")
        return result

    # -- shared helpers ----------------------------------------------

    @property
    def laboratory(self) -> bool:
        return getattr(self, "mode", "development") == "laboratory"

    def _adapter_health(self) -> dict:
        adapters = getattr(self.domain, "adapters", None)
        if adapters is None:
            return {}
        try:
            health = adapters.health()
            if isinstance(health, dict) and isinstance(
                health.get("services"), dict
            ):
                flat = dict(health["services"])
                flat["overall"] = {
                    "status": health.get("status"),
                    "mode": health.get("mode"),
                    "mock": health.get("mock", False),
                }
                return flat
            return health
        except Exception as exc:
            return {"adapters": {"status": "down", "detail": str(exc),
                                 "mock": False}}

    def _external_health(self) -> dict:
        health = self._adapter_health()
        mapping = {
            "proxmox": "proxmox",
            "wazuh": "wazuh-manager",
            "ingestion": "ingestion",
        }
        external = {}
        for key, service in mapping.items():
            if isinstance(health.get(key), dict):
                external[service] = health[key]
        return external

    def _refuse_synthetic(self, synthetic: bool, what: str) -> None:
        if synthetic and self.laboratory:
            raise ApiError(
                403,
                f"laboratory mode refuses synthetic {what}; "
                "use genuine lab data",
            )

    def _verified_laboratory(self) -> bool:
        if not self.laboratory or self._demo_data():
            return False
        if self._mock_services():
            return False
        config = getattr(self.domain, "lab_config", None)
        isolation = getattr(config, "isolation", None) if config else None
        checks = {}
        if isinstance(isolation, dict):
            checks = isolation.get("checks") or {}
            verified_by = isolation.get("verified_by")
        else:
            checks = getattr(isolation, "checks", {}) or {}
            verified_by = getattr(isolation, "verified_by", None)
        return bool(checks) and all(v is True for v in checks.values()) \
            and bool(str(verified_by or "").strip())

    def _mode_info(self, ctx: _Context):
        config = getattr(self.domain, "lab_config", None)
        isolation = {}
        if config is not None:
            raw = getattr(config, "isolation", {}) or {}
            if isinstance(raw, dict):
                isolation = raw
            else:
                isolation = {
                    "verified_by": getattr(raw, "verified_by", None),
                    "verified_at": getattr(raw, "verified_at", None),
                    "checks": getattr(raw, "checks", {}),
                    "complete": bool(getattr(raw, "complete", False)),
                }
        return 200, {
            "mode": self.mode,
            "laboratory": self.laboratory,
            "verified_laboratory": self._verified_laboratory(),
            "training_data_present": self._demo_data(),
            "demo_data": self._demo_data(),
            "mock_services": self._mock_services(),
            "adapters": self._adapter_health(),
            "isolation": isolation,
        }, None

    def _ingestion_status(self, ctx: _Context):
        adapters = getattr(self.domain, "adapters", None)
        service = getattr(adapters, "ingestion", None) if adapters else None
        if service is None:
            return 200, {
                "status": "unavailable" if self.laboratory else "not_configured",
                "mock": False,
                "detail": "continuous ingestion is not configured",
                "sources": [],
            }, None
        return 200, service.status(), None

    def _ingestion_poll(self, ctx: _Context):
        adapters = getattr(self.domain, "adapters", None)
        service = getattr(adapters, "ingestion", None) if adapters else None
        if service is None:
            raise ApiError(503, "continuous ingestion is not configured")
        result = self._mutate(ctx, "ingestion_poll", "", service.poll_once)
        return 200, result, None

    def _proxmox_health(self, ctx: _Context):
        health = self._adapter_health().get("proxmox")
        if not isinstance(health, dict):
            health = {"name": "proxmox", "status": "unavailable",
                      "detail": "Proxmox is not configured", "mock": False}
        return 200, health, None

    def _proxmox_vms(self, ctx: _Context):
        adapters = getattr(self.domain, "adapters", None)
        client = getattr(adapters, "proxmox", None) if adapters else None
        if client is None:
            return 200, {
                "items": [], "status": "unavailable", "mock": False,
                "detail": "Proxmox is not configured",
            }, None
        try:
            items = client.list_vms()
        except Exception as exc:
            raise ApiError(503, f"Proxmox unavailable: {exc}") from None
        return 200, {"items": items, "status": "healthy",
                     "mock": False}, None

    def _proxmox_ops(self):
        adapters = getattr(self.domain, "adapters", None)
        ops = getattr(adapters, "proxmox_ops", None) if adapters else None
        client = getattr(adapters, "proxmox", None) if adapters else None
        if ops is None or client is None:
            raise ApiError(
                503,
                "Proxmox operations unavailable: real Proxmox "
                "integration is not configured",
            )
        return ops

    def _proxmox_operations(self, ctx: _Context):
        adapters = getattr(self.domain, "adapters", None)
        ops = getattr(adapters, "proxmox_ops", None) if adapters else None
        if ops is None:
            return 200, {"items": [], "status": "unavailable",
                         "mock": False}, None
        return 200, _page(list(ops.list_requests()), ctx.query), None

    def _proxmox_request(self, ctx: _Context):
        ops = self._proxmox_ops()
        action = str(ctx.body.get("action", ""))
        params = ctx.body.get("params", {})
        if not action or not isinstance(params, dict):
            raise ApiError(400, "operation needs an action and params object")
        result = self._mutate(
            ctx, "proxmox_request", action,
            lambda: ops.request(action, params, ctx.actor),
        )
        return 202, result, None

    def _proxmox_approve(self, ctx: _Context):
        ops = self._proxmox_ops()
        result = self._mutate(
            ctx, "proxmox_approve", ctx.params["id"],
            lambda: ops.approve(ctx.params["id"], ctx.actor),
        )
        return 200, result, None

    def _proxmox_reject(self, ctx: _Context):
        ops = self._proxmox_ops()
        result = self._mutate(
            ctx, "proxmox_reject", ctx.params["id"],
            lambda: ops.reject(ctx.params["id"], ctx.actor),
        )
        return 200, result, None

    def _wazuh_health(self, ctx: _Context):
        health = self._adapter_health().get("wazuh")
        if not isinstance(health, dict):
            health = {"name": "wazuh", "status": "unavailable",
                      "detail": "Wazuh is not configured", "mock": False}
        return 200, health, None

    def _profiles(self, ctx: _Context):
        try:
            from .profiles import victim_environment_catalogue

            catalogue = victim_environment_catalogue()
            catalogue["vm_profiles"] = catalogue["environments"]
            return 200, catalogue, None
        except Exception as exc:
            raise ApiError(503, f"profiles unavailable: {exc}") from None

    def _exercise_packs(self, ctx: _Context):
        try:
            from .profiles import load_exercise_packs

            items = load_exercise_packs(_REPO_ROOT / "scenarios" / "packs")
        except Exception as exc:
            raise ApiError(503, f"exercise packs unavailable: {exc}") from None
        return 200, {"items": items}, None


    # -- detection / forensics / threat intel / topology / soar -------

    def _mitre_items(self):
        from .detection import MITRE_TECHNIQUES

        return [
            {"technique_id": tid, "tactic": tactic, "name": name}
            for tid, (tactic, name) in sorted(MITRE_TECHNIQUES.items())
        ]

    def _detection_rules(self, ctx: _Context):
        items = self.domain.detection.list_rules()
        return 200, _page(list(items), ctx.query), None

    def _detection_create(self, ctx: _Context):
        from .detection import validate_rule

        errors = validate_rule(ctx.body)
        if errors:
            raise ApiError(400, "; ".join(errors))
        rule = self._mutate(ctx, "detection_create_rule",
                             str(ctx.body.get("rule_id", "")),
                             lambda: self.domain.detection.create_rule(ctx.body))
        return 201, rule, None

    def _detection_update(self, ctx: _Context):
        rule = self._mutate(
            ctx, "detection_update_rule", ctx.params["id"],
            lambda: self.domain.detection.update_rule(ctx.params["id"], ctx.body))
        return 200, rule, None

    def _detection_delete(self, ctx: _Context):
        deleted = self._mutate(
            ctx, "detection_delete_rule", ctx.params["id"],
            lambda: self.domain.detection.delete_rule(ctx.params["id"]))
        if not deleted:
            raise ApiError(404, "rule does not exist")
        return 200, {"deleted": ctx.params["id"]}, None

    def _detection_evaluate(self, ctx: _Context):
        result = self._mutate(
            ctx, "detection_evaluate", "",
            lambda: self.domain.detection.evaluate(
                self.domain.store,
                exercise_id=ctx.body.get("exercise_id") or None,
                instance_id=ctx.body.get("instance_id") or None))
        return 200, result, None

    def _forensics_timeline(self, ctx: _Context):
        from .forensics import build_timeline

        timeline = build_timeline(
            self.domain.store, self.domain.platform,
            instance_id=ctx.query.get("instance_id") or None,
            exercise_id=ctx.query.get("exercise_id") or None)
        entries = timeline.get("entries", [])
        try:
            limit = max(1, min(int(ctx.query.get("limit", "500")),
                               5000))
        except ValueError:
            raise ApiError(400, "limit must be a whole number") from None
        timeline["entries_total"] = len(entries)
        timeline["entries"] = entries[-limit:]
        timeline["entries_truncated"] = len(entries) > limit
        return 200, timeline, None

    def _forensics_report(self, ctx: _Context):
        from .forensics import investigation_report, report_markdown

        report = investigation_report(
            self.domain.store, self.domain.platform,
            instance_id=ctx.query.get("instance_id") or None,
            exercise_id=ctx.query.get("exercise_id") or None)
        report["markdown"] = report_markdown(report)
        return 200, report, None

    def _forensics_verify(self, ctx: _Context):
        from .forensics import verify_evidence_integrity

        evidence_id = str(ctx.body.get("evidence_id") or "")
        if not evidence_id:
            raise ApiError(400, "evidence_id is required")
        content = ctx.body.get("content")
        result = self._mutate(
            ctx, "forensics_verify", evidence_id,
            lambda: verify_evidence_integrity(
                self.domain.platform, evidence_id,
                content=content.encode() if isinstance(content, str) else None))
        return 200, result, None

    def _ioc_list(self, ctx: _Context):
        items = self.domain.threat_intel.list_iocs(
            active_only=ctx.query.get("active") in ("1", "true"),
            ioc_type=ctx.query.get("type") or None)
        return 200, _page(list(items), ctx.query), None

    def _ioc_add(self, ctx: _Context):
        ioc = self._mutate(ctx, "ioc_add", str(ctx.body.get("value", "")),
                            lambda: self.domain.threat_intel.add_ioc(ctx.body))
        return 201, ioc, None

    def _ioc_import(self, ctx: _Context):
        records = ctx.body.get("records")
        if not isinstance(records, list):
            raise ApiError(400, "records must be a list of IOC objects")
        result = self._mutate(
            ctx, "ioc_import", "",
            lambda: self.domain.threat_intel.import_json(records))
        return 200, result, None

    def _ioc_match(self, ctx: _Context):
        result = self._mutate(
            ctx, "ioc_match", "",
            lambda: self.domain.threat_intel.match_events(
                self.domain.store,
                exercise_id=ctx.body.get("exercise_id") or None,
                instance_id=ctx.body.get("instance_id") or None))
        return 200, result, None

    def _ioc_delete(self, ctx: _Context):
        deleted = self._mutate(
            ctx, "ioc_delete", ctx.params["id"],
            lambda: self.domain.threat_intel.delete_ioc(ctx.params["id"]))
        if not deleted:
            raise ApiError(404, "IOC does not exist")
        return 200, {"deleted": ctx.params["id"]}, None

    def _topology(self, ctx: _Context):
        from .topology import build_topology, layout_positions

        config = None
        lab = getattr(self.domain, "lab_config", None)
        if lab is not None and hasattr(lab, "to_dict"):
            config = lab.to_dict()
        graph = build_topology(
            self.domain.platform, self.domain.store,
            instance_id=ctx.query.get("instance_id") or "PTI-01",
            config=config)
        graph["positions"] = layout_positions(graph["nodes"])
        graph["mode"] = self.mode
        return 200, graph, None

    def _soar_playbooks(self, ctx: _Context):
        return 200, {"items": self.domain.soar.list_playbooks()}, None

    def _soar_add_playbook(self, ctx: _Context):
        from .soar import validate_playbook

        errors = validate_playbook(ctx.body)
        if errors:
            raise ApiError(400, "; ".join(errors))
        playbook = self._mutate(
            ctx, "soar_add_playbook", str(ctx.body.get("playbook_id", "")),
            lambda: self.domain.soar.add_playbook(ctx.body))
        return 201, playbook, None

    def _soar_runs(self, ctx: _Context):
        return 200, _page(list(self.domain.soar.list_runs()), ctx.query), None

    def _soar_start(self, ctx: _Context):
        run = self._mutate(
            ctx, "soar_start_run", str(ctx.body.get("playbook_id", "")),
            lambda: self.domain.soar.start_run(
                str(ctx.body.get("playbook_id") or ""),
                requester=ctx.actor,
                incident_id=str(ctx.body.get("incident_id") or ""),
                alert_id=str(ctx.body.get("alert_id") or ""),
                exercise_id=str(ctx.body.get("exercise_id") or ""),
                instance_id=str(ctx.body.get("instance_id") or "PTI-01")))
        return 201, run, None

    def _soar_advance(self, ctx: _Context):
        run = self._mutate(
            ctx, "soar_advance", ctx.params["id"],
            lambda: self.domain.soar.advance_step(
                ctx.params["id"], actor=ctx.actor,
                note=str(ctx.body.get("note") or ""),
                actor_role=ctx.user.get("role", ""),
                # Approval is recorded beforehand by a different
                # signed-in approver (approve endpoint), never a
                # name typed into the request body (forgery fix).
                approved_by="",
                approved_by_role=""))
        return 200, run, None

    def _soar_approve(self, ctx: _Context):
        run = self._mutate(
            ctx, "soar_approve", ctx.params["id"],
            lambda: self.domain.soar.approve_step(
                ctx.params["id"], approver=ctx.actor,
                approver_role=ctx.user.get("role", "")))
        return 200, run, None

    def _soar_cancel(self, ctx: _Context):
        run = self._mutate(
            ctx, "soar_cancel", ctx.params["id"],
            lambda: self.domain.soar.cancel_run(
                ctx.params["id"], actor=ctx.actor,
                note=str(ctx.body.get("note") or "cancelled")))
        return 200, run, None

    # -- digital twin / reconstruction / coverage / posture / adaptive --
    # Provenance is explicit everywhere: observed, configured,
    # inferred, stale and unknown are never merged, inferred activity
    # is never presented as confirmed, and no handler here executes
    # anything against infrastructure. Recommendations and replay
    # are approval-gated records / read-only playback.

    def _lab_config_dict(self):
        lab = getattr(self.domain, "lab_config", None)
        if lab is not None and hasattr(lab, "to_dict"):
            try:
                return lab.to_dict()
            except Exception:
                return None
        return None

    def _twin_state(self, query: dict):
        from .twin import build_twin

        stale = query.get("stale_after_seconds")
        try:
            stale_seconds = int(stale) if stale else 900
        except ValueError:
            raise ApiError(
                400, "stale_after_seconds must be a whole number"
            ) from None
        if not 60 <= stale_seconds <= 86400:
            raise ApiError(
                400, "stale_after_seconds must be from 60 to 86400")
        adapter_health = self._adapter_health()
        # Cache per data watermark: rebuild only when stored records
        # or assets change, not on every posture/adaptive request.
        try:
            watermark = self.domain.store.max_rowid()
        except Exception:
            watermark = None
        try:
            asset_count = len(self.domain.platform.list_assets())
        except Exception:
            asset_count = None
        cache_key = (
            query.get("instance_id") or "PTI-01",
            query.get("exercise_id") or None,
            stale_seconds, watermark, asset_count,
            json.dumps(adapter_health, sort_keys=True, default=str),
        )
        with self._twin_cache_lock:
            cached = self._twin_cache.get(cache_key)
        if cached is not None:
            return json.loads(json.dumps(cached))
        state = build_twin(
            self.domain.platform, self.domain.store,
            instance_id=query.get("instance_id") or "PTI-01",
            exercise_id=query.get("exercise_id") or None,
            config=self._lab_config_dict(),
            stale_after_seconds=stale_seconds,
            adapter_health=adapter_health)
        state["mode"] = self.mode
        state["demo_data"] = (
            self._demo_data())
        with self._twin_cache_lock:
            if len(self._twin_cache) > 32:
                self._twin_cache.clear()
            self._twin_cache[cache_key] = json.loads(json.dumps(state))
        return state

    def _twin(self, ctx: _Context):
        return 200, self._twin_state(ctx.query), None

    def _twin_snapshot_save(self, ctx: _Context):
        query = dict(ctx.query)
        for key in ("instance_id", "exercise_id"):
            if ctx.body.get(key):
                query[key] = str(ctx.body[key])
        state = self._twin_state(query)
        record = self._mutate(
            ctx, "twin_snapshot", state["instance_id"],
            lambda: self.domain.twin_store.save_snapshot(state))
        return 201, record, None

    def _twin_snapshots(self, ctx: _Context):
        items = self.domain.twin_store.list_snapshots(
            instance_id=ctx.query.get("instance_id") or None,
            exercise_id=ctx.query.get("exercise_id") or None,
            limit=100)
        return 200, _page(list(items), ctx.query), None

    def _twin_diff(self, ctx: _Context):
        a_id = ctx.query.get("a") or ""
        b_id = ctx.query.get("b") or ""
        if not a_id or not b_id:
            raise ApiError(400, "query parameters a and b are required")
        return 200, self.domain.twin_store.diff_snapshots(a_id, b_id), None

    # -- enterprise twin: entities, graph, exposure, what-if ------
    # Read/simulation only. Nothing here modifies infrastructure;
    # what-if output is labelled prediction, never verified fact.

    def _entity_store(self):
        from .twin_entities import EntityStore, load_entities_from_assets

        store = EntityStore(self.db_path)
        try:
            assets = self.domain.platform.list_assets()
        except Exception:
            assets = []
        load_entities_from_assets(
            store, assets, self._lab_config_dict())
        return store

    def _twin_entities(self, ctx: _Context):
        store = self._entity_store()
        try:
            state = store.state()
            state["mode"] = self.mode
            return 200, state, None
        finally:
            store.close()

    def _twin_graph(self, ctx: _Context):
        from .knowledge_graph import KnowledgeGraph

        store = self._entity_store()
        try:
            graph = KnowledgeGraph(store)
            node = ctx.query.get("node") or ""
            if node:
                depth = min(max(int(ctx.query.get("depth") or 1), 1), 4)
                result = graph.neighbours(node, depth=depth, limit=200)
            else:
                result = graph.summary()
                state = store.state()
                result["entities"] = state["entities"][:500]
                result["relationships"] = state["relationships"][:1000]
                result["truncated"] = (
                    len(state["entities"]) > 500
                    or len(state["relationships"]) > 1000)
            result["mode"] = self.mode
            return 200, result, None
        finally:
            store.close()

    def _twin_exposure(self, ctx: _Context):
        from .exposure import analyze_exposure

        store = self._entity_store()
        try:
            state = store.state()
            result = analyze_exposure(
                state["entities"], state["relationships"])
            result["mode"] = self.mode
            return 200, result, None
        finally:
            store.close()

    def _twin_whatif(self, ctx: _Context):
        from .whatif import simulate

        changes = ctx.body.get("changes")
        if not isinstance(changes, list) or not changes:
            raise ApiError(
                400, "changes must be a non-empty list of change objects")
        if len(changes) > 50:
            raise ApiError(400, "at most 50 changes per simulation")
        store = self._entity_store()
        try:
            state = store.state()
            result = simulate(state, changes)
            result.pop("simulated_state", None)
            result["mode"] = self.mode
            return 200, result, None
        finally:
            store.close()

    def _twin_sync_status(self, ctx: _Context):
        from .twin_sync import SyncEngine

        store = self._entity_store()
        try:
            engine = SyncEngine(store)
            result = {
                "cursor": engine.cursor(),
                "reconciliation": engine.reconcile(),
                "mode": self.mode,
            }
            return 200, result, None
        finally:
            store.close()

    def _reconstruction(self, ctx: _Context):
        from .reconstruction import reconstruct, reconstruction_markdown

        report = reconstruct(
            self.domain.store, self.domain.platform,
            instance_id=ctx.query.get("instance_id") or "PTI-01",
            exercise_id=ctx.query.get("exercise_id") or None,
            incident_id=ctx.query.get("incident_id") or None,
            since=ctx.query.get("since") or None,
            until=ctx.query.get("until") or None,
            twin=self._twin_state(ctx.query))
        report["markdown"] = reconstruction_markdown(report)
        report["mode"] = self.mode
        return 200, report, None

    def _latest_validation_run(self):
        try:
            runs = self.domain.validation_store.list_runs(limit=1)
        except Exception:
            return None
        return runs[0] if runs else None

    def _coverage_state(self, query: dict):
        from .coverage import analyze_coverage

        return analyze_coverage(
            rules=self.domain.detection.list_rules(),
            store=self.domain.store,
            platform=self.domain.platform,
            instance_id=query.get("instance_id") or "PTI-01",
            exercise_id=query.get("exercise_id") or None,
            validation_run=self._latest_validation_run(),
            twin=self._twin_state(query))

    def _coverage(self, ctx: _Context):
        result = self._coverage_state(ctx.query)
        result["mode"] = self.mode
        return 200, result, None

    def _coverage_compare(self, ctx: _Context):
        from .coverage import compare_coverage

        before, after = ctx.body.get("before"), ctx.body.get("after")
        if not isinstance(before, dict) or not isinstance(after, dict):
            raise ApiError(
                400, "before and after coverage objects are required")
        return 200, compare_coverage(before, after), None

    def _detection_validate(self, ctx: _Context):
        from .rule_validation import validate_rules

        seed = ctx.body.get("seed", 42)
        if not isinstance(seed, int) or isinstance(seed, bool):
            raise ApiError(400, "seed must be a whole number")

        def run_and_save():
            run = validate_rules(
                self.domain.detection.list_rules(), seed=seed)
            run_id = self.domain.validation_store.save_run(
                run, label=str(ctx.body.get("label") or "console"))
            run["id"] = run_id
            return run

        result = self._mutate(
            ctx, "detection_validate", "", run_and_save)
        result["data"] = (
            "synthetic labelled dataset in an isolated store; "
            "no records enter the platform database")
        return 200, result, None

    def _validation_runs(self, ctx: _Context):
        runs = self.domain.validation_store.list_runs(limit=50)
        summaries = [{
            "id": run.get("id"), "label": run.get("label"),
            "created_at": run.get("created_at"),
            "dataset_size": run.get("dataset_size"),
            "totals": run.get("totals"),
        } for run in runs]
        return 200, _page(summaries, ctx.query), None

    def _posture_state(self, query: dict):
        from .posture import assess_posture

        instance_id = query.get("instance_id") or "PTI-01"
        exercise_id = query.get("exercise_id") or None
        incidents = [
            item for item in self.domain.store.list_incidents(
                exercise_id=exercise_id)
            if item.get("instance_id") in (None, instance_id)]
        compliance = None
        config = self._lab_config_dict()
        if config and self.domain.automation is not None:
            try:
                compliance = self.domain.automation.compliance_checks(
                    config)
            except Exception:
                compliance = None
        return assess_posture(
            self._twin_state(query),
            coverage=self._coverage_state(query),
            incidents=incidents,
            compliance=compliance)

    def _posture(self, ctx: _Context):
        result = self._posture_state(ctx.query)
        result["mode"] = self.mode
        return 200, result, None

    def _adaptive_generated(self, query: dict):
        from .adaptive import prioritize_incidents, recommend

        instance_id = query.get("instance_id") or "PTI-01"
        exercise_id = query.get("exercise_id") or None
        incidents = [
            item for item in self.domain.store.list_incidents(
                exercise_id=exercise_id)
            if item.get("instance_id") in (None, instance_id)]
        alerts = self._alerts(
            {"instance_id": instance_id,
             **({"exercise_id": exercise_id} if exercise_id else {})})
        twin = self._twin_state(query)
        coverage = self._coverage_state(query)
        posture = self._posture_state(query)
        settings = {}
        security = getattr(
            getattr(self.domain, "lab_config", None), "security", None)
        if security is not None:
            required = tuple(
                getattr(security, "mfa_required_roles", ()) or ())
            settings["mfa_required_roles"] = list(required)
            settings["mfa_enforced"] = bool(required)
        recommendations = recommend(
            twin=twin, posture=posture, coverage=coverage,
            incidents=incidents, alerts=alerts, settings=settings)
        return {
            "recommendations": recommendations,
            "prioritized_incidents": prioritize_incidents(
                incidents, alerts=alerts,
                assets=self.domain.platform.list_assets(instance_id)),
            "execution": "manual/recorded only",
            "approval_required": True,
        }

    def _adaptive_recommendations(self, ctx: _Context):
        generated = self._adaptive_generated(ctx.query)
        generated["stored"] = self.domain.adaptive.list(
            status=ctx.query.get("status") or None)
        generated["mode"] = self.mode
        return 200, generated, None

    def _adaptive_create(self, ctx: _Context):
        generated = self._adaptive_generated(ctx.query)
        wanted = ctx.body.get("recommendation_ids")
        recommendations = generated["recommendations"]
        if wanted is not None:
            if not isinstance(wanted, list) or not all(
                    isinstance(item, str) for item in wanted):
                raise ApiError(
                    400, "recommendation_ids must be a list of text")
            recommendations = [
                rec for rec in recommendations
                if rec.get("recommendation_id") in set(wanted)]
            if not recommendations:
                raise ApiError(
                    404, "no generated recommendation matches those ids")
        created = self._mutate(
            ctx, "adaptive_create", "",
            lambda: self.domain.adaptive.create_from_recommendations(
                recommendations, requested_by=ctx.actor))
        return 201, {"items": created, "created": len(created)}, None

    def _adaptive_decide(self, action: str):
        def handler(ctx: _Context):
            try:
                record_id = int(ctx.params["id"])
            except ValueError:
                raise ApiError(
                    400, "recommendation id must be a whole number"
                ) from None
            note = str(ctx.body.get("note") or "")
            if action == "approve":
                operation = lambda: self.domain.adaptive.approve(
                    record_id, approver=ctx.actor, note=note)
            elif action == "reject":
                operation = lambda: self.domain.adaptive.reject(
                    record_id, approver=ctx.actor, note=note)
            elif action == "remediate":
                operation = lambda: self.domain.adaptive.mark_remediated(
                    record_id, actor=ctx.actor, note=note)
            else:  # evaluate against current posture/coverage
                operation = lambda: self.domain.adaptive.evaluate(
                    record_id,
                    ctx.body.get("before_posture"),
                    self._posture_state(ctx.query),
                    before_coverage=ctx.body.get("before_coverage"),
                    after_coverage=self._coverage_state(ctx.query))
            record = self._mutate(
                ctx, f"adaptive_{action}", str(record_id), operation)
            return 200, record, None

        return handler

    def _student_assignments(self, username: str) -> list[dict]:
        assignments = []
        try:
            for item in self.domain.faculty.list_assignments(
                    student_username=username):
                entry = dict(item)
                entry.setdefault("student_usernames", [username])
                assignments.append(entry)
        except Exception:
            pass
        try:
            results = self.domain.faculty.student_results(username)
            for item in results.get("results", []) \
                    if isinstance(results, dict) else []:
                if isinstance(item, dict):
                    assignments.append({
                        "student_username": username,
                        "exercise_id": item.get("exercise_id"),
                        "exercise_pack_id": item.get("exercise_pack_id"),
                    })
        except Exception:
            pass
        return assignments

    def _replay_state(self, ctx: _Context):
        from .replay import build_replay, can_view_replay

        replay = build_replay(
            self.domain.store, self.domain.platform,
            instance_id=ctx.query.get("instance_id") or "PTI-01",
            exercise_id=ctx.query.get("exercise_id") or None,
            incident_id=ctx.query.get("incident_id") or None,
            since=ctx.query.get("since") or None,
            until=ctx.query.get("until") or None)
        role = (ctx.user or {}).get("role", "")
        assignments = (
            self._student_assignments(ctx.actor)
            if role == "student" else None)
        if not can_view_replay(role, ctx.actor, replay, assignments):
            raise ApiError(
                403, "students may replay only their own assigned "
                     "exercises")
        return replay

    def _replay(self, ctx: _Context):
        replay = self._replay_state(ctx)
        # Bound response size for very large exercises; the full
        # frame count and consistency hash always describe the
        # complete replay, frames are a labelled slice.
        try:
            offset = int(ctx.query.get("frame_offset", "0"))
            limit = int(ctx.query.get("frame_limit", "1000"))
        except ValueError:
            raise ApiError(
                400, "frame_offset/frame_limit must be whole numbers"
            ) from None
        if offset < 0 or not 1 <= limit <= 5000:
            raise ApiError(
                400, "frame_offset >= 0 and frame_limit 1..5000")
        replay["frames_total"] = replay["frame_count"]
        replay["frame_offset"] = offset
        replay["frames"] = replay["frames"][offset:offset + limit]
        replay["annotations"] = self.domain.replay_annotations.list(
            replay["replay_id"])
        replay["mode"] = self.mode
        return 200, replay, None

    def _replay_annotate(self, ctx: _Context):
        replay_id = str(ctx.body.get("replay_id") or "")
        frame_index = ctx.body.get("frame_index")
        note = str(ctx.body.get("note") or "")
        if not replay_id or not isinstance(frame_index, int) \
                or isinstance(frame_index, bool):
            raise ApiError(
                400, "replay_id and whole-number frame_index required")
        annotation = self._mutate(
            ctx, "replay_annotate", replay_id,
            lambda: self.domain.replay_annotations.add(
                replay_id, frame_index, author=ctx.actor,
                author_role=(ctx.user or {}).get("role", ""),
                note=note,
                exercise_id=ctx.body.get("exercise_id") or None,
                student_username=ctx.body.get("student_username") or None))
        return 201, annotation, None

    def _research_evaluate(self, ctx: _Context):
        from .research_eval import run_evaluation

        result = run_evaluation(scales=(1000,))
        result["data"] = (
            "synthetic ground-truth scenario in isolated stores; "
            "measured on this machine, not lab validation")
        result["mode"] = self.mode
        return 200, result, None


    # -- continuous security validation ------------------------------
    # Campaigns/simulations run on labelled synthetic records in
    # isolated stores; controls/gaps/assessment judge supplied
    # stored state only. Nothing here executes against the range.

    def _validation_context(self, query: dict) -> dict:
        from .controls import evaluate_controls
        from .gaps import analyze_gaps

        instance_id = query.get("instance_id") or "PTI-01"
        exercise_id = query.get("exercise_id") or None
        twin = self._twin_state(query)
        coverage = self._coverage_state(query)
        posture = self._posture_state(query)
        ingestion = None
        adapters = getattr(self.domain, "adapters", None)
        service = getattr(adapters, "ingestion", None) if adapters else None
        if service is not None:
            try:
                ingestion = service.health()
            except Exception:
                ingestion = None
        records = self.domain.store.query(
            exercise_id=exercise_id, instance_id=instance_id,
            limit=1000, offset=0)
        controls = evaluate_controls(
            twin=twin, coverage=coverage,
            platform=self.domain.platform, store=self.domain.store,
            config=self._lab_config_dict(), mode=self.mode,
            ingestion_status=ingestion, records=records)
        validation_run = self._latest_validation_run()
        gaps = analyze_gaps(
            coverage=coverage, controls=controls, twin=twin,
            records=records, validation_run=validation_run)
        return {
            "instance_id": instance_id, "exercise_id": exercise_id,
            "twin": twin, "coverage": coverage, "posture": posture,
            "controls": controls, "gaps": gaps, "records": records,
            "rules": self.domain.detection.list_rules(),
            "validation_run": validation_run,
        }

    def _validation_controls(self, ctx: _Context):
        context = self._validation_context(ctx.query)
        result = context["controls"]
        result["mode"] = self.mode
        return 200, result, None

    def _validation_gaps(self, ctx: _Context):
        context = self._validation_context(ctx.query)
        result = context["gaps"]
        result["mode"] = self.mode
        return 200, result, None

    def _validation_campaigns(self, ctx: _Context):
        from .validation_engine import CHECK_DESCRIPTIONS, list_campaigns

        items = list_campaigns(self.domain.campaign_store)
        return 200, {"items": items, "checks": CHECK_DESCRIPTIONS,
                     "mode": self.mode}, None

    def _validation_campaign_create(self, ctx: _Context):
        from .validation_engine import create_campaign

        definition = dict(ctx.body)
        definition.setdefault("instance_id", "PTI-01")
        record = self._mutate(
            ctx, "validation_campaign_create",
            str(definition.get("name", "")),
            lambda: create_campaign(
                self.domain.campaign_store, definition, ctx.actor))
        return 201, record, None

    def _campaign_id(self, ctx: _Context) -> int:
        try:
            return int(ctx.params["id"])
        except (KeyError, ValueError):
            raise ApiError(
                400, "campaign id must be a whole number") from None

    def _validation_campaign_runs(self, ctx: _Context):
        from .validation_engine import list_runs

        items = list_runs(
            self.domain.campaign_store, self._campaign_id(ctx))
        return 200, _page(list(items), ctx.query), None

    def _validation_campaign_run(self, ctx: _Context):
        from .validation_engine import run_campaign

        campaign_id = self._campaign_id(ctx)
        query = dict(ctx.query)
        for key in ("instance_id", "exercise_id"):
            if ctx.body.get(key):
                query[key] = str(ctx.body[key])
        context = self._validation_context(query)
        if ctx.body.get("live_exercise"):
            context["live_exercise"] = True
            context["instructor_approval"] = ctx.body.get(
                "instructor_approval")
        record = self._mutate(
            ctx, "validation_campaign_run", str(campaign_id),
            lambda: run_campaign(
                self.domain.campaign_store, campaign_id, context,
                force=bool(ctx.body.get("force"))))
        return 200, record, None

    def _validation_run_due(self, ctx: _Context):
        from .validation_engine import due_campaigns, run_campaign

        context = self._validation_context(ctx.query)
        due = due_campaigns(self.domain.campaign_store)
        results = []
        for campaign in due:
            results.append(self._mutate(
                ctx, "validation_campaign_run", str(campaign["id"]),
                lambda campaign=campaign: run_campaign(
                    self.domain.campaign_store, campaign["id"],
                    context)))
        return 200, {"due": len(due), "runs": results}, None

    def _validation_simulations(self, ctx: _Context):
        from .bas import list_simulations

        return 200, {"items": list_simulations(), "mode": self.mode,
                     "note": "labelled synthetic records in an "
                             "isolated store; not real-world proof"}, None

    def _validation_simulation_run(self, ctx: _Context):
        from .bas import run_simulation

        simulation_id = str(ctx.body.get("simulation_id") or "")
        if not simulation_id:
            raise ApiError(400, "simulation_id is required")
        result = self._mutate(
            ctx, "validation_simulation_run", simulation_id,
            lambda: run_simulation(
                simulation_id,
                self.domain.detection.list_rules(),
                seed=int(ctx.body.get("seed", 42)),
                instructor_approval=ctx.body.get(
                    "instructor_approval"),
                live_exercise=bool(ctx.body.get("live_exercise"))))
        return 200, result, None

    def _validation_compare(self, ctx: _Context):
        from .validation_engine import compare_validation_states

        before, after = ctx.body.get("before"), ctx.body.get("after")
        if not isinstance(before, dict) or not isinstance(after, dict):
            raise ApiError(
                400, "before and after state objects are required")
        return 200, compare_validation_states(before, after), None

    def _validation_state(self, ctx: _Context):
        """Current validation state, for before/after comparison."""
        context = self._validation_context(ctx.query)
        return 200, {
            "coverage": context["coverage"],
            "controls": context["controls"],
            "posture": context["posture"],
            "gaps": context["gaps"],
            "mode": self.mode,
        }, None

    def _validation_assessment(self, ctx: _Context):
        from .assessment import assessment_markdown, build_assessment

        context = self._validation_context(ctx.query)
        try:
            evidence = self.domain.platform.list_evidence()
        except Exception:
            evidence = []
        report = build_assessment(
            ctx.query.get("scope") or "range",
            asset_id=ctx.query.get("asset_id") or None,
            exercise_id=ctx.query.get("exercise_id") or None,
            instance_id=context["instance_id"],
            coverage=context["coverage"],
            controls=context["controls"],
            posture=context["posture"], gaps=context["gaps"],
            twin=context["twin"],
            validation_history=self.domain.validation_store.list_runs(
                limit=20),
            evidence=evidence, mode=self.mode)
        report["markdown"] = assessment_markdown(report)
        return 200, report, None

    # -- approval-gated autonomous validation --------------------------
    # Predefined non-destructive catalogue tests only. The
    # orchestrator executes nothing on the victim: development runs
    # isolated synthetic simulations, laboratory runs collect and
    # analyse genuine records around instructor-run pack steps.

    def _autonomous(self):
        service = getattr(self.domain, "autonomous", None)
        if service is None:
            raise ApiError(
                503, "autonomous validation is unavailable")
        return service

    def _authorized_victims(self) -> list[dict]:
        try:
            assets = self.domain.platform.list_assets()
        except Exception:
            assets = []
        return [a for a in assets if a.get("role") == "victim"]

    def _approved_pack_ids(self) -> list[str]:
        try:
            from .profiles import load_exercise_packs

            packs = load_exercise_packs(
                _REPO_ROOT / "scenarios" / "packs")
            return [str(p.get("scenario_id") or p.get("pack_id")
                        or p.get("id"))
                    for p in packs
                    if p.get("scenario_id") or p.get("pack_id")
                    or p.get("id")]
        except Exception:
            return []

    def _autonomous_catalogue(self, ctx: _Context):
        service = self._autonomous()
        return 200, {
            "items": service.catalogue(),
            "authorized_victims": [
                {"asset_id": a.get("asset_id") or a.get("id"),
                 "name": a.get("name"),
                 "instance_id": a.get("instance_id")}
                for a in self._authorized_victims()],
            "mode": self.mode,
            "note": "approval-gated autonomous validation of "
                    "predefined non-destructive tests; the "
                    "orchestrator executes nothing on the victim",
        }, None

    def _autonomous_requests(self, ctx: _Context):
        service = self._autonomous()
        items = service.list_requests(
            status=ctx.query.get("status") or None)
        return 200, _page(list(items), ctx.query), None

    def _autonomous_request_create(self, ctx: _Context):
        service = self._autonomous()
        fields = dict(ctx.body)
        fields.setdefault("instance_id", "PTI-01")
        record = self._mutate(
            ctx, "autonomous_validation_request",
            str(fields.get("victim_asset_id", "")),
            lambda: service.create_request(
                ctx.actor,
                authorized_victims=self._authorized_victims(),
                approved_packs=self._approved_pack_ids() or None,
                **fields))
        return 201, record, None

    def _autonomous_action(self, action: str):
        def handler(ctx: _Context):
            service = self._autonomous()
            request_id = ctx.params["id"]
            role = (ctx.user or {}).get("role", "")
            if action == "approve":
                operation = lambda: service.approve(
                    request_id, ctx.actor, role)
            elif action == "reject":
                operation = lambda: service.reject(
                    request_id, ctx.actor, role)
            elif action == "stop":
                operation = lambda: service.stop(
                    request_id, ctx.actor, role)
            elif action == "run":
                def run_request():
                    return service.run(
                        request_id, actor=ctx.actor,
                        mode=self.domain.lab_config or self.mode,
                        rules=self.domain.detection.list_rules(),
                        authorized_victims=self._authorized_victims(),
                        approved_packs=(
                            self._approved_pack_ids() or None),
                        store=self.domain.store,
                        platform=self.domain.platform,
                        remediation_recorded=bool(
                            ctx.body.get("remediation_recorded")))
                operation = run_request
            elif action == "report":
                report = service.report(request_id)
                report["markdown"] = service.report_markdown(
                    request_id)
                return 200, report, None
            else:  # pragma: no cover - routes fix the action set
                raise ApiError(404, "no such autonomous action")
            record = self._mutate(
                ctx, f"autonomous_validation_{action}",
                request_id, operation)
            return 200, record, None

        return handler

    # -- detection rule lifecycle --------------------------------------

    def _lifecycle_list(self, ctx: _Context):
        items = self.domain.rule_lifecycle.list_lifecycle()
        return 200, _page(list(items), ctx.query), None

    def _lifecycle_register(self, ctx: _Context):
        rule = ctx.body.get("rule") or ctx.body
        if not isinstance(rule, dict):
            raise ApiError(400, "rule object is required")
        record = self._mutate(
            ctx, "rule_lifecycle_register",
            str(rule.get("rule_id", "")),
            lambda: self.domain.rule_lifecycle.register_rule(
                rule, ctx.actor))
        return 201, record, None

    def _lifecycle_action(self, action: str):
        def handler(ctx: _Context):
            rule_id = ctx.params["id"]
            lifecycle = self.domain.rule_lifecycle
            if action == "validate":
                def validate_and_attach():
                    from .rule_validation import validate_rules

                    rule = self.domain.detection.get_rule(rule_id)
                    if rule is None:
                        raise ValueError(f"rule {rule_id!r} does not exist")
                    run = validate_rules([rule], seed=42)
                    run_id = self.domain.validation_store.save_run(
                        run, label=f"lifecycle:{rule_id}")
                    return lifecycle.attach_validation(
                        rule_id, run, run_id=run_id)
                operation = validate_and_attach
            elif action == "approve":
                operation = lambda: lifecycle.approve(rule_id, ctx.actor)
            elif action == "prepare-deployment":
                operation = lambda: lifecycle.prepare_deployment(
                    rule_id, ctx.actor)
            elif action == "rollback":
                operation = lambda: lifecycle.rollback(rule_id, ctx.actor)
            elif action == "retire":
                operation = lambda: lifecycle.retire(rule_id, ctx.actor)
            elif action == "bundle":
                return 200, lifecycle.export_bundle(rule_id), None
            else:  # pragma: no cover - routes fix the action set
                raise ApiError(404, "no such lifecycle action")
            record = self._mutate(
                ctx, f"rule_lifecycle_{action}", rule_id, operation)
            return 200, record, None

        return handler

    def _ai_evaluate_full(self, ctx: _Context):
        from .ai_eval import report_markdown, run_evaluation

        result = run_evaluation()
        result["markdown"] = report_markdown(result)
        result["data"] = "synthetic labelled evaluation set"
        return 200, result, None

    # -- faculty --------------------------------------------------------

    def _faculty_students(self, ctx: _Context):
        items = self.domain.faculty.list_students(
            ctx.query.get("class_group") or None)
        return 200, _page(list(items), ctx.query), None

    def _faculty_create_student(self, ctx: _Context):
        student = self._mutate(
            ctx, "faculty_create_student", str(ctx.body.get("username", "")),
            lambda: self.domain.faculty.create_student(
                str(ctx.body.get("username") or ""),
                str(ctx.body.get("display_name") or ""),
                str(ctx.body.get("class_group") or ""),
                password=ctx.body.get("password") or None,
                strong_password=self.laboratory))
        return 201, student, None

    def _faculty_import_students(self, ctx: _Context):
        csv_text = ctx.body.get("csv")
        if not isinstance(csv_text, str) or not csv_text.strip():
            raise ApiError(400, "csv text is required")
        result = self._mutate(
            ctx, "faculty_import_students", "",
            lambda: self.domain.faculty.import_students_csv(csv_text))
        return 200, result, None

    def _faculty_assignments(self, ctx: _Context):
        if ctx.user.get("role") == "student":
            items = self.domain.faculty.list_assignments(
                student_username=ctx.actor)
        else:
            items = self.domain.faculty.list_assignments(
                class_group=ctx.query.get("class_group") or None)
        return 200, _page(list(items), ctx.query), None

    def _faculty_create_assignment(self, ctx: _Context):
        assignment = self._mutate(
            ctx, "faculty_create_assignment", str(ctx.body.get("title", "")),
            lambda: self.domain.faculty.create_assignment(
                str(ctx.body.get("title") or ""),
                str(ctx.body.get("exercise_pack_id") or ""),
                class_group=str(ctx.body.get("class_group") or ""),
                student_usernames=ctx.body.get("student_usernames"),
                due_at=ctx.body.get("due_at") or None,
                rubric=ctx.body.get("rubric"),
                created_by=ctx.actor))
        return 201, assignment, None

    def _faculty_record_result(self, ctx: _Context):
        result = self._mutate(
            ctx, "faculty_record_result",
            str(ctx.body.get("student_username", "")),
            lambda: self.domain.faculty.record_result(
                str(ctx.body.get("assignment_id") or ""),
                str(ctx.body.get("student_username") or ""),
                ctx.body.get("scores") or {},
                assessor=ctx.actor,
                notes=str(ctx.body.get("notes") or ""),
                exercise_id=str(ctx.body.get("exercise_id") or "")))
        return 200, result, None

    def _faculty_report(self, ctx: _Context):
        if ctx.user.get("role") == "student":
            report = self.domain.faculty.student_results(ctx.actor)
            return 200, report, None
        class_group = ctx.query.get("class_group") or None
        assignment_id = ctx.query.get("assignment_id") or None
        if not class_group and not assignment_id:
            assignments = self.domain.faculty.list_assignments()
            if assignments:
                assignment_id = assignments[0]["assignment_id"]
            else:
                return 200, {"markdown": "No assignments yet.",
                             "csv": "", "students": 0,
                             "assignments": 0, "submitted": 0}, None
        report = self.domain.faculty.class_report(
            class_group=class_group,
            assignment_id=assignment_id,
            include_ranking=ctx.query.get("ranking") in ("1", "true"))
        report["markdown"] = self.domain.faculty.performance_report_markdown(
            class_group=class_group, assignment_id=assignment_id)
        report["csv"] = self.domain.faculty.performance_report_csv(
            class_group=class_group, assignment_id=assignment_id)
        return 200, report, None

    # -- MFA / sessions / security --------------------------------------

    def _mfa_status(self, ctx: _Context):
        return 200, self.domain.mfa.status(ctx.actor), None

    def _mfa_enrol(self, ctx: _Context):
        result = self._mutate(ctx, "mfa_enrol", ctx.actor,
                               lambda: self.domain.mfa.enrol(ctx.actor))
        return 200, result, None

    def _mfa_confirm(self, ctx: _Context):
        result = self._mutate(
            ctx, "mfa_confirm", ctx.actor,
            lambda: self.domain.mfa.confirm_enrolment(
                ctx.actor, str(ctx.body.get("code") or "")))
        return 200, result, None

    def _mfa_disable(self, ctx: _Context):
        if not self.domain.platform.verify_password(
                ctx.actor, str(ctx.body.get("password") or "")):
            raise ApiError(403, "password confirmation required")
        result = self._mutate(ctx, "mfa_disable", ctx.actor,
                               lambda: self.domain.mfa.disable(ctx.actor))
        return 200, result, None

    def _mfa_reset(self, ctx: _Context):
        username = str(ctx.body.get("username") or "")
        if not username:
            raise ApiError(400, "username is required")
        result = self._mutate(ctx, "mfa_reset", username,
                               lambda: self.domain.mfa.admin_reset(username))
        return 200, result, None

    def _sessions(self, ctx: _Context):
        return 200, {"items": self.domain.platform.list_sessions(ctx.actor)}, None

    def _sessions_revoke(self, ctx: _Context):
        revoked = self._mutate(
            ctx, "sessions_revoke_all", ctx.actor,
            lambda: self.domain.platform.revoke_all_sessions(
                ctx.actor, except_token=ctx.token))
        return 200, {"revoked": revoked}, None

    def _security_status(self, ctx: _Context):
        from .tls_config import tls_settings, tls_status

        config = getattr(self.domain, "lab_config", None)
        settings = tls_settings(config)
        host = getattr(self, "bind_host", DEFAULT_HOST)
        security = getattr(config, "security", None)
        return 200, {
            "mode": self.mode,
            "tls": tls_status(settings, host=host,
                              laboratory=self.laboratory),
            "mfa_required_roles": list(
                getattr(security, "mfa_required_roles", ()) or ()),
            "session_idle_minutes": getattr(
                security, "session_idle_minutes", 30),
            "session_absolute_hours": getattr(
                security, "session_absolute_hours", 12),
            "mfa_enrolled": self.domain.mfa.is_confirmed(ctx.actor),
        }, None

    def _demo_data(self) -> bool:
        try:
            return _truthy(self.domain.platform.get_setting("demo_data", False))
        except Exception:
            return False

    def _mock_services(self) -> list[str]:
        mocks = list(self.domain.mock_services)
        try:
            for service in self.domain.platform.list_services() or []:
                if isinstance(service, dict) and (
                    service.get("mock")
                    or str(service.get("status", "")).lower()
                    in ("mock", "simulated", "demo")
                ):
                    name = str(service.get("name", "service"))
                    if name not in mocks:
                        mocks.append(name)
        except Exception:
            pass
        return mocks

    def _alerts(self, query: dict) -> list[dict]:
        alerts = self.domain.store.query(
            kind="security_alert",
            min_severity=query.get("severity"),
            exercise_id=query.get("exercise") or query.get("exercise_id"),
            instance_id=query.get("instance") or query.get("instance_id"),
            source=query.get("source"),
            text=query.get("q"),
            limit=1000,
            offset=0,
        )
        merged = []
        for alert in alerts:
            record = dict(alert)
            try:
                status = self.domain.platform.alert_status(record["alert_id"])
            except Exception:
                status = None
            if status:
                record["status"] = status
            record.setdefault("status", "open")
            merged.append(record)
        return merged

    def _run_correlation(self, instance_id: str, exercise_id: str) -> Any:
        if self.domain.correlation is None:
            alerts = self.domain.store.query(
                kind="security_alert", exercise_id=exercise_id,
                instance_id=instance_id, limit=1000,
            )
            return {
                "mock": True,
                "alerts_seen": len(alerts),
                "note": "correlation module not present; counted alerts only",
            }
        try:
            return self.domain.correlation(
                self.domain.store, instance_id, exercise_id
            )
        except Exception as exc:
            return {"error": f"correlation failed: {exc}"}

    # -- routes -------------------------------------------------------

    # -- Red Team / Blue Team / training / research / runs -----------

    def _redteam_overview(self, ctx: _Context):
        svc = self.domain.redteam
        return 200, {
            "targets": svc.list_targets(),
            "assessments": svc.list_assessments(),
            "vulnerabilities": svc.list_findings(),
            "scenarios": svc.advanced_scenarios(),
            "campaigns": [
                svc.campaign_progress(a["assessment_id"])
                for a in svc.list_assessments()
            ],
            "mitre": svc.mitre_catalogue(),
            "mode": self.mode,
            "generated_at": _now(),
            "note": "Approved lab targets only. Nothing here runs "
                    "on a target by itself.",
        }, None

    def _redteam_create_target(self, ctx: _Context):
        body = ctx.body
        assets = self.domain.platform.list_assets()
        asset_id = str(body.get("asset_id") or "").strip()
        name = str(body.get("name") or "").strip()
        if not asset_id:
            match = [a for a in assets if a.get("name") == name]
            if not match:
                raise ApiError(
                    400, "target must be a registered asset; add it "
                         "under Assets first, then approve it here")
            asset_id = match[0]["asset_id"]
        data = {
            "asset_id": asset_id,
            "name": name,
            "instructor_approved": True,
            "scope_note": str(body.get("scope")
                              or body.get("description") or "").strip(),
            "approved_by": ctx.actor,
        }
        result = self._mutate(
            ctx, "redteam_target", asset_id,
            lambda: self.domain.redteam.register_target(
                data, registered_assets=assets))
        return 201, result, None

    def _redteam_create_assessment(self, ctx: _Context):
        body = ctx.body
        data = {
            "title": str(body.get("title") or body.get("name") or ""),
            "requested_by": ctx.actor,
            "target_ids": [body.get("target_id")],
            "scenario_ids": ([body["scenario_id"]]
                             if body.get("scenario_id") else []),
            "scope_note": str(body.get("objective")
                              or body.get("scope_note") or ""),
        }
        if body.get("window_end"):
            data["expires_at"] = body["window_end"]
        result = self._mutate(
            ctx, "redteam_assessment", data["title"],
            lambda: self.domain.redteam.create_assessment(data))
        return 201, result, None

    def _redteam_approve(self, ctx: _Context):
        role = ctx.user.get("role", "faculty")
        result = self._mutate(
            ctx, "redteam_approve", ctx.params["id"],
            lambda: self.domain.redteam.approve_assessment(
                ctx.params["id"], ctx.actor,
                approver_role="instructor" if role == "faculty"
                else role))
        return 200, result, None

    def _redteam_stop(self, ctx: _Context):
        result = self._mutate(
            ctx, "redteam_stop", ctx.params["id"],
            lambda: self.domain.redteam.emergency_stop(
                ctx.params["id"], ctx.actor,
                str(ctx.body.get("reason") or "stopped by instructor")))
        return 200, result, None

    def _redteam_import_findings(self, ctx: _Context):
        findings = ctx.body.get("findings")
        if not isinstance(findings, list) or not findings:
            raise ApiError(400, "findings must be a non-empty list")
        result = self._mutate(
            ctx, "redteam_findings", "",
            lambda: self.domain.redteam.import_findings(
                findings, source=ctx.body.get("source"),
                actor=ctx.actor))
        return 201, result, None

    def _blueteam_overview(self, ctx: _Context):
        svc = self.domain.blueteam
        incidents = self.domain.store.list_incidents()
        alerts = self._alerts({})
        svc.sync_queue(incidents, alerts, actor=ctx.actor)
        return 200, {
            "queue": svc.queue(),
            "hunts": svc.list_hunts(),
            "remediations": svc.list_remediations(),
            "summary": svc.summary(),
            "mode": self.mode,
            "generated_at": _now(),
            "note": "Triage and remediation are human decisions "
                    "recorded here; nothing is applied automatically.",
        }, None

    def _blueteam_triage(self, ctx: _Context):
        body = ctx.body
        case_id = str(body.get("queue_id") or body.get("item_id") or "")
        decision = str(body.get("decision") or body.get("status") or "")
        state_map = {
            "acknowledged": "triaging",
            "investigating": "investigating",
            "escalated": "investigating",
            "false_positive": "closed",
            "closed": "closed",
        }
        if decision not in state_map:
            raise ApiError(400, f"unknown triage decision: {decision}")
        svc = self.domain.blueteam

        def work():
            case = svc.get_case(case_id)
            if case is None:
                raise ApiError(404, "queue item not found")
            if body.get("assigned_to"):
                svc.assign(case_id, str(body["assigned_to"]),
                           actor=ctx.actor)
            note = str(body.get("note") or decision.replace("_", " "))
            target = state_map[decision]
            # Walk the state machine one legal step at a time.
            order = ["new", "triaging", "investigating", "contained",
                     "recovered", "closed"]
            current = svc.get_case(case_id)["triage_state"]
            while current != target:
                nxt = order[order.index(current) + 1]
                if nxt == "investigating" and not svc.get_case(
                        case_id).get("assigned_to"):
                    svc.assign(case_id, ctx.actor, actor=ctx.actor)
                if nxt == "recovered":
                    svc.record_recovery(
                        case_id, summary=note, actor=ctx.actor,
                        status="recovered")
                svc.transition(case_id, nxt, actor=ctx.actor, note=note)
                current = nxt
            return svc.get_case(case_id)

        result = self._mutate(ctx, "blueteam_triage", case_id, work)
        return 200, result, None

    def _blueteam_create_hunt(self, ctx: _Context):
        body = ctx.body
        conditions = body.get("conditions")
        if not conditions:
            # Simple form: hunt by keyword in the summary field.
            keyword = str(body.get("hypothesis") or body.get("title")
                          or "").strip()
            conditions = [{"field": "summary", "operator": "contains",
                           "value": keyword}] if keyword else []
        data = {
            "name": str(body.get("title") or body.get("name") or ""),
            "description": str(body.get("hypothesis") or ""),
            "conditions": conditions,
        }
        result = self._mutate(
            ctx, "blueteam_hunt", data["name"],
            lambda: self.domain.blueteam.create_hunt(
                data, actor=ctx.actor))
        return 201, result, None

    def _blueteam_create_remediation(self, ctx: _Context):
        body = ctx.body
        case_id = str(body.get("related_id") or body.get("case_id")
                      or "")
        svc = self.domain.blueteam
        if not case_id or svc.get_case(case_id) is None:
            raise ApiError(
                400, "remediation needs a related queue item "
                     "reference that exists")
        data = {
            "title": str(body.get("title") or body.get("name") or ""),
            "description": str(body.get("action")
                               or body.get("description") or ""),
        }
        result = self._mutate(
            ctx, "blueteam_remediation", case_id,
            lambda: svc.propose_remediation(
                case_id, data, proposed_by=ctx.actor))
        return 201, result, None

    def _training_overview(self, ctx: _Context):
        faculty = self.domain.faculty
        tracks = []
        for track in faculty.learning_tracks():
            item = dict(track)
            item["module_count"] = len(track.get("modules", []))
            tracks.append(item)
        if ctx.user.get("role") == "student":
            assignments = faculty.list_training_assignments(
                student_username=ctx.actor)
        else:
            assignments = faculty.list_training_assignments()
        return 200, {
            "tracks": tracks,
            "assignments": assignments,
            "mode": self.mode,
            "generated_at": _now(),
        }, None

    def _training_create_assignment(self, ctx: _Context):
        body = ctx.body
        students = body.get("student_usernames") or []
        if isinstance(students, str):
            students = [u.strip() for u in students.split(",")
                        if u.strip()]
        result = self._mutate(
            ctx, "training_assignment", str(body.get("title", "")),
            lambda: self.domain.faculty.create_training_assignment(
                str(body.get("title") or ""),
                str(body.get("exercise_pack_id") or ""),
                track_id=str(body.get("track_id") or ""),
                module_id=str(body.get("module_id") or ""),
                mode=str(body.get("mode") or "individual"),
                class_group=str(body.get("class_group") or ""),
                student_usernames=students,
                due_at=body.get("due_at") or None,
                created_by=ctx.actor))
        return 201, result, None

    def _training_submit_evidence(self, ctx: _Context):
        body = ctx.body
        student = (ctx.actor if ctx.user.get("role") == "student"
                   else str(body.get("student_username") or ""))
        result = self._mutate(
            ctx, "training_evidence", str(body.get("assignment_id", "")),
            lambda: self.domain.faculty.submit_evidence(
                str(body.get("assignment_id") or ""), student,
                title=str(body.get("title") or ""),
                evidence_type=str(body.get("evidence_type")
                                  or "report"),
                reference=str(body.get("reference") or ""),
                summary=str(body.get("summary") or ""),
                sha256=body.get("sha256") or None))
        return 201, result, None

    def _research_overview(self, ctx: _Context):
        from . import research_metrics
        from .validation_engine import list_campaigns

        data_kind = "lab" if self.laboratory else "synthetic"
        campaigns = []
        try:
            campaigns = list_campaigns(self.domain.campaign_store)
        except Exception:
            campaigns = []
        # Precision/recall need labelled outcomes. Stored alerts
        # alone cannot provide them, so report undefined with a
        # reason instead of a tautological 1.0.
        undefined = {
            "value": None,
            "undefined_reason": "no labelled detection outcomes "
                                "recorded yet; run a validation "
                                "campaign or faculty evaluation",
            "data_kind": data_kind,
        }
        metrics = {
            "precision": dict(undefined),
            "recall": dict(undefined),
            "false_positive_rate": dict(undefined),
            "false_negative_rate": dict(undefined),
            "validation_campaigns": {
                "value": len(campaigns), "unit": "campaigns",
                "status": "measured",
                "source": "validation campaign store",
                "sample_size": len(campaigns),
                "data_kind": data_kind},
        }
        return 200, {
            "metrics": metrics,
            "experiments": campaigns,
            "data_kind": data_kind,
            "data_label": ("Laboratory measurements" if self.laboratory
                           else "Simulated training data"),
            "mode": self.mode,
            "generated_at": _now(),
            "note": "Metrics need labelled outcomes. Missing "
                    "metrics are unknown, not zero and not perfect.",
        }, None

    # -- research framework -------------------------------------------

    def _research_data_kind(self) -> str:
        return "lab" if self.laboratory else "synthetic"

    def _research_methodology(self):
        """Methodology state from real records (QA defect D9).

        Collector, protocol, blinded-evaluation, consent and
        negative-result state come from the persisted methodology
        store; with no records they are unavailable with a reason,
        never invented and never zero-filled.
        """
        from .comparative import ablation_matrix, component_configurations
        from .methodology_metrics import metric_definitions

        store = getattr(self.domain, "methodology", None)
        if store is not None:
            state = store.status()
        else:
            unavailable = lambda reason: {  # noqa: E731
                "value": None, "status": "unavailable",
                "undefined_reason": reason}
            state = {
                "evidence_collector": unavailable(
                    "methodology store is not connected"),
                "protocol": {"freeze_status": "none_recorded",
                             "protocols": 0},
                "blinded_evaluation": unavailable(
                    "methodology store is not connected"),
                "human_subjects": unavailable(
                    "methodology store is not connected"),
                "negative_results": {"records": [], "count": 0},
                "legitimate_activity": unavailable(
                    "methodology store is not connected"),
                "availability_impact": unavailable(
                    "methodology store is not connected"),
            }
        return {
            "objective": (
                "Determine scientifically where the framework "
                "performs better, where it does not, and why. "
                "The objective is not to prove superiority."),
            **state,
            "component_configurations": component_configurations(),
            "ablation_rows": len(
                ablation_matrix(mode="both").get("rows", [])),
            "sample_size": {
                "value": None, "status": "unavailable",
                "undefined_reason":
                    "final sample size is estimated from pilot "
                    "variance after pilot measurements; the "
                    "estimate and its assumptions are recorded "
                    "on the frozen protocol"},
            "methodology_metrics": [
                {"metric": name, **definition}
                for name, definition in sorted(
                    metric_definitions().items())],
            "reproducible_export": (
                "Export bundle carries dataset, definitions, "
                "versions, evidence manifest, limitations and "
                "a standalone analysis script; development, "
                "pilot and final data are never pooled."),
        }

    # -- methodology records (collector / protocol / blinded) ----------
    # Writes are faculty/admin only (allowed=, since faculty and
    # analyst share a rank). Sealed blinded mappings and reference
    # observations are never returned by these routes.

    def _methodology_store(self):
        store = getattr(self.domain, "methodology", None)
        if store is None:
            raise ApiError(503, "methodology store is not connected")
        return store

    def _methodology_status(self, ctx: _Context):
        return 200, self._research_methodology(), None

    def _collector_append(self, ctx: _Context):
        body = ctx.body
        raw = body.get("raw")
        if not isinstance(raw, str) or not raw:
            raise ApiError(400, "raw telemetry text is required")
        record = self._mutate(
            ctx, "collector_append", str(body.get("source") or ""),
            lambda: self._methodology_store().collector.append(
                raw, source=str(body.get("source") or ""),
                received_at=body.get("received_at"),
                record_id=body.get("record_id")))
        return 201, {
            "record_id": record.record_id,
            "sequence": record.sequence,
            "source": record.source,
            "received_at": record.received_at,
            "content_hash": record.content_hash,
            "entry_hash": record.entry_hash,
        }, None

    def _collector_list(self, ctx: _Context):
        collector = self._methodology_store().collector
        records = [{
            "record_id": r.record_id, "sequence": r.sequence,
            "source": r.source, "received_at": r.received_at,
            "content_hash": r.content_hash,
            "entry_hash": r.entry_hash,
        } for r in collector.list_records()]
        return 200, {"records": records,
                     "status": self._methodology_store()
                     .collector_status()}, None

    def _collector_verify(self, ctx: _Context):
        return 200, self._methodology_store().collector_status(), None

    def _protocol_create(self, ctx: _Context):
        body = ctx.body
        result = self._mutate(
            ctx, "protocol_create", str(body.get("protocol_id") or ""),
            lambda: self._methodology_store().create_protocol(
                body.get("protocol_id"), body.get("title"),
                body.get("content") or {}, created_by=ctx.actor))
        return 201, result, None

    def _protocol_list(self, ctx: _Context):
        return 200, {"protocols":
                     self._methodology_store().list_protocols()}, None

    def _protocol_get(self, ctx: _Context):
        protocol = self._methodology_store().require_protocol(
            ctx.params["id"])
        return 200, protocol.to_dict(), None

    def _protocol_mutate(self, ctx: _Context, action, operation):
        result = self._mutate(
            ctx, action, ctx.params["id"],
            lambda: self._methodology_store().mutate_protocol(
                ctx.params["id"], operation))
        return 200, result, None

    def _protocol_freeze(self, ctx: _Context):
        return self._protocol_mutate(
            ctx, "protocol_freeze",
            lambda p: p.freeze(approver=ctx.actor))

    def _protocol_amend(self, ctx: _Context):
        body = ctx.body
        return self._protocol_mutate(
            ctx, "protocol_amend",
            lambda p: p.amend(body.get("changes") or {},
                              changed_by=ctx.actor,
                              reason=body.get("reason") or ""))

    def _protocol_approve(self, ctx: _Context):
        return self._protocol_mutate(
            ctx, "protocol_approve",
            lambda p: p.approve(approver=ctx.actor))

    def _blinded_create(self, ctx: _Context):
        body = ctx.body
        status, result, _ = self._protocol_mutate(
            ctx, "blinded_evaluation_create",
            lambda p: p.create_blinded_evaluation(
                body.get("evaluation_id"),
                body.get("config_ids") or [],
                created_by=ctx.actor, seed=body.get("seed")))
        return 201, result, None

    def _blinded_get(self, ctx: _Context):
        protocol = self._methodology_store().require_protocol(
            ctx.params["id"])
        return 200, protocol.get_blinded_evaluation(
            ctx.params["eid"]), None

    def _blinded_score(self, ctx: _Context):
        body = ctx.body
        status, result, _ = self._protocol_mutate(
            ctx, "blinded_score",
            lambda p: p.record_score(
                ctx.params["eid"], body.get("blinded_label"),
                analyst_id=body.get("analyst_id") or ctx.actor,
                score=body.get("score")))
        return 201, result, None

    def _blinded_lock(self, ctx: _Context):
        return self._protocol_mutate(
            ctx, "blinded_lock",
            lambda p: p.lock_scores(ctx.params["eid"],
                                    locked_by=ctx.actor))

    def _blinded_unblind(self, ctx: _Context):
        return self._protocol_mutate(
            ctx, "blinded_unblind",
            lambda p: p.unblind(ctx.params["eid"],
                                requested_by=ctx.actor))

    def _protocol_record(self, ctx: _Context, action, operation):
        status, result, _ = self._protocol_mutate(
            ctx, action, operation)
        return 201, result, None

    def _analyst_experience(self, ctx: _Context):
        b = ctx.body
        return self._protocol_record(
            ctx, "analyst_experience",
            lambda p: p.record_analyst_experience(
                b.get("analyst_id"),
                years_experience=b.get("years_experience"),
                role=b.get("role") or "",
                prior_systems=b.get("prior_systems"),
                training=b.get("training"), recorded_by=ctx.actor))

    def _institutional_approval(self, ctx: _Context):
        b = ctx.body
        return self._protocol_record(
            ctx, "institutional_approval",
            lambda p: p.record_institutional_approval(
                b.get("approval_id"), institution=b.get("institution"),
                approved_by=ctx.actor, scope=b.get("scope"),
                valid_until=b.get("valid_until")))

    def _participant_consent(self, ctx: _Context):
        b = ctx.body
        return self._protocol_record(
            ctx, "participant_consent",
            lambda p: p.record_participant_consent(
                b.get("participant_id"),
                consent_given=b.get("consent_given"),
                method=b.get("method") or "",
                approval_id=b.get("approval_id")))

    def _outcome_record(self, ctx: _Context):
        b = ctx.body
        return self._protocol_record(
            ctx, "outcome_record",
            lambda p: p.record_outcome(
                b.get("id") or b.get("record_id"),
                b.get("record_type"),
                experiment_ref=b.get("experiment_ref"),
                description=b.get("description"),
                data_origin=b.get("data_origin") or "development",
                recorded_by=ctx.actor))

    def _methodology_record_create(self, ctx: _Context, kind):
        record = dict(ctx.body)
        record.setdefault("recorded_by", ctx.actor)
        result = self._mutate(
            ctx, f"{kind}_create", str(record.get("id") or ""),
            lambda: self._methodology_store().add_record(kind, record))
        return 201, result, None

    def _methodology_record_list(self, ctx: _Context, kind):
        return 200, {"records":
                     self._methodology_store().list_records(kind)}, None

    def _research_workspace(self, ctx: _Context):
        from .comparative import configuration_definitions
        from .measurement_engine import METRIC_DEFINITIONS
        from .research_readiness import list_workflows

        from .research_export import redact_obj

        experiments = []
        if self.domain.experiments is not None:
            for record in self.domain.experiments.list_experiments():
                # Integrity is verified on every read; a tampered
                # record is flagged, never served as trustworthy.
                check = self.domain.experiments.verify(record["id"])
                record = dict(record)
                record["integrity_valid"] = bool(check.get("valid"))
                record["integrity"] = (
                    "verified" if check.get("valid")
                    else "FAILED - record may have been altered")
                if not check.get("valid"):
                    record["integrity_failures"] = \
                        check.get("failures") or ["hash mismatch"]
                experiments.append(redact_obj(record)[0])
        overview = self._research_overview(ctx)[1]
        definitions = [
            {"metric": name, **definition}
            for name, definition in sorted(METRIC_DEFINITIONS.items())
        ]
        return 200, {
            "experiments": experiments,
            "configurations": configuration_definitions(),
            # No placeholder comparison row: the count must be
            # real (QA defect D2). Fairness is checked when
            # paired trials exist; it is never assumed.
            "comparisons": [],
            "comparisons_note": (
                "No paired A/B trials recorded yet. Fairness is "
                "checked when trials exist; it is never assumed."),
            "statistics": {
                name: {
                    "value": None,
                    "status": "unavailable",
                    "undefined_reason":
                        "no repeated paired trials recorded yet",
                }
                for name in ("mean_difference", "effect_size",
                             "confidence_interval", "significance")
            },
            "measurements": overview["metrics"],
            "definitions": definitions,
            "evidence_trace": {
                "experiments_recorded": len(experiments),
                "note": "End-to-end traceability is reported per "
                        "experiment once evidence, decisions, "
                        "response, recovery and retest records "
                        "are linked.",
            },
            "readiness_workflows": list_workflows(),
            "methodology": self._research_methodology(),
            "plots": [
                {"name": name,
                 "url": f"/api/research/plots/{name}.svg"}
                for name in ("latency", "accuracy", "resources",
                             "comparative")
            ],
            "data_origin": ("lab" if self.laboratory
                            else "development_fixture"),
            "data_kind": self._research_data_kind(),
            "mode": self.mode,
            "generated_at": _now(),
            "note": "Comparisons and statistics appear only after "
                    "paired trials with labelled outcomes are "
                    "recorded. Missing values are unavailable, "
                    "never zero.",
        }, None

    def _research_create_experiment(self, ctx: _Context):
        from .comparative import (COMPONENT_CONFIGURATION_IDS,
                                  get_component_configuration)

        body = ctx.body
        component_ids = list(COMPONENT_CONFIGURATION_IDS)
        configuration = str(body.get("configuration") or "").strip()
        baseline = str(
            body.get("baseline_configuration") or "").strip()
        # Defaults follow the family the caller picked: a
        # component configuration defaults to the conventional
        # SIEM baseline, a component baseline to the complete
        # framework, and the legacy A/B pair otherwise.
        if not configuration:
            configuration = ("complete_framework"
                             if baseline in component_ids else "B")
        if not baseline:
            baseline = ("conventional_siem"
                        if configuration in component_ids else "A")
        allowed = {"A", "B", "B_no_twin", "B_no_evidence_analysis",
                   "B_no_adaptive"}
        if configuration == baseline:
            raise ApiError(
                400, "configuration and baseline must differ")
        framework_config = {
            "design": "a_b",
            "variants": [baseline, configuration],
            "baseline_variant": baseline,
        }
        if configuration in component_ids \
                or baseline in component_ids:
            # The five cumulative component configurations shown
            # in the workspace are usable experiment variants
            # (QA defect D9); the baseline must be an earlier
            # (smaller) cumulative configuration.
            if configuration not in component_ids \
                    or baseline not in component_ids:
                raise ApiError(
                    400, "configuration and baseline must both be "
                         "component configurations ("
                         + ", ".join(component_ids)
                         + ") or both be legacy A/B variants")
            if component_ids.index(baseline) \
                    >= component_ids.index(configuration):
                raise ApiError(
                    400, "baseline must be an earlier cumulative "
                         "component configuration than the "
                         "configuration under test")
            framework_config.update({
                "configuration_ids": [baseline, configuration],
                "baseline_configuration": baseline,
                "configuration": configuration,
                "component_configurations": {
                    config_id: get_component_configuration(config_id)
                    for config_id in (baseline, configuration)},
            })
        elif configuration not in allowed or baseline not in allowed:
            raise ApiError(
                400, "configuration must be A, B, a B ablation "
                     "variant (B_no_twin, B_no_evidence_analysis, "
                     "B_no_adaptive), or a component configuration ("
                     + ", ".join(component_ids) + ")")
        elif baseline != "A" and not (
                baseline == "B" and configuration.startswith("B_no_")):
            raise ApiError(
                400, "baseline must be A (conventional), or B when "
                     "the configuration is a B ablation variant")
        data = {
            "title": str(body.get("title") or body.get("objective")
                         or "Research experiment"),
            "objective": str(body.get("objective") or ""),
            "hypothesis": str(body.get("hypothesis") or ""),
            "framework_config": framework_config,
            "hardware_config": body.get("hardware_config") or {},
            "os_version": str(body.get("os_version")
                              or "not recorded yet"),
            "tool_versions": body.get("tool_versions") or {},
            "rule_versions": body.get("rule_versions") or [],
            "initial_infrastructure_state":
                body.get("initial_infrastructure_state") or {},
            "approved_scenario": str(body.get("scenario")
                                     or body.get("scenario_id")
                                     or ""),
            "independent_variables":
                body.get("independent_variables")
                or ["framework configuration"],
            "dependent_variables":
                body.get("dependent_variables")
                or ["detection and response measurements"],
            "expected_observations":
                body.get("expected_observations") or [],
            "limitations": body.get("limitations")
            or ["configuration details must be completed "
                "before approval"],
            # Empty until measured; approval requires real values.
            "clock_sync": body.get("clock_sync") or {},
            "data_origin": ("lab" if self.laboratory
                            else "development_fixture"),
        }
        result = self._mutate(
            ctx, "research_experiment_create", data["title"],
            lambda: self.domain.experiments.create_experiment(
                data, actor=ctx.actor))
        return 201, result, None

    def _research_export(self, ctx: _Context):
        """Reproducible dataset bundle (QA defect D9).

        Serves the reproducible export -- dataset.csv/json,
        definitions, experiment provenance, evidence manifest,
        limitations, headline statistics and the standalone
        analysis.py -- instead of only the older measurements
        bundle. The dataset is the current workspace overview
        metrics as development-phase snapshot records (unavailable
        metrics keep a missing value, never zero); it is not
        pilot or final trial data, and the bundle says so.
        """
        import math

        from .comparative import COMPONENT_CONFIGURATION_IDS
        from .research_export import reproducible_export_bundle

        fmt = ctx.query.get("format", "json").lower()
        if fmt not in ("json", "csv"):
            raise ApiError(400, "format must be json or csv")
        overview = self._research_overview(ctx)[1]
        experiments = []
        if self.domain.experiments is not None:
            # Tampered records are excluded from export entirely.
            experiments = [
                record for record in
                self.domain.experiments.list_experiments()
                if self.domain.experiments.verify(
                    record["id"]).get("valid")
            ]
        dataset = []
        for name, metric in sorted(overview["metrics"].items()):
            value = metric.get("value")
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(value):
                value = None
            dataset.append({
                "record_id": f"overview-{name}",
                "data_origin": "development",
                "metric": name,
                "condition": "all",
                "status": metric.get("status") or (
                    "measured" if value is not None
                    else "unavailable"),
                "value": value,
                "unit": metric.get("unit", ""),
                "undefined_reason": metric.get("undefined_reason"),
                "source": metric.get("source"),
                "sample_size": metric.get("sample_size"),
            })
        bundle = reproducible_export_bundle(
            data_kind=self._research_data_kind(),
            dataset=dataset,
            experiment={
                "experiments": experiments,
                "mode": self.mode,
                "source": "research workspace overview snapshot",
                "data_origin_note": (
                    "overview metrics are development-phase "
                    "snapshot records, not pilot or final trial "
                    "data"),
            },
            config={
                "component_configuration_ids": list(
                    COMPONENT_CONFIGURATION_IDS),
            },
            limitations=[
                "No laboratory result is included unless the "
                "record is labelled lab.",
                "Missing measurements are unavailable, not zero.",
                "The dataset is a development-phase overview "
                "snapshot, not pilot or final trial data; "
                "headline statistics describe the snapshot only.",
            ],
        )
        files = bundle["files"]
        if fmt == "csv":
            text = files.get("dataset.csv", "")
            return 200, text.encode(), {
                "Content-Type": "text/csv",
                "Content-Disposition":
                    "attachment; filename=research-dataset.csv",
                "X-Content-Type-Options": "nosniff",
            }
        return 200, {
            "files": files,
            "manifest": bundle["manifest"],
            "headline_statistics": bundle["headline_statistics"],
            "data_kind": self._research_data_kind(),
        }, None

    def _research_plot(self, ctx: _Context):
        from . import research_export

        name = ctx.params["name"]
        overview = self._research_overview(ctx)[1]
        metrics = overview["metrics"]
        kind = self._research_data_kind()
        builders = {
            "latency": lambda: research_export.latency_plot_svg(
                metrics, data_kind=kind),
            "accuracy": lambda: research_export.accuracy_plot_svg(
                metrics, data_kind=kind),
            "resources": lambda: research_export.resource_plot_svg(
                metrics, data_kind=kind),
            "comparative": lambda:
                research_export.comparative_bar_svg(
                    {}, metric="precision", data_kind=kind),
        }
        if name not in builders:
            raise ApiError(404, "no such research plot")
        return 200, builders[name]().encode(), {
            "Content-Type": "image/svg+xml",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
        }

    def _ground_truth_create(self, ctx: _Context):
        body = ctx.body
        # Verifier identity comes from the signed-in user, never
        # from the request body.
        result = self._mutate(
            ctx, "ground_truth_create", str(body.get("kind") or ""),
            lambda: self.domain.ground_truth.add_record(
                kind=str(body.get("kind") or "independent_observation"),
                source=str(body.get("source") or ""),
                payload=body.get("payload") or {},
                title=str(body.get("title") or ""),
                exercise_id=body.get("exercise_id"),
                data_kind=self._research_data_kind(),
                recorded_by=ctx.actor,
                verification_status=str(
                    body.get("verification_status") or "unverified"),
                verifier=(ctx.actor if body.get(
                    "verification_status") == "verified" else None),
                verifier_role=(ctx.user.get("role") if body.get(
                    "verification_status") == "verified" else None),
            ))
        return 201, result, None

    def _ground_truth_list(self, ctx: _Context):
        return 200, {
            "records": self.domain.ground_truth.list_records(
                purpose="evaluation", actor=ctx.actor),
            "evaluation_only": True,
        }, None

    def _ground_truth_compare(self, ctx: _Context):
        body = ctx.body
        result = self.domain.ground_truth.compare_to_ground_truth(
            body.get("observed") or [],
            str(body.get("gt_id") or ""),
            purpose="evaluation", actor=ctx.actor,
            require_verified=bool(body.get("require_verified")))
        return 200, result, None

    def _exercise_runs_list(self, ctx: _Context):
        svc = self.domain.exercise_runs
        return 200, {
            "runs": svc.list_runs(),
            "summary": svc.summary(),
            "mode": self.mode,
            "generated_at": _now(),
        }, None

    def _exercise_runs_create(self, ctx: _Context):
        body = ctx.body
        data = {
            "exercise_id": str(body.get("exercise_id")
                               or body.get("scenario_id")
                               or "exercise"),
            "title": str(body.get("title") or body.get("name") or ""),
            "requested_by": ctx.actor,
            "victim_ref": str(body.get("victim_ref")
                              or body.get("instance_id")
                              or "Windows Workstation"),
            "campaign_ref": body.get("campaign_ref"),
            "simulated": not self.laboratory,
        }
        result = self._mutate(
            ctx, "exercise_run_create", data["title"],
            lambda: self.domain.exercise_runs.create_run(data))
        return 201, result, None

    def _exercise_runs_authorize(self, ctx: _Context):
        result = self._mutate(
            ctx, "exercise_run_authorize", ctx.params["id"],
            lambda: self.domain.exercise_runs.authorize(
                ctx.params["id"], ctx.actor,
                str(ctx.body.get("note") or "")))
        return 200, result, None

    def _exercise_runs_advance(self, ctx: _Context):
        svc = self.domain.exercise_runs
        run = svc.get_run(ctx.params["id"])
        if run is None:
            raise ApiError(404, "exercise run not found")
        if run.get("next_stage") is None:
            raise ApiError(
                400, f"run is already {run['stage']}; "
                     "it cannot advance further")
        stage = str(ctx.body.get("stage") or run.get("next_stage") or "")
        if stage == "authorized":
            raise ApiError(
                400, "authorization needs an instructor; use the "
                     "authorize action")
        result = self._mutate(
            ctx, "exercise_run_advance", ctx.params["id"],
            lambda: svc.advance(
                ctx.params["id"], stage, ctx.actor,
                str(ctx.body.get("note") or ""),
                ctx.body.get("evidence_refs") or []))
        return 200, result, None

    def _exercise_runs_stop(self, ctx: _Context):
        result = self._mutate(
            ctx, "exercise_run_stop", ctx.params["id"],
            lambda: self.domain.exercise_runs.stop(
                ctx.params["id"], ctx.actor,
                str(ctx.body.get("reason") or "stopped by instructor")))
        return 200, result, None

    def _exercise_runs_report(self, ctx: _Context):
        try:
            report = self.domain.exercise_runs.report(ctx.params["id"])
        except ValueError as exc:
            raise ApiError(404, str(exc)) from None
        return 200, report, None

    def _emergency_stop_all(self, ctx: _Context):
        """Stop every running validation and exercise run at once."""
        stopped = {"autonomous": None, "exercise_runs": []}

        def work():
            autonomous = self.domain.autonomous
            if autonomous is not None and hasattr(
                    autonomous, "stop_all"):
                stopped["autonomous"] = autonomous.stop_all(
                    ctx.actor, ctx.user.get("role", "admin"))
            for run in self.domain.exercise_runs.list_runs():
                if not run["complete"] and run["stage"] != "stopped":
                    self.domain.exercise_runs.stop(
                        run["run_id"], ctx.actor, "emergency stop")
                    stopped["exercise_runs"].append(run["run_id"])
            for assessment in self.domain.redteam.list_assessments():
                if assessment["status"] in ("running", "scheduled",
                                            "approved"):
                    self.domain.redteam.emergency_stop(
                        assessment["assessment_id"], ctx.actor,
                        "emergency stop")
            return stopped

        result = self._mutate(ctx, "emergency_stop_all", "", work)
        return 200, result, None

    def _build_routes(self):
        routes = []

        def add(method, pattern, min_role, handler, allowed=None):
            routes.append(
                (method, re.compile(f"^{pattern}$"), min_role, handler, allowed)
            )

        add("POST", r"/api/login", None, self._login)
        add("POST", r"/api/logout", None, self._logout, allowed=ALL_ROLES)
        add("GET", r"/api/me", None, lambda ctx: (200, ctx.user, None), allowed=ALL_ROLES)
        add("GET", r"/api/overview", "viewer", self._overview)
        add("GET", r"/api/health", "viewer", self._health)
        add("GET", r"/api/storage", "viewer", self._storage)
        add("POST", r"/api/retention/archive", "admin",
            self._retention_archive)
        add("GET", r"/api/assets", "viewer", self._list_assets)
        add("POST", r"/api/assets", "analyst", self._create_asset)
        add("POST", r"/api/assets/assign-roles", "analyst", self._assign_roles)
        add("PUT", r"/api/assets/(?P<id>[^/]+)", "analyst", self._update_asset)
        add("DELETE", r"/api/assets/(?P<id>[^/]+)", "analyst", self._delete_asset)
        add("GET", r"/api/vm-templates", "viewer", self._vm_templates)
        add("GET", r"/api/vms", "viewer", self._list_vms)
        add("POST", r"/api/vms", "analyst", self._create_vm)
        add("GET", r"/api/vms/(?P<id>[^/]+)", "viewer", self._get_vm)
        add("GET", r"/api/vms/(?P<id>[^/]+)/isolation", "viewer", self._vm_isolation)
        for action in ("start", "stop", "snapshot", "restore", "delete"):
            add("POST", rf"/api/vms/(?P<id>[^/]+)/{action}", "analyst",
                self._vm_action(action))
        add("GET", r"/api/network", "viewer", self._network)
        add("GET", r"/api/sandbox", "viewer", self._sandbox)
        add("GET", r"/api/events", "viewer", self._list_events)
        add("POST", r"/api/import", "analyst", self._import_logs)
        add("GET", r"/api/alerts", "viewer",
            lambda ctx: (200, _page(self._alerts(ctx.query), ctx.query), None))
        add("POST", r"/api/alerts/(?P<id>[^/]+)/ack", "analyst",
            self._alert_action("acknowledged"))
        add("POST", r"/api/alerts/(?P<id>[^/]+)/close", "analyst",
            self._alert_action("closed"))
        add("GET", r"/api/incidents", "viewer", self._list_incidents)
        add("POST", r"/api/incidents", "analyst", self._create_incident)
        add("PUT", r"/api/incidents/(?P<id>[^/]+)", "analyst", self._update_incident)
        add("GET", r"/api/exercises", "viewer", self._list_exercises)
        add("POST", r"/api/exercises", "analyst", self._create_exercise)
        add("GET", r"/api/exercises/(?P<id>[^/]+)", "viewer", self._get_exercise)
        for action in ("start", "stop", "complete", "retest"):
            add("POST", rf"/api/exercises/(?P<id>[^/]+)/{action}", "analyst",
                self._exercise_action(action))
        add("GET", r"/api/exercises/(?P<id>[^/]+)/responses", "viewer",
            self._list_responses)
        add("POST", r"/api/exercises/(?P<id>[^/]+)/responses", "analyst",
            self._add_response)
        add("GET", r"/api/scenarios", "viewer", self._scenarios)
        add("GET", r"/api/automation", "viewer", self._automation_overview)
        add("GET", r"/api/automation/responses", "viewer", self._list_requests)
        add("POST", r"/api/automation/responses", "analyst", self._create_request)
        for action in ("approve", "reject", "result"):
            add("POST", rf"/api/automation/responses/(?P<id>[^/]+)/{action}",
                "analyst", self._request_action(action))
        add("POST", r"/api/ai/analyse", "analyst", self._ai_analyse)
        add("GET", r"/api/ai/evaluate", "viewer",
            lambda ctx: (200, ai_service.evaluate(), None))
        add("GET", r"/api/ai/simulations", "viewer",
            lambda ctx: (200, {"items": ai_service.simulation_suggestions()}, None))
        add("GET", r"/api/reports/(?P<id>[^/]+)", "viewer", self._report)
        add("GET", r"/api/mode", "viewer", self._mode_info)
        add("GET", r"/api/ingestion", "viewer", self._ingestion_status)
        add("POST", r"/api/ingestion/poll", "analyst", self._ingestion_poll)
        add("GET", r"/api/proxmox/health", "viewer", self._proxmox_health)
        add("GET", r"/api/proxmox/vms", "viewer", self._proxmox_vms)
        add("GET", r"/api/proxmox/operations", "viewer",
            self._proxmox_operations)
        add("POST", r"/api/proxmox/operations", "analyst",
            self._proxmox_request)
        add("POST", r"/api/proxmox/operations/(?P<id>[^/]+)/approve",
            "admin", self._proxmox_approve)
        add("POST", r"/api/proxmox/operations/(?P<id>[^/]+)/reject",
            "admin", self._proxmox_reject)
        add("GET", r"/api/wazuh/health", "viewer", self._wazuh_health)
        add("GET", r"/api/profiles", "viewer", self._profiles)
        add("GET", r"/api/exercise-packs", "viewer", self._exercise_packs)

        # Detection engineering
        add("GET", r"/api/detection/rules", "viewer", self._detection_rules)
        add("POST", r"/api/detection/rules", "analyst", self._detection_create)
        add("PUT", r"/api/detection/rules/(?P<id>[^/]+)", "analyst",
            self._detection_update)
        add("DELETE", r"/api/detection/rules/(?P<id>[^/]+)", "analyst",
            self._detection_delete)
        add("POST", r"/api/detection/evaluate", "analyst",
            self._detection_evaluate)
        add("GET", r"/api/detection/mitre", "viewer",
            lambda ctx: (200, {"items": self._mitre_items()}, None))
        # Forensics
        add("GET", r"/api/forensics/timeline", "viewer", self._forensics_timeline)
        add("GET", r"/api/forensics/report", "viewer", self._forensics_report)
        add("POST", r"/api/forensics/verify", "analyst", self._forensics_verify)
        # Threat intelligence
        add("GET", r"/api/threat-intel/iocs", "viewer", self._ioc_list)
        add("POST", r"/api/threat-intel/iocs", "analyst", self._ioc_add)
        add("POST", r"/api/threat-intel/import", "analyst", self._ioc_import)
        add("POST", r"/api/threat-intel/match", "analyst", self._ioc_match)
        add("DELETE", r"/api/threat-intel/iocs/(?P<id>[^/]+)", "analyst",
            self._ioc_delete)
        # Topology
        add("GET", r"/api/topology", "viewer", self._topology)
        # Digital twin / reconstruction / coverage / posture / adaptive
        add("GET", r"/api/twin", "viewer", self._twin)
        add("POST", r"/api/twin/snapshots", "analyst",
            self._twin_snapshot_save)
        add("GET", r"/api/twin/snapshots", "viewer", self._twin_snapshots)
        add("GET", r"/api/twin/snapshots/diff", "viewer", self._twin_diff)
        add("GET", r"/api/twin/entities", "viewer", self._twin_entities)
        add("GET", r"/api/twin/graph", "viewer", self._twin_graph)
        add("GET", r"/api/twin/exposure", "viewer", self._twin_exposure)
        add("POST", r"/api/twin/whatif", "analyst", self._twin_whatif)
        add("GET", r"/api/twin/sync", "viewer", self._twin_sync_status)
        add("GET", r"/api/reconstruction", "viewer", self._reconstruction)
        add("GET", r"/api/coverage", "viewer", self._coverage)
        add("POST", r"/api/coverage/compare", "analyst",
            self._coverage_compare)
        add("POST", r"/api/detection/validate", "analyst",
            self._detection_validate)
        add("GET", r"/api/detection/validation-runs", "viewer",
            self._validation_runs)
        add("GET", r"/api/posture", "viewer", self._posture)
        add("GET", r"/api/adaptive/recommendations", "viewer",
            self._adaptive_recommendations)
        add("POST", r"/api/adaptive/recommendations", "analyst",
            self._adaptive_create)
        for action in ("approve", "reject", "remediate", "evaluate"):
            add("POST",
                rf"/api/adaptive/recommendations/(?P<id>[^/]+)/{action}",
                "analyst", self._adaptive_decide(action))
        add("GET", r"/api/replay", None, self._replay, allowed=ALL_ROLES)
        add("POST", r"/api/replay/annotations", None,
            self._replay_annotate,
            allowed=("admin", "faculty", "analyst"))
        add("GET", r"/api/research/evaluate", "viewer",
            self._research_evaluate)
        # Continuous security validation
        add("GET", r"/api/validation/controls", "viewer",
            self._validation_controls)
        add("GET", r"/api/validation/gaps", "viewer",
            self._validation_gaps)
        add("GET", r"/api/validation/state", "viewer",
            self._validation_state)
        add("GET", r"/api/validation/campaigns", "viewer",
            self._validation_campaigns)
        add("POST", r"/api/validation/campaigns", "analyst",
            self._validation_campaign_create)
        add("POST", r"/api/validation/campaigns/run-due", "analyst",
            self._validation_run_due)
        add("GET", r"/api/validation/campaigns/(?P<id>[^/]+)/runs",
            "viewer", self._validation_campaign_runs)
        add("POST", r"/api/validation/campaigns/(?P<id>[^/]+)/run",
            "analyst", self._validation_campaign_run)
        add("GET", r"/api/validation/simulations", "viewer",
            self._validation_simulations)
        add("POST", r"/api/validation/simulations/run", "analyst",
            self._validation_simulation_run)
        add("POST", r"/api/validation/compare", "analyst",
            self._validation_compare)
        add("GET", r"/api/validation/assessment", "viewer",
            self._validation_assessment)
        # Approval-gated autonomous validation: student none,
        # viewer read, analyst request/run, admin approve/reject,
        # admin or faculty emergency stop.
        add("GET", r"/api/autonomous/catalogue", "viewer",
            self._autonomous_catalogue)
        add("GET", r"/api/autonomous/requests", "viewer",
            self._autonomous_requests)
        add("POST", r"/api/autonomous/requests", "analyst",
            self._autonomous_request_create)
        add("POST", r"/api/autonomous/requests/(?P<id>[^/]+)/approve",
            "admin", self._autonomous_action("approve"))
        add("POST", r"/api/autonomous/requests/(?P<id>[^/]+)/reject",
            "admin", self._autonomous_action("reject"))
        add("POST", r"/api/autonomous/requests/(?P<id>[^/]+)/run",
            "analyst", self._autonomous_action("run"))
        add("POST", r"/api/autonomous/requests/(?P<id>[^/]+)/stop",
            None, self._autonomous_action("stop"),
            allowed=("admin", "faculty"))
        add("GET", r"/api/autonomous/requests/(?P<id>[^/]+)/report",
            "viewer", self._autonomous_action("report"))
        # Detection rule lifecycle
        add("GET", r"/api/detection/lifecycle", "viewer",
            self._lifecycle_list)
        add("POST", r"/api/detection/lifecycle/register", "analyst",
            self._lifecycle_register)
        for action in ("validate", "approve", "prepare-deployment",
                       "rollback", "retire"):
            add("POST",
                rf"/api/detection/lifecycle/(?P<id>[^/]+)/{action}",
                "analyst", self._lifecycle_action(action))
        add("GET", r"/api/detection/lifecycle/(?P<id>[^/]+)/bundle",
            "viewer", self._lifecycle_action("bundle"))
        # SOAR
        add("GET", r"/api/soar/playbooks", "viewer", self._soar_playbooks)
        add("POST", r"/api/soar/playbooks", "analyst", self._soar_add_playbook)
        add("GET", r"/api/soar/runs", "viewer", self._soar_runs)
        add("POST", r"/api/soar/runs", "analyst", self._soar_start)
        add("POST", r"/api/soar/runs/(?P<id>[^/]+)/advance", "analyst",
            self._soar_advance)
        add("POST", r"/api/soar/runs/(?P<id>[^/]+)/approve", "analyst",
            self._soar_approve)
        add("POST", r"/api/soar/runs/(?P<id>[^/]+)/cancel", "analyst",
            self._soar_cancel)
        # AI evaluation (full)
        add("GET", r"/api/ai/evaluate-full", "viewer", self._ai_evaluate_full)
        # Faculty console
        add("GET", r"/api/faculty/students", None, self._faculty_students,
            allowed=("admin", "faculty"))
        add("POST", r"/api/faculty/students", None, self._faculty_create_student,
            allowed=("admin", "faculty"))
        add("POST", r"/api/faculty/students/import", None,
            self._faculty_import_students, allowed=("admin", "faculty"))
        add("GET", r"/api/faculty/assignments", None, self._faculty_assignments,
            allowed=("admin", "faculty", "student"))
        add("POST", r"/api/faculty/assignments", None,
            self._faculty_create_assignment, allowed=("admin", "faculty"))
        add("POST", r"/api/faculty/results", None, self._faculty_record_result,
            allowed=("admin", "faculty"))
        add("GET", r"/api/faculty/report", None, self._faculty_report,
            allowed=("admin", "faculty", "student"))
        # MFA + sessions + security status
        add("GET", r"/api/mfa/status", None, self._mfa_status,
            allowed=ALL_ROLES)
        add("POST", r"/api/mfa/enrol", None, self._mfa_enrol,
            allowed=ALL_ROLES)
        add("POST", r"/api/mfa/confirm", None, self._mfa_confirm,
            allowed=ALL_ROLES)
        add("POST", r"/api/mfa/disable", None, self._mfa_disable,
            allowed=ALL_ROLES)
        add("POST", r"/api/mfa/reset", "admin", self._mfa_reset)
        add("GET", r"/api/sessions", None, self._sessions, allowed=ALL_ROLES)
        add("POST", r"/api/sessions/revoke-all", None, self._sessions_revoke,
            allowed=ALL_ROLES)
        add("GET", r"/api/security", "viewer", self._security_status)
        add("GET", r"/api/settings", "admin", self._get_settings)
        add("PUT", r"/api/settings", "admin", self._put_settings)
        add("GET", r"/api/audit", "admin", self._list_audit)
        add("GET", r"/api/evidence", "viewer", self._list_evidence)
        add("POST", r"/api/evidence", "analyst", self._create_evidence)
        add("GET", r"/api/users", "admin",
            lambda ctx: (200, {"items": self.domain.platform.list_users()}, None))
        add("POST", r"/api/users", "admin", self._create_user)
        add("POST", r"/api/backup", "admin", self._backup)
        add("POST", r"/api/restore", "admin", self._restore)

        # Red Team / Blue Team / training / research / exercise runs
        add("GET", r"/api/redteam", "viewer", self._redteam_overview)
        add("POST", r"/api/redteam/targets", None,
            self._redteam_create_target, allowed=("admin", "faculty"))
        add("POST", r"/api/redteam/assessments", "analyst",
            self._redteam_create_assessment)
        add("POST", r"/api/redteam/assessments/(?P<id>[^/]+)/approve",
            None, self._redteam_approve, allowed=("admin", "faculty"))
        add("POST", r"/api/redteam/assessments/(?P<id>[^/]+)/stop",
            None, self._redteam_stop, allowed=("admin", "faculty"))
        add("POST", r"/api/redteam/findings", "analyst",
            self._redteam_import_findings)
        add("GET", r"/api/blueteam", "viewer", self._blueteam_overview)
        add("POST", r"/api/blueteam/triage", "analyst",
            self._blueteam_triage)
        add("POST", r"/api/blueteam/hunts", "analyst",
            self._blueteam_create_hunt)
        add("POST", r"/api/blueteam/remediations", "analyst",
            self._blueteam_create_remediation)
        add("GET", r"/api/training", None, self._training_overview,
            allowed=("admin", "faculty", "analyst", "viewer", "student"))
        add("POST", r"/api/training/assignments", None,
            self._training_create_assignment,
            allowed=("admin", "faculty"))
        add("POST", r"/api/training/evidence", None,
            self._training_submit_evidence,
            allowed=("admin", "faculty", "student"))
        add("GET", r"/api/research", "viewer", self._research_overview)
        add("GET", r"/api/research/workspace", "viewer",
            self._research_workspace)
        add("POST", r"/api/research/experiments", "analyst",
            self._research_create_experiment)
        add("GET", r"/api/research/export", "viewer",
            self._research_export)
        add("GET", r"/api/research/plots/(?P<name>[a-z]+)\.svg",
            "viewer", self._research_plot)
        # Ground truth: faculty/admin only via allowed= (faculty and
        # analyst share a rank, so min_role cannot protect it).
        add("POST", r"/api/research/ground-truth", None,
            self._ground_truth_create, allowed=("faculty", "admin"))
        add("GET", r"/api/research/ground-truth", None,
            self._ground_truth_list, allowed=("faculty", "admin"))
        add("POST", r"/api/research/ground-truth/compare", None,
            self._ground_truth_compare, allowed=("faculty", "admin"))
        # Methodology records: writes faculty/admin only; sealed
        # blinded mappings are never served.
        add("GET", r"/api/research/methodology", "viewer",
            self._methodology_status)
        add("POST", r"/api/research/collector/records", None,
            self._collector_append, allowed=("faculty", "admin"))
        add("GET", r"/api/research/collector/records", None,
            self._collector_list, allowed=("faculty", "admin"))
        add("GET", r"/api/research/collector/verify", None,
            self._collector_verify, allowed=("faculty", "admin"))
        add("POST", r"/api/research/protocol", None,
            self._protocol_create, allowed=("faculty", "admin"))
        add("GET", r"/api/research/protocol", None,
            self._protocol_list, allowed=("faculty", "admin"))
        add("GET", r"/api/research/protocol/(?P<id>[^/]+)", None,
            self._protocol_get, allowed=("faculty", "admin"))
        add("POST", r"/api/research/protocol/(?P<id>[^/]+)/freeze",
            None, self._protocol_freeze,
            allowed=("faculty", "admin"))
        add("POST", r"/api/research/protocol/(?P<id>[^/]+)/amend",
            None, self._protocol_amend,
            allowed=("faculty", "admin"))
        add("POST", r"/api/research/protocol/(?P<id>[^/]+)/approve",
            None, self._protocol_approve,
            allowed=("faculty", "admin"))
        add("POST",
            r"/api/research/protocol/(?P<id>[^/]+)/blinded-evaluations",
            None, self._blinded_create,
            allowed=("faculty", "admin"))
        add("GET",
            r"/api/research/protocol/(?P<id>[^/]+)"
            r"/blinded-evaluations/(?P<eid>[^/]+)",
            None, self._blinded_get, allowed=("faculty", "admin"))
        add("POST",
            r"/api/research/protocol/(?P<id>[^/]+)"
            r"/blinded-evaluations/(?P<eid>[^/]+)/scores",
            None, self._blinded_score, allowed=("faculty", "admin"))
        add("POST",
            r"/api/research/protocol/(?P<id>[^/]+)"
            r"/blinded-evaluations/(?P<eid>[^/]+)/lock",
            None, self._blinded_lock, allowed=("faculty", "admin"))
        add("POST",
            r"/api/research/protocol/(?P<id>[^/]+)"
            r"/blinded-evaluations/(?P<eid>[^/]+)/unblind",
            None, self._blinded_unblind,
            allowed=("faculty", "admin"))
        add("POST",
            r"/api/research/protocol/(?P<id>[^/]+)/analyst-experience",
            None, self._analyst_experience,
            allowed=("faculty", "admin"))
        add("POST",
            r"/api/research/protocol/(?P<id>[^/]+)"
            r"/institutional-approvals",
            None, self._institutional_approval,
            allowed=("faculty", "admin"))
        add("POST", r"/api/research/protocol/(?P<id>[^/]+)/consents",
            None, self._participant_consent,
            allowed=("faculty", "admin"))
        add("POST", r"/api/research/protocol/(?P<id>[^/]+)/outcomes",
            None, self._outcome_record,
            allowed=("faculty", "admin"))
        add("POST", r"/api/research/legitimate-activity", None,
            lambda ctx: self._methodology_record_create(
                ctx, "legitimate_activity"),
            allowed=("faculty", "admin"))
        add("GET", r"/api/research/legitimate-activity", None,
            lambda ctx: self._methodology_record_list(
                ctx, "legitimate_activity"),
            allowed=("faculty", "admin"))
        add("POST", r"/api/research/availability-probes", None,
            lambda ctx: self._methodology_record_create(
                ctx, "availability_probe"),
            allowed=("faculty", "admin"))
        add("GET", r"/api/research/availability-probes", None,
            lambda ctx: self._methodology_record_list(
                ctx, "availability_probe"),
            allowed=("faculty", "admin"))
        add("GET", r"/api/exercise-runs", "viewer",
            self._exercise_runs_list)
        add("POST", r"/api/exercise-runs", "analyst",
            self._exercise_runs_create)
        add("POST", r"/api/exercise-runs/(?P<id>[^/]+)/advance",
            "analyst", self._exercise_runs_advance)
        add("POST", r"/api/exercise-runs/(?P<id>[^/]+)/authorize",
            None, self._exercise_runs_authorize,
            allowed=("admin", "faculty"))
        add("POST", r"/api/exercise-runs/(?P<id>[^/]+)/stop",
            None, self._exercise_runs_stop,
            allowed=("admin", "faculty"))
        add("GET", r"/api/exercise-runs/(?P<id>[^/]+)/report",
            "viewer", self._exercise_runs_report)
        add("POST", r"/api/emergency-stop", None,
            self._emergency_stop_all, allowed=("admin", "faculty"))
        return routes

    # -- auth / overview / health ------------------------------------

    def _login(self, ctx: _Context):
        with self._login_lock:
            return self._login_locked(ctx)

    def _login_locked(self, ctx: _Context):
        username = ctx.body.get("username", "")
        now = time.monotonic()
        failures = [
            t for t in self._login_failures.get(str(username), [])
            if now - t < 300
        ]
        self._login_failures[str(username)] = failures
        if len(self._login_failures) > 1000:
            # Bound memory under username spraying: drop stale keys.
            stale = [k for k, v in self._login_failures.items()
                     if not v or now - max(v) >= 300]
            for key in stale:
                self._login_failures.pop(key, None)
            while len(self._login_failures) > 1000:
                self._login_failures.pop(
                    next(iter(self._login_failures)), None)
        if len(failures) >= 10:
            raise ApiError(
                429, "too many failed logins; wait five minutes"
            )
        password = ctx.body.get("password", "")
        if not isinstance(username, str) or not isinstance(password, str):
            raise ApiError(400, "username and password must be text")
        # MFA gate: confirmed enrolment always requires a code;
        # configured required roles must enrol first (CLI: mfa enrol).
        mfa = getattr(self.domain, "mfa", None)
        if mfa is not None and self.domain.platform.verify_password(
            username, password
        ):
            role = next(
                (u["role"] for u in self.domain.platform.list_users()
                 if u["username"] == username), "")
            required = ()
            config = getattr(self.domain, "lab_config", None)
            security = getattr(config, "security", None)
            if security is not None:
                required = tuple(
                    getattr(security, "mfa_required_roles", ()) or ()
                )
            if mfa.is_confirmed(username):
                code = str(ctx.body.get("mfa_code") or "")
                if not code:
                    raise ApiError(
                        401, "mfa_code required: enter the code from "
                        "your authenticator app")
                if not mfa.verify(username, code).get("verified"):
                    self._login_failures.setdefault(
                        str(username), []).append(now)
                    ctx.user = {"username": username}
                    self._audit(ctx, "login_mfa", username, "failure")
                    raise ApiError(401, "invalid MFA code")
            elif role in required:
                raise ApiError(
                    403, "MFA enrolment required for your role; ask an "
                    "administrator to enrol you (CLI: mfa enrol)")
        token = self.domain.platform.authenticate(username, password)
        if token is None:
            self._login_failures.setdefault(str(username), []).append(now)
            ctx.user = {"username": username or "unknown"}
            self._audit(ctx, "login", username or "unknown", "failure")
            raise ApiError(401, "invalid username or password")
        self._login_failures.pop(str(username), None)
        user = self.domain.platform.user_for_token(token) or {"username": username}
        ctx.user = user
        self._audit(ctx, "login", username, "success")
        cookie = (
            f"{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/"
            + ("; Secure" if getattr(self, "tls_enabled", False) else "")
        )
        return 200, user, {"Set-Cookie": cookie}

    def _logout(self, ctx: _Context):
        self._mutate(ctx, "logout", ctx.actor,
                     lambda: self.domain.platform.logout(ctx.token))
        cookie = f"{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        return 200, {"logged_out": True}, {"Set-Cookie": cookie}

    def _overview(self, ctx: _Context):
        stats = self.domain.store.stats()
        try:
            health = self.domain.platform.check_health(
                self._external_health()
            )
        except TypeError:
            health = self.domain.platform.check_health()
        except Exception as exc:
            health = {"status": "error", "detail": str(exc)}
        counts = {
            "events": stats["total_events"],
            "alerts": stats["by_kind"].get("security_alert", 0),
            "assets": len(self.domain.platform.list_assets()),
            "vms": len(self.domain.vms.list_vms()),
            "exercises": len(self.domain.exercises.list_exercises()),
            "incidents_open": sum(
                n for status, n in stats["incidents_by_status"].items()
                if status != "closed"
            ),
            "users": len(self.domain.platform.list_users()),
        }
        return 200, {
            "counts": counts,
            "stats": stats,
            "health": health,
            "mode": self.mode,
            "adapters": self._adapter_health(),
            "demo_data": self._demo_data(),
            "mock_services": self._mock_services(),
        }, None

    def _health(self, ctx: _Context):
        try:
            services = self.domain.platform.list_services()
        except Exception:
            services = []
        try:
            integrity = self.domain.platform.integrity_check()
        except Exception as exc:
            integrity = {"ok": False, "result": str(exc)}
        try:
            health = self.domain.platform.check_health(
                self._external_health()
            )
        except TypeError:
            health = self.domain.platform.check_health()
        except Exception as exc:
            health = {"status": "error", "detail": str(exc)}
        return 200, {
            "mode": self.mode,
            "adapters": self._adapter_health(),
            "services": services,
            "health": health,
            "integrity": integrity,
            "stats": self.domain.store.stats(),
            "storage": self._storage_summary(),
            "demo_data": self._demo_data(),
            "mock_services": self._mock_services(),
        }, None

    def _storage_summary(self) -> dict:
        try:
            from .retention import storage_stats

            stats = storage_stats(self.db_path)
            return {"level": stats["level"],
                    "reasons": stats["reasons"],
                    "db_bytes": stats["db_bytes"],
                    "disk_free_percent": stats["disk_free_percent"]}
        except Exception as exc:
            return {"level": "unknown", "reasons": [str(exc)]}

    def _storage(self, ctx: _Context):
        from .retention import storage_stats

        return 200, storage_stats(self.db_path), None

    def _retention_archive(self, ctx: _Context):
        from .retention import archive_old_events

        apply = bool(ctx.body.get("apply"))
        if apply and self.laboratory and not ctx.body.get("confirm"):
            raise ApiError(
                400, "laboratory archival needs confirm=true after "
                "reviewing the dry-run report")
        archive_dir = str(Path(self.db_path).resolve().parent / "archives")
        result = self._mutate(
            ctx, "retention_archive", archive_dir,
            lambda: archive_old_events(
                self.db_path, archive_dir=archive_dir,
                dry_run=not apply))
        return 200, result, None

    # -- assets --------------------------------------------------------

    def _list_assets(self, ctx: _Context):
        assets = self.domain.platform.list_assets(ctx.query.get("instance_id"))
        return 200, _page(list(assets), ctx.query), None

    def _create_asset(self, ctx: _Context):
        self._refuse_synthetic(bool(ctx.body.get("synthetic")), "assets")
        if not ctx.body.get("name") or not ctx.body.get("role"):
            raise ApiError(400, "asset needs at least a name and a role")
        asset = self._mutate(
            ctx, "create_asset", str(ctx.body.get("name")),
            lambda: self.domain.platform.create_asset(ctx.body),
        )
        return 201, asset, None

    def _update_asset(self, ctx: _Context):
        self._refuse_synthetic(bool(ctx.body.get("synthetic")), "assets")
        asset = self._mutate(
            ctx, "update_asset", ctx.params["id"],
            lambda: self.domain.platform.update_asset(ctx.params["id"], ctx.body),
        )
        return 200, asset, None

    def _delete_asset(self, ctx: _Context):
        result = self._mutate(
            ctx, "delete_asset", ctx.params["id"],
            lambda: self.domain.platform.delete_asset(ctx.params["id"]),
        )
        return 200, result, None

    def _assign_roles(self, ctx: _Context):
        config = ctx.body.get("config", ctx.body)
        if not isinstance(config, dict):
            raise ApiError(400, "config must be a JSON object")
        result = self._mutate(
            ctx, "assign_roles", str(config.get("instance_id", "")),
            lambda: self.domain.platform.assign_roles_from_config(config),
        )
        return 200, result, None

    # -- VMs -----------------------------------------------------------

    def _vm_templates(self, ctx: _Context):
        return 200, {"items": list(self.domain.vms.templates())}, None

    def _list_vms(self, ctx: _Context):
        vms = self.domain.vms.list_vms(ctx.query.get("instance_id"))
        return 200, _page(list(vms), ctx.query), None

    def _create_vm(self, ctx: _Context):
        if self.laboratory:
            ops = self._proxmox_ops()
            result = self._mutate(
                ctx, "proxmox_request", "clone_vm",
                lambda: ops.request("clone_vm", dict(ctx.body), ctx.actor),
            )
            return 202, result, None
        if not (ctx.body.get("name") or ctx.body.get("template")):
            raise ApiError(400, "VM needs at least a name or a template")
        vm = self._mutate(
            ctx, "create_vm", str(ctx.body.get("name", "")),
            lambda: self.domain.vms.create_vm(ctx.body, ctx.actor),
        )
        return 201, vm, None

    def _get_vm(self, ctx: _Context):
        vm = self.domain.vms.get_vm(ctx.params["id"])
        if vm is None:
            raise ApiError(404, f"VM {ctx.params['id']!r} does not exist")
        return 200, vm, None

    def _vm_isolation(self, ctx: _Context):
        return 200, self.domain.vms.isolation_check(ctx.params["id"]), None

    def _vm_action(self, action: str):
        def handler(ctx: _Context):
            vm_id = ctx.params["id"]
            if self.laboratory:
                ops = self._proxmox_ops()
                params = {"vmid": int(vm_id) if str(vm_id).isdigit() else vm_id}
                if ctx.body.get("node"):
                    params["node"] = ctx.body["node"]
                snap = (ctx.body.get("snapname") or ctx.body.get("name")
                        or ctx.body.get("snapshot")
                        or ctx.body.get("snapshot_id"))
                if snap:
                    params["snapname"] = str(snap)
                result = self._mutate(
                    ctx, "proxmox_request", action,
                    lambda: ops.request(
                        {"start": "start_vm", "stop": "stop_vm",
                         "delete": "delete_vm",
                         "snapshot": "create_snapshot",
                         "restore": "rollback_snapshot"}[action],
                        params, ctx.actor,
                    ),
                )
                return 202, result, None
            operations = {
                "start": lambda: self.domain.vms.start_vm(vm_id, ctx.actor),
                "stop": lambda: self.domain.vms.stop_vm(vm_id, ctx.actor),
                "delete": lambda: self.domain.vms.delete_vm(vm_id, ctx.actor),
                "snapshot": lambda: self.domain.vms.create_snapshot(
                    vm_id, str(ctx.body.get("name") or "snapshot"), ctx.actor
                ),
                "restore": lambda: self.domain.vms.restore_snapshot(
                    vm_id,
                    str(ctx.body.get("snapshot_id") or ctx.body.get("id") or ""),
                    ctx.actor,
                ),
            }
            if action == "restore" and not (
                ctx.body.get("snapshot_id") or ctx.body.get("id")
            ):
                raise ApiError(400, "restore needs a snapshot_id")
            result = self._mutate(ctx, f"vm_{action}", vm_id, operations[action])
            return 200, result or {"vm_id": vm_id, "action": action}, None

        return handler

    def _network(self, ctx: _Context):
        assets = list(self.domain.platform.list_assets(ctx.query.get("instance_id")))
        by_role: dict[str, list] = {}
        for asset in assets:
            by_role.setdefault(str(asset.get("role", "unknown")), []).append(asset)
        try:
            services = self.domain.platform.list_services()
        except Exception:
            services = []
        isolation = []
        for vm in list(self.domain.vms.list_vms())[:50]:
            vm_id = vm.get("id") or vm.get("vm_id")
            try:
                isolation.append(self.domain.vms.isolation_check(vm_id))
            except Exception as exc:
                isolation.append({"vm_id": vm_id, "isolated": False,
                                  "detail": str(exc)})
        return 200, {
            "assets_by_role": by_role,
            "services": services,
            "isolation": isolation,
            "all_isolated": bool(isolation) and all(
                item.get("isolated", item.get("passed")) for item in isolation),
            # "verified" is a laboratory claim: it needs every check
            # isolated, no mock/not-connected item, and a verified
            # laboratory. Training records say so explicitly.
            "isolation_status": (
                "verified" if isolation and all(
                    item.get("isolated", item.get("passed"))
                    for item in isolation)
                and not any(item.get("mock") or
                            item.get("connected") is False
                            for item in isolation)
                and self._verified_laboratory()
                else "verified_training_record" if isolation and all(
                    item.get("isolated", item.get("passed"))
                    for item in isolation)
                else "unknown" if not isolation else "not_isolated"),
            "demo_data": self._demo_data(),
            "mock_services": self._mock_services(),
        }, None

    def _sandbox(self, ctx: _Context):
        vms = []
        for vm in list(self.domain.vms.list_vms(ctx.query.get("instance_id"))):
            record = dict(vm)
            vm_id = vm.get("id") or vm.get("vm_id")
            try:
                record["isolation"] = self.domain.vms.isolation_check(vm_id)
            except Exception as exc:
                record["isolation"] = {"isolated": False, "detail": str(exc)}
            try:
                record["snapshots"] = list(self.domain.vms.list_snapshots(vm_id))
            except Exception as exc:
                record["snapshots"] = []
                record["snapshots_status"] = "unavailable"
                record["snapshots_detail"] = str(exc)
            vms.append(record)
        return 200, {
            "vms": vms,
            "templates": list(self.domain.vms.templates()),
            "demo_data": self._demo_data(),
            "mock_services": self._mock_services(),
        }, None

    # -- events / import / alerts / incidents -------------------------

    def _list_events(self, ctx: _Context):
        limit, offset = _pagination(ctx.query)
        events = self.domain.store.query(
            kind=ctx.query.get("kind"),
            min_severity=ctx.query.get("severity"),
            exercise_id=ctx.query.get("exercise") or ctx.query.get("exercise_id"),
            instance_id=ctx.query.get("instance") or ctx.query.get("instance_id"),
            source=ctx.query.get("source"),
            since=ctx.query.get("since"),
            until=ctx.query.get("until"),
            text=ctx.query.get("q"),
            limit=limit,
            offset=offset,
        )
        return 200, {"items": events, "limit": limit, "offset": offset}, None

    def _import_logs(self, ctx: _Context):
        log_format = ctx.body.get("format")
        allowed = tuple(dict.fromkeys((*FORMATS, "zeek", "linux")))
        if log_format not in allowed:
            raise ApiError(
                400, f"format must be one of {', '.join(allowed)}"
            )
        text = ctx.body.get("text")
        if not isinstance(text, str) or not text.strip():
            raise ApiError(400, "import needs log text")
        instance_id = str(ctx.body.get("instance_id") or "PTI-01")
        exercise_id = str(ctx.body.get("exercise_id") or "")
        if not exercise_id:
            raise ApiError(400, "import needs an exercise_id")
        role_map = ctx.body.get("role_map")
        if not isinstance(role_map, dict):
            try:
                role_map = self.domain.platform.role_map(instance_id)
            except Exception:
                role_map = {}
        self._refuse_synthetic(
            _truthy(ctx.body.get("synthetic", False)), "log records"
        )
        context = IngestContext(
            instance_id=instance_id,
            exercise_id=exercise_id,
            role_map=role_map,
            synthetic=_truthy(ctx.body.get("synthetic", False)),
        )
        parsed = parse_log_text(text, log_format, context)
        if self.laboratory and any(
            record.get("synthetic") for record in parsed.records
        ):
            raise ApiError(
                403, "laboratory mode refuses synthetic log records"
            )

        def operation():
            outcome = self.domain.store.insert_many(parsed.records)
            correlation = self._run_correlation(instance_id, exercise_id)
            return {
                "imported": outcome["imported"],
                "duplicates": outcome["duplicates"],
                "rejected": [
                    {"line": entry.line, "reason": entry.reason}
                    for entry in parsed.rejected
                ]
                + [{"line": None, "reason": reason}
                   for reason in outcome["rejected"]],
                "correlation": correlation,
            }

        report = self._mutate(
            ctx, "import_logs", f"{instance_id}/{exercise_id}", operation
        )
        return 200, report, None

    def _alert_action(self, status: str):
        def handler(ctx: _Context):
            alert_id = ctx.params["id"]
            if self.domain.store.get_event(alert_id) is None:
                raise ApiError(404, f"alert {alert_id!r} does not exist")
            result = self._mutate(
                ctx, f"alert_{status}", alert_id,
                lambda: self.domain.platform.set_alert_status(
                    alert_id, status, ctx.actor
                ),
            )
            return 200, result or {"alert_id": alert_id, "status": status}, None

        return handler

    def _list_incidents(self, ctx: _Context):
        incidents = self.domain.store.list_incidents(
            status=ctx.query.get("status"),
            exercise_id=ctx.query.get("exercise") or ctx.query.get("exercise_id"),
        )
        return 200, _page(list(incidents), ctx.query), None

    def _create_incident(self, ctx: _Context):
        for field_name in ("exercise_id", "instance_id", "alert_id", "summary"):
            if not ctx.body.get(field_name):
                raise ApiError(400, f"incident needs {field_name}")
        self._refuse_synthetic(
            _truthy(ctx.body.get("synthetic", False)), "incidents"
        )
        incident_id = str(
            ctx.body.get("incident_id") or f"INC-{uuid.uuid4().hex[:8]}"
        )
        incident = self._mutate(
            ctx, "create_incident", incident_id,
            lambda: self.domain.store.create_incident(
                incident_id=incident_id,
                exercise_id=str(ctx.body["exercise_id"]),
                instance_id=str(ctx.body["instance_id"]),
                alert_id=str(ctx.body["alert_id"]),
                summary=str(ctx.body["summary"]),
                assigned_to=str(ctx.body.get("assigned_to", "")),
                synthetic=_truthy(ctx.body.get("synthetic", False)),
            ),
        )
        return 201, incident, None

    def _update_incident(self, ctx: _Context):
        incident = self._mutate(
            ctx, "update_incident", ctx.params["id"],
            lambda: self.domain.store.update_incident(
                ctx.params["id"],
                status=ctx.body.get("status"),
                assigned_to=ctx.body.get("assigned_to"),
                resolution=ctx.body.get("resolution"),
            ),
        )
        return 200, incident, None

    # -- exercises ------------------------------------------------------

    def _list_exercises(self, ctx: _Context):
        items = self.domain.exercises.list_exercises(ctx.query.get("instance_id"))
        return 200, _page(list(items), ctx.query), None

    def _create_exercise(self, ctx: _Context):
        self._refuse_synthetic(
            _truthy(ctx.body.get("synthetic", False)), "exercises"
        )
        if not (ctx.body.get("name") or ctx.body.get("title")
                or ctx.body.get("exercise_id")):
            raise ApiError(400, "exercise needs a name or an exercise_id")
        exercise = self._mutate(
            ctx, "create_exercise", str(ctx.body.get("exercise_id", "")),
            lambda: self.domain.exercises.create_exercise(ctx.body),
        )
        return 201, exercise, None

    def _get_exercise(self, ctx: _Context):
        exercise = self.domain.exercises.get_exercise(ctx.params["id"])
        if exercise is None:
            raise ApiError(404, f"exercise {ctx.params['id']!r} does not exist")
        result = dict(exercise)
        try:
            result["status_detail"] = self.domain.exercises.status(ctx.params["id"])
        except Exception:
            pass
        return 200, result, None

    def _exercise_action(self, action: str):
        def handler(ctx: _Context):
            exercise_id = ctx.params["id"]
            operations = {
                "start": lambda: self.domain.exercises.start_exercise(
                    exercise_id,
                    _truthy(ctx.body.get("snapshot_confirmed", False)),
                    ctx.actor,
                ),
                "stop": lambda: self.domain.exercises.stop_exercise(
                    exercise_id, ctx.actor
                ),
                "complete": lambda: self.domain.exercises.complete_exercise(
                    exercise_id, ctx.actor
                ),
                "retest": lambda: self.domain.exercises.create_retest(
                    exercise_id, ctx.actor
                ),
            }
            result = self._mutate(
                ctx, f"exercise_{action}", exercise_id, operations[action]
            )
            return 200, result or {"exercise_id": exercise_id,
                                   "action": action}, None

        return handler

    def _list_responses(self, ctx: _Context):
        items = self.domain.exercises.list_responses(ctx.params["id"])
        return 200, _page(list(items), ctx.query), None

    def _add_response(self, ctx: _Context):
        if not ctx.body:
            raise ApiError(400, "response needs some content")
        data = dict(ctx.body)
        data.setdefault("author", ctx.actor)
        result = self._mutate(
            ctx, "exercise_response", ctx.params["id"],
            lambda: self.domain.exercises.add_response(ctx.params["id"], data),
        )
        return 201, result, None

    def _scenarios(self, ctx: _Context):
        try:
            items = list(self.domain.exercises.catalogue())
        except Exception:
            items = ai_service.simulation_suggestions()
        return 200, {"items": items}, None

    # -- automation -------------------------------------------------------

    def _automation_overview(self, ctx: _Context):
        alerts = self._alerts(ctx.query)
        incidents = list(self.domain.store.list_incidents())
        automation = self.domain.automation
        if automation is not None:
            try:
                prioritized_alerts = automation.prioritize(alerts)
                prioritized_incidents = automation.prioritize(incidents)
            except Exception:
                prioritized_alerts = alerts
                prioritized_incidents = incidents
        else:
            rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            prioritized_alerts = sorted(
                alerts, key=lambda a: rank.get(a.get("severity"), 5)
            )
            prioritized_incidents = incidents
        recommendations = [
            ai_service.classify_and_recommend(alert)
            for alert in prioritized_alerts[:20]
        ]
        compliance: Any = []
        try:
            config = self.domain.platform.get_setting("lab_config", None)
        except Exception:
            config = None
        if isinstance(config, dict):
            if automation is not None:
                try:
                    compliance = automation.compliance_checks(config)
                except Exception as exc:
                    compliance = [{"check": "compliance", "ok": False,
                                   "detail": str(exc)}]
            else:
                compliance = [{
                    "check": "stored_config_present", "ok": True,
                    "detail": "automation module not present; basic check only",
                    "mock": True,
                }]
        return 200, {
            "alerts": prioritized_alerts,
            "incidents": prioritized_incidents,
            "recommendations": recommendations,
            "compliance": compliance,
            "demo_data": self._demo_data(),
            "mock_services": self._mock_services(),
        }, None

    def _list_requests(self, ctx: _Context):
        items = self.domain.workflow.list_requests()
        return 200, _page(list(items), ctx.query), None

    def _create_request(self, ctx: _Context):
        if not ctx.body:
            raise ApiError(400, "response request needs some content")
        result = self._mutate(
            ctx, "response_request", str(ctx.body.get("action", "")),
            lambda: self.domain.workflow.request(ctx.body, ctx.actor),
        )
        return 201, result, None

    def _request_action(self, action: str):
        def handler(ctx: _Context):
            request_id = ctx.params["id"]
            operations = {
                "approve": lambda: self.domain.workflow.approve(
                    request_id, ctx.actor
                ),
                "reject": lambda: self.domain.workflow.reject(
                    request_id, ctx.actor
                ),
                "result": lambda: self.domain.workflow.record_result(
                    request_id,
                    ctx.body.get("result", ctx.body),
                    ctx.actor,
                ),
            }
            result = self._mutate(
                ctx, f"response_{action}", request_id, operations[action]
            )
            return 200, result or {"id": request_id, "action": action}, None

        return handler

    # -- AI / reports -------------------------------------------------------

    def _ai_analyse(self, ctx: _Context):
        instance_id = str(ctx.body.get("instance_id") or "PTI-01")
        exercise_id = str(ctx.body.get("exercise_id") or "")
        if not exercise_id:
            raise ApiError(400, "analyse needs an exercise_id")
        platform = self.domain.platform
        ai_enabled = ctx.body.get("ai_enabled")
        if ai_enabled is None:
            try:
                ai_enabled = _truthy(platform.get_setting("ai_enabled", True))
            except Exception:
                # Fail closed: unreadable settings never enable the
                # model path.
                ai_enabled = False
        model_client = None
        endpoint_note = None
        if ai_enabled:
            endpoint = None if self.laboratory else ctx.body.get(
                "model_endpoint"
            )
            if not endpoint:
                try:
                    endpoint = platform.get_setting("ai_endpoint", None)
                except Exception:
                    endpoint = None
            if endpoint:
                try:
                    model_client = ai_service.LocalHTTPModelClient(str(endpoint))
                except ValueError as exc:
                    endpoint_note = f"model endpoint refused: {exc}"
        result = ai_service.analyse_events(
            self.domain.store,
            instance_id=instance_id,
            exercise_id=exercise_id,
            model_client=model_client,
            ai_enabled=_truthy(ai_enabled),
        )
        if endpoint_note:
            result["notes"].append(endpoint_note)
        self._audit(ctx, "ai_analyse", exercise_id, "success",
                    f"source={result['source']}")
        return 200, result, None

    def _report(self, ctx: _Context):
        exercise_id = ctx.params["id"]
        if ctx.query.get("format") == "markdown":
            markdown = self.domain.exercises.report_markdown(exercise_id)
            return 200, markdown.encode(), {
                "Content-Type": "text/markdown; charset=utf-8"
            }
        return 200, self.domain.exercises.report(exercise_id), None

    # -- settings / audit / evidence / users / backup ----------------------

    def _get_settings(self, ctx: _Context):
        return 200, {"settings": self.domain.platform.list_settings()}, None

    def _put_settings(self, ctx: _Context):
        settings = ctx.body.get("settings", ctx.body)
        if not isinstance(settings, dict) or not settings:
            raise ApiError(400, "settings must be a non-empty JSON object")
        allowed = {
            "ai_enabled", "ai_endpoint", "lab_config", "instance_id",
            "exercise_id", "retention_days", "demo_data",
        }
        for key in settings:
            lowered = str(key).lower()
            if any(word in lowered for word in
                   ("password", "token", "secret", "credential")):
                raise ApiError(400, f"setting {key!r} may not hold secrets")
            if self.laboratory and key == "demo_data":
                raise ApiError(
                    403, "laboratory mode cannot enable demo data"
                )
            if key not in allowed:
                raise ApiError(400, f"unknown setting {key!r}")

        def operation():
            for key, value in settings.items():
                self.domain.platform.set_setting(str(key), value)
            return {"settings": self.domain.platform.list_settings()}

        return 200, self._mutate(ctx, "update_settings", "", operation), None

    def _list_audit(self, ctx: _Context):
        limit, _offset = _pagination(ctx.query)
        return 200, {"items": list(self.domain.platform.list_audit(limit))}, None

    def _list_evidence(self, ctx: _Context):
        try:
            items = self.domain.platform.list_evidence(
                exercise_id=ctx.query.get("exercise_id")
            )
        except TypeError:
            items = self.domain.platform.list_evidence()
        return 200, _page(list(items), ctx.query), None

    def _create_evidence(self, ctx: _Context):
        self._refuse_synthetic(bool(ctx.body.get("synthetic")), "evidence")
        if not (ctx.body.get("name") or ctx.body.get("title")):
            raise ApiError(400, "evidence needs a name")
        body = dict(ctx.body)
        body["registered_by"] = ctx.actor
        result = self._mutate(
            ctx, "register_evidence", str(body.get("name", "")),
            lambda: self.domain.platform.register_evidence(body),
        )
        return 201, result, None

    def _create_user(self, ctx: _Context):
        username = ctx.body.get("username")
        password = ctx.body.get("password")
        role = ctx.body.get("role", "viewer")
        if not username or not password:
            raise ApiError(400, "user needs a username and a password")
        if role not in ROLE_RANK:
            raise ApiError(400, f"role must be one of {', '.join(ROLE_RANK)}")
        result = self._mutate(
            ctx, "create_user", str(username),
            lambda: self.domain.platform.create_user(
                str(username), str(password), str(role),
                strong_password=self.laboratory,
            ),
        )
        return 201, result or {"username": username, "role": role}, None

    def _safe_backup_path(self, raw: Any) -> str:
        name = Path(str(raw)).name
        if not name or name in (".", "..") or not name.endswith(".db"):
            raise ApiError(400, "backup file name must end in .db")
        base = Path(self.db_path).resolve().parent / "backups"
        base.mkdir(parents=True, exist_ok=True)
        return str(base / name)

    def _backup(self, ctx: _Context):
        dest = ctx.body.get("path") or ctx.body.get("dest")
        if not dest:
            raise ApiError(400, "backup needs a destination path")
        dest = self._safe_backup_path(dest)
        from .backup import create_backup

        result = self._mutate(
            ctx, "backup", str(dest),
            lambda: create_backup(self.db_path, str(dest),
                                  overwrite=True),
        )
        return 200, result or {"backup": dest}, None

    def _restore(self, ctx: _Context):
        src = ctx.body.get("path") or ctx.body.get("src")
        if not src:
            raise ApiError(400, "restore needs a source path")
        src = self._safe_backup_path(src)
        from .backup import verify_backup

        report = verify_backup(src)
        if not report.get("ok"):
            raise ApiError(
                400, "backup verification failed: "
                + "; ".join(report.get("problems") or ["unknown"]))
        result = self._mutate(
            ctx, "restore", str(src),
            lambda: self.domain.platform.restore(str(src)),
        )
        return 200, result or {"restored_from": src}, None


def make_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    app: SOCApplication | None = None,
    *,
    db_path: str | Path = "soc.db",
    web_dir: str | Path | None = None,
    ssl_context: Any = None,
) -> ThreadingHTTPServer:
    """Wrap a SOCApplication in a ThreadingHTTPServer (loopback default)."""
    application = app or SOCApplication(db_path, web_dir=web_dir)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _handle(self, method: str) -> None:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY_BYTES:
                data = b'{"error": "invalid or oversized request body"}'
                self.send_response(413)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            body = self.rfile.read(length) if length > 0 else b""
            status, headers, data = application.handle(
                method, self.path, dict(self.headers.items()), body
            )
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(data)

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

        def do_PUT(self):
            self._handle("PUT")

        def do_DELETE(self):
            self._handle("DELETE")

        def log_message(self, format, *args):  # keep the console quiet
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    application.bind_host = host
    application.tls_enabled = ssl_context is not None
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(
            server.socket, server_side=True
        )
    return server
