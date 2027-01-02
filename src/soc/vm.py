"""Virtual machine records with a labelled mock Proxmox backend.

No hypervisor is connected in this build. :class:`MockProxmox` says
so plainly (``mock: true``), and :class:`VMManager` keeps VM and
snapshot records in the local SQLite database so the platform can
plan templates, track lifecycle state, check isolation properties
on paper and generate guest-agent configuration text. Nothing here
creates, starts or deletes a real virtual machine; that waits for
the lab hardware survey and a real Proxmox connection.

Install guest operating systems only from official vendor media and
verify the media checksum before use.
"""

from __future__ import annotations

import re
from xml.sax.saxutils import escape as _xml_escape
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any

from .monitoring import ROLES
from .platform import Platform

VM_STATES = ("stopped", "running")

# Resource limits for planned VMs on one pilot instance. They are
# sanity bounds for records, not a claim about lab hardware.
_LIMITS = {
    "cpu_cores": (1, 16),
    "memory_mb": (512, 65_536),
    "disk_gb": (5, 500),
}

_TEMPLATES = (
    {
        "template": "windows-victim",
        "name": "Windows victim",
        "role": "victim",
        "os": "Windows",
        "cpu_cores": 4,
        "memory_mb": 8192,
        "disk_gb": 80,
    },
    {
        "template": "linux-victim",
        "name": "Linux victim",
        "role": "victim",
        "os": "Linux",
        "cpu_cores": 2,
        "memory_mb": 4096,
        "disk_gb": 40,
    },
    {
        "template": "monitor",
        "name": "Monitor",
        "role": "monitor",
        "os": "Linux",
        "cpu_cores": 4,
        "memory_mb": 8192,
        "disk_gb": 100,
    },
    {
        "template": "blue-team",
        "name": "Blue team",
        "role": "blue_team",
        "os": "Linux",
        "cpu_cores": 2,
        "memory_mb": 4096,
        "disk_gb": 60,
    },
)

_MEDIA_NOTE = (
    "Install only from official vendor media and verify the media "
    "checksum before use. No licence or product key is stored here."
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS vms (
    vm_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    role TEXT NOT NULL,
    template TEXT NOT NULL DEFAULT '',
    operating_system TEXT NOT NULL DEFAULT 'unknown',
    cpu_cores INTEGER NOT NULL,
    memory_mb INTEGER NOT NULL,
    disk_gb INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'stopped',
    segment TEXT NOT NULL DEFAULT '',
    monitoring_agent INTEGER NOT NULL DEFAULT 1,
    host_sharing INTEGER NOT NULL DEFAULT 0,
    external_network INTEGER NOT NULL DEFAULT 0,
    mock INTEGER NOT NULL DEFAULT 1,
    synthetic INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vms_instance ON vms (instance_id, role);
CREATE TABLE IF NOT EXISTS vm_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    vm_id TEXT NOT NULL,
    name TEXT NOT NULL,
    state_at_snapshot TEXT NOT NULL DEFAULT 'stopped',
    mock INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vm_snapshots_vm ON vm_snapshots (vm_id);
"""


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _locked(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


class MockProxmox:
    """Stand-in for a Proxmox VE connection that does not exist yet."""

    mock = True
    name = "proxmox"

    def status(self) -> dict:
        return {
            "name": self.name,
            "status": "not_connected",
            "mock": True,
            "detail": (
                "No Proxmox host is connected in this build. VM records "
                "are local planning data only; nothing is created on a "
                "hypervisor."
            ),
        }


class VMManager:
    """VM and snapshot records in the shared platform database."""

    def __init__(self, db_path: str | Path, proxmox: Any = None) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.proxmox = proxmox if proxmox is not None else MockProxmox()
        self.mock = bool(getattr(self.proxmox, "mock", True))
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.executescript(_SCHEMA)
        self._db.commit()
        self._platform: Platform | None = None

    def close(self) -> None:
        with self._lock:
            self._db.close()
            if self._platform is not None:
                self._platform.close()
                self._platform = None

    def __enter__(self) -> VMManager:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _audit(self, actor: str, action: str, target: str, detail: str) -> None:
        """Write to the shared platform audit table (same database)."""
        try:
            if self._platform is None:
                self._platform = Platform(self.db_path)
            self._platform.audit(actor or "system", action, target,
                                 "success", detail)
        except Exception:
            pass  # the VM record is already committed; audit is secondary

    # -- templates ---------------------------------------------------

    def templates(self) -> list[dict]:
        """Planned VM templates for the pilot instance."""
        result = []
        for template in _TEMPLATES:
            record = dict(template)
            record.update(
                id=template["template"],
                operating_system=template["os"],
                mock=True,
                note=_MEDIA_NOTE,
                media_note=_MEDIA_NOTE,
            )
            result.append(record)
        return result

    # -- VM records ----------------------------------------------------

    @staticmethod
    def _vm_record(row: sqlite3.Row) -> dict:
        return {
            "vm_id": row["vm_id"],
            "id": row["vm_id"],
            "name": row["name"],
            "instance_id": row["instance_id"],
            "role": row["role"],
            "template": row["template"] or None,
            "os": row["operating_system"],
            "operating_system": row["operating_system"],
            "cpu_cores": row["cpu_cores"],
            "memory_mb": row["memory_mb"],
            "disk_gb": row["disk_gb"],
            "state": row["state"],
            "status": row["state"],
            "segment": row["segment"],
            "monitoring_agent": bool(row["monitoring_agent"]),
            "host_sharing": bool(row["host_sharing"]),
            "external_network": bool(row["external_network"]),
            "mock": bool(row["mock"]),
            "synthetic": bool(row["synthetic"]),
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _resource(spec: dict, field: str, default: int) -> int:
        value = spec.get(field, default)
        low, high = _LIMITS[field]
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"{field} must be a whole number")
        if not low <= value <= high:
            raise ValueError(
                f"{field} must be from {low} to {high} for a planned "
                f"pilot VM (got {value})"
            )
        return value

    @staticmethod
    def _flag(spec: dict, field: str, default: bool) -> bool:
        value = spec.get(field, default)
        if not isinstance(value, bool):
            raise ValueError(f"{field} must be true or false")
        return value

    @_locked
    def create_vm(self, spec: dict, actor: str = "system") -> dict:
        """Record a planned VM (stopped, mock) from a template or custom spec."""
        if not isinstance(spec, dict):
            raise ValueError("VM spec must be an object")
        template_name = spec.get("template") or spec.get("template_id") or ""
        template = None
        if template_name:
            template = next(
                (t for t in _TEMPLATES if t["template"] == template_name),
                None,
            )
            if template is None:
                known = ", ".join(t["template"] for t in _TEMPLATES)
                raise ValueError(
                    f"unknown template {template_name!r}; use one of {known}, "
                    "or omit the template for a custom VM"
                )
        defaults = template or {
            "role": "victim", "os": "unknown",
            "cpu_cores": 2, "memory_mb": 4096, "disk_gb": 40,
        }
        name = str(spec.get("name") or "").strip()
        if not name:
            if template is None:
                raise ValueError("a custom VM needs a name")
            name = template["name"].lower().replace(" ", "-")
        if len(name) > 128:
            raise ValueError("VM name is too long")
        instance_id = str(spec.get("instance_id") or "PTI-01").strip()
        if not instance_id:
            raise ValueError("instance_id must not be empty")
        role = str(spec.get("role") or defaults["role"]).replace("-", "_")
        if role not in ROLES:
            raise ValueError(f"role must be one of {', '.join(ROLES)}")
        operating_system = str(
            spec.get("operating_system") or spec.get("os")
            or defaults["os"]
        ).strip() or "unknown"
        cpu = self._resource(
            {**spec, "cpu_cores": spec.get("cpu_cores", spec.get("cpu"))}
            if spec.get("cpu_cores") is None and spec.get("cpu") is not None
            else spec,
            "cpu_cores", defaults["cpu_cores"],
        )
        memory = self._resource(
            {**spec, "memory_mb": spec.get("memory")}
            if spec.get("memory_mb") is None and spec.get("memory") is not None
            else spec,
            "memory_mb", defaults["memory_mb"],
        )
        disk = self._resource(
            {**spec, "disk_gb": spec.get("disk")}
            if spec.get("disk_gb") is None and spec.get("disk") is not None
            else spec,
            "disk_gb", defaults["disk_gb"],
        )
        segment = str(
            spec.get("segment") or spec.get("network_segment")
            or f"{instance_id.lower()}-exercise"
        ).strip().lower()
        if not re.fullmatch(
                r"[a-z0-9][a-z0-9-]*-(exercise|management|soc)|"
                r"(exercise|management|soc)", segment) or any(
                word in segment for word in
                ("internet", "campus", "external", "public")):
            raise ValueError(
                "segment must be an approved exercise, management "
                "or soc segment; external segments are refused")
        vm_id = str(spec.get("vm_id") or spec.get("id") or "").strip() or (
            f"VM-{uuid.uuid4().hex[:12].upper()}"
        )
        existing = self._db.execute(
            "SELECT vm_id FROM vms WHERE instance_id = ? AND name = ?",
            (instance_id, name),
        ).fetchone()
        if existing is not None:
            raise ValueError(
                f"a VM named {name!r} already exists in {instance_id}"
            )
        now = _now_text()
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO vms (vm_id, name, instance_id, role, "
                    "template, operating_system, cpu_cores, memory_mb, "
                    "disk_gb, state, segment, monitoring_agent, "
                    "host_sharing, external_network, mock, synthetic, "
                    "created_by, created_at, updated_at) VALUES "
                    "(?, ?, ?, ?, ?, ?, ?, ?, ?, 'stopped', ?, ?, ?, ?, "
                    "?, ?, ?, ?, ?)",
                    (
                        vm_id, name, instance_id, role, template_name,
                        operating_system, cpu, memory, disk, segment,
                        1 if self._flag(spec, "monitoring_agent", True) else 0,
                        1 if self._flag(spec, "host_sharing", False) else 0,
                        1 if self._flag(spec, "external_network", False) else 0,
                        1,  # local record only: always mock-labelled
                        1 if self._flag(spec, "synthetic", False) else 0,
                        actor or "system", now, now,
                    ),
                )
        except sqlite3.IntegrityError:
            raise ValueError(f"VM {vm_id!r} already exists") from None
        self._audit(actor, "vm_create", vm_id,
                    f"{name} ({role}) recorded as a mock VM; no hypervisor "
                    "was contacted")
        return self.get_vm(vm_id)

    @_locked
    def list_vms(self, instance_id: str | None = None) -> list[dict]:
        if instance_id:
            rows = self._db.execute(
                "SELECT * FROM vms WHERE instance_id = ? "
                "ORDER BY role, name, vm_id",
                (instance_id,),
            ).fetchall()
        else:
            rows = self._db.execute(
                "SELECT * FROM vms ORDER BY instance_id, role, name, vm_id"
            ).fetchall()
        return [self._vm_record(row) for row in rows]

    @_locked
    def get_vm(self, vm_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT * FROM vms WHERE vm_id = ?", (vm_id,)
        ).fetchone()
        return self._vm_record(row) if row else None

    def _require_vm(self, vm_id: str) -> dict:
        vm = self.get_vm(vm_id)
        if vm is None:
            raise ValueError(f"VM {vm_id!r} does not exist")
        return vm

    def _set_state(self, vm_id: str, state: str) -> None:
        with self._db:
            self._db.execute(
                "UPDATE vms SET state = ?, updated_at = ? WHERE vm_id = ?",
                (state, _now_text(), vm_id),
            )

    @_locked
    def start_vm(self, vm_id: str, actor: str = "system") -> dict:
        vm = self._require_vm(vm_id)
        if vm["state"] != "stopped":
            raise ValueError(
                f"VM {vm['name']!r} is {vm['state']}; only a stopped VM "
                "can be started"
            )
        check = self.isolation_check(vm_id)
        failed = [c["name"] for c in check.get("checks", [])
                  if not c.get("passed")
                  and c["name"] != "snapshot_exists"]
        if failed:
            raise ValueError(
                "VM cannot start until isolation checks pass: "
                + ", ".join(failed or ["isolation"]))
        self._set_state(vm_id, "running")
        self._audit(actor, "vm_start", vm_id, "mock state change only")
        return self.get_vm(vm_id)

    @_locked
    def stop_vm(self, vm_id: str, actor: str = "system") -> dict:
        vm = self._require_vm(vm_id)
        if vm["state"] != "running":
            raise ValueError(
                f"VM {vm['name']!r} is {vm['state']}; only a running VM "
                "can be stopped"
            )
        self._set_state(vm_id, "stopped")
        self._audit(actor, "vm_stop", vm_id, "mock state change only")
        return self.get_vm(vm_id)

    @_locked
    def delete_vm(self, vm_id: str, actor: str = "system") -> dict:
        vm = self._require_vm(vm_id)
        if vm["state"] == "running":
            raise ValueError(
                f"VM {vm['name']!r} is running; stop it before deleting"
            )
        with self._db:
            self._db.execute(
                "DELETE FROM vm_snapshots WHERE vm_id = ?", (vm_id,)
            )
            self._db.execute("DELETE FROM vms WHERE vm_id = ?", (vm_id,))
        self._audit(actor, "vm_delete", vm_id,
                    f"{vm['name']} record deleted (mock)")
        return {
            "vm_id": vm_id,
            "id": vm_id,
            "name": vm["name"],
            "deleted": True,
            "state": "deleted",
            "mock": vm["mock"],
        }

    # -- snapshots -----------------------------------------------------

    @staticmethod
    def _snapshot_record(row: sqlite3.Row) -> dict:
        return {
            "snapshot_id": row["snapshot_id"],
            "id": row["snapshot_id"],
            "vm_id": row["vm_id"],
            "name": row["name"],
            "state_at_snapshot": row["state_at_snapshot"],
            "mock": bool(row["mock"]),
            "created_by": row["created_by"],
            "created_at": row["created_at"],
        }

    @_locked
    def create_snapshot(
        self, vm_id: str, name: str, actor: str = "system"
    ) -> dict:
        vm = self._require_vm(vm_id)
        name = str(name or "").strip()
        if not name:
            raise ValueError("snapshot name must not be empty")
        existing = self._db.execute(
            "SELECT snapshot_id FROM vm_snapshots WHERE vm_id = ? AND name = ?",
            (vm_id, name),
        ).fetchone()
        if existing is not None:
            raise ValueError(
                f"VM {vm['name']!r} already has a snapshot named {name!r}"
            )
        snapshot_id = f"SNAP-{uuid.uuid4().hex[:12].upper()}"
        with self._db:
            self._db.execute(
                "INSERT INTO vm_snapshots (snapshot_id, vm_id, name, "
                "state_at_snapshot, mock, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    snapshot_id, vm_id, name, vm["state"],
                    1, actor or "system", _now_text(),
                ),
            )
        self._audit(actor, "vm_snapshot", vm_id,
                    f"snapshot {name!r} recorded (mock)")
        row = self._db.execute(
            "SELECT * FROM vm_snapshots WHERE snapshot_id = ?",
            (snapshot_id,),
        ).fetchone()
        return self._snapshot_record(row)

    @_locked
    def list_snapshots(self, vm_id: str) -> list[dict]:
        self._require_vm(vm_id)
        rows = self._db.execute(
            "SELECT * FROM vm_snapshots WHERE vm_id = ? "
            "ORDER BY created_at, snapshot_id",
            (vm_id,),
        ).fetchall()
        return [self._snapshot_record(row) for row in rows]

    @_locked
    def restore_snapshot(
        self, vm_id: str, snapshot_id: str, actor: str = "system"
    ) -> dict:
        """Restore a snapshot record; a running VM is stopped first.

        The forced stop is recorded in the result (``forced: true``)
        and in the audit log, never done silently.
        """
        vm = self._require_vm(vm_id)
        row = self._db.execute(
            "SELECT * FROM vm_snapshots WHERE snapshot_id = ? AND vm_id = ?",
            (snapshot_id, vm_id),
        ).fetchone()
        if row is None:
            raise ValueError(
                f"snapshot {snapshot_id!r} does not exist for VM "
                f"{vm['name']!r}"
            )
        forced = vm["state"] == "running"
        if forced:
            self._set_state(vm_id, "stopped")
        else:
            with self._db:
                self._db.execute(
                    "UPDATE vms SET updated_at = ? WHERE vm_id = ?",
                    (_now_text(), vm_id),
                )
        self._audit(
            actor, "vm_restore_snapshot", vm_id,
            f"restored snapshot {row['name']!r} (mock)"
            + ("; VM was running and was stopped first (forced)"
               if forced else ""),
        )
        result = self.get_vm(vm_id)
        result.update(
            restored=True,
            snapshot_id=snapshot_id,
            snapshot_name=row["name"],
            forced=forced,
        )
        return result

    # -- isolation and guest configuration ------------------------------

    @_locked
    def isolation_check(self, vm_id: str) -> dict:
        """Paper isolation checks for one VM record.

        These verify the recorded plan (segment, sharing flags,
        snapshot, monitoring agent, external network). They do not
        prove a real hypervisor or network is isolated; that is a
        lab acceptance test.
        """
        vm = self._require_vm(vm_id)
        snapshots = self.list_snapshots(vm_id)
        checks = [
            {
                "name": "segment_assigned",
                "passed": bool(vm["segment"]) and not any(w in vm["segment"] for w in ("internet","campus","external","public")),
                "detail": (
                    f"assigned to segment {vm['segment']!r}"
                    if vm["segment"]
                    else "no network segment is assigned"
                ),
            },
            {
                "name": "no_host_sharing",
                "passed": not vm["host_sharing"],
                "detail": (
                    "shared folders/clipboard with the host are off"
                    if not vm["host_sharing"]
                    else "host sharing is enabled; turn it off for exercises"
                ),
            },
            {
                "name": "snapshot_exists",
                "passed": bool(snapshots),
                "detail": (
                    f"{len(snapshots)} snapshot(s) recorded"
                    if snapshots
                    else "no snapshot recorded; take a clean baseline first"
                ),
            },
            {
                "name": "monitoring_agent_configured",
                "passed": vm["monitoring_agent"],
                "detail": (
                    "monitoring agent is configured in the plan"
                    if vm["monitoring_agent"]
                    else "monitoring agent is not configured"
                ),
            },
            {
                "name": "no_external_network",
                "passed": not vm["external_network"],
                "detail": (
                    "no external network connection in the plan"
                    if not vm["external_network"]
                    else "external network is enabled; the exercise "
                    "network must stay isolated"
                ),
            },
        ]
        passed = all(check["passed"] for check in checks)
        return {
            "vm_id": vm_id,
            "checks": checks,
            "passed": passed,
            "isolated": passed,
            "mock": vm["mock"],
        }

    @_locked
    def guest_config(self, vm_id: str) -> str:
        """Guest monitoring-agent configuration text with placeholders.

        Contains no real addresses and no passwords. Replace the
        placeholders locally in the lab; never commit filled-in
        values.
        """
        vm = self._require_vm(vm_id)
        is_windows = "windows" in vm["operating_system"].lower()
        lines = [
            f"# Guest monitoring configuration for {vm['name']} "
            f"(role: {vm['role']}, instance: {vm['instance_id']})",
            "# Generated from a mock VM record. Replace every "
            "PLACEHOLDER locally;",
            "# never commit real addresses, enrolment keys or passwords.",
            "",
            "# Wazuh agent (ossec.conf) - all guest operating systems",
            "<ossec_config>",
            "  <client>",
            "    <server>",
            "      <address>MONITOR-ADDRESS-PLACEHOLDER</address>",
            "      <port>1514</port>",
            "      <protocol>tcp</protocol>",
            "    </server>",
            f"    <agent_name>{_xml_escape(vm['name'])}</agent_name>",
            "    <!-- Enrolment key: ENROLMENT-KEY-PLACEHOLDER "
            "(set locally, never commit) -->",
            "  </client>",
            "</ossec_config>",
            "",
        ]
        if is_windows:
            lines += [
                "# Sysmon (Windows victim): install Sysmon with the "
                "lab-approved",
                "# configuration file from official Microsoft Sysinternals "
                "media,",
                "# then confirm the Wazuh agent forwards the "
                "Microsoft-Windows-Sysmon/Operational channel.",
                "# sysmon-config: SYSMON-CONFIG-PATH-PLACEHOLDER",
            ]
        else:
            lines += [
                "# Linux guest: enable auditd with the lab-approved rules "
                "and confirm",
                "# the Wazuh agent forwards /var/log/auth.log and the "
                "audit log.",
                "# audit-rules: AUDIT-RULES-PATH-PLACEHOLDER",
            ]
        lines += [
            "",
            "# Isolation reminders: no shared folders or clipboard with "
            "the host,",
            "# no external network route, clean snapshot before every "
            "exercise.",
        ]
        return "\n".join(lines) + "\n"
