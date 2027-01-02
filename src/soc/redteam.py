"""Bounded, approval-gated red-team assessment management.

This module manages records only. It never scans, probes, exploits
or executes anything on a target, and it contains no shell, payload
or arbitrary-command facility of any kind:

- Targets may be registered only from a caller-supplied list of
  already-registered assets, with an explicit instructor-approved
  flag and a scope note. Unapproved targets are refused everywhere.
- An assessment is a scoped plan (approved targets + catalogue
  scenarios + expiry). A different instructor/admin/faculty member
  than the requester must approve the exact scope hash before it
  can be scheduled or run, and approval expires with the scope.
- Vulnerability findings are imported as supplied data records
  from an authorized source. There is no scanner here.
- Scenarios are bounded, benign, recorded-telemetry or
  instructor-run checks from a fixed catalogue (plus the reviewed
  exercise / autonomous-validation libraries). A snapshot reference
  is required before an assessment may enter ``running``.
- The recommendation helper only interprets supplied findings and
  recommends catalogue scenarios and defensive next steps. It
  generates no exploits and no commands, by construction: its
  output is assembled solely from fixed catalogue entries and
  fixed defensive wording.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any

from . import autonomous_validation, bas
from .detection import MITRE_TECHNIQUES
from .monitoring import SEVERITIES

ASSESSMENT_STATUSES = (
    "draft", "approved", "scheduled", "running", "completed",
    "stopped",
)
STATUS_LABELS = {
    "draft": "Draft — not yet approved",
    "approved": "Approved by instructor",
    "scheduled": "Scheduled",
    "running": "Running",
    "completed": "Completed",
    "stopped": "Stopped",
    "planned": "Planned",
    "open": "Open",
    "in_progress": "In progress",
    "accepted": "Accepted risk",
    "remediated": "Remediated",
    "false_positive": "False positive",
}
FINDING_STATUSES = (
    "open", "in_progress", "accepted", "remediated",
    "false_positive",
)
CHECK_RESULTS = ("pass", "fail", "unknown")
TEST_STATUSES = (
    "planned", "scheduled", "running", "completed", "stopped",
)
TEST_OUTCOMES = (
    "detected", "partially_detected", "not_detected",
    "inconclusive",
)
APPROVER_ROLES = ("instructor", "admin", "faculty")
# Per docs/safety.md these are never test targets.
FORBIDDEN_TARGET_ROLES = (
    "monitor", "hypervisor", "switch", "switch_management",
    "management", "production",
)
DEFAULT_EXPIRY_DAYS = 7
MAX_EXPIRY_DAYS = 31

# Fields that would turn a record into an instruction to act on a
# target. Refused in every input, so no caller can smuggle an
# exploit, payload or command through this service.
_FORBIDDEN_FIELDS = {
    "command", "commands", "shell", "exploit", "payload",
    "script", "code", "scan", "scanner", "probe", "credential",
    "credentials", "password", "token", "url_to_attack",
}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS redteam_targets (
    target_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL UNIQUE,
    record_json TEXT NOT NULL,
    instructor_approved INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS redteam_assessments (
    assessment_id TEXT PRIMARY KEY,
    record_json TEXT NOT NULL,
    status TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS redteam_findings (
    finding_id TEXT PRIMARY KEY,
    dedupe_key TEXT NOT NULL UNIQUE,
    asset_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    assessment_id TEXT,
    record_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS redteam_config_assessments (
    config_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    assessment_id TEXT,
    record_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS redteam_tests (
    test_id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    scenario_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    status TEXT NOT NULL,
    scheduled_at TEXT,
    record_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS redteam_evidence (
    evidence_id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    test_id TEXT,
    sha256 TEXT NOT NULL,
    record_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS redteam_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    record_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS redteam_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_redteam_tests_assessment
    ON redteam_tests (assessment_id);
CREATE INDEX IF NOT EXISTS idx_redteam_findings_asset
    ON redteam_findings (asset_id, status);
CREATE INDEX IF NOT EXISTS idx_redteam_audit_assessment
    ON redteam_audit (assessment_id, id);
"""

# ------------------------------------------------------------------
# Advanced scenario catalogue: 12 areas, each bounded and benign.
# Every entry is a recorded-telemetry review or an instructor-run
# benign check on an approved lab target. None describes attack
# steps, and none is executed by this code.
# ------------------------------------------------------------------

def _scenario(scenario_id, area, title, method, techniques,
              evidence, keywords):
    return {
        "scenario_id": scenario_id,
        "id": scenario_id,
        "area": area,
        "title": title,
        "label": title,
        "description": (
            f"Bounded assessment of {area} controls using "
            "recorded telemetry and instructor-reviewed evidence "
            "from an approved lab target only."
        ),
        "method": method,
        "bounded": True,
        "benign": True,
        "execution": (
            "recorded-telemetry review / instructor-run benign "
            "check; this service executes nothing on the target"
        ),
        "required_approval": (
            "instructor approval by someone other than the "
            "requester, approved target, unexpired scope and a "
            "recorded snapshot reference before running"
        ),
        "cleanup_steps": [
            "Remove any fictional accounts or files created for "
            "the check.",
            "Confirm monitoring records from the target are "
            "flowing again.",
        ],
        "recovery_steps": [
            "Stop the check and leave the target as it is until "
            "the instructor reviews it.",
            "Restore the target from the snapshot recorded "
            "before the run.",
            "Record the recovery step in the assessment.",
        ],
        "mitre_techniques": list(techniques),
        "expected_evidence": list(evidence),
        "safety_limits": [
            "Approved lab target only; never production, the "
            "monitor, the hypervisor or switch management.",
            "Fictional accounts and data only.",
            "Stop immediately if traffic leaves the approved "
            "network or monitoring fails.",
        ],
        "keywords": list(keywords),
        "reviewed": True,
        "source": "advanced catalogue",
    }


_ADVANCED = (
    _scenario(
        "RT-AUTH-01", "authentication",
        "Authentication control review",
        "Review recorded failed/successful logon telemetry for a "
        "fictional account and check lockout and alerting "
        "evidence; no credential guessing is performed.",
        ["T1110", "T1078"],
        ["authentication failure events", "lockout record",
         "repeated-failure alert"],
        ["password", "logon", "login", "authentication", "mfa",
         "lockout", "credential"],
    ),
    _scenario(
        "RT-WEB-01", "web application",
        "Web application control review",
        "Review recorded requests to the lab training web app "
        "and its logs for input-validation and session-control "
        "evidence using benign, instructor-supplied examples.",
        ["T1190", "T1071.001"],
        ["web server log records", "input-validation result",
         "session cookie flags"],
        ["web", "xss", "sql", "injection", "session", "cookie",
         "http", "application"],
    ),
    _scenario(
        "RT-OS-01", "operating system hardening",
        "Operating system hardening review",
        "Compare recorded configuration evidence (patch level, "
        "services, firewall state) against the hardening "
        "checklist; configuration is read, not changed.",
        ["T1543", "T1562"],
        ["configuration checklist result", "patch record",
         "listening-service inventory"],
        ["patch", "hardening", "operating system", "service",
         "firewall", "configuration", "update"],
    ),
    _scenario(
        "RT-IAM-01", "identity and access management",
        "Identity and access management review",
        "Review recorded account and group membership evidence "
        "for fictional users against least-privilege expectations.",
        ["T1078", "T1136"],
        ["account inventory", "group membership record",
         "privileged account list"],
        ["identity", "access", "account", "group", "permission",
         "least privilege", "iam"],
    ),
    _scenario(
        "RT-PRIV-01", "privilege misuse indicators",
        "Privilege misuse indicator review",
        "Review recorded telemetry for indicators such as "
        "unexpected privilege use by a fictional account; "
        "indicators only, no privilege escalation is attempted.",
        ["T1078", "T1059"],
        ["privilege-use events", "sudo/UAC records",
         "alert for unusual privilege use"],
        ["privilege", "sudo", "admin misuse", "elevation",
         "uac"],
    ),
    _scenario(
        "RT-LAT-01", "lateral movement indicators",
        "Lateral movement indicator review",
        "Review recorded authentication and remote-service "
        "telemetry between approved lab roles for movement "
        "indicators; no movement is performed.",
        ["T1021", "T1078"],
        ["remote logon events", "source/destination role pairs",
         "alert for unusual remote access"],
        ["lateral", "remote service", "rdp", "smb", "movement"],
    ),
    _scenario(
        "RT-RANSOM-01", "ransomware-like behaviour",
        "Ransomware-like behaviour detection review",
        "Replay labelled synthetic file-change telemetry (or "
        "review recorded benign bulk-rename evidence on "
        "fictional files) and check detection and backup "
        "evidence; no encryption of real data occurs.",
        ["T1486"],
        ["file-change events", "mass-change alert",
         "backup/snapshot restore record"],
        ["ransomware", "encryption", "file change", "backup",
         "mass rename"],
    ),
    _scenario(
        "RT-LEAK-01", "data leakage",
        "Data leakage control review",
        "Review recorded egress telemetry for fictional marker "
        "documents and check DLP/alerting evidence; no real "
        "data leaves the lab.",
        ["T1048", "T1005"],
        ["egress records", "marker document handling record",
         "data-loss alert"],
        ["leakage", "exfiltration", "dlp", "data loss", "egress",
         "usb"],
    ),
    _scenario(
        "RT-SEG-01", "network segmentation",
        "Network segmentation review",
        "Review recorded flow/firewall evidence between lab "
        "segments against the approved segmentation design; "
        "reachability is assessed from records, not probed.",
        ["T1046", "T1021"],
        ["flow records by segment", "firewall deny records",
         "segmentation design comparison"],
        ["segmentation", "segment", "vlan", "firewall rule",
         "network zone"],
    ),
    _scenario(
        "RT-AVAIL-01", "availability",
        "Availability and resilience review",
        "Review recorded service-health and recovery evidence "
        "and the restore procedure; no denial-of-service "
        "activity is performed.",
        ["T1486"],
        ["service health records", "restore time record",
         "snapshot availability"],
        ["availability", "denial", "resilience", "uptime",
         "recovery time"],
    ),
    _scenario(
        "RT-ENDPOINT-01", "endpoint controls",
        "Endpoint control review",
        "Review recorded endpoint agent, anti-malware and "
        "device-control evidence on the approved victim; "
        "controls are observed, not bypassed.",
        ["T1562", "T1059"],
        ["agent health record", "anti-malware status",
         "device-control events"],
        ["endpoint", "antivirus", "anti-malware", "edr",
         "device control", "agent"],
    ),
    _scenario(
        "RT-AD-01", "Active Directory controls",
        "Active Directory control review",
        "Review recorded directory evidence (password policy, "
        "privileged groups, stale fictional accounts) against "
        "the AD checklist; the directory is read, not modified.",
        ["T1078", "T1136"],
        ["password policy record", "privileged group record",
         "stale account list"],
        ["active directory", "domain", "kerberos", "gpo",
         "directory"],
    ),
)

_CONFIG_CHECKLIST = (
    ("CFG-AUTH-01", "authentication",
     "Account lockout after repeated failures is enabled"),
    ("CFG-AUTH-02", "authentication",
     "Multi-factor authentication is required for administrators"),
    ("CFG-OS-01", "operating system hardening",
     "Operating system is patched to the approved level"),
    ("CFG-OS-02", "operating system hardening",
     "Host firewall is enabled with default-deny inbound"),
    ("CFG-IAM-01", "identity and access management",
     "Privileged accounts are separate from daily-use accounts"),
    ("CFG-ENDPOINT-01", "endpoint controls",
     "Endpoint protection agent is installed and reporting"),
    ("CFG-NET-01", "network segmentation",
     "Target sits in its approved lab segment only"),
    ("CFG-BACKUP-01", "availability",
     "A clean snapshot/backup exists and restore is documented"),
    ("CFG-LOG-01", "endpoint controls",
     "Security logging reaches the monitor"),
    ("CFG-AD-01", "Active Directory controls",
     "Domain password policy meets the lab standard"),
)


def advanced_scenarios() -> list[dict]:
    """The 12-area advanced catalogue (deep copies)."""
    return deepcopy(list(_ADVANCED))


def _now_dt(value: Any = None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        parsed = _parse_time(value, "now")
    else:
        raise ValueError("now must be a datetime or ISO 8601 text")
    if parsed.tzinfo is None:
        raise ValueError("now must include a time zone offset")
    return parsed.astimezone(timezone.utc)


def _parse_time(value: Any, label: str) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(
                value.strip().replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(
                f"{label} must be ISO 8601 date-time text") from None
    else:
        raise ValueError(f"{label} must be ISO 8601 date-time text")
    if parsed.tzinfo is None:
        raise ValueError(f"{label} must include a time zone offset")
    return parsed.astimezone(timezone.utc)


def _text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be non-empty text")
    return value.strip()


def _canonical_hash(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True,
                         separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _check_fields(data: dict, allowed: set[str], label: str) -> None:
    forbidden = sorted(set(data) & _FORBIDDEN_FIELDS)
    if forbidden:
        raise ValueError(
            f"{label} field(s) refused: {', '.join(forbidden)}; "
            "this service records assessments only and accepts no "
            "commands, payloads or scanning instructions")
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ValueError(
            f"unknown {label} field(s): {', '.join(unknown)}")


def _locked(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapper


class RedTeamService:
    """Approval-gated red-team assessment records (SQLite).

    ``db_path`` may be shared with the other SOC services; this
    service owns only its ``redteam_*`` tables. Thread-safe via a
    re-entrant lock around one connection, like the other
    services. A campaign left ``running`` by a restart is marked
    ``stopped`` (audited) and never resumed automatically.
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path,
                                   check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = NORMAL")
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()
            self._mark_interrupted()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "RedTeamService":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- audit / interrupted --------------------------------------

    def _audit_locked(self, assessment_id, actor, action,
                      detail="", at=None):
        with self._db:
            self._db.execute(
                "INSERT INTO redteam_audit (assessment_id, at, "
                "actor, action, detail) VALUES (?, ?, ?, ?, ?)",
                (assessment_id, at or _now_dt().isoformat(),
                 actor, action, detail))

    def _mark_interrupted(self) -> None:
        rows = self._db.execute(
            "SELECT assessment_id, record_json FROM "
            "redteam_assessments WHERE status = 'running'"
        ).fetchall()
        now_text = _now_dt().isoformat()
        for row in rows:
            try:
                record = json.loads(row["record_json"])
            except ValueError:
                record = {}
            record["interrupted"] = {
                "at": now_text,
                "note": "was running at restart; marked stopped "
                        "and never auto-resumed",
            }
            with self._db:
                self._db.execute(
                    "UPDATE redteam_assessments SET status = "
                    "'stopped', record_json = ?, updated_at = ? "
                    "WHERE assessment_id = ?",
                    (json.dumps(record, sort_keys=True), now_text,
                     row["assessment_id"]))
            self._stop_open_tests(row["assessment_id"], now_text)
            self._audit_locked(row["assessment_id"], "system",
                               "interrupted_stopped",
                               "running at restart; stopped",
                               at=now_text)

    def _stop_open_tests(self, assessment_id, moment_text):
        rows = self._db.execute(
            "SELECT test_id, record_json FROM redteam_tests "
            "WHERE assessment_id = ? AND status IN "
            "('planned', 'scheduled', 'running')",
            (assessment_id,)).fetchall()
        with self._db:
            for row in rows:
                try:
                    entry = json.loads(row["record_json"])
                except ValueError:
                    entry = {}
                entry["status"] = "stopped"
                entry["status_label"] = STATUS_LABELS["stopped"]
                entry["updated_at"] = moment_text
                self._db.execute(
                    "UPDATE redteam_tests SET status = 'stopped', "
                    "record_json = ?, updated_at = ? WHERE "
                    "test_id = ?",
                    (json.dumps(entry, sort_keys=True), moment_text,
                     row["test_id"]))

    @_locked
    def audit_trail(self, assessment_id: str | None = None) -> list[dict]:
        if assessment_id is None:
            rows = self._db.execute(
                "SELECT * FROM redteam_audit ORDER BY id").fetchall()
        else:
            rows = self._db.execute(
                "SELECT * FROM redteam_audit WHERE assessment_id "
                "= ? ORDER BY id", (assessment_id,)).fetchall()
        return [dict(row) for row in rows]

    # -- catalogues ------------------------------------------------

    def advanced_scenarios(self) -> list[dict]:
        return advanced_scenarios()

    def mitre_catalogue(self) -> list[dict]:
        """MITRE view reusing detection.MITRE_TECHNIQUES."""
        scenario_map: dict[str, list[str]] = {}
        for scenario in _ADVANCED:
            for technique in scenario["mitre_techniques"]:
                scenario_map.setdefault(technique, []).append(
                    scenario["scenario_id"])
        return [
            {
                "technique_id": technique,
                "id": technique,
                "tactic": tactic,
                "name": name,
                "label": f"{technique} {name} ({tactic})",
                "scenario_ids": scenario_map.get(technique, []),
            }
            for technique, (tactic, name)
            in sorted(MITRE_TECHNIQUES.items())
        ]

    def reviewed_library(self) -> dict:
        """Reviewed exercise/scenario library (reused catalogues).

        Exercises come from ``ExerciseManager.catalogue()``,
        autonomous tests from ``autonomous_validation`` and
        benign simulations from ``bas`` — nothing is duplicated
        or redefined here.
        """
        exercises: list[dict] = []
        try:
            from .exercises import ExerciseManager
            manager = ExerciseManager(self.db_path)
            try:
                exercises = manager.catalogue()
            finally:
                manager.close()
        except Exception:
            exercises = []
        return {
            "exercises": exercises,
            "autonomous_tests": autonomous_validation.list_tests(),
            "simulations": bas.list_simulations(),
            "advanced_scenarios": self.advanced_scenarios(),
            "note": (
                "Reviewed catalogue entries only. Inclusion here "
                "does not approve use; each assessment still "
                "needs instructor approval, an approved target, "
                "an unexpired scope and a snapshot reference."),
        }

    def _known_scenario_ids(self) -> set[str]:
        ids = {s["scenario_id"] for s in _ADVANCED}
        library = self.reviewed_library()
        ids.update(e.get("scenario_id") for e in library["exercises"])
        ids.update(t.get("test_id")
                   for t in library["autonomous_tests"])
        ids.update(s.get("simulation_id")
                   for s in library["simulations"])
        return {i for i in ids if isinstance(i, str) and i}

    def config_checklist(self) -> list[dict]:
        return [
            {"check_id": check_id, "id": check_id, "area": area,
             "title": title, "label": title,
             "results": list(CHECK_RESULTS)}
            for check_id, area, title in _CONFIG_CHECKLIST
        ]

    # -- approved target inventory ---------------------------------

    @staticmethod
    def _registered_assets(registered_assets: Any) -> dict[str, dict]:
        if registered_assets is None:
            raise ValueError(
                "registered_assets is required: supply the "
                "already-registered assets a target may be "
                "registered from")
        if isinstance(registered_assets, (str, dict)):
            registered_assets = [registered_assets]
        if not isinstance(registered_assets, (list, tuple, set)):
            raise ValueError(
                "registered_assets must be a list of registered "
                "assets (objects with asset_id/id and name, or "
                "asset ID text)")
        assets: dict[str, dict] = {}
        for entry in registered_assets:
            if isinstance(entry, str) and entry.strip():
                assets[entry.strip()] = {"asset_id": entry.strip()}
            elif isinstance(entry, dict):
                asset_id = _text(entry.get("asset_id")
                                 or entry.get("id"),
                                 "registered asset_id")
                assets[asset_id] = dict(entry, asset_id=asset_id)
            else:
                raise ValueError(
                    "each registered asset must be an object with "
                    "asset_id/id or asset ID text")
        if not assets:
            raise ValueError("registered_assets is empty")
        return assets

    @_locked
    def register_target(self, data: Any = None, *,
                        registered_assets: Any = None,
                        now: Any = None, **fields: Any) -> dict:
        """Register an approved target from registered assets only.

        Requires ``asset_id`` present in caller-supplied
        ``registered_assets``, ``instructor_approved`` true and a
        ``scope_note``. A supplied ``name`` must match the
        registered name when the registry provides one.
        """
        record_in = dict(data) if isinstance(data, dict) else {}
        if data is not None and not isinstance(data, dict):
            raise ValueError("target data must be an object")
        record_in.update(fields)
        if registered_assets is None:
            registered_assets = record_in.pop("registered_assets",
                                              None)
        else:
            record_in.pop("registered_assets", None)
        _check_fields(record_in,
                      {"asset_id", "name", "role",
                       "instructor_approved", "approved_by",
                       "scope_note", "target_id"}, "target")
        assets = self._registered_assets(registered_assets)
        asset_id = _text(record_in.get("asset_id"), "asset_id")
        if asset_id not in assets:
            raise ValueError(
                f"asset {asset_id!r} is not in the registered "
                "assets supplied; unregistered targets are "
                "refused")
        registered = assets[asset_id]
        name = record_in.get("name") or registered.get("name") \
            or asset_id
        name = _text(name, "name")
        registered_name = registered.get("name")
        if registered_name and name != str(registered_name).strip():
            raise ValueError(
                f"name {name!r} does not match registered name "
                f"{registered_name!r} for asset {asset_id!r}")
        role = str(record_in.get("role")
                   or registered.get("role") or "victim") \
            .strip().lower()
        if role in FORBIDDEN_TARGET_ROLES:
            raise ValueError(
                f"role {role!r} may never be a test target "
                "(monitor, hypervisor, switch management and "
                "production are out of scope)")
        if record_in.get("instructor_approved") is not True:
            raise ValueError(
                "instructor_approved must be true; unapproved "
                "targets are refused")
        scope_note = _text(record_in.get("scope_note"),
                           "scope_note")
        approved_by = _text(record_in.get("approved_by")
                            or "instructor", "approved_by")
        target_id = str(record_in.get("target_id") or "").strip() \
            or f"RT-TGT-{uuid.uuid4().hex[:8].upper()}"
        created = _now_dt(now)
        record = {
            "target_id": target_id, "id": target_id,
            "asset_id": asset_id, "name": name, "label": name,
            "role": role, "instructor_approved": True,
            "approved_by": approved_by, "scope_note": scope_note,
            "status": "approved",
            "status_label": "Instructor-approved target",
            "created_at": created.isoformat(),
            "updated_at": created.isoformat(),
        }
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO redteam_targets (target_id, "
                    "asset_id, record_json, instructor_approved, "
                    "created_at, updated_at) VALUES "
                    "(?, ?, ?, 1, ?, ?)",
                    (target_id, asset_id,
                     json.dumps(record, sort_keys=True),
                     created.isoformat(), created.isoformat()))
        except sqlite3.IntegrityError:
            raise ValueError(
                f"target for asset {asset_id!r} (or target_id "
                f"{target_id!r}) already exists") from None
        self._audit_locked(None, approved_by, "target_registered",
                           f"asset={asset_id} target={target_id}")
        return deepcopy(record)

    @_locked
    def list_targets(self, *, approved_only: bool = False) -> list[dict]:
        rows = self._db.execute(
            "SELECT record_json FROM redteam_targets ORDER BY "
            "created_at, target_id").fetchall()
        targets = [json.loads(row["record_json"]) for row in rows]
        if approved_only:
            targets = [t for t in targets
                       if t.get("instructor_approved")]
        return targets

    @_locked
    def get_target(self, target_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT record_json FROM redteam_targets WHERE "
            "target_id = ? OR asset_id = ?",
            (target_id, target_id)).fetchone()
        return json.loads(row["record_json"]) if row else None

    def _require_approved_target(self, target_id: Any) -> dict:
        target = self.get_target(_text(target_id, "target_id"))
        if target is None:
            raise ValueError(
                f"target {target_id!r} is not registered; "
                "unapproved target use is refused")
        if not target.get("instructor_approved"):
            raise ValueError(
                f"target {target['target_id']!r} is not "
                "instructor-approved; use is refused")
        return target

    @_locked
    def revoke_target(self, target_id: str, actor: str,
                      reason: str = "", *, now: Any = None) -> dict:
        target = self.get_target(_text(target_id, "target_id"))
        if target is None:
            raise ValueError(f"target {target_id!r} does not exist")
        actor = _text(actor, "actor")
        target["instructor_approved"] = False
        target["status"] = "revoked"
        target["status_label"] = "Approval revoked — do not use"
        target["revoked_by"] = actor
        target["revoke_reason"] = str(reason or "")
        target["updated_at"] = _now_dt(now).isoformat()
        with self._db:
            self._db.execute(
                "UPDATE redteam_targets SET record_json = ?, "
                "instructor_approved = 0, updated_at = ? WHERE "
                "target_id = ?",
                (json.dumps(target, sort_keys=True),
                 target["updated_at"], target["target_id"]))
        self._audit_locked(None, actor, "target_revoked",
                           f"target={target['target_id']} "
                           f"reason={reason}")
        return deepcopy(target)

    # -- assessments ------------------------------------------------

    @staticmethod
    def _scope_hash(record: dict) -> str:
        return _canonical_hash({
            "target_ids": list(record["target_ids"]),
            "scenario_ids": list(record["scenario_ids"]),
            "expires_at": record["expires_at"],
            "scope_note": record["scope_note"],
        })

    def _assessment_row(self, assessment_id: str):
        return self._db.execute(
            "SELECT * FROM redteam_assessments WHERE "
            "assessment_id = ?", (assessment_id,)).fetchone()

    @staticmethod
    def _assessment_record(row) -> dict:
        record = json.loads(row["record_json"])
        record["assessment_id"] = row["assessment_id"]
        record["id"] = row["assessment_id"]
        record["status"] = row["status"]
        record["status_label"] = STATUS_LABELS.get(
            row["status"], row["status"])
        record["requested_by"] = row["requested_by"]
        record["created_at"] = row["created_at"]
        record["updated_at"] = row["updated_at"]
        return record

    def _save_assessment(self, record: dict, status: str,
                         now: datetime) -> dict:
        stored = {k: v for k, v in record.items()
                  if k not in ("assessment_id", "id", "status",
                               "status_label", "created_at",
                               "updated_at", "requested_by")}
        with self._db:
            self._db.execute(
                "UPDATE redteam_assessments SET record_json = ?, "
                "status = ?, updated_at = ? WHERE "
                "assessment_id = ?",
                (json.dumps(stored, sort_keys=True), status,
                 now.isoformat(), record["assessment_id"]))
        return self.get_assessment(record["assessment_id"])

    @_locked
    def create_assessment(self, data: Any = None, *,
                          now: Any = None, **fields: Any) -> dict:
        """Create a draft assessment over approved targets only."""
        record_in = dict(data) if isinstance(data, dict) else {}
        if data is not None and not isinstance(data, dict):
            raise ValueError("assessment data must be an object")
        record_in.update(fields)
        _check_fields(record_in,
                      {"title", "name", "requested_by",
                       "target_ids", "asset_ids", "scenario_ids",
                       "scope_note", "objective", "expires_at",
                       "window_end", "assessment_id"}, "assessment")
        created = _now_dt(now)
        title = _text(record_in.get("title")
                      or record_in.get("name"), "title")
        requester = _text(record_in.get("requested_by"),
                          "requested_by")
        raw_targets = record_in.get("target_ids") \
            or record_in.get("asset_ids")
        if not isinstance(raw_targets, (list, tuple)) \
                or not raw_targets:
            raise ValueError(
                "target_ids must be a non-empty list of "
                "approved target IDs")
        targets = [self._require_approved_target(t)
                   for t in raw_targets]
        target_ids = [t["target_id"] for t in targets]
        if len(set(target_ids)) != len(target_ids):
            raise ValueError("target_ids contains a duplicate")
        scenario_ids = record_in.get("scenario_ids") or []
        if not isinstance(scenario_ids, (list, tuple)) \
                or not scenario_ids \
                or not all(isinstance(s, str) and s.strip()
                           for s in scenario_ids):
            raise ValueError(
                "scenario_ids must be a non-empty list of "
                "catalogue scenario IDs")
        scenario_ids = [s.strip() for s in scenario_ids]
        if len(set(scenario_ids)) != len(scenario_ids):
            raise ValueError("scenario_ids contains a duplicate")
        unknown = [s for s in scenario_ids
                   if s not in self._known_scenario_ids()]
        if unknown:
            raise ValueError(
                "scenario(s) not in the reviewed catalogue: "
                + ", ".join(unknown)
                + "; only catalogue scenarios may be assessed")
        scope_note = _text(record_in.get("scope_note")
                           or record_in.get("objective"),
                           "scope_note")
        expiry_raw = record_in.get("expires_at") \
            or record_in.get("window_end")
        expires = _parse_time(expiry_raw, "expires_at") \
            if expiry_raw else created + timedelta(
                days=DEFAULT_EXPIRY_DAYS)
        if expires <= created:
            raise ValueError("expires_at must be in the future")
        if expires - created > timedelta(days=MAX_EXPIRY_DAYS):
            raise ValueError(
                f"expires_at must be at most {MAX_EXPIRY_DAYS} "
                "days ahead")
        assessment_id = str(
            record_in.get("assessment_id") or "").strip() \
            or f"RT-ASM-{uuid.uuid4().hex[:8].upper()}"
        record = {
            "title": title, "label": title,
            "target_ids": target_ids,
            "asset_ids": [t["asset_id"] for t in targets],
            "scenario_ids": scenario_ids,
            "scope_note": scope_note,
            "expires_at": expires.isoformat(),
            "scheduled_at": None, "approval": None,
            "started_at": None, "ended_at": None,
            "emergency_stop": None,
        }
        record["scope_hash"] = self._scope_hash(record)
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO redteam_assessments "
                    "(assessment_id, record_json, status, "
                    "requested_by, created_at, updated_at) "
                    "VALUES (?, ?, 'draft', ?, ?, ?)",
                    (assessment_id,
                     json.dumps(record, sort_keys=True), requester,
                     created.isoformat(), created.isoformat()))
        except sqlite3.IntegrityError:
            raise ValueError(
                f"assessment {assessment_id!r} already exists"
            ) from None
        self._audit_locked(
            assessment_id, requester, "assessment_created",
            f"targets={','.join(target_ids)} "
            f"scenarios={','.join(scenario_ids)} "
            f"scope_hash={record['scope_hash']}")
        return self.get_assessment(assessment_id)

    @_locked
    def get_assessment(self, assessment_id: str) -> dict:
        row = self._assessment_row(
            _text(assessment_id, "assessment_id"))
        if row is None:
            raise ValueError(
                f"assessment {assessment_id!r} does not exist")
        return self._assessment_record(row)

    @_locked
    def list_assessments(self, status: str | None = None) -> list[dict]:
        if status is not None and status not in ASSESSMENT_STATUSES:
            raise ValueError(
                "status must be one of "
                + ", ".join(ASSESSMENT_STATUSES))
        if status is None:
            rows = self._db.execute(
                "SELECT * FROM redteam_assessments ORDER BY "
                "created_at, assessment_id").fetchall()
        else:
            rows = self._db.execute(
                "SELECT * FROM redteam_assessments WHERE status "
                "= ? ORDER BY created_at, assessment_id",
                (status,)).fetchall()
        return [self._assessment_record(row) for row in rows]

    def _check_scope_live(self, record: dict, moment: datetime,
                          action: str) -> None:
        if self._scope_hash(record) != record.get("scope_hash"):
            raise ValueError(
                "scope hash does not match the approved scope; "
                f"{action} refused")
        if moment > _parse_time(record["expires_at"],
                                "expires_at"):
            raise ValueError(
                f"assessment scope expired at "
                f"{record['expires_at']}; {action} refused")
        for target_id in record["target_ids"]:
            self._require_approved_target(target_id)

    @_locked
    def approve_assessment(self, assessment_id: str,
                           approver: str,
                           approver_role: str = "instructor",
                           *, now: Any = None) -> dict:
        """Instructor approval; approver must differ from requester."""
        record = self.get_assessment(assessment_id)
        actor = _text(approver, "approver")
        role = str(approver_role or "").strip().lower()
        decided = _now_dt(now)
        try:
            if role not in APPROVER_ROLES:
                raise ValueError(
                    "only an instructor, admin or faculty member "
                    f"may approve (role {role!r} refused)")
            if actor.casefold() == str(
                    record["requested_by"]).strip().casefold():
                raise ValueError(
                    "the requester cannot approve their own "
                    "assessment; a different instructor must "
                    "approve")
            if record["status"] != "draft":
                raise ValueError(
                    f"assessment is {record['status']}; only a "
                    "draft can be approved")
            self._check_scope_live(record, decided, "approval")
        except ValueError as exc:
            self._audit_locked(assessment_id, actor,
                               "approval_refused", str(exc))
            raise
        record["approval"] = {
            "approved_by": actor, "approver_role": role,
            "approved_at": decided.isoformat(),
            "expires_at": record["expires_at"],
            "scope_hash": record["scope_hash"],
        }
        saved = self._save_assessment(record, "approved", decided)
        self._audit_locked(
            assessment_id, actor, "assessment_approved",
            f"scope_hash={record['scope_hash']} "
            f"expires_at={record['expires_at']}")
        return saved

    # Short alias matching autonomous_validation.approve naming.
    approve = approve_assessment

    @_locked
    def schedule_assessment(self, assessment_id: str,
                            scheduled_at: Any, actor: str,
                            *, now: Any = None) -> dict:
        record = self.get_assessment(assessment_id)
        actor = _text(actor, "actor")
        moment = _now_dt(now)
        when = _parse_time(scheduled_at, "scheduled_at")
        if record["status"] not in ("approved", "scheduled"):
            raise ValueError(
                f"assessment is {record['status']}; only an "
                "approved assessment can be scheduled")
        if when <= moment:
            raise ValueError(
                "scheduled_at must be in the future")
        if when > _parse_time(record["expires_at"], "expires_at"):
            raise ValueError(
                "scheduled_at must not be after the scope expiry "
                f"{record['expires_at']}")
        self._check_scope_live(record, moment, "scheduling")
        record["scheduled_at"] = when.isoformat()
        saved = self._save_assessment(record, "scheduled", moment)
        self._audit_locked(assessment_id, actor,
                           "assessment_scheduled",
                           f"scheduled_at={when.isoformat()}")
        return saved

    @_locked
    def start_assessment(self, assessment_id: str, actor: str,
                         *, now: Any = None) -> dict:
        """Enter running; snapshot + approval + live scope required."""
        record = self.get_assessment(assessment_id)
        actor = _text(actor, "actor")
        moment = _now_dt(now)
        if record["status"] not in ("approved", "scheduled"):
            raise ValueError(
                f"assessment is {record['status']}; only an "
                "approved or scheduled assessment can start")
        if not record.get("approval") or record["approval"].get(
                "scope_hash") != record.get("scope_hash"):
            raise ValueError(
                "no instructor approval for this exact scope; "
                "start refused")
        self._check_scope_live(record, moment, "start")
        if not self.list_snapshots(assessment_id, kind="snapshot"):
            raise ValueError(
                "a snapshot reference must be recorded before "
                "the assessment can run")
        record["started_at"] = moment.isoformat()
        saved = self._save_assessment(record, "running", moment)
        self._audit_locked(assessment_id, actor,
                           "assessment_started", "")
        return saved

    @_locked
    def complete_assessment(self, assessment_id: str, actor: str,
                            *, now: Any = None) -> dict:
        record = self.get_assessment(assessment_id)
        actor = _text(actor, "actor")
        moment = _now_dt(now)
        if record["status"] != "running":
            raise ValueError(
                f"assessment is {record['status']}; only a "
                "running assessment can be completed")
        record["ended_at"] = moment.isoformat()
        saved = self._save_assessment(record, "completed", moment)
        self._audit_locked(assessment_id, actor,
                           "assessment_completed", "")
        return saved

    @_locked
    def stop_assessment(self, assessment_id: str, actor: str,
                        reason: str = "", *,
                        now: Any = None) -> dict:
        return self._stop(assessment_id, actor, reason, now,
                          emergency=False)

    @_locked
    def emergency_stop(self, assessment_id: str, actor: str,
                       reason: str = "", *,
                       now: Any = None) -> dict:
        """Stop a running/scheduled campaign now; fully audited."""
        return self._stop(assessment_id, actor, reason, now,
                          emergency=True)

    def _stop(self, assessment_id, actor, reason, now, emergency):
        record = self.get_assessment(assessment_id)
        actor = _text(actor, "actor")
        moment = _now_dt(now)
        allowed = ("running", "scheduled", "approved") \
            if emergency else ("running", "scheduled")
        if record["status"] not in allowed:
            raise ValueError(
                f"assessment is {record['status']}; it cannot "
                "be stopped from this state")
        record["ended_at"] = moment.isoformat()
        if emergency:
            record["emergency_stop"] = {
                "stopped_by": actor,
                "stopped_at": moment.isoformat(),
                "reason": str(reason or ""),
                "previous_status": record["status"],
            }
        self._stop_open_tests(assessment_id, moment.isoformat())
        saved = self._save_assessment(record, "stopped", moment)
        self._audit_locked(
            assessment_id, actor,
            "emergency_stop" if emergency else "assessment_stopped",
            f"reason={reason}")
        return saved

    # -- snapshot / recovery records --------------------------------

    @_locked
    def record_snapshot(self, assessment_id: str,
                        snapshot_ref: str, actor: str, *,
                        target_id: str | None = None,
                        note: str = "", now: Any = None) -> dict:
        record = self.get_assessment(assessment_id)
        if record["status"] in ("completed", "stopped"):
            raise ValueError(
                f"assessment is {record['status']}; snapshot "
                "records belong before the run")
        if target_id is not None:
            target = self._require_approved_target(target_id)
            if target["target_id"] not in record["target_ids"]:
                raise ValueError(
                    "snapshot target is outside the assessment "
                    "scope")
            target_id = target["target_id"]
        entry = {
            "snapshot_id": f"RT-SNAP-{uuid.uuid4().hex[:8].upper()}",
            "assessment_id": assessment_id, "kind": "snapshot",
            "label": "Pre-run snapshot reference",
            "snapshot_ref": _text(snapshot_ref, "snapshot_ref"),
            "target_id": target_id,
            "recorded_by": _text(actor, "actor"),
            "note": str(note or ""),
            "created_at": _now_dt(now).isoformat(),
        }
        entry["id"] = entry["snapshot_id"]
        with self._db:
            self._db.execute(
                "INSERT INTO redteam_snapshots (snapshot_id, "
                "assessment_id, kind, record_json, created_at) "
                "VALUES (?, ?, 'snapshot', ?, ?)",
                (entry["snapshot_id"], assessment_id,
                 json.dumps(entry, sort_keys=True),
                 entry["created_at"]))
        self._audit_locked(assessment_id, entry["recorded_by"],
                           "snapshot_recorded",
                           f"ref={entry['snapshot_ref']}")
        return deepcopy(entry)

    @_locked
    def record_recovery(self, assessment_id: str, step: str,
                        actor: str, *, status: str = "completed",
                        snapshot_ref: str | None = None,
                        now: Any = None) -> dict:
        self.get_assessment(assessment_id)
        if status not in ("recorded", "in_progress", "completed"):
            raise ValueError(
                "recovery status must be recorded, in_progress "
                "or completed")
        entry = {
            "snapshot_id": f"RT-REC-{uuid.uuid4().hex[:8].upper()}",
            "assessment_id": assessment_id, "kind": "recovery",
            "label": "Recovery step",
            "step": _text(step, "step"), "status": status,
            "snapshot_ref": snapshot_ref,
            "recorded_by": _text(actor, "actor"),
            "created_at": _now_dt(now).isoformat(),
        }
        entry["id"] = entry["snapshot_id"]
        with self._db:
            self._db.execute(
                "INSERT INTO redteam_snapshots (snapshot_id, "
                "assessment_id, kind, record_json, created_at) "
                "VALUES (?, ?, 'recovery', ?, ?)",
                (entry["snapshot_id"], assessment_id,
                 json.dumps(entry, sort_keys=True),
                 entry["created_at"]))
        self._audit_locked(assessment_id, entry["recorded_by"],
                           "recovery_recorded",
                           f"step={entry['step']} status={status}")
        return deepcopy(entry)

    @_locked
    def list_snapshots(self, assessment_id: str, *,
                       kind: str | None = None) -> list[dict]:
        self.get_assessment(assessment_id)
        if kind is None:
            rows = self._db.execute(
                "SELECT record_json FROM redteam_snapshots WHERE "
                "assessment_id = ? ORDER BY created_at, "
                "snapshot_id", (assessment_id,)).fetchall()
        else:
            rows = self._db.execute(
                "SELECT record_json FROM redteam_snapshots WHERE "
                "assessment_id = ? AND kind = ? ORDER BY "
                "created_at, snapshot_id",
                (assessment_id, kind)).fetchall()
        return [json.loads(row["record_json"]) for row in rows]

    # -- vulnerability inventory (imported data, no scanning) -------

    @_locked
    def import_findings(self, findings: Any, *,
                        source: str | None = None,
                        assessment_id: str | None = None,
                        actor: str = "system",
                        now: Any = None) -> dict:
        """Import supplied finding records; duplicates are skipped.

        Each finding: ``title``, ``severity``, ``asset_id`` (an
        approved target), optional ``cve``, ``source`` and
        ``status``. Nothing is scanned or probed.
        """
        if assessment_id is not None:
            self.get_assessment(assessment_id)
        if isinstance(findings, dict):
            findings = [findings]
        if not isinstance(findings, (list, tuple)) or not findings:
            raise ValueError(
                "findings must be a non-empty list of supplied "
                "finding records")
        moment = _now_dt(now)
        imported, duplicates = [], 0
        for item in findings:
            if not isinstance(item, dict):
                raise ValueError("each finding must be an object")
            _check_fields(
                item,
                {"title", "severity", "asset_id", "target_id",
                 "cve", "source", "status", "description",
                 "assessment_id"}, "finding")
            title = _text(item.get("title"), "finding title")
            severity = str(item.get("severity") or "") \
                .strip().lower()
            if severity not in SEVERITIES:
                raise ValueError(
                    "finding severity must be one of "
                    + ", ".join(SEVERITIES))
            target = self._require_approved_target(
                item.get("asset_id") or item.get("target_id"))
            cve = item.get("cve")
            if cve is not None:
                cve = _text(cve, "cve").upper()
                if not _CVE.match(cve):
                    raise ValueError(
                        f"cve {cve!r} must look like "
                        "CVE-YYYY-NNNN")
            finding_source = _text(item.get("source") or source,
                                   "finding source")
            status = str(item.get("status") or "open") \
                .strip().lower()
            if status not in FINDING_STATUSES:
                raise ValueError(
                    "finding status must be one of "
                    + ", ".join(FINDING_STATUSES))
            item_assessment = item.get("assessment_id") \
                or assessment_id
            if item_assessment is not None:
                self.get_assessment(item_assessment)
            dedupe_key = _canonical_hash({
                "title": title.casefold(),
                "asset_id": target["asset_id"],
                "cve": cve, "source": finding_source.casefold(),
            })
            existing = self._db.execute(
                "SELECT finding_id FROM redteam_findings WHERE "
                "dedupe_key = ?", (dedupe_key,)).fetchone()
            if existing:
                duplicates += 1
                continue
            finding_id = f"RT-VULN-{uuid.uuid4().hex[:8].upper()}"
            record = {
                "finding_id": finding_id, "id": finding_id,
                "title": title, "label": title,
                "severity": severity,
                "severity_label": severity.capitalize(),
                "asset_id": target["asset_id"],
                "target_id": target["target_id"],
                "cve": cve, "source": finding_source,
                "status": status,
                "status_label": STATUS_LABELS.get(status, status),
                "description": str(item.get("description") or ""),
                "assessment_id": item_assessment,
                "imported_by": _text(actor, "actor"),
                "created_at": moment.isoformat(),
                "updated_at": moment.isoformat(),
            }
            with self._db:
                self._db.execute(
                    "INSERT INTO redteam_findings (finding_id, "
                    "dedupe_key, asset_id, severity, status, "
                    "assessment_id, record_json, created_at, "
                    "updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, "
                    "?, ?)",
                    (finding_id, dedupe_key, target["asset_id"],
                     severity, status, item_assessment,
                     json.dumps(record, sort_keys=True),
                     moment.isoformat(), moment.isoformat()))
            imported.append(deepcopy(record))
        self._audit_locked(
            assessment_id, _text(actor, "actor"),
            "findings_imported",
            f"imported={len(imported)} duplicates={duplicates}")
        return {"imported": len(imported),
                "duplicates": duplicates, "findings": imported,
                "note": "Supplied records only; no scanning was "
                        "performed by this service."}

    @_locked
    def list_findings(self, *, asset_id: str | None = None,
                      severity: str | None = None,
                      status: str | None = None,
                      assessment_id: str | None = None) -> list[dict]:
        rows = self._db.execute(
            "SELECT record_json FROM redteam_findings ORDER BY "
            "created_at, finding_id").fetchall()
        findings = [json.loads(row["record_json"]) for row in rows]
        if asset_id is not None:
            findings = [f for f in findings
                        if f["asset_id"] == asset_id
                        or f["target_id"] == asset_id]
        if severity is not None:
            findings = [f for f in findings
                        if f["severity"] == severity]
        if status is not None:
            findings = [f for f in findings
                        if f["status"] == status]
        if assessment_id is not None:
            findings = [f for f in findings
                        if f.get("assessment_id") == assessment_id]
        return findings

    @_locked
    def get_finding(self, finding_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT record_json FROM redteam_findings WHERE "
            "finding_id = ?", (finding_id,)).fetchone()
        return json.loads(row["record_json"]) if row else None

    @_locked
    def update_finding_status(self, finding_id: str, status: str,
                              actor: str, note: str = "", *,
                              now: Any = None) -> dict:
        finding = self.get_finding(_text(finding_id, "finding_id"))
        if finding is None:
            raise ValueError(f"finding {finding_id!r} does not exist")
        status = str(status or "").strip().lower()
        if status not in FINDING_STATUSES:
            raise ValueError(
                "status must be one of "
                + ", ".join(FINDING_STATUSES))
        finding["status"] = status
        finding["status_label"] = STATUS_LABELS.get(status, status)
        finding["status_note"] = str(note or "")
        finding["updated_by"] = _text(actor, "actor")
        finding["updated_at"] = _now_dt(now).isoformat()
        with self._db:
            self._db.execute(
                "UPDATE redteam_findings SET status = ?, "
                "record_json = ?, updated_at = ? WHERE "
                "finding_id = ?",
                (status, json.dumps(finding, sort_keys=True),
                 finding["updated_at"], finding_id))
        self._audit_locked(finding.get("assessment_id"),
                           finding["updated_by"],
                           "finding_status_updated",
                           f"finding={finding_id} status={status}")
        return deepcopy(finding)

    # -- security configuration assessment --------------------------

    @_locked
    def record_config_assessment(self, data: Any = None, *,
                                 now: Any = None,
                                 **fields: Any) -> dict:
        """Record checklist results (pass/fail/unknown) for a target."""
        record_in = dict(data) if isinstance(data, dict) else {}
        if data is not None and not isinstance(data, dict):
            raise ValueError(
                "configuration assessment data must be an object")
        record_in.update(fields)
        _check_fields(record_in,
                      {"asset_id", "target_id", "assessment_id",
                       "title", "checks", "recorded_by", "actor"},
                      "configuration assessment")
        target = self._require_approved_target(
            record_in.get("asset_id") or record_in.get("target_id"))
        assessment_id = record_in.get("assessment_id")
        if assessment_id is not None:
            self.get_assessment(assessment_id)
        checks_in = record_in.get("checks")
        if not isinstance(checks_in, (list, tuple)) \
                or not checks_in:
            raise ValueError(
                "checks must be a non-empty list of checklist "
                "results")
        known = {c["check_id"]: c
                 for c in self.config_checklist()}
        checks = []
        for item in checks_in:
            if not isinstance(item, dict):
                raise ValueError("each check must be an object")
            _check_fields(item,
                          {"check_id", "id", "title", "area",
                           "result", "note"}, "check")
            check_id = str(item.get("check_id")
                           or item.get("id") or "").strip()
            title = item.get("title") or (
                known[check_id]["title"] if check_id in known
                else None)
            title = _text(title, "check title")
            result = str(item.get("result") or "") \
                .strip().lower()
            if result not in CHECK_RESULTS:
                raise ValueError(
                    "check result must be pass, fail or unknown")
            checks.append({
                "check_id": check_id or None,
                "title": title, "label": title,
                "area": item.get("area") or (
                    known[check_id]["area"]
                    if check_id in known else None),
                "result": result,
                "result_label": result.capitalize(),
                "note": str(item.get("note") or ""),
            })
        counts = {result: sum(1 for c in checks
                               if c["result"] == result)
                  for result in CHECK_RESULTS}
        decided = counts["pass"] + counts["fail"]
        config_id = f"RT-CFG-{uuid.uuid4().hex[:8].upper()}"
        record = {
            "config_id": config_id, "id": config_id,
            "title": str(record_in.get("title")
                         or "Security configuration assessment"),
            "label": str(record_in.get("title")
                         or "Security configuration assessment"),
            "asset_id": target["asset_id"],
            "target_id": target["target_id"],
            "assessment_id": assessment_id,
            "checks": checks, "summary": counts,
            "pass_rate": (round(100.0 * counts["pass"] / decided, 1)
                          if decided else None),
            "recorded_by": _text(
                record_in.get("recorded_by")
                or record_in.get("actor") or "system", "actor"),
            "created_at": _now_dt(now).isoformat(),
        }
        with self._db:
            self._db.execute(
                "INSERT INTO redteam_config_assessments "
                "(config_id, asset_id, assessment_id, "
                "record_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (config_id, target["asset_id"], assessment_id,
                 json.dumps(record, sort_keys=True),
                 record["created_at"]))
        self._audit_locked(assessment_id, record["recorded_by"],
                           "config_assessment_recorded",
                           f"asset={target['asset_id']} "
                           f"pass={counts['pass']} "
                           f"fail={counts['fail']} "
                           f"unknown={counts['unknown']}")
        return deepcopy(record)

    @_locked
    def list_config_assessments(
            self, *, asset_id: str | None = None,
            assessment_id: str | None = None) -> list[dict]:
        rows = self._db.execute(
            "SELECT record_json FROM redteam_config_assessments "
            "ORDER BY created_at, config_id").fetchall()
        records = [json.loads(row["record_json"]) for row in rows]
        if asset_id is not None:
            records = [r for r in records
                       if r["asset_id"] == asset_id
                       or r["target_id"] == asset_id]
        if assessment_id is not None:
            records = [r for r in records
                       if r.get("assessment_id") == assessment_id]
        return records

    @_locked
    def get_config_assessment(self, config_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT record_json FROM redteam_config_assessments "
            "WHERE config_id = ?", (config_id,)).fetchone()
        return json.loads(row["record_json"]) if row else None

    # -- campaign tests, scheduling, outcomes -----------------------

    @_locked
    def add_test(self, assessment_id: str, scenario_id: str,
                 target_id: str, actor: str = "system", *,
                 now: Any = None) -> dict:
        record = self.get_assessment(assessment_id)
        if record["status"] in ("completed", "stopped"):
            raise ValueError(
                f"assessment is {record['status']}; tests "
                "cannot be added")
        scenario_id = _text(scenario_id, "scenario_id")
        if scenario_id not in record["scenario_ids"]:
            raise ValueError(
                f"scenario {scenario_id!r} is outside the "
                "approved assessment scope")
        target = self._require_approved_target(target_id)
        if target["target_id"] not in record["target_ids"]:
            raise ValueError(
                "target is outside the approved assessment scope")
        title = next(
            (s["title"] for s in _ADVANCED
             if s["scenario_id"] == scenario_id), scenario_id)
        test_id = f"RT-TEST-{uuid.uuid4().hex[:8].upper()}"
        moment = _now_dt(now)
        entry = {
            "test_id": test_id, "id": test_id,
            "assessment_id": assessment_id,
            "scenario_id": scenario_id, "title": title,
            "label": title, "target_id": target["target_id"],
            "asset_id": target["asset_id"], "status": "planned",
            "status_label": STATUS_LABELS["planned"],
            "scheduled_at": None, "outcome": None,
            "outcome_summary": "", "evidence_ids": [],
            "created_by": _text(actor, "actor"),
            "created_at": moment.isoformat(),
            "updated_at": moment.isoformat(),
        }
        with self._db:
            self._db.execute(
                "INSERT INTO redteam_tests (test_id, "
                "assessment_id, scenario_id, target_id, status, "
                "scheduled_at, record_json, created_at, "
                "updated_at) VALUES (?, ?, ?, ?, 'planned', "
                "NULL, ?, ?, ?)",
                (test_id, assessment_id, scenario_id,
                 target["target_id"],
                 json.dumps(entry, sort_keys=True),
                 moment.isoformat(), moment.isoformat()))
        self._audit_locked(assessment_id, entry["created_by"],
                           "test_added",
                           f"test={test_id} scenario={scenario_id}")
        return deepcopy(entry)

    def _test_row(self, test_id: str):
        return self._db.execute(
            "SELECT record_json FROM redteam_tests WHERE "
            "test_id = ?", (test_id,)).fetchone()

    @_locked
    def get_test(self, test_id: str) -> dict:
        row = self._test_row(_text(test_id, "test_id"))
        if row is None:
            raise ValueError(f"test {test_id!r} does not exist")
        return json.loads(row["record_json"])

    @_locked
    def list_tests(self, assessment_id: str | None = None) -> list[dict]:
        if assessment_id is None:
            rows = self._db.execute(
                "SELECT record_json FROM redteam_tests ORDER BY "
                "created_at, test_id").fetchall()
        else:
            self.get_assessment(assessment_id)
            rows = self._db.execute(
                "SELECT record_json FROM redteam_tests WHERE "
                "assessment_id = ? ORDER BY created_at, test_id",
                (assessment_id,)).fetchall()
        return [json.loads(row["record_json"]) for row in rows]

    def _save_test(self, entry: dict, moment: datetime) -> dict:
        entry["updated_at"] = moment.isoformat()
        entry["status_label"] = STATUS_LABELS.get(
            entry["status"], entry["status"])
        with self._db:
            self._db.execute(
                "UPDATE redteam_tests SET status = ?, "
                "scheduled_at = ?, record_json = ?, "
                "updated_at = ? WHERE test_id = ?",
                (entry["status"], entry.get("scheduled_at"),
                 json.dumps(entry, sort_keys=True),
                 moment.isoformat(), entry["test_id"]))
        return deepcopy(entry)

    @_locked
    def schedule_test(self, test_id: str, scheduled_at: Any,
                      actor: str = "system", *,
                      now: Any = None) -> dict:
        """Schedule a test of an approved assessment, before expiry."""
        entry = self.get_test(test_id)
        record = self.get_assessment(entry["assessment_id"])
        moment = _now_dt(now)
        when = _parse_time(scheduled_at, "scheduled_at")
        if record["status"] not in ("approved", "scheduled",
                                    "running"):
            raise ValueError(
                f"assessment is {record['status']}; only "
                "approved tests can be scheduled")
        if entry["status"] not in ("planned", "scheduled"):
            raise ValueError(
                f"test is {entry['status']}; it cannot be "
                "scheduled")
        if when <= moment:
            raise ValueError("scheduled_at must be in the future")
        if when > _parse_time(record["expires_at"], "expires_at"):
            raise ValueError(
                "scheduled_at must not be after the scope expiry "
                f"{record['expires_at']}")
        self._check_scope_live(record, moment, "test scheduling")
        entry["scheduled_at"] = when.isoformat()
        entry["status"] = "scheduled"
        saved = self._save_test(entry, moment)
        self._audit_locked(entry["assessment_id"],
                           _text(actor, "actor"), "test_scheduled",
                           f"test={test_id} at={when.isoformat()}")
        return saved

    @_locked
    def record_test_outcome(self, test_id: str, outcome: str,
                            summary: str, actor: str = "system", *,
                            now: Any = None) -> dict:
        entry = self.get_test(test_id)
        record = self.get_assessment(entry["assessment_id"])
        if record["status"] != "running":
            raise ValueError(
                f"assessment is {record['status']}; outcomes "
                "are recorded while it is running")
        if entry["status"] in ("completed", "stopped"):
            raise ValueError(
                f"test is {entry['status']}; its outcome is "
                "already final")
        outcome = str(outcome or "").strip().lower()
        if outcome not in TEST_OUTCOMES:
            raise ValueError(
                "outcome must be one of "
                + ", ".join(TEST_OUTCOMES))
        moment = _now_dt(now)
        entry["outcome"] = outcome
        entry["outcome_label"] = outcome.replace("_", " ").capitalize()
        entry["outcome_summary"] = _text(summary, "summary")
        entry["status"] = "completed"
        entry["completed_at"] = moment.isoformat()
        entry["completed_by"] = _text(actor, "actor")
        saved = self._save_test(entry, moment)
        self._audit_locked(entry["assessment_id"],
                           entry["completed_by"],
                           "test_outcome_recorded",
                           f"test={test_id} outcome={outcome}")
        return saved

    # -- evidence ----------------------------------------------------

    @_locked
    def add_evidence(self, assessment_id: str, data: Any = None, *,
                     now: Any = None, **fields: Any) -> dict:
        """Record an evidence hash reference (content not stored)."""
        self.get_assessment(assessment_id)
        record_in = dict(data) if isinstance(data, dict) else {}
        if data is not None and not isinstance(data, dict):
            raise ValueError("evidence data must be an object")
        record_in.update(fields)
        _check_fields(record_in,
                      {"title", "kind", "sha256", "hash",
                       "reference", "content", "test_id",
                       "collected_by", "actor", "note"},
                      "evidence")
        title = _text(record_in.get("title"), "evidence title")
        digest = record_in.get("sha256") or record_in.get("hash")
        if record_in.get("content") is not None:
            content = record_in["content"]
            if isinstance(content, str):
                content = content.encode("utf-8")
            if not isinstance(content, (bytes, bytearray)):
                raise ValueError(
                    "evidence content must be text or bytes")
            computed = hashlib.sha256(bytes(content)).hexdigest()
            if digest and str(digest).lower() != computed:
                raise ValueError(
                    "supplied sha256 does not match the content")
            digest = computed
        if digest is not None:
            digest = _text(digest, "sha256").lower()
            if not _SHA256.match(digest):
                raise ValueError(
                    "sha256 must be 64 hexadecimal characters")
        elif record_in.get("reference"):
            digest = hashlib.sha256(
                _text(record_in["reference"],
                      "reference").encode("utf-8")).hexdigest()
        else:
            raise ValueError(
                "evidence needs a sha256 hash reference, a "
                "reference, or content to hash")
        test_id = record_in.get("test_id")
        if test_id is not None:
            test = self.get_test(test_id)
            if test["assessment_id"] != assessment_id:
                raise ValueError(
                    "evidence test belongs to another assessment")
        evidence_id = f"RT-EVD-{uuid.uuid4().hex[:8].upper()}"
        entry = {
            "evidence_id": evidence_id, "id": evidence_id,
            "assessment_id": assessment_id, "test_id": test_id,
            "title": title, "label": title,
            "kind": str(record_in.get("kind") or "record"),
            "sha256": digest,
            "reference": record_in.get("reference"),
            "note": str(record_in.get("note") or ""),
            "collected_by": _text(
                record_in.get("collected_by")
                or record_in.get("actor") or "system", "actor"),
            "created_at": _now_dt(now).isoformat(),
        }
        with self._db:
            self._db.execute(
                "INSERT INTO redteam_evidence (evidence_id, "
                "assessment_id, test_id, sha256, record_json, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (evidence_id, assessment_id, test_id, digest,
                 json.dumps(entry, sort_keys=True),
                 entry["created_at"]))
        if test_id is not None:
            test = self.get_test(test_id)
            test.setdefault("evidence_ids", []).append(evidence_id)
            self._save_test(test, _now_dt(now))
        self._audit_locked(assessment_id, entry["collected_by"],
                           "evidence_recorded",
                           f"evidence={evidence_id} "
                           f"sha256={digest}")
        return deepcopy(entry)

    @_locked
    def list_evidence(self, assessment_id: str) -> list[dict]:
        self.get_assessment(assessment_id)
        rows = self._db.execute(
            "SELECT record_json FROM redteam_evidence WHERE "
            "assessment_id = ? ORDER BY created_at, evidence_id",
            (assessment_id,)).fetchall()
        return [json.loads(row["record_json"]) for row in rows]

    # -- progress and reporting --------------------------------------

    @_locked
    def campaign_progress(self, assessment_id: str) -> dict:
        record = self.get_assessment(assessment_id)
        tests = self.list_tests(assessment_id)
        by_status = {status: 0 for status in TEST_STATUSES}
        by_outcome = {outcome: 0 for outcome in TEST_OUTCOMES}
        for test in tests:
            by_status[test["status"]] = \
                by_status.get(test["status"], 0) + 1
            if test.get("outcome"):
                by_outcome[test["outcome"]] = \
                    by_outcome.get(test["outcome"], 0) + 1
        total = len(tests)
        completed = by_status.get("completed", 0)
        findings = self.list_findings(assessment_id=assessment_id)
        return {
            "assessment_id": assessment_id,
            "label": record["label"],
            "status": record["status"],
            "status_label": record["status_label"],
            "expires_at": record["expires_at"],
            "scheduled_at": record.get("scheduled_at"),
            "tests_total": total,
            "tests_by_status": by_status,
            "tests_by_outcome": by_outcome,
            "percent_complete": (
                round(100.0 * completed / total, 1)
                if total else 0.0),
            "findings_total": len(findings),
            "findings_open": sum(
                1 for f in findings
                if f["status"] in ("open", "in_progress")),
            "config_assessments": len(
                self.list_config_assessments(
                    assessment_id=assessment_id)),
            "evidence_records": len(
                self.list_evidence(assessment_id)),
            "snapshot_recorded": bool(self.list_snapshots(
                assessment_id, kind="snapshot")),
            "recovery_steps": len(self.list_snapshots(
                assessment_id, kind="recovery")),
            "emergency_stopped": bool(record.get("emergency_stop")),
        }

    @_locked
    def report(self, assessment_id: str) -> dict:
        record = self.get_assessment(assessment_id)
        findings = self.list_findings(assessment_id=assessment_id)
        by_severity = {severity: 0 for severity in SEVERITIES}
        for finding in findings:
            by_severity[finding["severity"]] += 1
        return {
            "assessment": record,
            "label": record["label"],
            "status": record["status"],
            "status_label": record["status_label"],
            "scope_hash": record["scope_hash"],
            "expires_at": record["expires_at"],
            "approval": record.get("approval"),
            "targets": [self.get_target(t)
                        for t in record["target_ids"]],
            "progress": self.campaign_progress(assessment_id),
            "tests": self.list_tests(assessment_id),
            "findings": findings,
            "findings_by_severity": by_severity,
            "config_assessments": self.list_config_assessments(
                assessment_id=assessment_id),
            "evidence": self.list_evidence(assessment_id),
            "snapshots": self.list_snapshots(
                assessment_id, kind="snapshot"),
            "recovery": self.list_snapshots(
                assessment_id, kind="recovery"),
            "emergency_stop": record.get("emergency_stop"),
            "audit": self.audit_trail(assessment_id),
            "limitations": [
                "Records only: this service scanned, probed and "
                "executed nothing on any target.",
                "Findings are supplied records from their stated "
                "source; they were not independently verified "
                "by this service.",
                "Only the approved targets, catalogue scenarios "
                "and unexpired scope above were in scope.",
            ],
        }

    def report_markdown(self, assessment_id: str) -> str:
        report = self.report(assessment_id)
        record = report["assessment"]
        progress = report["progress"]
        lines = [
            f"# Red-team assessment: {record['label']}",
            "",
            f"- Status: {report['status_label']} "
            f"(`{report['status']}`)",
            f"- Requested by: {record['requested_by']}",
            f"- Scope: {record['scope_note']}",
            f"- Scope hash: `{report['scope_hash']}`",
            f"- Scope expiry: {report['expires_at']}",
        ]
        approval = report.get("approval")
        if approval:
            lines.append(
                f"- Approved by: {approval['approved_by']} "
                f"({approval['approver_role']}) at "
                f"{approval['approved_at']}")
        else:
            lines.append("- Approved by: not yet approved")
        lines += [
            f"- Targets: "
            + ", ".join(t["label"] for t in report["targets"]
                        if t),
            f"- Tests: {progress['tests_total']} "
            f"({progress['percent_complete']}% complete)",
            f"- Findings: {progress['findings_total']} "
            f"({progress['findings_open']} open)",
            f"- Evidence records: {progress['evidence_records']}",
            f"- Snapshot recorded: "
            f"{'yes' if progress['snapshot_recorded'] else 'no'}",
            f"- Recovery steps recorded: "
            f"{progress['recovery_steps']}",
        ]
        if report.get("emergency_stop"):
            stop = report["emergency_stop"]
            lines.append(
                f"- Emergency stop: by {stop['stopped_by']} at "
                f"{stop['stopped_at']}"
                + (f" — {stop['reason']}" if stop["reason"]
                   else ""))
        lines += ["", "## Tests", ""]
        if report["tests"]:
            for test in report["tests"]:
                outcome = test.get("outcome_label") \
                    or "no outcome yet"
                lines.append(
                    f"- {test['label']} (`{test['scenario_id']}`) "
                    f"on {test['asset_id']}: "
                    f"{test['status_label']}, {outcome}"
                    + (f" — {test['outcome_summary']}"
                       if test.get("outcome_summary") else ""))
        else:
            lines.append("- No tests recorded.")
        lines += ["", "## Findings", ""]
        if report["findings"]:
            for finding in report["findings"]:
                cve = f" ({finding['cve']})" if finding["cve"] \
                    else ""
                lines.append(
                    f"- [{finding['severity_label']}] "
                    f"{finding['title']}{cve} on "
                    f"{finding['asset_id']} — "
                    f"{finding['status_label']} "
                    f"(source: {finding['source']})")
        else:
            lines.append("- No findings recorded.")
        lines += ["", "## Limitations", ""]
        lines += [f"- {item}" for item in report["limitations"]]
        lines.append("")
        return "\n".join(lines)

    # -- interpretation / recommendation helper ----------------------

    @_locked
    def recommend(self, findings: Any = None, *,
                  assessment_id: str | None = None) -> dict:
        """Interpret findings; recommend catalogue scenarios only.

        This helper reads supplied/stored finding records and
        returns fixed catalogue recommendations with defensive
        next steps. It cannot produce exploits or commands: the
        output is assembled only from catalogue entries and fixed
        wording, and inputs carrying command-like fields are
        refused.
        """
        if findings is None:
            if assessment_id is not None:
                findings = self.list_findings(
                    assessment_id=assessment_id)
            else:
                findings = self.list_findings()
        if isinstance(findings, dict):
            findings = [findings]
        if not isinstance(findings, (list, tuple)):
            raise ValueError("findings must be a list of records")
        cleaned = []
        for item in findings:
            if isinstance(item, str):
                stored = self.get_finding(item)
                if stored is None:
                    raise ValueError(
                        f"finding {item!r} does not exist")
                cleaned.append(stored)
            elif isinstance(item, dict):
                _check_fields(
                    item,
                    {"finding_id", "id", "title", "severity",
                     "asset_id", "target_id", "cve", "source",
                     "status", "description", "assessment_id",
                     "label", "severity_label", "status_label",
                     "imported_by", "created_at", "updated_at",
                     "status_note", "updated_by"},
                    "finding")
                cleaned.append(item)
            else:
                raise ValueError(
                    "each finding must be a record or finding ID")
        recommendations = []
        seen: set[str] = set()
        severity_rank = {name: rank for rank, name
                         in enumerate(SEVERITIES)}
        ordered = sorted(
            cleaned,
            key=lambda f: -severity_rank.get(
                str(f.get("severity") or "info").lower(), 0))
        for finding in ordered:
            haystack = " ".join(
                str(finding.get(key) or "")
                for key in ("title", "description")).casefold()
            for scenario in _ADVANCED:
                if scenario["scenario_id"] in seen:
                    continue
                matched = [word for word in scenario["keywords"]
                           if word in haystack]
                if not matched:
                    continue
                seen.add(scenario["scenario_id"])
                recommendations.append({
                    "scenario_id": scenario["scenario_id"],
                    "area": scenario["area"],
                    "title": scenario["title"],
                    "label": scenario["title"],
                    "method": scenario["method"],
                    "required_approval":
                        scenario["required_approval"],
                    "cleanup_steps":
                        list(scenario["cleanup_steps"]),
                    "recovery_steps":
                        list(scenario["recovery_steps"]),
                    "expected_evidence":
                        list(scenario["expected_evidence"]),
                    "rationale": (
                        f"Finding {finding.get('title')!r} "
                        f"({finding.get('severity', 'unknown')} "
                        "severity) relates to "
                        f"{scenario['area']} controls."),
                    "defensive_next_steps": [
                        "Confirm the finding with the asset "
                        "owner and record its status.",
                        "Review the recorded telemetry named in "
                        "expected_evidence with the blue team.",
                        "Plan remediation and a catalogue retest "
                        "under a new instructor approval if "
                        "needed.",
                    ],
                })
        by_severity = {severity: 0 for severity in SEVERITIES}
        for finding in cleaned:
            severity = str(finding.get("severity") or "") \
                .strip().lower()
            if severity in by_severity:
                by_severity[severity] += 1
        return {
            "mode": "interpretation_and_recommendation_only",
            "label": "Recommendations from the reviewed catalogue",
            "findings_considered": len(cleaned),
            "findings_by_severity": by_severity,
            "recommendations": recommendations,
            "limitations": [
                "Recommendations only, drawn from the fixed "
                "reviewed catalogue; nothing here is executed.",
                "Each recommended scenario still needs "
                "instructor approval, an approved target, an "
                "unexpired scope and a snapshot reference.",
                "Findings were interpreted as supplied; they "
                "were not independently verified.",
            ],
        }

    # Aliases with explicit, bounded names for server wiring.
    analyse_findings = recommend
    analyze_findings = recommend
    interpret_findings = recommend
