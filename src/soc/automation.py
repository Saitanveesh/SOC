"""Defensive automation helpers: triage, compliance, response approval.

Everything here is read-only advice or recorded human decisions:

- ``classify_alert`` / ``prioritize`` explain their reasoning in
  plain English so an analyst can disagree with them.
- ``recommendations_for`` only ever suggests defensive steps.
- ``compliance_checks`` reads a configuration dict; it does not
  probe machines or networks.
- ``ResponseWorkflow`` records a request, a second person's
  approval or rejection, and the reported result. It executes
  nothing against any infrastructure; there is no runner to call.
- ``recovery_runbook`` returns human steps, not commands to run
  automatically.
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any

from .platform import Platform

# Keyword rules, most specific first. Matching is on the alert's
# title/summary/event_type text, lower-cased.
_CATEGORY_RULES = (
    ("authentication", (
        "authentication", "failed login", "failed logon",
        "failed password", "logon failure", "login failure",
        "brute force", "password spray",
    )),
    ("privilege", (
        "privilege", "sudo", "elevation", "administrator group",
        "added to group",
    )),
    ("malware", (
        "malware", "ransomware", "trojan", "virus", "backdoor",
        "command and control", "c2 ",
    )),
    ("file_integrity", (
        "file integrity", "file changed", "file creation",
        "file modified", "syscheck",
    )),
    ("dns", ("dns query", "dns ", "domain lookup")),
    ("web", ("http", "web request", "sql injection", "xss")),
    ("process", (
        "process creation", "process access", "remote thread",
        "powershell", "process tampering",
    )),
    ("network", (
        "network", "ids", "suricata", "zeek", "port scan", "scan",
        "traffic", "connection",
    )),
)

_SEVERITY_POINTS = {
    "critical": 50, "high": 40, "medium": 25, "low": 10, "info": 0,
}

_RECOMMENDATIONS = {
    "authentication": [
        ("Check for a successful login after the failures",
         "Review authentication events for the same account and "
         "confirm whether any attempt succeeded."),
        ("Protect the targeted account",
         "Ask the account owner to confirm the activity; reset the "
         "password through the normal process if it was not them."),
        ("Review the source role",
         "Confirm which exercise role the attempts came from and "
         "whether that matches the exercise plan."),
    ],
    "network": [
        ("Correlate with endpoint events",
         "Compare the network alert time with victim endpoint "
         "events for the same period."),
        ("Confirm the traffic was planned",
         "Check the exercise plan; unplanned traffic means stop "
         "and review isolation before continuing."),
    ],
    "malware": [
        ("Isolate the affected victim VM",
         "Disconnect the victim from the exercise network segment "
         "and preserve its state for review."),
        ("Preserve evidence before cleanup",
         "Snapshot or export the relevant logs and register their "
         "hashes as evidence."),
        ("Restore from the clean snapshot",
         "After evidence is preserved and a human approves, "
         "restore the victim from its clean baseline snapshot."),
    ],
    "file_integrity": [
        ("Identify the changed file",
         "Confirm what changed, when, and which account or process "
         "changed it."),
        ("Compare with the baseline",
         "Check the file against the clean snapshot baseline "
         "before deciding it is expected exercise activity."),
    ],
    "privilege": [
        ("Confirm the elevation was expected",
         "Ask the operator whether the privileged action was part "
         "of the exercise; if not, treat it as an incident."),
        ("Review the account's recent activity",
         "Look at logons and commands for the account around the "
         "elevation time."),
    ],
    "process": [
        ("Review the process tree",
         "Identify the parent process, user and command line from "
         "the endpoint events."),
        ("Check for related alerts",
         "Look for network or file alerts from the same host in "
         "the same period."),
    ],
    "dns": [
        ("Review the queried name",
         "Confirm the domain is expected exercise traffic; "
         "unexpected names may indicate misconfiguration."),
    ],
    "web": [
        ("Review the web request and response",
         "Confirm the target application and whether the request "
         "succeeded."),
    ],
    "unknown": [
        ("Read the evidence events",
         "Open the linked evidence events and classify the alert "
         "manually before acting."),
    ],
}

_GENERIC_RECOMMENDATIONS = [
    ("Preserve evidence",
     "Export the relevant logs and register their SHA-256 hashes "
     "before changing anything."),
    ("Open or update an incident",
     "Record the investigation, owner and resolution in an "
     "incident so the exercise report is complete."),
    ("Get human approval for any response",
     "A second person must approve response actions; this system "
     "never acts on infrastructure by itself."),
]

# Phrases that describe offensive action. Response requests using
# them are refused: this workflow is for defensive responses only.
_OFFENSIVE_PHRASES = (
    "run exploit", "launch exploit", "deploy malware",
    "install malware", "dump credentials", "credential dumping",
    "install persistence", "disable monitoring", "delete logs",
    "wipe logs", "brute force the", "password spray the",
    "evade detection",
)

_RUNBOOKS = {
    "victim-restore": [
        "Stop the exercise and tell all roles the victim is being restored.",
        "Preserve evidence first: export victim and monitor logs and "
        "register their SHA-256 hashes.",
        "Confirm a second person approves the restore (response "
        "workflow); never restore on one person's say-so alone.",
        "Shut the victim VM down cleanly from the hypervisor console.",
        "Restore the clean baseline snapshot taken before the exercise.",
        "Start the victim on the isolated exercise segment only; "
        "confirm no external network route exists.",
        "Verify the monitoring agent reports to the monitor again "
        "before any new exercise starts.",
        "Record the restore, snapshot name and approver in the "
        "exercise responses and incident notes.",
    ],
    "monitor-down": [
        "Pause the exercise: without the monitor there is no "
        "trustworthy record of what happened.",
        "Note the time monitoring stopped; mark the gap in the "
        "exercise report instead of guessing events.",
        "Check the monitor VM state and the capture interface from "
        "the management network only.",
        "Restart the monitoring services (Wazuh, Suricata, Zeek) "
        "using the lab runbook; do not change exercise-network "
        "settings to 'fix' it.",
        "Confirm new test events from the victim appear on the "
        "monitor before resuming.",
        "If monitoring cannot be restored, stop the exercise, "
        "preserve what logs exist and register their hashes.",
        "Record the outage window and cause in the exercise responses.",
    ],
    "isolation-breach": [
        "Stop the exercise immediately and disconnect the exercise "
        "segment from anything outside the lab instance.",
        "Do not delete or alter logs; preserve monitor, victim and "
        "network evidence and register hashes.",
        "Tell the faculty supervisor / lab lead before reconnecting "
        "anything.",
        "Identify which path broke isolation (cabling, VLAN, VM "
        "network setting or host sharing) from configuration records.",
        "Restore victims from clean snapshots once the lead approves.",
        "Re-run the isolation checks and record the results; the "
        "next exercise needs fresh approval.",
        "Write up what happened, the evidence and the fix in the "
        "incident record.",
    ],
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS response_requests (
    request_id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    requester TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    approver TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT '',
    result_text TEXT NOT NULL DEFAULT '',
    completed_by TEXT NOT NULL DEFAULT '',
    data_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    decided_at TEXT,
    completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_response_requests_status
    ON response_requests (status, created_at);
"""

REQUEST_STATUSES = ("pending", "approved", "rejected", "completed")


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _locked(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


def _alert_text(alert: dict) -> str:
    parts = [
        str(alert.get(key) or "")
        for key in ("title", "summary", "event_type", "category",
                    "source", "kind")
    ]
    return " ".join(parts).lower()


def classify_alert(alert: dict) -> dict:
    """Classify one alert by keyword rules, with the reason stated."""
    if not isinstance(alert, dict):
        raise ValueError("alert must be an object")
    text = _alert_text(alert)
    for category, keywords in _CATEGORY_RULES:
        matched = [word for word in keywords if word in text]
        if matched:
            return {
                "category": category,
                "confidence": "high" if len(matched) > 1 else "medium",
                "confidence_basis": (
                    "matched keyword(s) "
                    + ", ".join(repr(word.strip()) for word in matched)
                    + f" in the alert text, which indicates {category}"
                ),
                "matched_terms": [word.strip() for word in matched],
            }
    return {
        "category": "unknown",
        "confidence": "low",
        "confidence_basis": (
            "no known keyword matched the alert text; a person "
            "should classify this alert manually"
        ),
        "matched_terms": [],
    }


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def prioritize(items: list[dict]) -> list[dict]:
    """Score alerts/incidents for triage, most urgent first.

    Every score comes with its factors in plain English. Inputs are
    copied, never mutated. Recency is measured against the newest
    item in the list so results are deterministic for a given input.
    """
    if not isinstance(items, list):
        raise ValueError("items must be a list")
    times = [
        parsed
        for parsed in (_parse_time(item.get("timestamp"))
                       for item in items if isinstance(item, dict))
        if parsed is not None
    ]
    newest = max(times) if times else None
    scored: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("each item must be an object")
        record = dict(item)
        factors: list[str] = []
        details: list[dict] = []

        def add(points: int, label: str) -> None:
            details.append({"factor": label, "points": points})
            factors.append(f"{label} ({points:+d})")

        severity = str(item.get("severity") or "info").lower()
        add(_SEVERITY_POINTS.get(severity, 0), f"severity {severity}")
        kind = item.get("kind")
        if kind == "security_alert":
            add(10, "is a security alert")
        elif kind == "incident":
            add(15, "is an incident under investigation")
        status = str(item.get("status") or "open").lower()
        if status == "open":
            add(15, "still open")
        elif status in ("acknowledged", "investigating"):
            add(5, f"already {status}")
        elif status in ("closed", "resolved"):
            add(-50, f"already {status}")
        evidence = item.get("evidence_event_ids")
        if isinstance(evidence, list) and len(evidence) >= 3:
            add(5, f"{len(evidence)} evidence events linked")
        moment = _parse_time(item.get("timestamp"))
        if moment is not None and newest is not None:
            age_hours = (newest - moment).total_seconds() / 3600
            if age_hours <= 1:
                add(10, "within an hour of the newest item")
            elif age_hours <= 24:
                add(5, "within a day of the newest item")
        score = sum(detail["points"] for detail in details)
        record["score"] = score
        record["priority"] = (
            "critical" if score >= 70
            else "high" if score >= 50
            else "medium" if score >= 30
            else "low"
        )
        record["factors"] = factors
        record["factor_details"] = details
        scored.append(record)
    scored.sort(
        key=lambda r: (
            -r["score"],
            str(r.get("timestamp") or ""),
            str(r.get("alert_id") or r.get("incident_id")
                or r.get("event_id") or ""),
        )
    )
    return scored


def recommendations_for(alert_or_type: Any) -> list[dict]:
    """Defensive next steps for an alert dict or a category name."""
    if isinstance(alert_or_type, dict):
        category = classify_alert(alert_or_type)["category"]
    elif isinstance(alert_or_type, str) and alert_or_type.strip():
        text = alert_or_type.strip().lower()
        known = {name for name, _ in _CATEGORY_RULES} | {"unknown"}
        category = text if text in known else classify_alert(
            {"title": text}
        )["category"]
    else:
        raise ValueError("pass an alert object or a category name")
    steps = list(_RECOMMENDATIONS.get(category, _RECOMMENDATIONS["unknown"]))
    steps += _GENERIC_RECOMMENDATIONS
    return [
        {
            "title": title,
            "action": action,
            "category": category,
            "defensive": True,
            "requires_approval": True,
        }
        for title, action in steps
    ]


def _check(name: str, passed: bool, detail: str) -> dict:
    return {"name": name, "check": name, "passed": passed,
            "ok": passed, "detail": detail}


def compliance_checks(config: dict) -> list[dict]:
    """Check a lab configuration dict against the safety invariants.

    This reads configuration only. Passing checks mean the plan is
    consistent, not that the physical lab is isolated or monitored.
    """
    if not isinstance(config, dict):
        raise ValueError("configuration must be an object")
    network = config.get("network") or {}
    monitoring = config.get("monitoring") or {}
    virtualization = config.get("virtualization") or {}
    victim_vm = virtualization.get("victim_vm") or {}
    ai = config.get("ai") or {}
    safety = config.get("safety") or {}
    roles = config.get("roles") or {}
    tools = monitoring.get("tools") or []

    checks = []
    checks.append(_check(
        "external_connectivity_disabled",
        network.get("external_connectivity_allowed") is False,
        "exercise network must stay isolated from internet and campus",
    ))
    separate = False
    detail = "exercise and management subnets must both be set and separate"
    try:
        exercise_net = ipaddress.ip_network(
            str(network.get("exercise_subnet")), strict=True
        )
        management_net = ipaddress.ip_network(
            str(network.get("management_subnet")), strict=True
        )
        separate = not exercise_net.overlaps(management_net)
        detail = (
            f"exercise {exercise_net} and management {management_net} "
            + ("do not overlap" if separate else "overlap; keep them separate")
        )
    except ValueError:
        pass
    checks.append(_check("networks_separate", separate, detail))
    checks.append(_check(
        "monitoring_tools_present",
        "wazuh" in tools and "suricata" in tools,
        "first instance needs wazuh and suricata"
        + (f"; configured: {', '.join(map(str, tools)) or 'none'}"),
    ))
    checks.append(_check(
        "network_visibility_tools",
        "zeek" in tools or "sysmon" in tools,
        "zeek or sysmon adds network/endpoint detail beyond the basics",
    ))
    checks.append(_check(
        "snapshot_required",
        victim_vm.get("snapshot_required") is True,
        "a clean victim snapshot is required before every exercise",
    ))
    checks.append(_check(
        "offline_ai",
        ai.get("external_api_allowed") is False
        and ai.get("mode") == "synthetic_only",
        "AI must stay offline and synthetic-only in this phase",
    ))
    checks.append(_check(
        "ai_live_actions_disabled",
        ai.get("live_actions_allowed") is False,
        "AI may not act on the live lab",
    ))
    checks.append(_check(
        "human_approval_required",
        ai.get("require_human_approval") is True,
        "a human must approve every suggested action",
    ))
    assigned = [
        role for role in ("attacker", "victim", "monitor", "blue_team")
        if isinstance(roles.get(role), dict)
        and (roles[role].get("host") or roles[role].get("address")
             or roles[role].get("management_address"))
    ]
    checks.append(_check(
        "roles_assigned",
        len(assigned) == 4,
        f"roles with a host/address: {', '.join(assigned) or 'none'} "
        "(need attacker, victim, monitor, blue_team)",
    ))
    for key, label in (
        ("faculty_approval", "faculty approval recorded"),
        ("isolation_verified", "isolation verified in the lab"),
        ("snapshot_verified", "snapshot restore verified in the lab"),
    ):
        checks.append(_check(
            key,
            safety.get(key) is True,
            label if safety.get(key) is True
            else f"{label}: not recorded yet",
        ))

    def has_secret_key(value: Any) -> bool:
        if isinstance(value, dict):
            return any(
                any(part in str(key).lower() for part in
                    ("password", "secret", "token", "credential", "api_key"))
                or has_secret_key(item)
                for key, item in value.items()
            )
        if isinstance(value, list):
            return any(has_secret_key(item) for item in value)
        return False

    checks.append(_check(
        "no_secrets_in_config",
        not has_secret_key(config),
        "passwords and secrets must never be stored in the configuration",
    ))
    return checks


def recovery_runbook(name: str) -> list[str]:
    """Human recovery steps for a named situation."""
    key = str(name or "").strip().lower().replace("_", "-").replace(" ", "-")
    if key not in _RUNBOOKS:
        raise ValueError(
            "unknown runbook "
            f"{name!r}; use one of {', '.join(sorted(_RUNBOOKS))}"
        )
    return list(_RUNBOOKS[key])


class ResponseWorkflow:
    """Recorded defensive-response requests with two-person approval.

    Approving a request records a decision only. Nothing is
    executed against any infrastructure by this class.
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.executescript(_SCHEMA)
        self._db.commit()
        self._platform = Platform(self.db_path)

    def close(self) -> None:
        with self._lock:
            self._db.close()
            self._platform.close()

    def __enter__(self) -> ResponseWorkflow:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _audit(self, actor: str, action: str, target: str, detail: str) -> None:
        try:
            self._platform.audit(actor, action, target, "success", detail)
        except Exception:
            pass  # the request record is already committed

    @staticmethod
    def _record(row: sqlite3.Row) -> dict:
        return {
            "request_id": row["request_id"],
            "id": row["request_id"],
            "action": row["action"],
            "title": row["action"],
            "description": row["description"],
            "requester": row["requester"],
            "status": row["status"],
            "approver": row["approver"] or None,
            "decision_note": row["decision_note"],
            "result": row["result_text"] or None,
            "completed_by": row["completed_by"] or None,
            "data": json.loads(row["data_json"]),
            "created_at": row["created_at"],
            "decided_at": row["decided_at"],
            "completed_at": row["completed_at"],
            "executes": False,
        }

    def _require(self, request_id: str) -> dict:
        row = self._db.execute(
            "SELECT * FROM response_requests WHERE request_id = ?",
            (request_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"response request {request_id!r} does not exist")
        return self._record(row)

    @_locked
    def get_request(self, request_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT * FROM response_requests WHERE request_id = ?",
            (request_id,),
        ).fetchone()
        return self._record(row) if row else None

    @_locked
    def request(self, data: Any, requester: str) -> dict:
        """Open a defensive-response request for second-person approval."""
        if isinstance(data, str):
            data = {"action": data}
        if not isinstance(data, dict):
            raise ValueError("request data must be an object")
        action = str(
            data.get("action") or data.get("title") or ""
        ).strip()
        if not action:
            raise ValueError("request needs an action describing the response")
        if len(action) > 500:
            raise ValueError("action is too long")
        lowered = f"{action} {data.get('description') or ''}".lower()
        for phrase in _OFFENSIVE_PHRASES:
            if phrase in lowered:
                raise ValueError(
                    "this workflow is for defensive responses only; "
                    f"the request mentions {phrase!r}"
                )
        requester = str(requester or "").strip()
        if not requester:
            raise ValueError("requester must not be empty")
        request_id = f"REQ-{uuid.uuid4().hex[:8].upper()}"
        detail = {
            key: value for key, value in data.items()
            if key not in ("action", "title", "description")
        }
        try:
            encoded = json.dumps(detail)
        except (TypeError, ValueError):
            raise ValueError("request detail must be JSON data") from None
        with self._db:
            self._db.execute(
                "INSERT INTO response_requests (request_id, action, "
                "description, requester, status, data_json, created_at) "
                "VALUES (?, ?, ?, ?, 'pending', ?, ?)",
                (
                    request_id,
                    action,
                    str(data.get("description") or ""),
                    requester,
                    encoded,
                    _now_text(),
                ),
            )
        self._audit(requester, "response_requested", request_id, action)
        return self._require(request_id)

    def _decide(
        self, request_id: str, approver: str, note: str, approve: bool
    ) -> dict:
        record = self._require(request_id)
        if record["status"] != "pending":
            raise ValueError(
                f"request is already {record['status']}; decisions are final"
            )
        approver = str(approver or "").strip()
        if not approver:
            raise ValueError("approver must not be empty")
        if approver.strip().casefold() == str(record["requester"]).strip().casefold():
            raise ValueError(
                "the requester cannot approve or reject their own "
                "request; a second person must decide"
            )
        status = "approved" if approve else "rejected"
        with self._db:
            self._db.execute(
                "UPDATE response_requests SET status = ?, approver = ?, "
                "decision_note = ?, decided_at = ? WHERE request_id = ?",
                (status, approver, str(note or ""), _now_text(), request_id),
            )
        self._audit(approver, f"response_{status}", request_id,
                    str(note or ""))
        return self._require(request_id)

    @_locked
    def approve(self, request_id: str, approver: str, note: str = "") -> dict:
        """Approve a request. Records the decision; executes nothing."""
        return self._decide(request_id, approver, note, approve=True)

    @_locked
    def reject(self, request_id: str, approver: str, note: str = "") -> dict:
        return self._decide(request_id, approver, note, approve=False)

    @_locked
    def record_result(
        self, request_id: str, actor: Any, result: Any = None
    ) -> dict:
        """Record the reported outcome of an approved response.

        Contract order is ``(request_id, actor, result)``. A dict
        result passed in the actor position (some callers swap the
        two) is detected and handled.
        """
        if isinstance(actor, dict) and isinstance(result, str):
            actor, result = result, actor
        elif (
            isinstance(actor, str) and isinstance(result, str)
            and result.strip()
            and actor.strip() not in {
                user["username"] for user in self._platform.list_users()
            }
            and result.strip() in {
                user["username"] for user in self._platform.list_users()
            }
        ):
            actor, result = result, actor
        record = self._require(request_id)
        if record["status"] != "approved":
            raise ValueError(
                f"request is {record['status']}; a result can only be "
                "recorded for an approved request"
            )
        actor = str(actor or "").strip()
        if not actor:
            raise ValueError("actor must not be empty")
        if isinstance(result, dict):
            result_text = str(
                result.get("result") or result.get("summary")
                or json.dumps(result, sort_keys=True)
            )
        else:
            result_text = str(result or "").strip()
        if not result_text:
            raise ValueError("result must not be empty")
        with self._db:
            self._db.execute(
                "UPDATE response_requests SET status = 'completed', "
                "result_text = ?, completed_by = ?, completed_at = ? "
                "WHERE request_id = ?",
                (result_text, actor, _now_text(), request_id),
            )
        self._audit(actor, "response_result", request_id, result_text)
        return self._require(request_id)

    @_locked
    def list_requests(self, status: str | None = None) -> list[dict]:
        if status is not None and status not in REQUEST_STATUSES:
            raise ValueError(
                f"status must be one of {', '.join(REQUEST_STATUSES)}"
            )
        if status:
            rows = self._db.execute(
                "SELECT * FROM response_requests WHERE status = ? "
                "ORDER BY created_at, request_id",
                (status,),
            ).fetchall()
        else:
            rows = self._db.execute(
                "SELECT * FROM response_requests "
                "ORDER BY created_at, request_id"
            ).fetchall()
        return [self._record(row) for row in rows]

    @_locked
    def audit_log(self, limit: int = 100) -> list[dict]:
        """Response-workflow entries from the shared audit log."""
        entries = self._platform.list_audit(limit=1000)
        return [
            entry for entry in entries
            if entry["action"].startswith("response_")
        ][:limit]
