"""Blue-team analyst workflow: queue, investigation, remediation.

This module is the analyst-facing layer over records the caller
supplies (incidents and alerts from :mod:`soc.storage`, evidence
from :mod:`soc.platform`, events from any store or plain list).
It owns only its own ``blueteam_*`` SQLite tables in the shared
database file and never writes to platform/storage tables.

Safety boundary, matching :mod:`soc.soar` and :mod:`soc.adaptive`:
nothing here executes anything on infrastructure. Privileged
actions (endpoint isolation, access restriction, firewall policy
change, account security action, service recovery, snapshot
restore) exist only as authorization-gated workflow records:
propose, approve by a different person, record that a human
applied it through the normal lab process, verify by another
person. There is no code path that calls a host, firewall,
hypervisor or account system.

Threat hunting is declarative: saved queries are lists of
field/operator/value conditions over a whitelist of event fields.
No arbitrary code, expressions or regular expressions are run.

Findings carry their basis. Root cause and impact are recorded
as ``confirmed``, ``suspected`` or ``unverified``; a confirmed
root cause requires at least one linked evidence reference with
a SHA-256 hash. Investigation views aggregate only the events
supplied by the caller, and say so: absence in the supplied set
is not proof that nothing happened.

Errors are plain ``ValueError`` with simple English, like the
rest of the platform. Mutating methods return the record plus an
``audit_entry`` dict with the field names
:meth:`soc.platform.Platform.audit` accepts, so the server can
write it into the platform audit log.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import uuid
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from .monitoring import SEVERITIES, record_category, record_system

EXECUTION_NOTE = "manual/recorded only"

TRIAGE_STATES = (
    "new",
    "triaging",
    "investigating",
    "contained",
    "recovered",
    "closed",
)
# Forward lifecycle with two honest regressions: an investigation
# can return to triaging, and a contained/recovered case can go
# back to investigating when new evidence or a failed retest
# shows the problem is not over. Closed is final.
TRIAGE_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "new": ("triaging",),
    "triaging": ("investigating", "closed"),
    "investigating": ("contained", "triaging"),
    "contained": ("recovered", "investigating"),
    "recovered": ("closed", "investigating"),
    "closed": (),
}
BASES = ("confirmed", "suspected", "unverified")
RECOVERY_STATUSES = ("not_started", "in_progress", "recovered", "failed")
RETEST_RESULTS = ("passed", "failed", "inconclusive")

# Privileged actions are workflow records only. Approving one
# authorizes a human to act through the normal lab process; this
# module never performs the action itself.
PRIVILEGED_ACTIONS = (
    "endpoint_isolation",
    "access_restriction",
    "firewall_policy_change",
    "account_security_action",
    "service_recovery",
    "snapshot_restore",
)
REMEDIATION_STATUSES = (
    "proposed",
    "approved",
    "rejected",
    "applied",
    "verified",
    "verification_failed",
)
CUSTODY_ACTIONS = (
    "linked",
    "verified",
    "verify_failed",
    "transferred",
    "released",
    "note",
)

HUNT_OPERATORS = (
    "eq",
    "ne",
    "contains",
    "startswith",
    "endswith",
    "gt",
    "gte",
    "lt",
    "lte",
    "in",
    "exists",
    "not_exists",
)
# Whitelist of huntable fields: the normalized monitoring record
# fields plus common endpoint/network detail fields callers may
# supply. Anything else is rejected, so a saved hunt can never
# become a free-form query over arbitrary data.
HUNT_FIELDS = (
    "event_id",
    "alert_id",
    "kind",
    "timestamp",
    "severity",
    "source",
    "category",
    "event_type",
    "status",
    "role",
    "source_role",
    "destination_role",
    "protocol",
    "destination_port",
    "source_port",
    "user",
    "process_name",
    "parent_process_name",
    "file_name",
    "sha256",
    "asset_id",
    "exercise_id",
    "instance_id",
    "summary",
    "title",
    "synthetic",
)
_MAX_CONDITIONS = 20
_MAX_TEXT = 2000
_MAX_EVENTS = 10000
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}$")
_CATEGORY_RE = re.compile(r"^[a-z0-9][a-z0-9_.\-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SEVERITY_POINTS = {
    "critical": 50, "high": 35, "medium": 20, "low": 10, "info": 0,
}
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS blueteam_cases (
    case_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL DEFAULT '',
    alert_ids_json TEXT NOT NULL DEFAULT '[]',
    exercise_id TEXT NOT NULL DEFAULT '',
    instance_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'unknown',
    severity TEXT NOT NULL DEFAULT 'medium',
    severity_rationale TEXT NOT NULL DEFAULT '',
    severity_assessed_by TEXT NOT NULL DEFAULT '',
    severity_assessed_at TEXT,
    triage_state TEXT NOT NULL DEFAULT 'new',
    assigned_to TEXT NOT NULL DEFAULT '',
    root_cause TEXT NOT NULL DEFAULT '',
    root_cause_basis TEXT NOT NULL DEFAULT 'unverified',
    impact TEXT NOT NULL DEFAULT '',
    impact_basis TEXT NOT NULL DEFAULT 'unverified',
    recovery_status TEXT NOT NULL DEFAULT 'not_started',
    recovery_summary TEXT NOT NULL DEFAULT '',
    recovered_by TEXT NOT NULL DEFAULT '',
    recovered_at TEXT,
    closure_note TEXT NOT NULL DEFAULT '',
    synthetic INTEGER NOT NULL DEFAULT 0,
    opened_at TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    closed_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_blueteam_cases_incident
    ON blueteam_cases (incident_id) WHERE incident_id <> '';
CREATE INDEX IF NOT EXISTS idx_blueteam_cases_state
    ON blueteam_cases (triage_state, severity);
CREATE TABLE IF NOT EXISTS blueteam_case_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    from_state TEXT NOT NULL DEFAULT '',
    to_state TEXT NOT NULL DEFAULT '',
    ref_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_blueteam_case_events_case
    ON blueteam_case_events (case_id, id);
CREATE TABLE IF NOT EXISTS blueteam_evidence_refs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    custody_status TEXT NOT NULL DEFAULT 'referenced_only',
    custody_note TEXT NOT NULL DEFAULT '',
    linked_by TEXT NOT NULL DEFAULT '',
    linked_at TEXT NOT NULL,
    UNIQUE (case_id, evidence_id)
);
CREATE INDEX IF NOT EXISTS idx_blueteam_evidence_case
    ON blueteam_evidence_refs (case_id, id);
CREATE TABLE IF NOT EXISTS blueteam_custody_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    result TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_blueteam_custody_case
    ON blueteam_custody_events (case_id, id);
CREATE TABLE IF NOT EXISTS blueteam_hunts (
    hunt_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    conditions_json TEXT NOT NULL,
    match_mode TEXT NOT NULL DEFAULT 'all',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_run_at TEXT,
    last_match_count INTEGER
);
CREATE TABLE IF NOT EXISTS blueteam_remediations (
    remediation_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'general',
    description TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    privileged_action TEXT NOT NULL DEFAULT '',
    rollback_plan TEXT NOT NULL DEFAULT '',
    recovery_plan TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'proposed',
    proposed_by TEXT NOT NULL,
    approved_by TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT '',
    decided_at TEXT,
    applied_by TEXT NOT NULL DEFAULT '',
    applied_note TEXT NOT NULL DEFAULT '',
    applied_at TEXT,
    verified_by TEXT NOT NULL DEFAULT '',
    verification_note TEXT NOT NULL DEFAULT '',
    verification_result TEXT NOT NULL DEFAULT '',
    verified_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_blueteam_remediations_case
    ON blueteam_remediations (case_id, status);
CREATE TABLE IF NOT EXISTS blueteam_retests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    remediation_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    result TEXT NOT NULL,
    performed_by TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    performed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_blueteam_retests_case
    ON blueteam_retests (case_id, id);
"""


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(
                value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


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


def _choice(value: Any, field: str, choices: tuple[str, ...]) -> str:
    text = _text(value, field).lower()
    if text not in choices:
        raise ValueError(f"{field} must be one of {', '.join(choices)}")
    return text


def _ref_id(value: Any, field: str, *, required: bool = False) -> str:
    text = _text(value, field, required=required)
    if text and not _ID_RE.match(text):
        raise ValueError(
            f"{field} must be letters, digits, dot, dash or underscore")
    return text


def _category(value: Any, field: str = "category") -> str:
    text = _text(value or "unknown", field).lower().replace(" ", "_")
    if not _CATEGORY_RE.match(text):
        raise ValueError(
            f"{field} must be a short code like 'authentication_failure'")
    return text


def _same_person(first: str, second: str) -> bool:
    return bool(first) and first.strip().casefold() == second.strip().casefold()


def _locked(method):
    """Serialize access: the web server shares one service object."""

    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


def _check_events(events: Any) -> list[dict]:
    if events is None:
        return []
    if not isinstance(events, list):
        raise ValueError("events must be a list of records")
    if len(events) > _MAX_EVENTS:
        raise ValueError(
            f"events is too large (over {_MAX_EVENTS} records); "
            "supply a scoped set for this investigation")
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be an object")
    return events


def _event_id(event: dict) -> str:
    return str(event.get("event_id") or event.get("alert_id") or "")


def _event_summary(event: dict) -> dict:
    """Compact, display-ready view of one supplied event/alert."""
    category = record_category(event)
    return {
        "id": _event_id(event) or None,
        "kind": event.get("kind"),
        "timestamp": event.get("timestamp"),
        "title": event.get("title") or event.get("summary") or "",
        "summary": event.get("summary") or event.get("title") or "",
        "severity": event.get("severity"),
        "category": category,
        "source": event.get("source"),
        "system": record_system(event),
        "role": event.get("role"),
        "source_role": event.get("source_role"),
        "destination_role": event.get("destination_role"),
        "protocol": event.get("protocol"),
        "destination_port": event.get("destination_port"),
        "user": event.get("user"),
        "process_name": event.get("process_name"),
        "evidence_event_ids": list(event.get("evidence_event_ids") or []),
        "synthetic": event.get("synthetic") is True,
    }


# ----------------------------------------------------------------------
# Threat hunting: declarative field/operator/value conditions
# ----------------------------------------------------------------------

def validate_hunt_conditions(
    conditions: Any, match_mode: str = "all"
) -> list[dict]:
    """Validate and normalize hunt conditions; no code is accepted.

    Each condition is ``{"field": ..., "operator": ..., "value": ...}``
    with the field and operator from the whitelists. ``value`` must
    be a plain scalar (text, number or boolean), a list of scalars
    for ``in``, and is ignored for ``exists``/``not_exists``.
    """
    if match_mode not in ("all", "any"):
        raise ValueError("match_mode must be 'all' or 'any'")
    if not isinstance(conditions, list) or not conditions:
        raise ValueError("conditions must be a non-empty list")
    if len(conditions) > _MAX_CONDITIONS:
        raise ValueError(
            f"conditions is too long (over {_MAX_CONDITIONS})")
    normalized: list[dict] = []
    for condition in conditions:
        if not isinstance(condition, dict):
            raise ValueError("each condition must be an object")
        field = _choice(condition.get("field"), "field", HUNT_FIELDS)
        operator = _choice(
            condition.get("operator"), "operator", HUNT_OPERATORS)
        value = condition.get("value")
        if operator in ("exists", "not_exists"):
            value = None
        elif operator == "in":
            if not isinstance(value, list) or not value:
                raise ValueError(
                    "value for operator 'in' must be a non-empty list")
            if len(value) > 100:
                raise ValueError("value list is too long (over 100)")
            for item in value:
                _check_scalar(item)
        else:
            _check_scalar(value)
            if operator in ("contains", "startswith", "endswith") \
                    and not isinstance(value, str):
                raise ValueError(
                    f"value for operator '{operator}' must be text")
        normalized.append(
            {"field": field, "operator": operator, "value": value})
    return normalized


def _check_scalar(value: Any) -> None:
    if isinstance(value, bool) or value is None:
        if value is None:
            raise ValueError("value must not be empty")
        return
    if isinstance(value, (int, float)):
        return
    if isinstance(value, str):
        if len(value) > _MAX_TEXT:
            raise ValueError("value is too long")
        return
    raise ValueError("value must be text, a number or true/false")


def _field_value(event: dict, field: str) -> Any:
    if field == "category":
        return record_category(event)
    if field == "summary":
        return event.get("summary") or event.get("title")
    if field == "title":
        return event.get("title") or event.get("summary")
    return event.get(field)


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _values_equal(actual: Any, expected: Any) -> bool:
    if isinstance(actual, bool) or isinstance(expected, bool):
        return actual is expected
    actual_num, expected_num = _as_number(actual), _as_number(expected)
    if actual_num is not None and expected_num is not None:
        return actual_num == expected_num
    return str(actual).strip().casefold() == str(expected).strip().casefold()


def _compare(actual: Any, expected: Any, field: str) -> int | None:
    """-1/0/1 ordering, or None when the pair is not comparable."""
    if field == "severity":
        left = _SEVERITY_RANK.get(str(actual).lower())
        right = _SEVERITY_RANK.get(str(expected).lower())
        if left is None or right is None:
            return None
        return (left > right) - (left < right)
    if field == "timestamp":
        left, right = _parse_time(actual), _parse_time(expected)
        if left is None or right is None:
            return None
        return (left > right) - (left < right)
    left_num, right_num = _as_number(actual), _as_number(expected)
    if left_num is not None and right_num is not None:
        return (left_num > right_num) - (left_num < right_num)
    if isinstance(actual, str) and isinstance(expected, str):
        left, right = actual.casefold(), expected.casefold()
        return (left > right) - (left < right)
    return None


def condition_matches(condition: dict, event: dict) -> bool:
    """Whether one validated condition matches one supplied event.

    A missing field matches only ``not_exists``: unknown is not
    treated as "not equal", so a hunt never claims evidence from
    a field the record does not carry.
    """
    field, operator = condition["field"], condition["operator"]
    actual = _field_value(event, field)
    present = actual is not None and actual != ""
    if operator == "exists":
        return present
    if operator == "not_exists":
        return not present
    if not present:
        return False
    expected = condition.get("value")
    if operator == "eq":
        return _values_equal(actual, expected)
    if operator == "ne":
        return not _values_equal(actual, expected)
    if operator == "in":
        return any(_values_equal(actual, item) for item in expected)
    if operator in ("contains", "startswith", "endswith"):
        haystack = str(actual).casefold()
        needle = str(expected).casefold()
        if operator == "contains":
            return needle in haystack
        if operator == "startswith":
            return haystack.startswith(needle)
        return haystack.endswith(needle)
    ordering = _compare(actual, expected, field)
    if ordering is None:
        return False
    return {
        "gt": ordering > 0,
        "gte": ordering >= 0,
        "lt": ordering < 0,
        "lte": ordering <= 0,
    }[operator]


def run_conditions(
    conditions: Any,
    events: list[dict],
    *,
    match_mode: str = "all",
    limit: int = 200,
) -> dict:
    """Run ad-hoc hunt conditions over supplied events (no storage)."""
    normalized = validate_hunt_conditions(conditions, match_mode)
    checked = _check_events(events)
    if not isinstance(limit, int) or isinstance(limit, bool) \
            or not (1 <= limit <= 1000):
        raise ValueError("limit must be a whole number from 1 to 1000")
    matches = []
    for event in checked:
        results = [condition_matches(c, event) for c in normalized]
        if all(results) if match_mode == "all" else any(results):
            matches.append(event)
    matches.sort(key=lambda e: (str(e.get("timestamp") or ""),
                                _event_id(e)))
    return {
        "conditions": normalized,
        "match_mode": match_mode,
        "total_events": len(checked),
        "match_count": len(matches),
        "matches": deepcopy(matches[:limit]),
        "truncated": len(matches) > limit,
        "basis": "matched against the supplied events only; "
                 "no other records were searched",
    }


# ----------------------------------------------------------------------
# Endpoint / network investigation views over supplied events
# ----------------------------------------------------------------------

def _counts(events: list[dict], key: Callable[[dict], Any]) -> dict:
    counter = Counter()
    for event in events:
        value = key(event)
        counter[str(value) if value not in (None, "") else "not_recorded"] += 1
    return dict(sorted(counter.items(), key=lambda item: (-item[1], item[0])))


def _time_span(events: list[dict]) -> dict:
    times = sorted(
        str(e["timestamp"]) for e in events if e.get("timestamp"))
    return {
        "first_seen": times[0] if times else None,
        "last_seen": times[-1] if times else None,
    }


def _sorted_events(events: list[dict]) -> list[dict]:
    return sorted(
        events,
        key=lambda e: (str(e.get("timestamp") or ""), _event_id(e)))


def endpoint_investigation(
    events: list[dict],
    *,
    role: str | None = None,
    user: str | None = None,
    process_name: str | None = None,
    limit: int = 200,
) -> dict:
    """Aggregate supplied endpoint events (and endpoint alerts).

    Plain ``endpoint_event`` records are the base set; alerts are
    counted separately so an alert never inflates endpoint counts.
    Optional role/user/process filters narrow the set first.
    """
    checked = _check_events(events)
    endpoint = [e for e in checked if e.get("kind") == "endpoint_event"]
    alerts = [e for e in checked if e.get("kind") == "security_alert"]
    if role:
        endpoint = [e for e in endpoint if e.get("role") == role]
    if user:
        endpoint = [e for e in endpoint
                    if str(e.get("user") or "").casefold()
                    == user.casefold()]
    if process_name:
        endpoint = [e for e in endpoint
                    if str(e.get("process_name") or "").casefold()
                    == process_name.casefold()]
    ordered = _sorted_events(endpoint)
    return {
        "view": "endpoint",
        "total_events": len(endpoint),
        "alert_count": len(alerts),
        "filters": {"role": role, "user": user,
                    "process_name": process_name},
        **_time_span(endpoint),
        "by_role": _counts(endpoint, lambda e: e.get("role")),
        "by_event_type": _counts(
            endpoint, lambda e: e.get("event_type") or record_category(e)),
        "by_category": _counts(endpoint, record_category),
        "by_severity": _counts(endpoint, lambda e: e.get("severity")),
        "by_user": _counts(endpoint, lambda e: e.get("user")),
        "by_process": _counts(endpoint, lambda e: e.get("process_name")),
        "by_source": _counts(endpoint, lambda e: e.get("source")),
        "high_or_critical": sum(
            1 for e in endpoint
            if _SEVERITY_RANK.get(str(e.get("severity")), -1)
            >= _SEVERITY_RANK["high"]),
        "timeline": [_event_summary(e) for e in ordered[:limit]],
        "truncated": len(ordered) > limit,
        "basis": "aggregated from supplied endpoint events only",
    }


def network_investigation(
    events: list[dict],
    *,
    role: str | None = None,
    protocol: str | None = None,
    destination_port: int | None = None,
    limit: int = 200,
) -> dict:
    """Aggregate supplied network events into flows and counts.

    A flow groups source role, destination role, protocol and
    destination port, with count and first/last seen, so repeated
    connections read as one line of investigation.
    """
    checked = _check_events(events)
    network = [e for e in checked if e.get("kind") == "network_event"]
    if role:
        network = [e for e in network
                   if role in (e.get("source_role"),
                               e.get("destination_role"))]
    if protocol:
        network = [e for e in network
                   if str(e.get("protocol") or "").casefold()
                   == protocol.casefold()]
    if destination_port is not None:
        if not isinstance(destination_port, int) \
                or isinstance(destination_port, bool) \
                or not (0 <= destination_port <= 65535):
            raise ValueError(
                "destination_port must be a number from 0 to 65535")
        network = [e for e in network
                   if e.get("destination_port") == destination_port]
    flows: dict[tuple, dict] = {}
    for event in _sorted_events(network):
        key = (
            event.get("source_role"), event.get("destination_role"),
            event.get("protocol"), event.get("destination_port"),
        )
        flow = flows.setdefault(key, {
            "source_role": key[0],
            "destination_role": key[1],
            "protocol": key[2],
            "destination_port": key[3],
            "count": 0,
            "first_seen": event.get("timestamp"),
            "last_seen": event.get("timestamp"),
            "severities": {},
            "event_ids": [],
        })
        flow["count"] += 1
        flow["last_seen"] = event.get("timestamp")
        severity = str(event.get("severity") or "not_recorded")
        flow["severities"][severity] = flow["severities"].get(severity, 0) + 1
        if _event_id(event) and len(flow["event_ids"]) < 20:
            flow["event_ids"].append(_event_id(event))
    ordered_flows = sorted(
        flows.values(),
        key=lambda f: (-f["count"], str(f["source_role"]),
                       str(f["destination_role"]),
                       str(f["destination_port"])))
    ordered = _sorted_events(network)
    return {
        "view": "network",
        "total_events": len(network),
        "filters": {"role": role, "protocol": protocol,
                    "destination_port": destination_port},
        **_time_span(network),
        "by_source_role": _counts(network, lambda e: e.get("source_role")),
        "by_destination_role": _counts(
            network, lambda e: e.get("destination_role")),
        "by_protocol": _counts(network, lambda e: e.get("protocol")),
        "by_destination_port": _counts(
            network, lambda e: e.get("destination_port")),
        "by_category": _counts(network, record_category),
        "by_severity": _counts(network, lambda e: e.get("severity")),
        "by_source": _counts(network, lambda e: e.get("source")),
        "flows": ordered_flows[:limit],
        "flow_count": len(ordered_flows),
        "timeline": [_event_summary(e) for e in ordered[:limit]],
        "truncated": len(ordered) > limit or len(ordered_flows) > limit,
        "basis": "aggregated from supplied network events only",
    }


# ----------------------------------------------------------------------
# Defensive recommendations: rule-based by category
# ----------------------------------------------------------------------

# (category keywords, title, action, privileged_action or None,
#  rollback, recovery). Rules match on substrings of the category
# code, so "authentication_failure" and "auth-failures" both hit
# the authentication rule. Privileged entries only ever become
# authorization-gated workflow records.
_RECOMMENDATION_RULES: tuple[tuple, ...] = (
    (
        ("auth", "credential", "brute", "password", "login"),
        "Review and secure the targeted accounts",
        "Confirm which accounts were targeted, force a password "
        "reset and session revocation for affected accounts through "
        "the normal account process, and check for successful "
        "logins after the failures.",
        "account_security_action",
        "Restore the previous account state from the account "
        "record if the reset was made in error.",
        "Re-issue credentials through the normal process so the "
        "exercise account works again.",
    ),
    (
        ("malware", "process", "execution", "file", "ransom"),
        "Isolate and examine the affected endpoint",
        "Request isolation of the affected role system, preserve "
        "evidence by hash before any cleanup, and identify the "
        "process and file involved from endpoint events.",
        "endpoint_isolation",
        "Reconnect the system to the isolated lab network once "
        "the exercise lead agrees it is clean.",
        "Restore the system from a known-good snapshot if "
        "cleanup cannot be trusted.",
    ),
    (
        ("network", "dns", "c2", "command_and_control", "beacon",
         "exfil", "connection", "scan", "recon"),
        "Restrict the suspicious network path",
        "Identify the source and destination roles, protocol and "
        "port from network events, then request a firewall policy "
        "change that blocks only that path inside the lab.",
        "firewall_policy_change",
        "Remove the added policy rule to return to the previous "
        "lab network state.",
        "Re-apply the baseline lab policy if connectivity for "
        "the exercise is broken.",
    ),
    (
        ("privilege", "escalation", "sudo", "admin"),
        "Review privileged access on the affected system",
        "List who holds privileged access, remove access that is "
        "not needed for the exercise, and review sudo/admin "
        "activity around the incident time.",
        "access_restriction",
        "Restore the recorded previous access list.",
        "Re-grant exercise access through the normal approval "
        "process.",
    ),
    (
        ("persistence", "startup", "scheduled", "service_install"),
        "Remove persistence and verify startup state",
        "Check startup entries, scheduled tasks and new services "
        "on the affected system, record what was found as "
        "evidence, and remove entries that are not part of the "
        "exercise baseline.",
        None,
        "Restore removed entries from the recorded baseline if "
        "they were legitimate.",
        "Rebuild the system from a known-good snapshot if the "
        "startup state cannot be trusted.",
    ),
    (
        ("lateral", "movement", "remote_access", "smb", "rdp", "ssh"),
        "Check for lateral movement between roles",
        "Hunt supplied events for the same user or process on "
        "other role systems, and restrict remote access between "
        "roles until the scope is known.",
        "access_restriction",
        "Restore the previous inter-role access rules.",
        "Re-open exercise access paths once scope is confirmed.",
    ),
    (
        ("data", "access", "disclosure", "leak"),
        "Establish what data was accessed",
        "Identify the records or files touched, who accessed "
        "them and whether anything left the lab network; record "
        "impact with its basis instead of assuming the worst or "
        "the best.",
        None,
        "No system change to roll back; correct the record if "
        "the access list changes.",
        "Restore affected data from backup if it was altered.",
    ),
    (
        ("vulnerab", "patch", "exploit", "cve"),
        "Patch or mitigate the exploited weakness",
        "Confirm the vulnerable component and version from the "
        "asset record, apply the vendor fix or a documented "
        "mitigation in the lab, and retest the original finding.",
        None,
        "Revert to the previous version snapshot if the fix "
        "breaks the exercise.",
        "Restore service from snapshot and reschedule the fix "
        "with faculty approval.",
    ),
    (
        ("monitor", "logging", "telemetry", "detection_gap", "blind"),
        "Close the monitoring gap",
        "Check why the activity was not logged or alerted, fix "
        "the collection or rule gap, and replay or re-run a "
        "benign check to prove detection now works.",
        None,
        "Restore the previous logging/rule configuration.",
        "Fall back to manual log collection for the exercise "
        "until collection is repaired.",
    ),
    (
        ("availability", "denial", "dos", "outage", "service_down"),
        "Recover the affected service safely",
        "Confirm the cause before restarting anything, preserve "
        "logs by hash, then request service recovery through "
        "the lab operator and watch for recurrence.",
        "service_recovery",
        "Stop the recovered service if it behaves abnormally.",
        "Restore from the last known-good snapshot if recovery "
        "fails.",
    ),
)

_GENERIC_RECOMMENDATION = (
    "Contain, preserve evidence, then decide",
    "Confirm the scope from supplied events, preserve evidence "
    "by hash, and record root cause and impact with their basis "
    "before proposing a specific fix.",
    None,
    "Undo any change made under this recommendation from its "
    "recorded previous state.",
    "Restore the affected role system from a known-good "
    "snapshot if needed.",
)


def recommendations_for_category(
    category: str,
    *,
    severity: str = "medium",
    evidence_refs: list[str] | None = None,
) -> list[dict]:
    """Rule-based defensive recommendations for one category.

    Every recommendation requires approval by a different person
    and is ``manual/recorded only``; privileged ones name the
    gated action a human would be authorized to perform.
    """
    category = _category(category)
    severity = _choice(severity, "severity", SEVERITIES)
    priority = {
        "critical": "critical", "high": "high",
        "medium": "medium", "low": "low", "info": "low",
    }[severity]
    refs = [str(ref) for ref in (evidence_refs or []) if ref]
    matched = [
        rule for rule in _RECOMMENDATION_RULES
        if any(keyword in category for keyword in rule[0])
    ]
    recommendations: list[dict] = []
    if matched:
        for _keywords, title, action, privileged, rollback, recovery \
                in matched:
            recommendations.append({
                "category": category,
                "title": title,
                "action": action,
                "priority": priority,
                "privileged_action": privileged,
                "approval_required": True,
                "execution": EXECUTION_NOTE,
                "evidence_refs": refs,
                "rollback_plan": rollback,
                "recovery_plan": recovery,
                "basis": "rule-based from the recorded category; "
                         "not a confirmed root cause",
            })
    else:
        title, action, privileged, rollback, recovery = \
            _GENERIC_RECOMMENDATION
        recommendations.append({
            "category": category,
            "title": title,
            "action": action,
            "priority": priority,
            "privileged_action": privileged,
            "approval_required": True,
            "execution": EXECUTION_NOTE,
            "evidence_refs": refs,
            "rollback_plan": rollback,
            "recovery_plan": recovery,
            "basis": "generic rule; category has no specific rule, "
                     "so scope must be confirmed first",
        })
    # Every incident also earns evidence preservation, unless a
    # matched rule already covers it in its action text.
    if not any("evidence" in r["action"].lower()
               for r in recommendations):
        recommendations.append({
            "category": category,
            "title": "Preserve evidence before changing anything",
            "action": "Register the relevant logs or files by "
                      "SHA-256 hash with a custody note before "
                      "remediation changes the system.",
            "priority": priority,
            "privileged_action": None,
            "approval_required": True,
            "execution": EXECUTION_NOTE,
            "evidence_refs": refs,
            "rollback_plan": "Evidence registration is a record; "
                             "nothing on the system changes.",
            "recovery_plan": "Not applicable; evidence stays "
                             "outside the database by hash.",
            "basis": "standing rule for every incident category",
        })
    return recommendations


# ----------------------------------------------------------------------
# BlueTeamService
# ----------------------------------------------------------------------

class BlueTeamService:
    """Analyst queue, investigation and remediation workflow.

    ``db_path`` is the shared platform SQLite file (or any path);
    this service only creates/uses its own ``blueteam_*`` tables.
    ``event_store`` and ``platform`` are optional injected
    collaborators (duck-typed): when present they supply events,
    incidents and evidence records; every method also accepts
    caller-supplied records directly, so the service works with
    plain dicts and no other module. ``clock`` is injectable for
    deterministic tests.
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        event_store: Any = None,
        platform: Any = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" \
                and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.event_store = event_store
        self.platform = platform
        self._clock = clock
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = NORMAL")
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()

    @_locked
    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> "BlueTeamService":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- internal helpers -------------------------------------------

    def _now(self) -> datetime:
        moment = self._clock() if self._clock else datetime.now(timezone.utc)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment

    def _now_text(self) -> str:
        return self._now().isoformat()

    @staticmethod
    def _audit(actor, action, target, result, detail, timestamp=None):
        # Same field names as Platform.audit(...) so the server
        # can pass them straight through.
        return {
            "timestamp": timestamp,
            "actor": actor,
            "action": action,
            "target": target,
            "result": result,
            "detail": detail,
        }

    def _history(self, case_id, actor, action, detail="",
                 from_state="", to_state="", ref_id=""):
        timestamp = self._now_text()
        with self._db:
            self._db.execute(
                "INSERT INTO blueteam_case_events (case_id, timestamp, "
                "actor, action, detail, from_state, to_state, ref_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (case_id, timestamp, actor, action, detail,
                 from_state, to_state, ref_id),
            )
        return timestamp

    def _touch_case(self, case_id: str) -> None:
        with self._db:
            self._db.execute(
                "UPDATE blueteam_cases SET updated_at = ? "
                "WHERE case_id = ?",
                (self._now_text(), case_id),
            )

    @staticmethod
    def _case_record(row: sqlite3.Row) -> dict:
        return {
            "case_id": row["case_id"],
            "id": row["case_id"],
            "incident_id": row["incident_id"] or None,
            "alert_ids": json.loads(row["alert_ids_json"]),
            "alert_id": (json.loads(row["alert_ids_json"]) or [None])[0],
            "exercise_id": row["exercise_id"] or None,
            "instance_id": row["instance_id"] or None,
            "title": row["title"],
            "summary": row["summary"],
            "category": row["category"],
            "severity": row["severity"],
            "severity_rationale": row["severity_rationale"],
            "severity_assessed_by": row["severity_assessed_by"] or None,
            "severity_assessed_at": row["severity_assessed_at"],
            "triage_state": row["triage_state"],
            "status": row["triage_state"],
            "assigned_to": row["assigned_to"] or None,
            "root_cause": row["root_cause"],
            "root_cause_basis": row["root_cause_basis"],
            "impact": row["impact"],
            "impact_basis": row["impact_basis"],
            "recovery_status": row["recovery_status"],
            "recovery_summary": row["recovery_summary"],
            "recovered_by": row["recovered_by"] or None,
            "recovered_at": row["recovered_at"],
            "closure_note": row["closure_note"],
            "synthetic": bool(row["synthetic"]),
            "opened_at": row["opened_at"],
            "created_by": row["created_by"] or None,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "closed_at": row["closed_at"],
            "execution": EXECUTION_NOTE,
        }

    def _case_row(self, case_id: str) -> sqlite3.Row:
        case_id = _ref_id(case_id, "case_id", required=True)
        row = self._db.execute(
            "SELECT * FROM blueteam_cases WHERE case_id = ?",
            (case_id,),
        ).fetchone()
        if row is None:
            # Accept the incident ID as a lookup key too, so the
            # server can route by either identifier.
            row = self._db.execute(
                "SELECT * FROM blueteam_cases WHERE incident_id = ?",
                (case_id,),
            ).fetchone()
        if row is None:
            raise ValueError(f"case {case_id!r} does not exist")
        return row

    def _require_open_case(self, case_id: str) -> sqlite3.Row:
        row = self._case_row(case_id)
        if row["triage_state"] == "closed":
            raise ValueError(
                f"case {row['case_id']} is closed; it cannot be changed")
        return row

    def _priority(self, case: dict, reference: datetime) -> dict:
        """Explainable queue priority: severity + age + ownership."""
        factors: list[dict] = []

        def add(points: int, label: str) -> None:
            factors.append({"factor": label, "points": points})

        severity = case["severity"]
        add(_SEVERITY_POINTS.get(severity, 0), f"severity {severity}")
        opened = _parse_time(case["opened_at"])
        age_hours = None
        if opened is not None:
            age_hours = max(
                0.0, (reference - opened).total_seconds() / 3600)
            if age_hours > 72:
                add(20, "open for over three days")
            elif age_hours > 24:
                add(15, "open for over a day")
            elif age_hours > 4:
                add(10, "open for over four hours")
            elif age_hours > 1:
                add(5, "open for over an hour")
        state = case["triage_state"]
        if state == "new":
            add(10, "not yet triaged")
        elif state == "triaging":
            add(5, "being triaged")
        elif state == "contained":
            add(-5, "contained, awaiting recovery")
        elif state == "recovered":
            add(-15, "recovered, awaiting closure")
        if not case["assigned_to"] and state != "closed":
            add(10, "nobody is assigned yet")
        score = sum(f["points"] for f in factors)
        label = (
            "critical" if score >= 70
            else "high" if score >= 50
            else "medium" if score >= 30
            else "low"
        )
        return {
            "priority_score": score,
            "priority": label,
            "priority_factors": [
                f"{f['factor']} ({f['points']:+d})" for f in factors],
            "priority_factor_details": factors,
            "age_hours": round(age_hours, 2)
            if age_hours is not None else None,
        }

    # -- analyst queue ------------------------------------------------

    @_locked
    def enqueue_incident(
        self,
        incident: dict,
        alert: dict | None = None,
        *,
        actor: str = "system",
    ) -> dict:
        """Add one incident (storage shape) to the analyst queue.

        Idempotent by ``incident_id``: enqueueing the same
        incident again returns the existing case unchanged, so
        the server can sync the queue repeatedly. Severity comes
        from the incident or its linked alert; when neither
        records one the case starts at medium and says so.
        """
        if not isinstance(incident, dict):
            raise ValueError("incident must be an object")
        if alert is not None and not isinstance(alert, dict):
            raise ValueError("alert must be an object")
        actor = _text(actor, "actor")
        incident_id = _ref_id(
            incident.get("incident_id"), "incident_id")
        alert_ids: list[str] = []
        for candidate in (
            incident.get("alert_id"),
            (alert or {}).get("alert_id"),
            (alert or {}).get("event_id"),
        ):
            if candidate and str(candidate) not in alert_ids:
                alert_ids.append(_ref_id(candidate, "alert_id"))
        if not incident_id and not alert_ids:
            raise ValueError(
                "incident needs an incident_id or a linked alert_id")
        if incident_id:
            existing = self._db.execute(
                "SELECT * FROM blueteam_cases WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if existing is not None:
                return self._case_record(existing)
        severity = str(
            incident.get("severity")
            or (alert or {}).get("severity")
            or ""
        ).lower()
        if severity in SEVERITIES:
            rationale = (
                "severity from the incident record"
                if incident.get("severity")
                else "severity from the linked alert")
        else:
            severity = "medium"
            rationale = (
                "no severity recorded on the incident or alert; "
                "started at medium until an analyst assesses it")
        title = _text(
            incident.get("summary") or incident.get("title")
            or (alert or {}).get("title")
            or (alert or {}).get("summary")
            or f"Incident {incident_id or alert_ids[0]}",
            "title",
        )
        category = _category(
            incident.get("category")
            or (record_category(alert) if alert else None)
            or "unknown")
        opened = _parse_time(
            incident.get("created_at") or incident.get("timestamp")
            or (alert or {}).get("timestamp"))
        now = self._now_text()
        case_id = f"BT-CASE-{uuid.uuid4().hex[:12].upper()}"
        assigned = _text(
            incident.get("assigned_to") or "", "assigned_to",
            required=False)
        with self._db:
            self._db.execute(
                "INSERT INTO blueteam_cases (case_id, incident_id, "
                "alert_ids_json, exercise_id, instance_id, title, "
                "summary, category, severity, severity_rationale, "
                "triage_state, assigned_to, synthetic, opened_at, "
                "created_by, created_at, updated_at) VALUES "
                "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?)",
                (
                    case_id, incident_id, json.dumps(alert_ids),
                    _text(incident.get("exercise_id")
                          or (alert or {}).get("exercise_id") or "",
                          "exercise_id", required=False),
                    _text(incident.get("instance_id")
                          or (alert or {}).get("instance_id") or "",
                          "instance_id", required=False),
                    title,
                    _text(incident.get("summary") or "", "summary",
                          required=False),
                    category, severity, rationale, assigned,
                    1 if incident.get("synthetic") is True
                    or (alert or {}).get("synthetic") is True else 0,
                    opened.isoformat() if opened else now,
                    actor, now, now,
                ),
            )
        self._history(
            case_id, actor, "enqueued",
            f"Incident {incident_id or '(no incident id)'} queued "
            f"for triage at severity {severity}.",
            to_state="new", ref_id=incident_id)
        case = self._case_record(self._case_row(case_id))
        case["audit_entry"] = self._audit(
            actor, "blueteam_case_enqueued", case_id, "new",
            f"Incident {incident_id} queued ({EXECUTION_NOTE}).", now)
        return case

    # Short alias matching the queue vocabulary.
    create_case = enqueue_incident

    @_locked
    def sync_queue(
        self,
        incidents: list[dict] | None = None,
        alerts: list[dict] | None = None,
        *,
        actor: str = "system",
    ) -> dict:
        """Enqueue every supplied incident that is not queued yet.

        With no arguments, incidents and alerts come from the
        injected event store (``list_incidents`` / ``query``).
        Returns created/existing counts; safe to run repeatedly.
        """
        if incidents is None:
            if self.event_store is None:
                raise ValueError(
                    "no incidents supplied and no event store "
                    "was injected")
            incidents = self.event_store.list_incidents()
            if alerts is None:
                alerts = self._store_events(kind="security_alert")
        if not isinstance(incidents, list):
            raise ValueError("incidents must be a list")
        alert_by_id = {
            str(a.get("alert_id") or a.get("event_id")): a
            for a in (alerts or []) if isinstance(a, dict)
        }
        created, existing = [], 0
        known = {
            row["incident_id"]
            for row in self._db.execute(
                "SELECT incident_id FROM blueteam_cases "
                "WHERE incident_id <> ''").fetchall()
        }
        for incident in incidents:
            if not isinstance(incident, dict):
                raise ValueError("each incident must be an object")
            alert = alert_by_id.get(str(incident.get("alert_id") or ""))
            case = self.enqueue_incident(incident, alert, actor=actor)
            if case["incident_id"] in known:
                existing += 1
            else:
                created.append(case)
                if case["incident_id"]:
                    known.add(case["incident_id"])
        # Alerts with no incident still need analyst triage: queue
        # each unlinked alert as its own case (idempotent by
        # alert_id through enqueue_incident).
        linked_alert_ids = {
            str(i.get("alert_id")) for i in incidents
            if isinstance(i, dict) and i.get("alert_id")
        }
        queued_alert_ids = {
            str(row[0]) for row in self._db.execute(
                "SELECT alert_ids_json FROM blueteam_cases").fetchall()
        }
        alert_created = 0
        for alert in alerts or []:
            if not isinstance(alert, dict):
                continue
            alert_id = str(alert.get("alert_id")
                           or alert.get("event_id") or "")
            if not alert_id or alert_id in linked_alert_ids:
                continue
            if any(alert_id in blob for blob in queued_alert_ids):
                existing += 1
                continue
            case = self.enqueue_incident(
                {"alert_id": alert_id,
                 "summary": alert.get("title") or alert.get("summary"),
                 "severity": alert.get("severity"),
                 "exercise_id": alert.get("exercise_id"),
                 "instance_id": alert.get("instance_id")},
                alert, actor=actor)
            created.append(case)
            alert_created += 1
        return {
            "created": created,
            "created_count": len(created),
            "existing_count": existing,
            "total": len(incidents),
            "alert_cases_created": alert_created,
        }

    def _store_events(
        self,
        *,
        kind: str | None = None,
        exercise_id: str | None = None,
        instance_id: str | None = None,
    ) -> list[dict]:
        """Page through the injected store's query interface."""
        events: list[dict] = []
        offset = 0
        while len(events) < _MAX_EVENTS:
            batch = self.event_store.query(
                kind=kind, exercise_id=exercise_id,
                instance_id=instance_id, limit=1000, offset=offset)
            events.extend(batch)
            if len(batch) < 1000:
                break
            offset += len(batch)
        return events[:_MAX_EVENTS]

    @_locked
    def queue(
        self,
        *,
        state: str | None = None,
        assigned_to: str | None = None,
        severity: str | None = None,
        instance_id: str | None = None,
        exercise_id: str | None = None,
        include_closed: bool = False,
        limit: int = 200,
        now: Any = None,
    ) -> list[dict]:
        """The analyst queue, most urgent first.

        Priority is severity plus age plus ownership factors
        (see ``priority_factors`` on each case). Closed cases
        are excluded unless asked for.
        """
        if state is not None:
            state = _choice(state, "state", TRIAGE_STATES)
        if severity is not None:
            severity = _choice(severity, "severity", SEVERITIES)
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or not (1 <= limit <= 1000):
            raise ValueError("limit must be a whole number from 1 to 1000")
        clauses: list[str] = []
        params: list[Any] = []
        if state:
            clauses.append("triage_state = ?")
            params.append(state)
        elif not include_closed:
            clauses.append("triage_state <> 'closed'")
        if assigned_to is not None:
            clauses.append("assigned_to = ?")
            params.append(assigned_to)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if instance_id:
            clauses.append("instance_id = ?")
            params.append(instance_id)
        if exercise_id:
            clauses.append("exercise_id = ?")
            params.append(exercise_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._db.execute(
            f"SELECT * FROM blueteam_cases {where}", params).fetchall()
        reference = _parse_time(now) or self._now()
        cases = []
        for row in rows:
            case = self._case_record(row)
            case.update(self._priority(case, reference))
            cases.append(case)
        cases.sort(key=lambda c: (-c["priority_score"],
                                  c["opened_at"], c["case_id"]))
        return cases[:limit]

    # Alias: list_cases reads naturally beside get_case.
    list_cases = queue

    @_locked
    def get_case(
        self, case_id: str, *, include_related: bool = False
    ) -> dict | None:
        """One case by case ID or incident ID, or None."""
        try:
            row = self._case_row(case_id)
        except ValueError:
            return None
        case = self._case_record(row)
        case.update(self._priority(case, self._now()))
        if include_related:
            case["evidence"] = self.evidence_refs(case["case_id"])
            case["remediations"] = self.list_remediations(case["case_id"])
            case["retests"] = self.list_retests(case["case_id"])
            case["history"] = self.case_history(case["case_id"])
        return case

    @_locked
    def case_history(self, case_id: str) -> list[dict]:
        row = self._case_row(case_id)
        rows = self._db.execute(
            "SELECT id, case_id, timestamp, actor, action, detail, "
            "from_state, to_state, ref_id FROM blueteam_case_events "
            "WHERE case_id = ? ORDER BY id",
            (row["case_id"],),
        ).fetchall()
        return [dict(r) for r in rows]

    @_locked
    def link_alert(
        self, case_id: str, alert_id: str, *, actor: str
    ) -> dict:
        """Attach another alert reference to an open case."""
        row = self._require_open_case(case_id)
        actor = _text(actor, "actor")
        alert_id = _ref_id(alert_id, "alert_id", required=True)
        alert_ids = json.loads(row["alert_ids_json"])
        if alert_id in alert_ids:
            raise ValueError(
                f"alert {alert_id!r} is already linked to this case")
        alert_ids.append(alert_id)
        with self._db:
            self._db.execute(
                "UPDATE blueteam_cases SET alert_ids_json = ?, "
                "updated_at = ? WHERE case_id = ?",
                (json.dumps(alert_ids), self._now_text(),
                 row["case_id"]),
            )
        timestamp = self._history(
            row["case_id"], actor, "alert_linked",
            f"Alert {alert_id} linked.", ref_id=alert_id)
        case = self.get_case(row["case_id"])
        case["audit_entry"] = self._audit(
            actor, "blueteam_alert_linked", row["case_id"],
            alert_id, f"Alert {alert_id} linked.", timestamp)
        return case

    # -- triage -------------------------------------------------------

    @_locked
    def assign(
        self,
        case_id: str,
        assigned_to: str,
        *,
        actor: str,
        note: str = "",
    ) -> dict:
        """Assign (or, with empty text early on, unassign) a case."""
        row = self._require_open_case(case_id)
        actor = _text(actor, "actor")
        assigned_to = _text(assigned_to, "assigned_to", required=False)
        note = _text(note, "note", required=False)
        if not assigned_to and row["triage_state"] not in (
                "new", "triaging"):
            raise ValueError(
                "a case being investigated or contained must stay "
                "assigned; assign it to another analyst instead")
        with self._db:
            self._db.execute(
                "UPDATE blueteam_cases SET assigned_to = ?, "
                "updated_at = ? WHERE case_id = ?",
                (assigned_to, self._now_text(), row["case_id"]),
            )
        detail = (
            f"Assigned to {assigned_to}." if assigned_to
            else "Assignment removed.")
        if note:
            detail += f" {note}"
        timestamp = self._history(
            row["case_id"], actor, "assigned", detail)
        case = self.get_case(row["case_id"])
        case["audit_entry"] = self._audit(
            actor, "blueteam_case_assigned", row["case_id"],
            assigned_to or "unassigned", detail, timestamp)
        return case

    @_locked
    def assess_severity(
        self,
        case_id: str,
        severity: str,
        *,
        rationale: str,
        actor: str,
    ) -> dict:
        """Record an analyst severity assessment with its rationale."""
        row = self._require_open_case(case_id)
        severity = _choice(severity, "severity", SEVERITIES)
        rationale = _text(rationale, "rationale")
        actor = _text(actor, "actor")
        now = self._now_text()
        with self._db:
            self._db.execute(
                "UPDATE blueteam_cases SET severity = ?, "
                "severity_rationale = ?, severity_assessed_by = ?, "
                "severity_assessed_at = ?, updated_at = ? "
                "WHERE case_id = ?",
                (severity, rationale, actor, now, now, row["case_id"]),
            )
        detail = (
            f"Severity {row['severity']} -> {severity}: {rationale}")
        timestamp = self._history(
            row["case_id"], actor, "severity_assessed", detail)
        case = self.get_case(row["case_id"])
        case["audit_entry"] = self._audit(
            actor, "blueteam_severity_assessed", row["case_id"],
            severity, detail, timestamp)
        return case

    @_locked
    def transition(
        self,
        case_id: str,
        to_state: str,
        *,
        actor: str,
        note: str = "",
    ) -> dict:
        """Move a case through the triage lifecycle, with gates.

        Gates: investigating needs an assignee; contained and
        closed need a note; recovered needs a recorded recovery
        summary; closed is only reachable from triaging (not an
        incident) or recovered, and not while remediation work
        is still proposed, approved, applied-but-unverified or
        failed verification.
        """
        row = self._case_row(case_id)
        actor = _text(actor, "actor")
        note = _text(note, "note", required=False)
        to_state = _choice(to_state, "to_state", TRIAGE_STATES)
        from_state = row["triage_state"]
        if to_state == from_state:
            raise ValueError(f"case is already {from_state}")
        allowed = TRIAGE_TRANSITIONS[from_state]
        if to_state not in allowed:
            raise ValueError(
                f"case is {from_state}; it cannot move to {to_state}"
                + (f" (allowed: {', '.join(allowed)})" if allowed
                   else " (closed is final)"))
        if to_state == "investigating" and not row["assigned_to"]:
            raise ValueError(
                "assign an analyst before investigating, so the "
                "work has an owner")
        if to_state == "contained" and not note:
            raise ValueError(
                "a containment note is required: what was done, "
                "by whom, through which approved record")
        if to_state == "recovered" and not (
                row["recovery_summary"] or note):
            raise ValueError(
                "record the recovery summary first "
                "(record_recovery), then mark recovered")
        if to_state == "closed":
            if not note:
                raise ValueError(
                    "a closure note is required before a case "
                    "can be closed")
            open_work = self._db.execute(
                "SELECT COUNT(*) AS n FROM blueteam_remediations "
                "WHERE case_id = ? AND status IN ('proposed', "
                "'approved', 'applied', 'verification_failed')",
                (row["case_id"],),
            ).fetchone()["n"]
            if open_work:
                raise ValueError(
                    f"{open_work} remediation record(s) are still "
                    "open; verify or reject them before closing")
        now = self._now_text()
        updates = {"triage_state": to_state, "updated_at": now}
        if to_state == "recovered" and note and not row["recovery_summary"]:
            updates["recovery_summary"] = note
            updates["recovery_status"] = "recovered"
            updates["recovered_by"] = actor
            updates["recovered_at"] = now
        if to_state == "closed":
            updates["closure_note"] = note
            updates["closed_at"] = now
        assignments = ", ".join(f"{column} = ?" for column in updates)
        with self._db:
            self._db.execute(
                f"UPDATE blueteam_cases SET {assignments} "
                "WHERE case_id = ?",
                (*updates.values(), row["case_id"]),
            )
        detail = note or f"Moved {from_state} -> {to_state}."
        timestamp = self._history(
            row["case_id"], actor, "triage_transition", detail,
            from_state=from_state, to_state=to_state)
        case = self.get_case(row["case_id"])
        case["audit_entry"] = self._audit(
            actor, "blueteam_case_transition", row["case_id"],
            to_state, detail, timestamp)
        return case

    @_locked
    def add_note(
        self,
        case_id: str,
        *,
        actor: str,
        note: str,
        timestamp: str | None = None,
    ) -> dict:
        """Add an analyst note to the case timeline.

        ``timestamp`` may record when something actually happened
        (for example during reconstruction); it defaults to now.
        """
        row = self._require_open_case(case_id)
        actor = _text(actor, "actor")
        note = _text(note, "note")
        when = self._now_text()
        if timestamp is not None:
            parsed = _parse_time(timestamp)
            if parsed is None:
                raise ValueError(
                    "timestamp must be an ISO 8601 timestamp")
            when = parsed.isoformat()
        with self._db:
            self._db.execute(
                "INSERT INTO blueteam_case_events (case_id, timestamp, "
                "actor, action, detail) VALUES (?, ?, ?, 'note', ?)",
                (row["case_id"], when, actor, note),
            )
        self._touch_case(row["case_id"])
        case = self.get_case(row["case_id"])
        case["audit_entry"] = self._audit(
            actor, "blueteam_case_note", row["case_id"], "note",
            note, when)
        return case

    # -- root cause, impact, recovery --------------------------------

    @_locked
    def record_root_cause(
        self,
        case_id: str,
        *,
        root_cause: str,
        basis: str,
        actor: str,
        impact: str = "",
        impact_basis: str | None = None,
    ) -> dict:
        """Record root cause (and optionally impact) with basis.

        ``confirmed`` requires at least one linked evidence
        reference carrying a SHA-256 hash; without that, record
        it as suspected or unverified.
        """
        row = self._require_open_case(case_id)
        root_cause = _text(root_cause, "root_cause")
        basis = _choice(basis, "basis", BASES)
        actor = _text(actor, "actor")
        impact = _text(impact, "impact", required=False)
        if basis == "confirmed":
            hashed = self._db.execute(
                "SELECT COUNT(*) AS n FROM blueteam_evidence_refs "
                "WHERE case_id = ? AND sha256 <> ''",
                (row["case_id"],),
            ).fetchone()["n"]
            if not hashed:
                raise ValueError(
                    "a confirmed root cause needs at least one "
                    "linked evidence reference with a SHA-256 "
                    "hash; link evidence first or record it as "
                    "suspected/unverified")
        updates: dict[str, Any] = {
            "root_cause": root_cause,
            "root_cause_basis": basis,
            "updated_at": self._now_text(),
        }
        if impact:
            updates["impact"] = impact
            updates["impact_basis"] = _choice(
                impact_basis or basis, "impact_basis", BASES)
        assignments = ", ".join(f"{column} = ?" for column in updates)
        with self._db:
            self._db.execute(
                f"UPDATE blueteam_cases SET {assignments} "
                "WHERE case_id = ?",
                (*updates.values(), row["case_id"]),
            )
        detail = f"Root cause ({basis}): {root_cause}"
        if impact:
            detail += f" Impact ({updates['impact_basis']}): {impact}"
        timestamp = self._history(
            row["case_id"], actor, "root_cause_recorded", detail)
        case = self.get_case(row["case_id"])
        case["audit_entry"] = self._audit(
            actor, "blueteam_root_cause", row["case_id"], basis,
            detail, timestamp)
        return case

    @_locked
    def record_impact(
        self,
        case_id: str,
        *,
        impact: str,
        basis: str,
        actor: str,
    ) -> dict:
        """Record impact separately, with its own basis."""
        row = self._require_open_case(case_id)
        impact = _text(impact, "impact")
        basis = _choice(basis, "basis", BASES)
        actor = _text(actor, "actor")
        with self._db:
            self._db.execute(
                "UPDATE blueteam_cases SET impact = ?, "
                "impact_basis = ?, updated_at = ? WHERE case_id = ?",
                (impact, basis, self._now_text(), row["case_id"]),
            )
        detail = f"Impact ({basis}): {impact}"
        timestamp = self._history(
            row["case_id"], actor, "impact_recorded", detail)
        case = self.get_case(row["case_id"])
        case["audit_entry"] = self._audit(
            actor, "blueteam_impact", row["case_id"], basis,
            detail, timestamp)
        return case

    @_locked
    def record_recovery(
        self,
        case_id: str,
        *,
        summary: str,
        actor: str,
        status: str = "recovered",
    ) -> dict:
        """Record recovery work; does not itself change triage.

        Allowed while contained or recovered. Marking the case
        recovered is the separate ``transition`` step, so the
        record and the state change stay auditable apart.
        """
        row = self._require_open_case(case_id)
        if row["triage_state"] not in ("contained", "recovered"):
            raise ValueError(
                f"case is {row['triage_state']}; recovery is "
                "recorded once the case is contained")
        summary = _text(summary, "summary")
        actor = _text(actor, "actor")
        status = _choice(
            status, "status",
            ("in_progress", "recovered", "failed"))
        now = self._now_text()
        with self._db:
            self._db.execute(
                "UPDATE blueteam_cases SET recovery_status = ?, "
                "recovery_summary = ?, recovered_by = ?, "
                "recovered_at = ?, updated_at = ? WHERE case_id = ?",
                (status, summary, actor,
                 now if status == "recovered" else None,
                 now, row["case_id"]),
            )
        detail = f"Recovery ({status}): {summary}"
        timestamp = self._history(
            row["case_id"], actor, "recovery_recorded", detail)
        case = self.get_case(row["case_id"])
        case["audit_entry"] = self._audit(
            actor, "blueteam_recovery", row["case_id"], status,
            detail, timestamp)
        return case

    # -- evidence references and custody ------------------------------

    def _platform_evidence(self, evidence_id: str) -> dict | None:
        if self.platform is None:
            return None
        try:
            records = self.platform.list_evidence()
        except Exception:
            return None
        for record in records or []:
            if evidence_id in (record.get("evidence_id"),
                               record.get("id")):
                return record
        return None

    @_locked
    def link_evidence(
        self,
        case_id: str,
        evidence: dict | str,
        *,
        actor: str,
        custody_note: str = "",
    ) -> dict:
        """Link an evidence reference (platform shape) to a case.

        ``evidence`` is a platform evidence dict
        (``evidence_id``/``id``, ``name``, ``sha256``, ...) or a
        bare evidence ID, resolved against the injected platform
        when present. Content stays outside the database; only
        the hash and custody state are referenced. A reference
        without a hash is kept but flagged ``hash_missing`` so
        nobody mistakes it for verified evidence.
        """
        row = self._require_open_case(case_id)
        actor = _text(actor, "actor")
        custody_note = _text(custody_note, "custody_note", required=False)
        if isinstance(evidence, str):
            evidence_id = _ref_id(evidence, "evidence_id", required=True)
            record = self._platform_evidence(evidence_id) or {}
        elif isinstance(evidence, dict):
            record = evidence
            evidence_id = _ref_id(
                record.get("evidence_id") or record.get("id"),
                "evidence_id", required=True)
        else:
            raise ValueError("evidence must be an object or an ID text")
        sha256 = _text(record.get("sha256") or "", "sha256",
                       required=False).lower()
        if sha256 and not _SHA256_RE.match(sha256):
            raise ValueError(
                "sha256 must be 64 hexadecimal characters")
        name = _text(record.get("name") or record.get("title") or "",
                     "name", required=False)
        custody_status = "registered" if sha256 else "hash_missing"
        now = self._now_text()
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO blueteam_evidence_refs (case_id, "
                    "evidence_id, name, sha256, custody_status, "
                    "custody_note, linked_by, linked_at) VALUES "
                    "(?, ?, ?, ?, ?, ?, ?, ?)",
                    (row["case_id"], evidence_id, name, sha256,
                     custody_status, custody_note, actor, now),
                )
        except sqlite3.IntegrityError:
            raise ValueError(
                f"evidence {evidence_id!r} is already linked "
                "to this case") from None
        self._custody_event(
            row["case_id"], evidence_id, actor, "linked",
            custody_status,
            custody_note or (
                "linked by SHA-256 hash; content stays outside "
                "the database" if sha256 else
                "linked by ID only; no hash recorded yet"))
        self._history(
            row["case_id"], actor, "evidence_linked",
            f"Evidence {evidence_id} linked ({custody_status}).",
            ref_id=evidence_id)
        self._touch_case(row["case_id"])
        reference = self._evidence_ref(row["case_id"], evidence_id)
        reference["audit_entry"] = self._audit(
            actor, "blueteam_evidence_linked", evidence_id,
            custody_status,
            f"Linked to case {row['case_id']}.", now)
        return reference

    def _custody_event(self, case_id, evidence_id, actor, action,
                       result, detail):
        with self._db:
            self._db.execute(
                "INSERT INTO blueteam_custody_events (case_id, "
                "evidence_id, timestamp, actor, action, result, "
                "detail) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (case_id, evidence_id, self._now_text(), actor,
                 action, result, detail),
            )

    @staticmethod
    def _evidence_record(row: sqlite3.Row) -> dict:
        return {
            "case_id": row["case_id"],
            "evidence_id": row["evidence_id"],
            "id": row["evidence_id"],
            "name": row["name"],
            "sha256": row["sha256"] or None,
            "hash_recorded": bool(row["sha256"]),
            "custody_status": row["custody_status"],
            "custody_note": row["custody_note"],
            "linked_by": row["linked_by"] or None,
            "linked_at": row["linked_at"],
        }

    def _evidence_ref(self, case_id: str, evidence_id: str) -> dict:
        row = self._db.execute(
            "SELECT * FROM blueteam_evidence_refs "
            "WHERE case_id = ? AND evidence_id = ?",
            (case_id, evidence_id),
        ).fetchone()
        if row is None:
            raise ValueError(
                f"evidence {evidence_id!r} is not linked to "
                f"case {case_id}")
        return self._evidence_record(row)

    @_locked
    def evidence_refs(self, case_id: str) -> list[dict]:
        row = self._case_row(case_id)
        rows = self._db.execute(
            "SELECT * FROM blueteam_evidence_refs WHERE case_id = ? "
            "ORDER BY id",
            (row["case_id"],),
        ).fetchall()
        return [self._evidence_record(r) for r in rows]

    @_locked
    def custody_history(self, case_id: str) -> list[dict]:
        row = self._case_row(case_id)
        rows = self._db.execute(
            "SELECT id, case_id, evidence_id, timestamp, actor, "
            "action, result, detail FROM blueteam_custody_events "
            "WHERE case_id = ? ORDER BY id",
            (row["case_id"],),
        ).fetchall()
        return [dict(r) for r in rows]

    @_locked
    def record_custody(
        self,
        case_id: str,
        evidence_id: str,
        *,
        actor: str,
        action: str,
        note: str = "",
        verified_sha256: str | None = None,
    ) -> dict:
        """Record a custody step for linked evidence.

        With ``verified_sha256`` the supplied hash is compared
        with the registered hash: a match records ``verified``;
        a mismatch records ``verify_failed`` first, then raises,
        so the failed attempt is never lost.
        """
        row = self._require_open_case(case_id)
        actor = _text(actor, "actor")
        action = _choice(action, "action", CUSTODY_ACTIONS)
        note = _text(note, "note", required=False)
        evidence_id = _ref_id(evidence_id, "evidence_id", required=True)
        reference = self._evidence_ref(row["case_id"], evidence_id)
        result = action
        detail = note
        if verified_sha256 is not None:
            supplied = _text(verified_sha256, "verified_sha256").lower()
            if not _SHA256_RE.match(supplied):
                raise ValueError(
                    "verified_sha256 must be 64 hexadecimal characters")
            if not reference["sha256"]:
                raise ValueError(
                    "no registered hash to verify against; link "
                    "the evidence with its SHA-256 first")
            if supplied == reference["sha256"]:
                action, result = "verified", "hash_match"
                detail = note or "content hash matches the registered hash"
            else:
                self._custody_event(
                    row["case_id"], evidence_id, actor,
                    "verify_failed", "hash_mismatch",
                    "content hash does not match the registered hash")
                with self._db:
                    self._db.execute(
                        "UPDATE blueteam_evidence_refs SET "
                        "custody_status = 'verify_failed' "
                        "WHERE case_id = ? AND evidence_id = ?",
                        (row["case_id"], evidence_id),
                    )
                raise ValueError(
                    "content hash does not match the registered "
                    "hash; the failed verification was recorded")
        status_by_action = {
            "verified": "verified",
            "verify_failed": "verify_failed",
            "transferred": "transferred",
            "released": "released",
        }
        if action in status_by_action:
            with self._db:
                self._db.execute(
                    "UPDATE blueteam_evidence_refs SET "
                    "custody_status = ?, custody_note = ? "
                    "WHERE case_id = ? AND evidence_id = ?",
                    (status_by_action[action],
                     note or reference["custody_note"],
                     row["case_id"], evidence_id),
                )
        self._custody_event(
            row["case_id"], evidence_id, actor, action, result,
            detail or action)
        self._touch_case(row["case_id"])
        updated = self._evidence_ref(row["case_id"], evidence_id)
        updated["audit_entry"] = self._audit(
            actor, "blueteam_evidence_custody", evidence_id, result,
            detail or action, self._now_text())
        return updated

    # -- investigation views and timeline -----------------------------

    def _resolve_events(
        self, events: list[dict] | None, case: dict | None
    ) -> list[dict]:
        if events is not None:
            return _check_events(events)
        if self.event_store is None:
            return []
        return self._store_events(
            exercise_id=(case or {}).get("exercise_id"),
            instance_id=(case or {}).get("instance_id"))

    @_locked
    def investigation(
        self,
        case_id: str,
        events: list[dict] | None = None,
    ) -> dict:
        """Endpoint + network views for one case over supplied events.

        Events come from the argument, or from the injected
        store scoped to the case exercise/instance. Alerts in
        the set that match the case alert IDs are listed as the
        case alerts; other alerts are counted, not hidden.
        """
        row = self._case_row(case_id)
        case = self._case_record(row)
        supplied = self._resolve_events(events, case)
        alerts = [e for e in supplied
                  if e.get("kind") == "security_alert"]
        case_alerts = [
            _event_summary(e) for e in _sorted_events(alerts)
            if _event_id(e) in case["alert_ids"]
        ]
        endpoint = endpoint_investigation(supplied)
        network = network_investigation(supplied)
        categories = _counts(
            [e for e in supplied
             if e.get("kind") in ("endpoint_event", "network_event",
                                  "security_alert")],
            record_category)
        return {
            "case_id": case["case_id"],
            "incident_id": case["incident_id"],
            "alert_ids": case["alert_ids"],
            "supplied_events": len(supplied),
            "case_alerts": case_alerts,
            "other_alert_count": len(alerts) - len(case_alerts),
            "by_category": categories,
            "endpoint": endpoint,
            "network": network,
            "basis": "aggregated from the supplied events only; "
                     "absence here is not proof nothing happened",
            "execution": EXECUTION_NOTE,
        }

    @_locked
    def case_timeline(
        self,
        case_id: str,
        events: list[dict] | None = None,
    ) -> dict:
        """Merged incident timeline for one case.

        Case history, custody steps, remediation milestones and
        retests from this service, plus supplied events/alerts
        (caller-scoped; from the injected store when omitted).
        Entries are chronological; undated entries sort last and
        are flagged instead of being given an invented time.
        """
        row = self._case_row(case_id)
        case = self._case_record(row)
        entries: list[dict] = []

        def add(timestamp, entry_type, title, detail="",
                actor=None, ref_id=None, severity=None):
            entries.append({
                "timestamp": timestamp,
                "timestamp_status": (
                    "recorded" if _parse_time(timestamp)
                    else "missing"),
                "type": entry_type,
                "title": title,
                "detail": detail,
                "actor": actor,
                "ref_id": ref_id,
                "severity": severity,
            })

        for item in self.case_history(case["case_id"]):
            add(item["timestamp"], "case",
                item["action"].replace("_", " "),
                item["detail"], actor=item["actor"] or None,
                ref_id=item["ref_id"] or case["case_id"])
        for item in self.custody_history(case["case_id"]):
            add(item["timestamp"], "custody",
                f"evidence {item['action']}",
                item["detail"], actor=item["actor"],
                ref_id=item["evidence_id"])
        for item in self.list_remediations(case["case_id"]):
            add(item["created_at"], "remediation",
                f"remediation proposed: {item['title']}",
                item["description"], actor=item["proposed_by"],
                ref_id=item["remediation_id"])
            if item["decided_at"]:
                decision = ("rejected" if item["status"] == "rejected"
                            else "approved")
                add(item["decided_at"], "remediation",
                    f"remediation {decision}: {item['title']}",
                    item["decision_note"], actor=item["approved_by"],
                    ref_id=item["remediation_id"])
            if item["applied_at"]:
                add(item["applied_at"], "remediation",
                    f"remediation applied (recorded): {item['title']}",
                    item["applied_note"], actor=item["applied_by"],
                    ref_id=item["remediation_id"])
            if item["verified_at"]:
                add(item["verified_at"], "remediation",
                    f"remediation verification "
                    f"{item['verification_result']}: {item['title']}",
                    item["verification_note"],
                    actor=item["verified_by"],
                    ref_id=item["remediation_id"])
        for item in self.list_retests(case["case_id"]):
            add(item["performed_at"], "retest",
                f"retest {item['result']}: {item['title']}",
                item["note"], actor=item["performed_by"],
                ref_id=item["remediation_id"] or case["case_id"])
        supplied = self._resolve_events(events, case) \
            if events is not None or self.event_store is not None \
            else []
        for event in supplied:
            summary = _event_summary(event)
            add(summary["timestamp"],
                "alert" if event.get("kind") == "security_alert"
                else "event",
                summary["title"] or summary["kind"] or "event",
                summary["summary"], ref_id=summary["id"],
                severity=summary["severity"])
        entries.sort(key=lambda e: (
            _parse_time(e["timestamp"]) is None,
            _parse_time(e["timestamp"]) or datetime.max.replace(
                tzinfo=timezone.utc),
            e["type"], str(e["ref_id"] or "")))
        return {
            "case_id": case["case_id"],
            "incident_id": case["incident_id"],
            "entries": entries,
            "entry_count": len(entries),
            "supplied_events": len(supplied),
            "basis": "case records plus supplied events only",
        }

    # -- threat hunting ------------------------------------------------

    @staticmethod
    def _hunt_record(row: sqlite3.Row) -> dict:
        return {
            "hunt_id": row["hunt_id"],
            "id": row["hunt_id"],
            "name": row["name"],
            "description": row["description"],
            "conditions": json.loads(row["conditions_json"]),
            "match_mode": row["match_mode"],
            "created_by": row["created_by"] or None,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "last_run_at": row["last_run_at"],
            "last_match_count": row["last_match_count"],
        }

    @_locked
    def create_hunt(
        self,
        data: dict,
        *,
        actor: str,
    ) -> dict:
        """Save a declarative hunt query for reuse.

        ``data``: ``name``, optional ``description``,
        ``conditions`` (field/operator/value list) and
        ``match_mode`` (``all``/``any``). Fields and operators
        are whitelisted; no code or regex is stored or run.
        """
        if not isinstance(data, dict):
            raise ValueError("hunt data must be an object")
        actor = _text(actor, "actor")
        name = _text(data.get("name"), "name")
        description = _text(data.get("description") or "",
                            "description", required=False)
        match_mode = _choice(data.get("match_mode") or "all",
                             "match_mode", ("all", "any"))
        conditions = validate_hunt_conditions(
            data.get("conditions"), match_mode)
        hunt_id = _ref_id(data.get("hunt_id") or "", "hunt_id") \
            or f"BT-HUNT-{uuid.uuid4().hex[:12].upper()}"
        now = self._now_text()
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO blueteam_hunts (hunt_id, name, "
                    "description, conditions_json, match_mode, "
                    "created_by, created_at, updated_at) VALUES "
                    "(?, ?, ?, ?, ?, ?, ?, ?)",
                    (hunt_id, name, description,
                     json.dumps(conditions, sort_keys=True),
                     match_mode, actor, now, now),
                )
        except sqlite3.IntegrityError:
            raise ValueError(
                f"hunt {hunt_id!r} already exists") from None
        hunt = self.get_hunt(hunt_id)
        hunt["audit_entry"] = self._audit(
            actor, "blueteam_hunt_created", hunt_id, "saved",
            f"Hunt {name!r} saved with {len(conditions)} "
            f"condition(s), match {match_mode}.", now)
        return hunt

    save_hunt = create_hunt

    @_locked
    def get_hunt(self, hunt_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT * FROM blueteam_hunts WHERE hunt_id = ?",
            (_ref_id(hunt_id, "hunt_id", required=True),),
        ).fetchone()
        return self._hunt_record(row) if row else None

    @_locked
    def list_hunts(self) -> list[dict]:
        rows = self._db.execute(
            "SELECT * FROM blueteam_hunts ORDER BY created_at, hunt_id"
        ).fetchall()
        return [self._hunt_record(r) for r in rows]

    @_locked
    def delete_hunt(self, hunt_id: str, *, actor: str) -> bool:
        actor = _text(actor, "actor")
        hunt_id = _ref_id(hunt_id, "hunt_id", required=True)
        with self._db:
            cursor = self._db.execute(
                "DELETE FROM blueteam_hunts WHERE hunt_id = ?",
                (hunt_id,))
        return cursor.rowcount > 0

    @_locked
    def run_hunt(
        self,
        hunt_id: str,
        events: list[dict] | None = None,
        *,
        limit: int = 200,
    ) -> dict:
        """Run a saved hunt over supplied (or stored) events."""
        hunt = self.get_hunt(hunt_id)
        if hunt is None:
            raise ValueError(f"hunt {hunt_id!r} does not exist")
        supplied = self._resolve_events(events, None)
        result = run_conditions(
            hunt["conditions"], supplied,
            match_mode=hunt["match_mode"], limit=limit)
        now = self._now_text()
        with self._db:
            self._db.execute(
                "UPDATE blueteam_hunts SET last_run_at = ?, "
                "last_match_count = ? WHERE hunt_id = ?",
                (now, result["match_count"], hunt["hunt_id"]),
            )
        result["hunt"] = self.get_hunt(hunt["hunt_id"])
        result["hunt_id"] = hunt["hunt_id"]
        result["executed_at"] = now
        return result

    # -- defensive recommendations --------------------------------------

    @_locked
    def defensive_recommendations(
        self,
        case_id: str | None = None,
        *,
        category: str | None = None,
        severity: str | None = None,
        events: list[dict] | None = None,
    ) -> list[dict]:
        """Rule-based recommendations for a case and/or categories.

        Categories come from the case, the explicit argument and
        the supplied events (most frequent first, capped), so a
        recommendation always traces to a recorded category.
        """
        categories: list[tuple[str, str, list[str]]] = []
        if case_id:
            row = self._case_row(case_id)
            case = self._case_record(row)
            categories.append((
                case["category"],
                severity or case["severity"],
                list(case["alert_ids"])))
        if category:
            categories.append((
                _category(category), severity or "medium", []))
        if events:
            checked = _check_events(events)
            by_category: dict[str, list[dict]] = {}
            for event in checked:
                name = record_category(event)
                if name:
                    by_category.setdefault(_category(name), []).append(event)
            ranked = sorted(
                by_category.items(),
                key=lambda item: (-len(item[1]), item[0]))[:5]
            for name, grouped in ranked:
                worst = max(
                    (str(e.get("severity") or "info") for e in grouped),
                    key=lambda s: _SEVERITY_RANK.get(s, -1))
                categories.append((
                    name,
                    severity or (worst if worst in SEVERITIES
                                 else "medium"),
                    [_event_id(e) for e in grouped[:5] if _event_id(e)]))
        if not categories:
            raise ValueError(
                "give a case_id, a category or events to base "
                "recommendations on")
        recommendations: list[dict] = []
        seen: set[tuple[str, str]] = set()
        for name, level, refs in categories:
            for recommendation in recommendations_for_category(
                    name, severity=level, evidence_refs=refs):
                key = (recommendation["category"],
                       recommendation["title"])
                if key not in seen:
                    seen.add(key)
                    recommendations.append(recommendation)
        return recommendations

    # -- remediation workflow --------------------------------------------

    @staticmethod
    def _remediation_record(row: sqlite3.Row) -> dict:
        privileged = row["privileged_action"] or None
        return {
            "remediation_id": row["remediation_id"],
            "id": row["remediation_id"],
            "case_id": row["case_id"],
            "title": row["title"],
            "category": row["category"],
            "description": row["description"],
            "target": row["target"],
            "privileged_action": privileged,
            "privileged": privileged is not None,
            "approval_required": True,
            "execution": EXECUTION_NOTE,
            "authorization_note": (
                "authorization-gated workflow record only; "
                "approval authorizes a human to act through the "
                "normal lab process, nothing is executed here"
                if privileged else
                "manual/recorded only; a human does the work "
                "and records the result"),
            "rollback_plan": row["rollback_plan"],
            "recovery_plan": row["recovery_plan"],
            "status": row["status"],
            "proposed_by": row["proposed_by"],
            "approved_by": row["approved_by"] or None,
            "decision_note": row["decision_note"],
            "decided_at": row["decided_at"],
            "applied_by": row["applied_by"] or None,
            "applied_note": row["applied_note"],
            "applied_at": row["applied_at"],
            "verified_by": row["verified_by"] or None,
            "verification_note": row["verification_note"],
            "verification_result": row["verification_result"] or None,
            "verified_at": row["verified_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _remediation_row(self, remediation_id: str) -> sqlite3.Row:
        remediation_id = _ref_id(
            remediation_id, "remediation_id", required=True)
        row = self._db.execute(
            "SELECT * FROM blueteam_remediations "
            "WHERE remediation_id = ?",
            (remediation_id,),
        ).fetchone()
        if row is None:
            raise ValueError(
                f"remediation {remediation_id!r} does not exist")
        return row

    @_locked
    def propose_remediation(
        self,
        case_id: str,
        data: dict,
        *,
        proposed_by: str,
    ) -> dict:
        """Propose remediation; it does nothing until approved.

        ``data`` accepts a defensive-recommendation dict as-is
        (title/action/category/privileged_action/rollback_plan/
        recovery_plan) or plain fields (title/description).
        Privileged actions must name one of
        :data:`PRIVILEGED_ACTIONS` and stay workflow records.
        """
        row = self._require_open_case(case_id)
        if not isinstance(data, dict):
            raise ValueError("remediation data must be an object")
        proposed_by = _text(proposed_by, "proposed_by")
        title = _text(data.get("title"), "title")
        description = _text(
            data.get("description") or data.get("action") or "",
            "description", required=False)
        category = _category(data.get("category") or row["category"])
        privileged = data.get("privileged_action")
        if privileged:
            privileged = _choice(
                privileged, "privileged_action", PRIVILEGED_ACTIONS)
        else:
            privileged = ""
        if data.get("execution") not in (None, EXECUTION_NOTE):
            raise ValueError(
                f"execution must be {EXECUTION_NOTE!r}; "
                "autonomous execution is not supported")
        remediation_id = (
            _ref_id(data.get("remediation_id") or "", "remediation_id")
            or f"BT-REM-{uuid.uuid4().hex[:12].upper()}")
        now = self._now_text()
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO blueteam_remediations "
                    "(remediation_id, case_id, title, category, "
                    "description, target, privileged_action, "
                    "rollback_plan, recovery_plan, status, "
                    "proposed_by, created_at, updated_at) VALUES "
                    "(?, ?, ?, ?, ?, ?, ?, ?, ?, 'proposed', ?, ?, ?)",
                    (
                        remediation_id, row["case_id"], title, category,
                        description,
                        _text(data.get("target") or "", "target",
                              required=False),
                        privileged,
                        _text(data.get("rollback_plan") or "",
                              "rollback_plan", required=False),
                        _text(data.get("recovery_plan") or "",
                              "recovery_plan", required=False),
                        proposed_by, now, now,
                    ),
                )
        except sqlite3.IntegrityError:
            raise ValueError(
                f"remediation {remediation_id!r} already exists"
            ) from None
        detail = (
            f"Remediation proposed: {title}"
            + (f" (privileged: {privileged}, workflow record only)"
               if privileged else ""))
        timestamp = self._history(
            row["case_id"], proposed_by, "remediation_proposed",
            detail, ref_id=remediation_id)
        record = self.get_remediation(remediation_id)
        record["audit_entry"] = self._audit(
            proposed_by, "blueteam_remediation_proposed",
            remediation_id, "proposed", detail, timestamp)
        return record

    @_locked
    def get_remediation(self, remediation_id: str) -> dict | None:
        try:
            row = self._remediation_row(remediation_id)
        except ValueError:
            return None
        return self._remediation_record(row)

    @_locked
    def list_remediations(
        self,
        case_id: str | None = None,
        *,
        status: str | None = None,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[Any] = []
        if case_id:
            clauses.append("case_id = ?")
            params.append(self._case_row(case_id)["case_id"])
        if status is not None:
            clauses.append("status = ?")
            params.append(_choice(status, "status",
                                  REMEDIATION_STATUSES))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._db.execute(
            f"SELECT * FROM blueteam_remediations {where} "
            "ORDER BY created_at, remediation_id",
            params,
        ).fetchall()
        return [self._remediation_record(r) for r in rows]

    def _decide_remediation(self, remediation_id, approver, note,
                            *, approve: bool) -> dict:
        row = self._remediation_row(remediation_id)
        approver = _text(approver, "approver")
        note = _text(note, "note", required=False)
        if row["status"] != "proposed":
            raise ValueError(
                f"remediation is {row['status']}; only a proposed "
                "remediation can be decided")
        if _same_person(approver, row["proposed_by"]):
            raise ValueError(
                "the approver must be a different person from "
                "the proposer; self-approval is not allowed")
        status = "approved" if approve else "rejected"
        now = self._now_text()
        with self._db:
            self._db.execute(
                "UPDATE blueteam_remediations SET status = ?, "
                "approved_by = ?, decision_note = ?, decided_at = ?, "
                "updated_at = ? WHERE remediation_id = ?",
                (status, approver, note, now, now,
                 row["remediation_id"]),
            )
        detail = f"Remediation {status}: {row['title']}"
        if note:
            detail += f" {note}"
        if approve and row["privileged_action"]:
            detail += (
                f" Privileged action {row['privileged_action']} "
                "is authorized as a workflow record only; a human "
                "acts through the normal lab process.")
        timestamp = self._history(
            row["case_id"], approver, f"remediation_{status}",
            detail, ref_id=row["remediation_id"])
        record = self.get_remediation(row["remediation_id"])
        record["audit_entry"] = self._audit(
            approver, f"blueteam_remediation_{status}",
            row["remediation_id"], status, detail, timestamp)
        return record

    @_locked
    def approve_remediation(
        self, remediation_id: str, *, approver: str, note: str = ""
    ) -> dict:
        """Approve a proposed remediation (not the proposer)."""
        return self._decide_remediation(
            remediation_id, approver, note, approve=True)

    @_locked
    def reject_remediation(
        self, remediation_id: str, *, approver: str, note: str = ""
    ) -> dict:
        """Reject a proposed remediation (not the proposer)."""
        return self._decide_remediation(
            remediation_id, approver, note, approve=False)

    @_locked
    def record_applied(
        self,
        remediation_id: str,
        *,
        actor: str,
        note: str,
    ) -> dict:
        """Record that a human applied the approved remediation.

        This records the manual work; it performs nothing. For a
        privileged action the person recording application must
        differ from the approver, so authorization and execution
        stay in different hands.
        """
        row = self._remediation_row(remediation_id)
        actor = _text(actor, "actor")
        note = _text(note, "note (what was done by hand)")
        if row["status"] not in ("approved", "verification_failed"):
            raise ValueError(
                f"remediation is {row['status']}; it must be "
                "approved before application can be recorded")
        if row["privileged_action"] and _same_person(
                actor, row["approved_by"]):
            raise ValueError(
                "for a privileged action, the person recording "
                "application must be different from the approver")
        now = self._now_text()
        with self._db:
            self._db.execute(
                "UPDATE blueteam_remediations SET status = 'applied', "
                "applied_by = ?, applied_note = ?, applied_at = ?, "
                "verified_by = '', verification_note = '', "
                "verification_result = '', verified_at = NULL, "
                "updated_at = ? WHERE remediation_id = ?",
                (actor, note, now, now, row["remediation_id"]),
            )
        detail = f"Remediation applied (recorded): {row['title']}. {note}"
        timestamp = self._history(
            row["case_id"], actor, "remediation_applied", detail,
            ref_id=row["remediation_id"])
        record = self.get_remediation(row["remediation_id"])
        record["audit_entry"] = self._audit(
            actor, "blueteam_remediation_applied",
            row["remediation_id"], "applied", detail, timestamp)
        return record

    @_locked
    def verify_remediation(
        self,
        remediation_id: str,
        *,
        verifier: str,
        result: str,
        note: str,
    ) -> dict:
        """Verify applied remediation, by a different person.

        ``result`` is ``passed`` or ``failed``; a failure leaves
        the record in ``verification_failed`` so it can be
        applied again under the same approval.
        """
        row = self._remediation_row(remediation_id)
        verifier = _text(verifier, "verifier")
        result = _choice(result, "result", ("passed", "failed"))
        note = _text(note, "note (how it was checked)")
        if row["status"] != "applied":
            raise ValueError(
                f"remediation is {row['status']}; only applied "
                "remediation can be verified")
        if _same_person(verifier, row["applied_by"]):
            raise ValueError(
                "the verifier must be a different person from "
                "the person who applied the remediation")
        status = "verified" if result == "passed" \
            else "verification_failed"
        now = self._now_text()
        with self._db:
            self._db.execute(
                "UPDATE blueteam_remediations SET status = ?, "
                "verified_by = ?, verification_note = ?, "
                "verification_result = ?, verified_at = ?, "
                "updated_at = ? WHERE remediation_id = ?",
                (status, verifier, note, result, now, now,
                 row["remediation_id"]),
            )
        detail = (
            f"Remediation verification {result}: {row['title']}. {note}")
        timestamp = self._history(
            row["case_id"], verifier, "remediation_verified",
            detail, ref_id=row["remediation_id"])
        record = self.get_remediation(row["remediation_id"])
        record["audit_entry"] = self._audit(
            verifier, "blueteam_remediation_verified",
            row["remediation_id"], status, detail, timestamp)
        return record

    # -- post-remediation retest -----------------------------------------

    @_locked
    def record_retest(
        self,
        case_id: str,
        *,
        title: str,
        result: str,
        actor: str,
        note: str = "",
        remediation_id: str | None = None,
        evidence_refs: list[str] | None = None,
    ) -> dict:
        """Record a post-remediation retest and its result.

        A linked remediation must belong to the case and have
        been applied. A failed retest on a recovered case moves
        it back to investigating: recovery that does not hold
        is not recovery.
        """
        row = self._require_open_case(case_id)
        title = _text(title, "title")
        result = _choice(result, "result", RETEST_RESULTS)
        actor = _text(actor, "actor")
        note = _text(note, "note", required=False)
        refs = []
        for ref in evidence_refs or []:
            refs.append(_ref_id(ref, "evidence_ref", required=True))
        linked = ""
        if remediation_id:
            remediation = self._remediation_row(remediation_id)
            if remediation["case_id"] != row["case_id"]:
                raise ValueError(
                    "remediation belongs to a different case")
            if remediation["status"] not in (
                    "applied", "verified", "verification_failed"):
                raise ValueError(
                    f"remediation is {remediation['status']}; "
                    "retest follows application")
            linked = remediation["remediation_id"]
        now = self._now_text()
        with self._db:
            cursor = self._db.execute(
                "INSERT INTO blueteam_retests (case_id, "
                "remediation_id, title, result, performed_by, note, "
                "evidence_refs_json, performed_at) VALUES "
                "(?, ?, ?, ?, ?, ?, ?, ?)",
                (row["case_id"], linked, title, result, actor, note,
                 json.dumps(refs), now),
            )
            retest_id = cursor.lastrowid
        detail = f"Retest {result}: {title}."
        if note:
            detail += f" {note}"
        reopened = False
        if result == "failed" and row["triage_state"] == "recovered":
            with self._db:
                self._db.execute(
                    "UPDATE blueteam_cases SET "
                    "triage_state = 'investigating', "
                    "recovery_status = 'failed', updated_at = ? "
                    "WHERE case_id = ?",
                    (now, row["case_id"]),
                )
            reopened = True
            detail += " Case returned to investigating."
        timestamp = self._history(
            row["case_id"], actor, "retest_recorded", detail,
            from_state=row["triage_state"],
            to_state="investigating" if reopened else "",
            ref_id=linked)
        self._touch_case(row["case_id"])
        retest = [r for r in self.list_retests(row["case_id"])
                  if r["id"] == retest_id][0]
        retest["case_reopened"] = reopened
        retest["audit_entry"] = self._audit(
            actor, "blueteam_retest", row["case_id"], result,
            detail, timestamp)
        return retest

    @_locked
    def list_retests(self, case_id: str) -> list[dict]:
        row = self._case_row(case_id)
        rows = self._db.execute(
            "SELECT * FROM blueteam_retests WHERE case_id = ? "
            "ORDER BY id",
            (row["case_id"],),
        ).fetchall()
        return [{
            "id": r["id"],
            "case_id": r["case_id"],
            "remediation_id": r["remediation_id"] or None,
            "title": r["title"],
            "result": r["result"],
            "performed_by": r["performed_by"],
            "note": r["note"],
            "evidence_refs": json.loads(r["evidence_refs_json"]),
            "performed_at": r["performed_at"],
        } for r in rows]

    # -- summary and incident report --------------------------------------

    @_locked
    def summary(self) -> dict:
        """Queue counts for a dashboard header."""
        by_state = {
            r["triage_state"]: r["n"]
            for r in self._db.execute(
                "SELECT triage_state, COUNT(*) AS n "
                "FROM blueteam_cases GROUP BY triage_state").fetchall()
        }
        by_severity = {
            r["severity"]: r["n"]
            for r in self._db.execute(
                "SELECT severity, COUNT(*) AS n FROM blueteam_cases "
                "WHERE triage_state <> 'closed' GROUP BY severity"
            ).fetchall()
        }
        unassigned = self._db.execute(
            "SELECT COUNT(*) AS n FROM blueteam_cases "
            "WHERE triage_state <> 'closed' AND assigned_to = ''"
        ).fetchone()["n"]
        pending = self._db.execute(
            "SELECT COUNT(*) AS n FROM blueteam_remediations "
            "WHERE status = 'proposed'").fetchone()["n"]
        return {
            "by_state": {state: by_state.get(state, 0)
                         for state in TRIAGE_STATES},
            "open_by_severity": {
                severity: by_severity.get(severity, 0)
                for severity in SEVERITIES},
            "open_cases": sum(
                n for state, n in by_state.items() if state != "closed"),
            "unassigned_open": unassigned,
            "remediations_awaiting_approval": pending,
            "saved_hunts": self._db.execute(
                "SELECT COUNT(*) AS n FROM blueteam_hunts"
            ).fetchone()["n"],
            "execution": EXECUTION_NOTE,
        }

    @_locked
    def incident_report(
        self,
        case_id: str,
        events: list[dict] | None = None,
    ) -> dict:
        """Structured incident report dict for one case.

        Includes queue/triage state, severity assessment,
        evidence and custody, timeline, investigation aggregate
        (when events are supplied or a store is injected),
        root cause/impact with basis, recommendations,
        remediation workflow, retests, recovery and the
        limitations of what the supplied records can prove.
        """
        row = self._case_row(case_id)
        case = self.get_case(row["case_id"])
        evidence = self.evidence_refs(case["case_id"])
        custody = self.custody_history(case["case_id"])
        remediations = self.list_remediations(case["case_id"])
        retests = self.list_retests(case["case_id"])
        has_events = events is not None or self.event_store is not None
        investigation = self.investigation(case["case_id"], events) \
            if has_events else None
        timeline = self.case_timeline(
            case["case_id"], events if has_events else [])
        recommendations = self.defensive_recommendations(
            case["case_id"],
            events=events if events else None)
        limitations = [
            "Privileged actions are authorization-gated workflow "
            "records only; this report does not prove any "
            "infrastructure change was executed.",
            "Evidence content stays outside the database; hashes "
            "and custody state are referenced, not re-verified "
            "here unless a custody verification was recorded.",
        ]
        if investigation is None:
            limitations.append(
                "No events were supplied, so endpoint/network "
                "investigation aggregates are absent, not empty.")
        else:
            limitations.append(
                "Investigation aggregates cover the supplied "
                "events only; absence is not proof nothing "
                "happened.")
        if case["root_cause_basis"] != "confirmed":
            limitations.append(
                f"Root cause basis is {case['root_cause_basis']}, "
                "not confirmed.")
        return {
            "title": f"Incident report: {case['title']}",
            "generated_at": self._now_text(),
            "case": case,
            "summary": {
                "case_id": case["case_id"],
                "incident_id": case["incident_id"],
                "alert_ids": case["alert_ids"],
                "triage_state": case["triage_state"],
                "severity": case["severity"],
                "assigned_to": case["assigned_to"],
                "category": case["category"],
                "evidence_items": len(evidence),
                "remediations": len(remediations),
                "remediations_verified": sum(
                    1 for r in remediations
                    if r["status"] == "verified"),
                "retests": len(retests),
                "retests_passed": sum(
                    1 for r in retests if r["result"] == "passed"),
                "recovery_status": case["recovery_status"],
                "supplied_events": (
                    investigation["supplied_events"]
                    if investigation else 0),
            },
            "severity_assessment": {
                "severity": case["severity"],
                "rationale": case["severity_rationale"],
                "assessed_by": case["severity_assessed_by"],
                "assessed_at": case["severity_assessed_at"],
            },
            "root_cause": {
                "text": case["root_cause"],
                "basis": case["root_cause_basis"],
            },
            "impact": {
                "text": case["impact"],
                "basis": case["impact_basis"],
            },
            "evidence": evidence,
            "custody": custody,
            "timeline": timeline["entries"],
            "investigation": investigation,
            "recommendations": recommendations,
            "remediations": remediations,
            "privileged_actions": [
                r for r in remediations if r["privileged"]],
            "retests": retests,
            "recovery": {
                "status": case["recovery_status"],
                "summary": case["recovery_summary"],
                "recovered_by": case["recovered_by"],
                "recovered_at": case["recovered_at"],
                "closure_note": case["closure_note"],
            },
            "limitations": limitations,
            "execution": EXECUTION_NOTE,
        }

    @_locked
    def incident_report_markdown(
        self,
        case_id: str,
        events: list[dict] | None = None,
    ) -> str:
        """The incident report rendered as plain Markdown."""
        return report_markdown(self.incident_report(case_id, events))


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def report_markdown(report: dict) -> str:
    """Render an :meth:`BlueTeamService.incident_report` dict."""
    if not isinstance(report, dict) or "case" not in report \
            or "summary" not in report:
        raise ValueError("report must come from incident_report")
    case = report["case"]
    lines = [
        f"# {_cell(report.get('title') or 'Incident report')}",
        "",
        f"- Generated: {_cell(report.get('generated_at'))}",
        f"- Case: {_cell(case.get('case_id'))}",
        f"- Incident: {_cell(case.get('incident_id') or 'not recorded')}",
        f"- Alerts: {_cell(', '.join(case.get('alert_ids') or []) or 'none')}",
        f"- Exercise: {_cell(case.get('exercise_id') or 'not recorded')}",
        f"- Instance: {_cell(case.get('instance_id') or 'not recorded')}",
        f"- Triage state: {_cell(case.get('triage_state'))}",
        f"- Severity: {_cell(case.get('severity'))} "
        f"({_cell(case.get('severity_rationale'))})",
        f"- Category: {_cell(case.get('category'))}",
        f"- Assigned to: {_cell(case.get('assigned_to') or 'unassigned')}",
        f"- Execution: {_cell(report.get('execution'))}",
        "",
        "## Root cause and impact",
        "",
        f"- Root cause ({_cell(report['root_cause']['basis'])}): "
        f"{_cell(report['root_cause']['text'] or 'not recorded yet')}",
        f"- Impact ({_cell(report['impact']['basis'])}): "
        f"{_cell(report['impact']['text'] or 'not recorded yet')}",
        "",
        "## Evidence and custody",
        "",
    ]
    if report.get("evidence"):
        lines += [
            "| Evidence | Name | SHA-256 | Custody | Linked by |",
            "| --- | --- | --- | --- | --- |",
        ]
        for item in report["evidence"]:
            lines.append(
                "| {id} | {name} | {sha} | {custody} | {by} |".format(
                    id=_cell(item.get("evidence_id")),
                    name=_cell(item.get("name") or "not recorded"),
                    sha=_cell(item.get("sha256") or "hash missing"),
                    custody=_cell(item.get("custody_status")),
                    by=_cell(item.get("linked_by") or "not recorded"),
                ))
    else:
        lines.append("No evidence linked to this case.")
    investigation = report.get("investigation")
    lines += ["", "## Investigation (supplied events)", ""]
    if investigation:
        endpoint = investigation["endpoint"]
        network = investigation["network"]
        lines += [
            f"- Supplied events: {investigation['supplied_events']}",
            f"- Endpoint events: {endpoint['total_events']} "
            f"(by role: {_cell(endpoint['by_role'])}; "
            f"by process: {_cell(endpoint['by_process'])})",
            f"- Network events: {network['total_events']} "
            f"in {network['flow_count']} flow(s) "
            f"(by protocol: {_cell(network['by_protocol'])}; "
            f"by destination port: "
            f"{_cell(network['by_destination_port'])})",
            f"- Basis: {_cell(investigation['basis'])}",
        ]
    else:
        lines.append(
            "No events supplied; investigation aggregates absent.")
    lines += ["", "## Timeline", ""]
    if report.get("timeline"):
        lines += [
            "| Time | Type | Actor | Reference | Title | Detail |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for entry in report["timeline"]:
            lines.append(
                "| {time} | {type} | {actor} | {ref} | {title} "
                "| {detail} |".format(
                    time=_cell(entry.get("timestamp") or "not recorded"),
                    type=_cell(entry.get("type")),
                    actor=_cell(entry.get("actor") or ""),
                    ref=_cell(entry.get("ref_id") or ""),
                    title=_cell(entry.get("title")),
                    detail=_cell(entry.get("detail")),
                ))
    else:
        lines.append("No timeline entries.")
    lines += ["", "## Defensive recommendations", ""]
    for recommendation in report.get("recommendations") or []:
        privileged = recommendation.get("privileged_action")
        lines.append(
            f"- [{_cell(recommendation.get('priority'))}] "
            f"{_cell(recommendation.get('title'))}: "
            f"{_cell(recommendation.get('action'))} "
            f"(approval required, {_cell(recommendation.get('execution'))}"
            + (f"; privileged workflow record: {_cell(privileged)}"
               if privileged else "")
            + ")")
    lines += ["", "## Remediation workflow", ""]
    if report.get("remediations"):
        lines += [
            "| Remediation | Status | Privileged | Proposed by | "
            "Approved by | Applied by | Verified by |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for item in report["remediations"]:
            lines.append(
                "| {title} | {status} | {privileged} | {proposed} "
                "| {approved} | {applied} | {verified} |".format(
                    title=_cell(item.get("title")),
                    status=_cell(item.get("status")),
                    privileged=_cell(
                        item.get("privileged_action") or "no"),
                    proposed=_cell(item.get("proposed_by")),
                    approved=_cell(item.get("approved_by") or ""),
                    applied=_cell(item.get("applied_by") or ""),
                    verified=_cell(item.get("verified_by") or ""),
                ))
    else:
        lines.append("No remediation proposed yet.")
    lines += ["", "## Recovery and retest", ""]
    recovery = report.get("recovery") or {}
    lines.append(
        f"- Recovery: {_cell(recovery.get('status'))} - "
        f"{_cell(recovery.get('summary') or 'not recorded yet')}")
    if report.get("retests"):
        for retest in report["retests"]:
            lines.append(
                f"- Retest {_cell(retest.get('result'))}: "
                f"{_cell(retest.get('title'))} by "
                f"{_cell(retest.get('performed_by'))} "
                f"({_cell(retest.get('note'))})")
    else:
        lines.append("- No post-remediation retest recorded.")
    if recovery.get("closure_note"):
        lines.append(f"- Closure: {_cell(recovery['closure_note'])}")
    lines += ["", "## Limitations", ""]
    for limitation in report.get("limitations") or []:
        lines.append(f"- {_cell(limitation)}")
    lines.append("")
    return "\n".join(lines)
