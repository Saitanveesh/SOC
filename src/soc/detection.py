"""Defensive detection rules over stored monitoring events.

Rules are plain dicts kept in the same local SQLite file as the event
store. Evaluating rules reads events from an ``EventStore`` and writes
``security_alert`` records back through ``store.insert_many``. Alert
records follow the shared monitoring shape exactly (unknown fields are
rejected by ``soc.monitoring.validate_record``), so the rule ID and
MITRE technique travel in the alert title and ``source_event_id``.

Everything is local and offline. The MITRE table below is a small
bundled subset for defensive labelling of alerts; it is not a copy of
the full MITRE ATT&CK knowledge base and it describes no attack steps.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from bisect import bisect_right
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .monitoring import SEVERITIES, SOURCES

# Bundled subset: technique ID -> (tactic, name).
MITRE_TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1110": ("Credential Access", "Brute Force"),
    "T1078": ("Persistence", "Valid Accounts"),
    "T1059": ("Execution", "Command and Scripting Interpreter"),
    "T1059.001": ("Execution", "Command and Scripting Interpreter: PowerShell"),
    "T1059.003": (
        "Execution",
        "Command and Scripting Interpreter: Windows Command Shell",
    ),
    "T1105": ("Command and Control", "Ingress Tool Transfer"),
    "T1071": ("Command and Control", "Application Layer Protocol"),
    "T1071.001": ("Command and Control", "Application Layer Protocol: Web Protocols"),
    "T1071.004": ("Command and Control", "Application Layer Protocol: DNS"),
    "T1048": ("Exfiltration", "Exfiltration Over Alternative Protocol"),
    "T1083": ("Discovery", "File and Directory Discovery"),
    "T1005": ("Collection", "Data from Local System"),
    "T1136": ("Persistence", "Create Account"),
    "T1543": ("Persistence", "Create or Modify System Process"),
    "T1562": ("Defense Evasion", "Impair Defenses"),
    "T1497": ("Defense Evasion", "Virtualization/Sandbox Evasion"),
    "T1021": ("Lateral Movement", "Remote Services"),
    "T1046": ("Discovery", "Network Service Discovery"),
    "T1190": ("Initial Access", "Exploit Public-Facing Application"),
    "T1204": ("Execution", "User Execution"),
    "T1486": ("Impact", "Data Encrypted for Impact"),
}

OPERATORS = ("eq", "ne", "contains", "startswith", "in", "gte", "lte", "regex")
CONDITION_FIELDS = (
    "kind",
    "summary",
    "title",
    "event_type",
    "source",
    "severity",
    "role",
    "source_role",
    "destination_role",
    "protocol",
    "user",
    "process_name",
    "destination_port",
    "exercise_id",
    "instance_id",
    "status",
)
EVENT_KINDS = ("endpoint_event", "network_event", "security_alert")
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
_RULE_FIELDS = {
    "rule_id",
    "title",
    "description",
    "severity",
    "mitre_technique",
    "enabled",
    "match",
    "conditions",
    "threshold",
    "kinds",
    "sources",
    # Bookkeeping fields returned by the engine; accepted on import so
    # an exported rule can be imported again without editing.
    "version",
    "created_at",
    "updated_at",
}
_RULE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_MAX_REGEX_LENGTH = 200
# Reject the classic catastrophic-backtracking shapes: a quantified
# group whose body already contains a quantifier, e.g. (a+)+ or (.*)*,
# plus backreferences and doubled quantifiers.
_NESTED_QUANTIFIER = re.compile(r"\((?:\?:)?[^()]*[+*][^()]*\)\s*[+*{]")
_DOUBLED_QUANTIFIER = re.compile(r"[+*]{2,}|\+\*|\*\+")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS detection_rules (
    rule_id TEXT PRIMARY KEY,
    rule_json TEXT NOT NULL,
    version INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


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


def _regex_problem(pattern: Any) -> str | None:
    """Return a plain problem with a regex pattern, or None if safe."""
    if not isinstance(pattern, str) or not pattern:
        return "regex value must be non-empty text"
    if len(pattern) > _MAX_REGEX_LENGTH:
        return f"regex value is too long (over {_MAX_REGEX_LENGTH} characters)"
    if "\\1" in pattern or "(?P=" in pattern:
        return "regex backreferences are not allowed"
    if _NESTED_QUANTIFIER.search(pattern) or _DOUBLED_QUANTIFIER.search(pattern):
        return (
            "regex has nested or doubled quantifiers such as (a+)+; "
            "simplify it so matching stays fast"
        )
    try:
        re.compile(pattern)
    except re.error as exc:
        return f"regex does not compile: {exc.msg}"
    return None


def validate_rule(rule: Any) -> list[str]:
    """Return plain-English problems with one detection rule dict."""
    if not isinstance(rule, dict):
        return ["rule: must be a JSON object"]
    errors: list[str] = []
    for key in sorted(set(rule) - _RULE_FIELDS):
        errors.append(f"{key}: unknown field for a detection rule")

    rule_id = rule.get("rule_id")
    if not isinstance(rule_id, str) or not _RULE_ID.match(rule_id):
        errors.append(
            "rule_id: must be 1-64 characters of letters, numbers, "
            "dots, dashes or underscores, starting with a letter or number"
        )
    title = rule.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append("title: must be non-empty text")
    elif len(title) > 300:
        errors.append("title: text is too long (over 300 characters)")
    description = rule.get("description", "")
    if not isinstance(description, str):
        errors.append("description: must be text")
    elif len(description) > 2000:
        errors.append("description: text is too long (over 2000 characters)")
    if rule.get("severity") not in SEVERITIES:
        errors.append(f"severity: must be one of {', '.join(SEVERITIES)}")
    technique = rule.get("mitre_technique")
    if technique is not None and technique != "":
        if technique not in MITRE_TECHNIQUES:
            errors.append(
                "mitre_technique: "
                f"{technique!r} is not in the bundled technique list; "
                "use one of " + ", ".join(sorted(MITRE_TECHNIQUES))
            )
    if "enabled" in rule and not isinstance(rule["enabled"], bool):
        errors.append("enabled: must be true or false")
    if rule.get("match", "all") not in ("all", "any"):
        errors.append("match: must be 'all' (every condition) or 'any'")

    conditions = rule.get("conditions")
    if not isinstance(conditions, list) or not conditions:
        errors.append("conditions: must be a list with at least one condition")
        conditions = []
    if len(conditions) > 20:
        errors.append("conditions: at most 20 conditions per rule")
    for index, condition in enumerate(conditions):
        where = f"conditions[{index}]"
        if not isinstance(condition, dict):
            errors.append(f"{where}: must be an object with field, operator, value")
            continue
        for key in sorted(set(condition) - {"field", "operator", "value"}):
            errors.append(f"{where}.{key}: unknown field for a condition")
        field = condition.get("field")
        operator = condition.get("operator")
        if field not in CONDITION_FIELDS:
            errors.append(
                f"{where}.field: must be one of {', '.join(CONDITION_FIELDS)}"
            )
        if operator not in OPERATORS:
            errors.append(f"{where}.operator: must be one of {', '.join(OPERATORS)}")
            continue
        if "value" not in condition:
            errors.append(f"{where}.value: field is missing")
            continue
        value = condition["value"]
        if operator in ("contains", "startswith"):
            if not isinstance(value, str) or not value:
                errors.append(f"{where}.value: must be non-empty text")
        elif operator == "regex":
            problem = _regex_problem(value)
            if problem:
                errors.append(f"{where}.value: {problem}")
        elif operator == "in":
            if not isinstance(value, list) or not value:
                errors.append(f"{where}.value: must be a non-empty list")
            elif not all(isinstance(item, (str, int, float)) for item in value):
                errors.append(f"{where}.value: list items must be text or numbers")
        elif operator in ("gte", "lte"):
            if field == "severity":
                if value not in SEVERITIES:
                    errors.append(
                        f"{where}.value: for severity use one of "
                        + ", ".join(SEVERITIES)
                    )
            elif not isinstance(value, (int, float)) or isinstance(value, bool):
                errors.append(f"{where}.value: must be a number")
        else:  # eq / ne
            if not isinstance(value, (str, int, float)) or isinstance(value, bool):
                errors.append(f"{where}.value: must be text or a number")

    threshold = rule.get("threshold", {})
    if not isinstance(threshold, dict):
        errors.append("threshold: must be an object with count and window_minutes")
    else:
        for key in sorted(set(threshold) - {"count", "window_minutes", "group_by"}):
            errors.append(f"threshold.{key}: unknown field")
        count = threshold.get("count", 1)
        if (
            not isinstance(count, int)
            or isinstance(count, bool)
            or not 1 <= count <= 10000
        ):
            errors.append("threshold.count: must be a whole number from 1 to 10000")
        window = threshold.get("window_minutes", 60)
        if (
            not isinstance(window, (int, float))
            or isinstance(window, bool)
            or not 1 <= window <= 10080
        ):
            errors.append(
                "threshold.window_minutes: must be a number from 1 to 10080"
            )
        group_by = threshold.get("group_by")
        if group_by is not None and group_by not in CONDITION_FIELDS:
            errors.append(
                "threshold.group_by: must be one of "
                + ", ".join(CONDITION_FIELDS)
            )

    kinds = rule.get("kinds", [])
    if not isinstance(kinds, list) or any(kind not in EVENT_KINDS for kind in kinds):
        errors.append(f"kinds: must be a list using {', '.join(EVENT_KINDS)}")
    sources = rule.get("sources", [])
    if not isinstance(sources, list) or any(
        source not in SOURCES for source in sources
    ):
        errors.append(f"sources: must be a list using {', '.join(SOURCES)}")
    return errors


def _normalized(rule: dict) -> dict:
    """Fill defaults so stored rules always have the full shape."""
    threshold = rule.get("threshold") or {}
    return {
        "rule_id": rule["rule_id"],
        "title": rule["title"].strip(),
        "description": (rule.get("description") or "").strip(),
        "severity": rule["severity"],
        "mitre_technique": rule.get("mitre_technique") or None,
        "enabled": rule.get("enabled", True),
        "match": rule.get("match", "all"),
        "conditions": deepcopy(rule["conditions"]),
        "threshold": {
            "count": threshold.get("count", 1),
            "window_minutes": threshold.get("window_minutes", 60),
            "group_by": threshold.get("group_by"),
        },
        "kinds": list(rule.get("kinds") or []),
        "sources": list(rule.get("sources") or []),
    }


def _field_value(event: dict, field: str) -> Any:
    # summary/title fall back to each other: endpoint and network
    # events carry a summary, alerts carry a title.
    if field == "summary":
        return event.get("summary") or event.get("title")
    if field == "title":
        return event.get("title") or event.get("summary")
    return event.get(field)


_REGEX_CACHE: dict[str, re.Pattern] = {}


def _compiled_regex(pattern: str) -> re.Pattern:
    compiled = _REGEX_CACHE.get(pattern)
    if compiled is None:
        if len(_REGEX_CACHE) >= 256:
            _REGEX_CACHE.clear()
        compiled = re.compile(pattern, re.IGNORECASE)
        _REGEX_CACHE[pattern] = compiled
    return compiled


def _condition_matches(condition: dict, event: dict) -> bool:
    actual = _field_value(event, condition["field"])
    if actual is None:
        return False
    operator = condition["operator"]
    value = condition["value"]
    if operator in ("gte", "lte"):
        if condition["field"] == "severity":
            left = _SEVERITY_RANK.get(str(actual), -1)
            right = _SEVERITY_RANK.get(str(value), -1)
        elif isinstance(actual, (int, float)) and not isinstance(actual, bool):
            left, right = actual, value
        else:
            return False
        return left >= right if operator == "gte" else left <= right
    if operator == "in":
        return any(_scalar_equal(actual, item) for item in value)
    if operator == "eq":
        return _scalar_equal(actual, value)
    if operator == "ne":
        return not _scalar_equal(actual, value)
    text = str(actual)
    if operator == "contains":
        return str(value).lower() in text.lower()
    if operator == "startswith":
        return text.lower().startswith(str(value).lower())
    if operator == "regex":
        return _compiled_regex(str(value)).search(text) is not None
    return False


def _scalar_equal(actual: Any, value: Any) -> bool:
    if isinstance(actual, str) and isinstance(value, str):
        return actual.lower() == value.lower()
    return actual == value


def rule_matches_event(rule: dict, event: dict) -> bool:
    """True when one event passes a rule's kind/source/condition filters."""
    kinds = rule.get("kinds") or []
    if kinds:
        if event.get("kind") not in kinds:
            return False
    elif event.get("kind") == "security_alert":
        # Alerts are outputs, not inputs, unless a rule asks for them;
        # this also stops a rule matching its own alerts on a rerun.
        return False
    sources = rule.get("sources") or []
    if sources and event.get("source") not in sources:
        return False
    results = [_condition_matches(c, event) for c in rule["conditions"]]
    return any(results) if rule.get("match") == "any" else all(results)


BUILTIN_RULES: list[dict] = [
    {
        "rule_id": "DET-AUTH-001",
        "title": "Repeated authentication failures",
        "description": "Several failed logins for one account in a short time.",
        "severity": "high",
        "mitre_technique": "T1110",
        "enabled": True,
        "match": "any",
        "conditions": [
            {
                "field": "event_type",
                "operator": "eq",
                "value": "authentication_failure",
            },
            {"field": "summary", "operator": "contains", "value": "failed login"},
        ],
        "threshold": {"count": 5, "window_minutes": 10, "group_by": "user"},
        "kinds": ["endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-ACCT-001",
        "title": "New local user account created",
        "description": "A new local account appearing on a victim-role computer.",
        "severity": "medium",
        "mitre_technique": "T1136",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains", "value": "new local user"},
            {
                "field": "summary",
                "operator": "contains",
                "value": "user account created",
            },
            {
                "field": "summary",
                "operator": "contains",
                "value": "account was created",
            },
            {"field": "event_type", "operator": "contains", "value": "user_created"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-DEF-001",
        "title": "Security service stopped",
        "description": "A security or monitoring service was stopped.",
        "severity": "high",
        "mitre_technique": "T1562",
        "enabled": True,
        "match": "any",
        "conditions": [
            {
                "field": "summary",
                "operator": "contains",
                "value": "security service stopped",
            },
            {
                "field": "summary",
                "operator": "contains",
                "value": "service was stopped",
            },
            {"field": "summary", "operator": "contains", "value": "service stopped"},
            {"field": "summary", "operator": "contains", "value": "defender disabled"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-DNS-001",
        "title": "Repeated DNS queries in a short time",
        "description": "Many DNS queries from one role; check the names asked for.",
        "severity": "medium",
        "mitre_technique": "T1071.004",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "event_type", "operator": "eq", "value": "dns"},
            {"field": "summary", "operator": "contains", "value": "dns query"},
        ],
        "threshold": {"count": 10, "window_minutes": 10, "group_by": "source_role"},
        "kinds": ["network_event", "endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-PROC-001",
        "title": "Command interpreter process marker",
        "description": "PowerShell or command shell seen in process activity.",
        "severity": "medium",
        "mitre_technique": "T1059",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "process_name", "operator": "contains", "value": "powershell"},
            {"field": "process_name", "operator": "contains", "value": "cmd.exe"},
            {"field": "summary", "operator": "contains", "value": "powershell"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-NET-001",
        "title": "High severity network event",
        "description": "A network event already rated high or critical.",
        "severity": "high",
        "mitre_technique": "T1071",
        "enabled": True,
        "match": "all",
        "conditions": [
            {"field": "severity", "operator": "gte", "value": "high"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["network_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-VALID-001",
        "title": "Unusual or dormant account logon",
        "description": (
            "A valid account logging on in an unusual way, for example "
            "a dormant account. Summary phrases match the Wazuh rule "
            "description text carried in the summary field."
        ),
        "severity": "medium",
        "mitre_technique": "T1078",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains",
             "value": "dormant account"},
            {"field": "summary", "operator": "contains",
             "value": "unusual logon"},
            {"field": "summary", "operator": "contains",
             "value": "logon outside usual hours"},
            {"field": "event_type", "operator": "contains",
             "value": "dormant"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-PS-001",
        "title": "PowerShell encoded command",
        "description": (
            "PowerShell started with an encoded command, not plain "
            "PowerShell use. Summary phrases match the Wazuh rule "
            "description or Sysmon summary text carried in summary."
        ),
        "severity": "medium",
        "mitre_technique": "T1059.001",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains",
             "value": "powershell encoded command"},
            {"field": "summary", "operator": "contains",
             "value": "encoded powershell command"},
            {"field": "summary", "operator": "contains",
             "value": "-encodedcommand"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-CMD-001",
        "title": "Windows command shell process",
        "description": (
            "The Windows command shell (cmd.exe) seen in process "
            "activity. The summary phrase matches the Wazuh rule "
            "description or Sysmon summary text carried in summary."
        ),
        "severity": "medium",
        "mitre_technique": "T1059.003",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "process_name", "operator": "contains",
             "value": "cmd.exe"},
            {"field": "summary", "operator": "contains",
             "value": "windows command shell"},
            {"field": "summary", "operator": "contains",
             "value": "command shell started"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-TRANSFER-001",
        "title": "Downloaded executable or tool transfer",
        "description": (
            "An executable or tool arriving from outside. Summary "
            "phrases match the Wazuh rule description or Suricata "
            "signature text carried in the summary field."
        ),
        "severity": "medium",
        "mitre_technique": "T1105",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains",
             "value": "downloaded executable"},
            {"field": "summary", "operator": "contains",
             "value": "executable downloaded"},
            {"field": "summary", "operator": "contains",
             "value": "tool transfer detected"},
            {"field": "summary", "operator": "contains",
             "value": "ingress tool transfer"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["endpoint_event", "network_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-WEB-001",
        "title": "Repeated HTTP requests in a short time",
        "description": (
            "Many HTTP requests from one role; check where they went. "
            "Summary phrases match the summary text the Suricata "
            "parser writes ('HTTP request to ...') and the Zeek "
            "parser writes ('Zeek HTTP ...')."
        ),
        "severity": "medium",
        "mitre_technique": "T1071.001",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains",
             "value": "http request"},
            {"field": "summary", "operator": "contains",
             "value": "zeek http"},
        ],
        "threshold": {"count": 10, "window_minutes": 10,
                      "group_by": "source_role"},
        "kinds": ["network_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-EXFIL-001",
        "title": "Large outbound data transfer",
        "description": (
            "A large transfer leaving over an alternative protocol. "
            "Summary phrases match the Suricata signature or Zeek "
            "summary text carried in the summary field."
        ),
        "severity": "high",
        "mitre_technique": "T1048",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains",
             "value": "large outbound transfer"},
            {"field": "summary", "operator": "contains",
             "value": "large data transfer to external"},
            {"field": "summary", "operator": "contains",
             "value": "bulk outbound upload"},
            {"field": "summary", "operator": "contains",
             "value": "exfiltration over alternative protocol"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["network_event", "endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-DISCOVERY-001",
        "title": "File and directory enumeration",
        "description": (
            "Systematic listing of files or directories. Summary "
            "phrases match the Wazuh rule description or Sysmon "
            "summary text carried in the summary field."
        ),
        "severity": "medium",
        "mitre_technique": "T1083",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains",
             "value": "directory enumeration"},
            {"field": "summary", "operator": "contains",
             "value": "enumerated directories"},
            {"field": "summary", "operator": "contains",
             "value": "file and directory discovery"},
            {"field": "event_type", "operator": "contains",
             "value": "directory_enumeration"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-COLLECT-001",
        "title": "Bulk sensitive local file access",
        "description": (
            "Many sensitive local files being accessed or collected. "
            "Summary phrases match the Wazuh rule description or "
            "Sysmon summary text carried in the summary field."
        ),
        "severity": "medium",
        "mitre_technique": "T1005",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains",
             "value": "bulk sensitive file access"},
            {"field": "summary", "operator": "contains",
             "value": "sensitive files collected"},
            {"field": "summary", "operator": "contains",
             "value": "local documents collected"},
            {"field": "summary", "operator": "contains",
             "value": "bulk file access"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-PERSIST-001",
        "title": "New service or scheduled task created",
        "description": (
            "A new system service installed or scheduled task "
            "created, which can keep access after a restart. "
            "Summary phrases match the Wazuh rule description text "
            "carried in the summary field."
        ),
        "severity": "medium",
        "mitre_technique": "T1543",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains",
             "value": "new service installed"},
            {"field": "summary", "operator": "contains",
             "value": "service installed"},
            {"field": "summary", "operator": "contains",
             "value": "scheduled task created"},
            {"field": "summary", "operator": "contains",
             "value": "new scheduled task"},
            {"field": "event_type", "operator": "contains",
             "value": "service_installed"},
            {"field": "event_type", "operator": "contains",
             "value": "scheduled_task_created"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-REMOTE-001",
        "title": "Remote service connection",
        "description": (
            "A connection to a remote-service port (SSH, SMB or RDP) "
            "described as remote in the summary. The port comes from "
            "the normalized destination_port field; the summary "
            "phrase matches Suricata/Zeek summary text, and both "
            "must agree so the port alone does not alert."
        ),
        "severity": "medium",
        "mitre_technique": "T1021",
        "enabled": True,
        "match": "all",
        "conditions": [
            {"field": "destination_port", "operator": "in",
             "value": [22, 445, 3389]},
            {"field": "summary", "operator": "contains", "value": "remote"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["network_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-SCAN-001",
        "title": "Repeated connection attempts to closed ports",
        "description": (
            "Many connection attempts to closed ports from one role, "
            "as in network service discovery. Summary phrases match "
            "the Suricata signature or Zeek summary text carried in "
            "the summary field."
        ),
        "severity": "medium",
        "mitre_technique": "T1046",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains",
             "value": "port scan"},
            {"field": "summary", "operator": "contains",
             "value": "connection attempts to closed ports"},
            {"field": "summary", "operator": "contains",
             "value": "network service discovery"},
            {"field": "summary", "operator": "contains",
             "value": "scanning closed ports"},
        ],
        "threshold": {"count": 10, "window_minutes": 10,
                      "group_by": "source_role"},
        "kinds": ["network_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-WEBEXPLOIT-001",
        "title": "Web exploit attempt signature",
        "description": (
            "A signature for an exploit attempt against a "
            "public-facing web application. Summary phrases match "
            "the Suricata signature text carried in the summary "
            "field."
        ),
        "severity": "high",
        "mitre_technique": "T1190",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains",
             "value": "web exploit attempt"},
            {"field": "summary", "operator": "contains",
             "value": "exploit attempt against web"},
            {"field": "summary", "operator": "contains",
             "value": "public-facing application exploit"},
            {"field": "summary", "operator": "contains",
             "value": "web application attack signature"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["network_event", "endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-USEREXEC-001",
        "title": "User opened attachment or downloaded file",
        "description": (
            "A user opening an attachment or a downloaded file. "
            "Summary phrases match the Wazuh rule description or "
            "Sysmon summary text carried in the summary field."
        ),
        "severity": "medium",
        "mitre_technique": "T1204",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains",
             "value": "user opened attachment"},
            {"field": "summary", "operator": "contains",
             "value": "opened downloaded file"},
            {"field": "summary", "operator": "contains",
             "value": "user executed downloaded"},
            {"field": "summary", "operator": "contains",
             "value": "attachment opened by user"},
        ],
        "threshold": {"count": 1, "window_minutes": 60, "group_by": None},
        "kinds": ["endpoint_event"],
        "sources": [],
    },
    {
        "rule_id": "DET-IMPACT-001",
        "title": "Many files encrypted or renamed",
        "description": (
            "Several files encrypted or renamed for one account in "
            "a short time. Summary phrases match the Wazuh rule "
            "description or Sysmon summary text carried in the "
            "summary field."
        ),
        "severity": "high",
        "mitre_technique": "T1486",
        "enabled": True,
        "match": "any",
        "conditions": [
            {"field": "summary", "operator": "contains",
             "value": "files encrypted"},
            {"field": "summary", "operator": "contains",
             "value": "files renamed with new extension"},
            {"field": "summary", "operator": "contains",
             "value": "file encryption burst"},
            {"field": "summary", "operator": "contains",
             "value": "mass file rename"},
        ],
        "threshold": {"count": 5, "window_minutes": 10, "group_by": "user"},
        "kinds": ["endpoint_event"],
        "sources": [],
    },
]


class DetectionEngine:
    """Store detection rules and evaluate them against an EventStore."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        # Same WAL settings as EventStore (usually the same file):
        # readers do not block the ingestion writer.
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = NORMAL")
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "DetectionEngine":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- rule storage ------------------------------------------------

    @staticmethod
    def _record(row: sqlite3.Row) -> dict:
        rule = json.loads(row["rule_json"])
        rule["version"] = row["version"]
        rule["created_at"] = row["created_at"]
        rule["updated_at"] = row["updated_at"]
        return rule

    def create_rule(self, rule: dict) -> dict:
        """Validate and store a new rule; version starts at 1."""
        errors = validate_rule(rule)
        if errors:
            raise ValueError("; ".join(errors))
        stored = _normalized(rule)
        now = _now_text()
        with self._lock:
            try:
                with self._db:
                    self._db.execute(
                        "INSERT INTO detection_rules (rule_id, rule_json, "
                        "version, enabled, created_at, updated_at) "
                        "VALUES (?, ?, 1, ?, ?, ?)",
                        (
                            stored["rule_id"],
                            json.dumps(stored, sort_keys=True),
                            1 if stored["enabled"] else 0,
                            now,
                            now,
                        ),
                    )
            except sqlite3.IntegrityError:
                raise ValueError(
                    f"rule {stored['rule_id']!r} already exists; "
                    "update it instead"
                ) from None
        return self.get_rule(stored["rule_id"])

    def update_rule(self, rule_id: str, changes: dict) -> dict:
        """Merge ``changes`` into a rule and increment its version."""
        with self._lock:
            current = self.get_rule(rule_id)
            if current is None:
                raise ValueError(f"rule {rule_id!r} does not exist")
            if not isinstance(changes, dict):
                raise ValueError("rule changes must be an object")
            merged = {
                key: value
                for key, value in current.items()
                if key not in ("version", "created_at", "updated_at")
            }
            merged.update(changes)
            merged["rule_id"] = rule_id
            errors = validate_rule(merged)
            if errors:
                raise ValueError("; ".join(errors))
            stored = _normalized(merged)
            with self._db:
                self._db.execute(
                    "UPDATE detection_rules SET rule_json = ?, "
                    "version = version + 1, enabled = ?, updated_at = ? "
                    "WHERE rule_id = ?",
                    (
                        json.dumps(stored, sort_keys=True),
                        1 if stored["enabled"] else 0,
                        _now_text(),
                        rule_id,
                    ),
                )
        return self.get_rule(rule_id)

    def get_rule(self, rule_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM detection_rules WHERE rule_id = ?", (rule_id,)
            ).fetchone()
        return self._record(row) if row else None

    def list_rules(self, *, enabled_only: bool = False) -> list[dict]:
        query = "SELECT * FROM detection_rules"
        if enabled_only:
            query += " WHERE enabled = 1"
        query += " ORDER BY rule_id"
        with self._lock:
            rows = self._db.execute(query).fetchall()
        return [self._record(row) for row in rows]

    def delete_rule(self, rule_id: str) -> bool:
        with self._lock:
            with self._db:
                cursor = self._db.execute(
                    "DELETE FROM detection_rules WHERE rule_id = ?", (rule_id,)
                )
        return cursor.rowcount > 0

    def seed_builtin_rules(self) -> dict:
        """Add the built-in defensive rule pack; safe to run again."""
        created, skipped = [], []
        for rule in BUILTIN_RULES:
            if self.get_rule(rule["rule_id"]) is None:
                self.create_rule(deepcopy(rule))
                created.append(rule["rule_id"])
            else:
                skipped.append(rule["rule_id"])
        return {"created": created, "skipped": skipped}

    # -- export / import ---------------------------------------------

    def export_rules(self, path: str | Path | None = None) -> Any:
        """Return rules as a list, or write ``{"rules": [...]}`` JSON.

        With ``path`` the JSON file is written and the path returned;
        without it the list of rule dicts is returned.
        """
        rules = self.list_rules()
        if path is None:
            return rules
        target = Path(path)
        if target.parent != Path(""):
            target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps({"rules": rules}, indent=2) + "\n", encoding="utf-8"
        )
        return target

    def export_json(self, path: str | Path | None = None) -> Any:
        return self.export_rules(path)

    def import_rules(
        self, data: Any, *, replace: bool = False
    ) -> dict:
        """Import rules from a list, ``{"rules": [...]}``, JSON text or path.

        Existing rule IDs are skipped unless ``replace`` is true, in
        which case they are updated (version increments). Invalid
        rules are reported, not stored.
        """
        if isinstance(data, (str, Path)):
            text = str(data)
            candidate = Path(text)
            if candidate.exists():
                text = candidate.read_text(encoding="utf-8")
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"rule import is not valid JSON (line {exc.lineno}: {exc.msg})"
                ) from None
        if isinstance(data, dict):
            data = data.get("rules")
        if not isinstance(data, list):
            raise ValueError("rule import must be a list or an object with 'rules'")
        imported = updated = skipped = 0
        rejected: list[dict] = []
        for index, rule in enumerate(data):
            errors = validate_rule(rule)
            if errors:
                rejected.append(
                    {
                        "index": index,
                        "rule_id": (
                            rule.get("rule_id")
                            if isinstance(rule, dict)
                            else None
                        ),
                        "errors": errors,
                    }
                )
                continue
            clean = {
                key: value
                for key, value in rule.items()
                if key not in ("version", "created_at", "updated_at")
            }
            if self.get_rule(clean["rule_id"]) is None:
                self.create_rule(clean)
                imported += 1
            elif replace:
                self.update_rule(clean["rule_id"], clean)
                updated += 1
            else:
                skipped += 1
        return {
            "imported": imported,
            "updated": updated,
            "skipped": skipped,
            "rejected": rejected,
        }

    def import_json(self, data: Any, *, replace: bool = False) -> dict:
        return self.import_rules(data, replace=replace)

    # -- evaluation ----------------------------------------------------

    @staticmethod
    def _all_events(
        store: Any, exercise_id: str | None, instance_id: str | None
    ) -> list[dict]:
        # One indexed rowid scan instead of limit/offset paging
        # (offset paging re-walks earlier rows on every page).
        # Cluster ordering is by (timestamp, event_id), so the
        # rowid fetch order does not change any alert.
        records_after = getattr(store, "records_after", None)
        if callable(records_after):
            return [
                record
                for _rowid, record in records_after(
                    0, instance_id=instance_id, exercise_id=exercise_id
                )
            ]
        events: list[dict] = []
        offset = 0
        while True:
            batch = store.query(
                exercise_id=exercise_id,
                instance_id=instance_id,
                limit=1000,
                offset=offset,
            )
            events.extend(batch)
            if len(batch) < 1000:
                return events
            offset += len(batch)

    @staticmethod
    def _clusters(rule: dict, matched: list[dict]) -> list[list[dict]]:
        """Group matched events and apply the count/window threshold.

        Groups never mix exercise or instance. Within a group a
        greedy window anchored at the first unused event collects
        every event inside ``window_minutes``; if that reaches the
        count, one alert covers the whole window and those events are
        not reused. This is deterministic, so a rerun over the same
        events produces the same alert IDs and dedupes in the store.
        """
        threshold = rule["threshold"]
        group_by = threshold.get("group_by")
        groups: dict[tuple, list[dict]] = {}
        for event in matched:
            key = (
                event.get("exercise_id"),
                event.get("instance_id"),
                str(_field_value(event, group_by) or "") if group_by else "",
            )
            groups.setdefault(key, []).append(event)
        clusters: list[list[dict]] = []
        window = timedelta(minutes=float(threshold["window_minutes"]))
        for key in sorted(groups, key=lambda item: tuple(str(p) for p in item)):
            events = sorted(
                groups[key],
                key=lambda e: (e.get("timestamp", ""), e.get("event_id", "")),
            )
            # Parse each timestamp once. When text order is also
            # time order (the normal stored shape) the greedy
            # window end is a bisect; otherwise fall back to the
            # original scan over the cached times, preserving the
            # historical semantics exactly (including unparseable
            # timestamps, which never break a cluster).
            times = [_parse_time(e.get("timestamp")) for e in events]
            monotonic = all(moment is not None for moment in times) and all(
                times[i] <= times[i + 1] for i in range(len(times) - 1)
            )
            index = 0
            while index < len(events):
                if monotonic:
                    following = bisect_right(
                        times, times[index] + window, lo=index + 1
                    )
                    cluster = events[index:following]
                else:
                    anchor = times[index]
                    cluster = [events[index]]
                    following = index + 1
                    while following < len(events):
                        moment = times[following]
                        if (
                            anchor is not None
                            and moment is not None
                            and moment - anchor > window
                        ):
                            break
                        cluster.append(events[following])
                        following += 1
                if len(cluster) >= threshold["count"]:
                    clusters.append(cluster)
                    index = following
                else:
                    index += 1
        return clusters

    @staticmethod
    def _alert_for(rule: dict, cluster: list[dict]) -> dict:
        evidence_ids = [
            event.get("event_id") or event.get("alert_id") for event in cluster
        ]
        fingerprint = hashlib.sha256(
            json.dumps(
                {
                    "rule_id": rule["rule_id"],
                    "version": rule.get("version", 1),
                    "evidence": evidence_ids,
                },
                sort_keys=True,
            ).encode()
        ).hexdigest()
        technique = rule.get("mitre_technique")
        label = ""
        if technique in MITRE_TECHNIQUES:
            tactic, name = MITRE_TECHNIQUES[technique]
            label = f" (MITRE {technique} {name}, {tactic})"
        synthetic = all(event.get("synthetic") is True for event in cluster)
        title = (
            f"[{rule['rule_id']}] {rule['title']}{label} "
            f"- {len(cluster)} event(s)"
        )[:2000]
        return {
            "kind": "security_alert",
            "alert_id": f"DET-{fingerprint[:16].upper()}",
            "exercise_id": cluster[0]["exercise_id"],
            "instance_id": cluster[0]["instance_id"],
            # Last evidence time, not wall-clock now, keeps reruns
            # byte-identical so the store dedupes them.
            "timestamp": cluster[-1]["timestamp"],
            "title": title,
            "severity": rule["severity"],
            "evidence_event_ids": evidence_ids,
            "status": "open",
            "source": "detection",
            "source_event_id": rule["rule_id"],
            "category": technique or "detection_rule",
            "category_label": (
                f"{technique} {MITRE_TECHNIQUES[technique][1]}"
                if technique in MITRE_TECHNIQUES else rule["title"]
            ),
            "fingerprint": fingerprint,
            **({"synthetic": True} if synthetic else {}),
        }

    def _run_rules(
        self, store: Any, rules: list[dict], events: list[dict]
    ) -> dict:
        # Pre-group by kind so a rule only condition-tests events it
        # could match. Matched counts and alert order are unchanged:
        # clusters sort their evidence, rules run in list order.
        by_kind: dict[Any, list[dict]] = {}
        for event in events:
            by_kind.setdefault(event.get("kind"), []).append(event)
        alerts: list[dict] = []
        matched_events = 0
        for rule in rules:
            kinds = rule.get("kinds") or []
            if kinds:
                candidates = [
                    event
                    for kind in dict.fromkeys(kinds)
                    for event in by_kind.get(kind, [])
                ]
            else:
                candidates = [
                    event
                    for kind, group in by_kind.items()
                    if kind != "security_alert"
                    for event in group
                ]
            matched = [
                event for event in candidates if rule_matches_event(rule, event)
            ]
            matched_events += len(matched)
            for cluster in self._clusters(rule, matched):
                alerts.append(self._alert_for(rule, cluster))
        outcome = (
            store.insert_many(alerts)
            if alerts
            else {"imported": 0, "duplicates": 0, "rejected": []}
        )
        return {
            "status": (
                "no_enabled_rules" if not rules
                else "rejected_alerts" if outcome["rejected"] else "ok"
            ),
            "detail": (
                "no enabled detection rules; nothing was evaluated "
                "and no alert absence should be inferred"
                if not rules else
                f"{len(outcome['rejected'])} alert(s) were rejected "
                "by the store; see rejected"
                if outcome["rejected"] else
                f"evaluated {len(rules)} rule(s) over "
                f"{len(events)} record(s), "
                f"{outcome['imported']} new alert(s)"
            ),
            "rules_evaluated": len(rules),
            "events_examined": len(events),
            "matched_events": matched_events,
            "alerts": alerts,
            "alerts_created": outcome["imported"],
            "imported": outcome["imported"],
            "duplicates": outcome["duplicates"],
            "rejected": outcome["rejected"],
        }

    def evaluate(
        self,
        store: Any,
        exercise_id: str | None = None,
        instance_id: str | None = None,
    ) -> dict:
        """Run enabled rules over stored events and store new alerts.

        This is the explicit full reprocess. Returns counts plus the
        alert records that were offered to the store;
        ``alerts_created`` is how many were new and ``duplicates``
        how many a previous run had already created.
        """
        rules = self.list_rules(enabled_only=True)
        events = self._all_events(store, exercise_id, instance_id)
        result = self._run_rules(store, rules, events)
        result["incremental"] = False
        return result

    def evaluate_incremental(
        self,
        store: Any,
        exercise_id: str | None = None,
        instance_id: str | None = None,
    ) -> dict:
        """Evaluate enabled rules over records since the watermark.

        Fetches records imported after the stored rowid watermark
        (capped at a snapshot taken up front) plus a lookback overlap
        of the widest enabled rule window before the earliest new
        record, so threshold clusters straddling the watermark still
        fire. Alert fingerprints dedupe overlap reprocessing. The
        watermark (``detection``, or ``detection:<instance>:<exercise>``
        for a scoped run, so one exercise never skips another)
        advances only after alerts are stored without rejection.

        Honest limits, shared with incremental correlation: the
        greedy cluster consumption can in principle depend on events
        older than the lookback, and a rule created or edited after
        the watermark passed old records will not see them. After a
        rule change, run the full ``evaluate`` once (or reset the
        watermark with ``store.set_watermark(pipeline, 0)``); dedupe
        makes the full run safe. Requires a store with the watermark
        API (``soc.storage.EventStore``).
        """
        for method in ("records_after", "max_rowid", "get_watermark",
                       "set_watermark"):
            if not callable(getattr(store, method, None)):
                raise TypeError(
                    "evaluate_incremental needs a store with "
                    f"{method}() (soc.storage.EventStore); use "
                    "evaluate for a full reprocess"
                )
        rules = self.list_rules(enabled_only=True)
        lookback_minutes = max(
            (
                float((rule.get("threshold") or {}).get(
                    "window_minutes", 60))
                for rule in rules
            ),
            default=60.0,
        )
        if instance_id is None and exercise_id is None:
            pipeline = "detection"
        else:
            pipeline = (
                f"detection:{instance_id or '*'}:{exercise_id or '*'}"
            )
        watermark_before = int(store.get_watermark(pipeline))
        snapshot = int(store.max_rowid())
        result: dict[str, Any] = {
            "rules_evaluated": len(rules),
            "events_examined": 0,
            "new_events": 0,
            "lookback_events": 0,
            "matched_events": 0,
            "alerts": [],
            "alerts_created": 0,
            "imported": 0,
            "duplicates": 0,
            "rejected": [],
            "watermark_before": watermark_before,
            "watermark_after": watermark_before,
            "pipeline": pipeline,
            "lookback_minutes": lookback_minutes,
            "incremental": True,
            "status": "up_to_date",
            "detail": "no records imported since the detection watermark",
        }
        if snapshot <= watermark_before:
            return result
        # Only records some enabled rule could match anchor the
        # lookback; in particular correlation/detection alerts
        # (excluded unless a rule asks for security_alert) do not
        # drag in a neighbourhood around their evidence timestamps.
        anchor_kinds: set = set()
        open_kinds = False
        for rule in rules:
            kinds = rule.get("kinds") or []
            if kinds:
                anchor_kinds.update(kinds)
            else:
                open_kinds = True

        def _anchors(record: dict) -> bool:
            kind = record.get("kind")
            return kind in anchor_kinds or (
                open_kinds and kind != "security_alert"
            )

        rows = store.records_after(
            watermark_before,
            lookback_seconds=lookback_minutes * 60.0,
            instance_id=instance_id,
            exercise_id=exercise_id,
            until_rowid=snapshot,
            lookback_anchor_filter=_anchors,
        )
        events = [record for _rowid, record in rows]
        new_events = sum(
            1 for rowid, _record in rows if rowid > watermark_before
        )
        outcome = self._run_rules(store, rules, events)
        result.update(outcome)
        result.update(
            new_events=new_events,
            lookback_events=len(events) - new_events,
            watermark_before=watermark_before,
            watermark_after=watermark_before,
            pipeline=pipeline,
            lookback_minutes=lookback_minutes,
            incremental=True,
        )
        if not rules:
            result["status"] = "no_enabled_rules"
            result["detail"] = (
                "no enabled detection rules; watermark not advanced, "
                "so records are still evaluated once a rule is enabled"
            )
        elif not outcome["rejected"]:
            store.set_watermark(pipeline, snapshot)
            result["watermark_after"] = snapshot
        else:
            result["detail"] = (
                f"{len(outcome['rejected'])} alert(s) were rejected "
                "by the store; watermark not advanced, next run retries"
            )
        return result
