"""Labelled synthetic validation of detection rules.

This module answers one narrow question: on a small labelled
synthetic dataset, how often does each detection rule fire when it
should (true positive), fire when it should not (false positive),
stay silent when it should fire (false negative) and stay silent
when it should not (true negative)?

Method, stated plainly so the numbers are not over-read:

- The dataset is synthetic and labelled by construction. Positive
  cases are crafted to match the built-in rule for their technique;
  negative cases are benign look-alikes (a successful login, a
  security service starting healthy, routine low-severity traffic).
  A good score here means the rule logic matches its label on these
  examples. It is not proof the rule works on real lab traffic.
- Each rule is evaluated on its own in a throwaway temporary
  ``EventStore`` + ``DetectionEngine`` (the same code path as live
  evaluation), so threshold count/window/grouping semantics are
  exact, not re-implemented. Alerts are mapped back to dataset
  cases through ``evidence_event_ids``. The caller's database is
  never touched.
- A case counts as a true positive for a rule only when that rule
  is in the case's ``expected_rule_ids`` and it fired covering that
  case. Firing on any other case (a negative, or a positive for a
  different technique) is a false positive for that rule.
- Precision/recall/F1 are 0.0 when their denominator is zero (for
  example a rule that never fires has no measured precision). That
  is a stated convention, not a measurement.
- ``per_technique`` aggregates the per-rule counts by each rule's
  MITRE technique (a rule with no technique is left out), then
  recomputes precision/recall/F1 from the summed counts. It is a
  roll-up of rule scores, not a separate case-level measurement:
  a positive case expected by two rules of different techniques
  counts once under each rule's technique.
- ``dataset_hash`` is the SHA-256 of the canonical JSON (sorted
  keys, compact separators) of the cases as ``case_id``, ``label``,
  ``technique``, ``expected_rule_ids`` and ``record``, in dataset
  order, so a run can be tied to the exact dataset it measured.

Everything is local, offline and standard library only. No real
addresses, machine numbers or credentials appear in the dataset;
accounts and names are fictional and every record is marked
synthetic.
"""

from __future__ import annotations

import hashlib
import json
import random
import sqlite3
import tempfile
import threading
import time
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .detection import BUILTIN_RULES, DetectionEngine, validate_rule
from .monitoring import validate_record
from .storage import EventStore

METHOD = (
    "Each rule was run alone in an isolated temporary event store "
    "through the normal DetectionEngine, so threshold count, window "
    "and grouping behave exactly as in live evaluation; alerts were "
    "mapped back to labelled synthetic cases by evidence event ID. "
    "The caller's database was not touched. Scores describe this "
    "synthetic dataset only and are not proof of live detection."
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS rule_validation_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    run_json TEXT NOT NULL
);
"""

# Fictional account names for the synthetic dataset. One account is
# picked per dataset (seeded) and reused, because the brute-force
# built-in groups by user: spreading failures over many accounts
# would correctly not reach its threshold.
_FICTIONAL_USERS = (
    "fictional.employee",
    "training.account",
    "sample.user",
    "exercise.operator",
)

# Positive/negative record templates per built-in technique. The
# positive text is chosen to satisfy the built-in rule conditions in
# soc.detection.BUILTIN_RULES; the negative is a benign look-alike
# that satisfies none of them. ``spacing_seconds`` keeps repeated
# positives inside the built-in threshold window. A template may
# carry ``expected_rule_ids`` when its positive legitimately also
# fires another built-in rule (the encoded PowerShell and cmd.exe
# positives also match the broad DET-PROC-001 marker); the default
# is just the template's own ``rule_id``. Negatives always expect
# no rule to fire. T1497 has no template: no normalized telemetry
# plausibly reports virtualization/sandbox evasion, so it stays
# blind rather than getting an invented rule.
_TEMPLATES: dict[str, dict[str, Any]] = {
    "T1110": {
        "rule_id": "DET-AUTH-001",
        "spacing_seconds": 60,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "authentication_failure",
            "summary": "Synthetic failed login for fictional account",
            "severity": "medium",
            "source": "wazuh",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "authentication_success",
            "summary": "Synthetic successful login for fictional account",
            "severity": "info",
            "source": "wazuh",
        },
    },
    "T1136": {
        "rule_id": "DET-ACCT-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "user_created",
            "summary": "New local user fictional.test created on victim",
            "severity": "medium",
            "source": "wazuh",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "account_review",
            "summary": "Existing user account reviewed during training",
            "severity": "info",
            "source": "wazuh",
        },
    },
    "T1562": {
        "rule_id": "DET-DEF-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "service_change",
            "summary": "Security service stopped on victim",
            "severity": "high",
            "source": "wazuh",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "service_change",
            "summary": "Security service started and reported healthy",
            "severity": "info",
            "source": "wazuh",
        },
    },
    "T1071.004": {
        "rule_id": "DET-DNS-001",
        "spacing_seconds": 30,
        "positive": {
            "kind": "network_event",
            "source_role": "attacker",
            "destination_role": "victim",
            "protocol": "dns",
            "event_type": "dns",
            "summary": "DNS query training.example.invalid",
            "severity": "low",
            "source": "zeek",
            "destination_port": 53,
        },
        "negative": {
            "kind": "network_event",
            "source_role": "blue_team",
            "destination_role": "monitor",
            "protocol": "https",
            "event_type": "https",
            "summary": "Routine training page connection summary",
            "severity": "low",
            "source": "zeek",
            "destination_port": 443,
        },
    },
    "T1059": {
        "rule_id": "DET-PROC-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "process_create",
            "summary": "PowerShell process started on victim",
            "severity": "medium",
            "source": "sysmon",
            "process_name": "powershell.exe",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "process_create",
            "summary": "Text editor process started on victim",
            "severity": "info",
            "source": "sysmon",
            "process_name": "notepad.exe",
        },
    },
    "T1071": {
        "rule_id": "DET-NET-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "network_event",
            "source_role": "attacker",
            "destination_role": "victim",
            "protocol": "tcp",
            "event_type": "network_alert",
            "summary": "Synthetic high severity network event for exercise",
            "severity": "high",
            "source": "suricata",
            "destination_port": 443,
        },
        "negative": {
            "kind": "network_event",
            "source_role": "victim",
            "destination_role": "monitor",
            "protocol": "tcp",
            "event_type": "network_summary",
            "summary": "Routine low severity network connection summary",
            "severity": "low",
            "source": "suricata",
            "destination_port": 443,
        },
    },
    "T1078": {
        "rule_id": "DET-VALID-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "authentication_success",
            "summary": "Unusual logon for dormant account outside usual hours",
            "severity": "medium",
            "source": "wazuh",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "authentication_success",
            "summary": (
                "Routine logon for active account during "
                "training hours"
            ),
            "severity": "info",
            "source": "wazuh",
        },
    },
    "T1059.001": {
        "rule_id": "DET-PS-001",
        # The encoded-command positive also matches the broad
        # DET-PROC-001 process marker; that cross-fire is expected
        # and labelled, not hidden. A plain PowerShell negative
        # cannot exist while DET-PROC-001 marks any PowerShell, so
        # the negative is a benign script-editing look-alike.
        "expected_rule_ids": ["DET-PS-001", "DET-PROC-001"],
        "spacing_seconds": 300,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "process_create",
            "summary": "PowerShell encoded command started on victim",
            "severity": "medium",
            "source": "sysmon",
            "process_name": "powershell.exe",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "process_create",
            "summary": "Script editor opened a plain text script for review",
            "severity": "info",
            "source": "sysmon",
            "process_name": "notepad.exe",
        },
    },
    "T1059.003": {
        "rule_id": "DET-CMD-001",
        # cmd.exe also matches the broad DET-PROC-001 marker.
        "expected_rule_ids": ["DET-CMD-001", "DET-PROC-001"],
        "spacing_seconds": 300,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "process_create",
            "summary": "Windows command shell started on victim",
            "severity": "medium",
            "source": "sysmon",
            "process_name": "cmd.exe",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "process_create",
            "summary": "Command line help page reviewed in browser",
            "severity": "info",
            "source": "sysmon",
            "process_name": "browser.exe",
        },
    },
    "T1105": {
        "rule_id": "DET-TRANSFER-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "file_download",
            "summary": "Downloaded executable file written to victim",
            "severity": "medium",
            "source": "wazuh",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "file_download",
            "summary": (
                "Approved training document downloaded from "
                "course page"
            ),
            "severity": "info",
            "source": "wazuh",
        },
    },
    "T1071.001": {
        "rule_id": "DET-WEB-001",
        "spacing_seconds": 30,
        "positive": {
            "kind": "network_event",
            "source_role": "attacker",
            "destination_role": "victim",
            "protocol": "http",
            "event_type": "http",
            "summary": "HTTP request to training.example.invalid",
            "severity": "low",
            "source": "suricata",
            "destination_port": 80,
        },
        "negative": {
            "kind": "network_event",
            "source_role": "blue_team",
            "destination_role": "monitor",
            "protocol": "https",
            "event_type": "https",
            "summary": "Routine training page connection summary",
            "severity": "low",
            "source": "zeek",
            "destination_port": 443,
        },
    },
    "T1048": {
        "rule_id": "DET-EXFIL-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "network_event",
            "source_role": "victim",
            "destination_role": "attacker",
            "protocol": "ftp",
            "event_type": "file_transfer",
            "summary": (
                "Large outbound transfer over alternative protocol "
                "to external role"
            ),
            "severity": "medium",
            "source": "zeek",
            "destination_port": 21,
        },
        "negative": {
            "kind": "network_event",
            "source_role": "victim",
            "destination_role": "monitor",
            "protocol": "https",
            "event_type": "https",
            "summary": "Small routine outbound status summary to monitor",
            "severity": "low",
            "source": "zeek",
            "destination_port": 443,
        },
    },
    "T1083": {
        "rule_id": "DET-DISCOVERY-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "directory_enumeration",
            "summary": "Directory enumeration across user folders on victim",
            "severity": "medium",
            "source": "wazuh",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "file_open",
            "summary": "Single training folder opened by fictional user",
            "severity": "info",
            "source": "wazuh",
        },
    },
    "T1005": {
        "rule_id": "DET-COLLECT-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "file_access",
            "summary": (
                "Bulk sensitive file access, local documents "
                "collected on victim"
            ),
            "severity": "medium",
            "source": "wazuh",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "file_open",
            "summary": "Single training document opened for class exercise",
            "severity": "info",
            "source": "wazuh",
        },
    },
    "T1543": {
        "rule_id": "DET-PERSIST-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "service_installed",
            "summary": (
                "New service installed and scheduled task "
                "created on victim"
            ),
            "severity": "medium",
            "source": "wazuh",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "task_review",
            "summary": "Existing scheduled task reviewed during training",
            "severity": "info",
            "source": "wazuh",
        },
    },
    "T1021": {
        "rule_id": "DET-REMOTE-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "network_event",
            "source_role": "attacker",
            "destination_role": "victim",
            "protocol": "tcp",
            "event_type": "remote_service",
            "summary": "Remote service connection to victim training host",
            "severity": "medium",
            "source": "zeek",
            "destination_port": 3389,
        },
        "negative": {
            "kind": "network_event",
            "source_role": "blue_team",
            "destination_role": "monitor",
            "protocol": "https",
            "event_type": "https",
            "summary": "Remote training page connection summary",
            "severity": "low",
            "source": "zeek",
            "destination_port": 443,
        },
    },
    "T1046": {
        "rule_id": "DET-SCAN-001",
        "spacing_seconds": 30,
        "positive": {
            "kind": "network_event",
            "source_role": "attacker",
            "destination_role": "victim",
            "protocol": "tcp",
            "event_type": "connection_attempt",
            "summary": (
                "Repeated connection attempts to closed ports "
                "from attacker role"
            ),
            "severity": "low",
            "source": "suricata",
            "destination_port": 23,
        },
        "negative": {
            "kind": "network_event",
            "source_role": "blue_team",
            "destination_role": "monitor",
            "protocol": "tcp",
            "event_type": "connection_summary",
            "summary": "Single connection to approved training service",
            "severity": "low",
            "source": "suricata",
            "destination_port": 443,
        },
    },
    "T1190": {
        "rule_id": "DET-WEBEXPLOIT-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "network_event",
            "source_role": "attacker",
            "destination_role": "victim",
            "protocol": "http",
            "event_type": "network_alert",
            # Medium severity in the template so the generic
            # high-severity network rule stays silent; the rule
            # itself alerts at high severity.
            "summary": (
                "Web exploit attempt signature against training "
                "web application"
            ),
            "severity": "medium",
            "source": "suricata",
            "destination_port": 80,
        },
        "negative": {
            "kind": "network_event",
            "source_role": "blue_team",
            "destination_role": "monitor",
            "protocol": "http",
            "event_type": "health_check",
            "summary": "Routine web application health check summary",
            "severity": "low",
            "source": "suricata",
            "destination_port": 80,
        },
    },
    "T1204": {
        "rule_id": "DET-USEREXEC-001",
        "spacing_seconds": 300,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "file_open",
            "summary": (
                "User opened attachment from training message "
                "on victim"
            ),
            "severity": "medium",
            "source": "wazuh",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "file_review",
            "summary": "User reviewed attachment name without opening it",
            "severity": "info",
            "source": "wazuh",
        },
    },
    "T1486": {
        "rule_id": "DET-IMPACT-001",
        "spacing_seconds": 60,
        "positive": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "file_rename",
            "summary": (
                "Multiple files encrypted and renamed with new "
                "extension on victim"
            ),
            "severity": "high",
            "source": "wazuh",
        },
        "negative": {
            "kind": "endpoint_event",
            "role": "victim",
            "event_type": "file_rename",
            "summary": "Single training file renamed by fictional user",
            "severity": "info",
            "source": "wazuh",
        },
    },
}


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _builtin_threshold(rule_id: str) -> int:
    for rule in BUILTIN_RULES:
        if rule["rule_id"] == rule_id:
            return int((rule.get("threshold") or {}).get("count", 1))
    return 1


def generate_labelled_dataset(
    seed: int = 42,
    per_technique: int = 2,
    instance_id: str = "PTI-01",
    exercise_id: str = "EX-VALIDATION",
) -> list[dict]:
    """Return a deterministic labelled synthetic dataset.

    One positive set and one negative set per technique covered by
    the built-in rules. ``per_technique`` is a minimum: a technique
    whose built-in rule has a threshold count above it (repeated
    login failures, repeated DNS queries) gets at least that many
    positive cases, sharing the rule's grouping value and close
    timestamps, so a correct rule can actually fire. With fewer,
    every threshold rule would score recall 0 by construction and
    the measurement would say nothing about the rule.

    The same seed always returns the identical list. Every record
    passes ``soc.monitoring.validate_record`` and is marked
    synthetic.
    """
    if not isinstance(per_technique, int) or isinstance(per_technique, bool) \
            or per_technique < 1:
        raise ValueError("per_technique must be a whole number of 1 or more")
    if not str(instance_id).strip() or not str(exercise_id).strip():
        raise ValueError("instance_id and exercise_id must not be empty")
    rng = random.Random(seed)
    user = rng.choice(_FICTIONAL_USERS)
    # Seeded start offset (whole minutes) so different seeds differ
    # while spacing inside each technique stays fixed and safe.
    base = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc) + timedelta(
        minutes=rng.randrange(0, 30)
    )
    cases: list[dict] = []
    cursor = base
    for technique in sorted(_TEMPLATES):
        template = _TEMPLATES[technique]
        rule_id = template["rule_id"]
        positives = max(per_technique, _builtin_threshold(rule_id))
        tag = technique.replace(".", "-")
        for label, count in (("positive", positives),
                             ("negative", per_technique)):
            for index in range(count):
                moment = cursor + timedelta(
                    seconds=template["spacing_seconds"] * index
                )
                record = dict(template[label])
                # event_type is a condition field for rules but not a
                # stored field on network records; drop it there.
                if record["kind"] == "network_event":
                    record.pop("event_type", None)
                record.update(
                    {
                        "event_id": (
                            f"VALEVT-{tag}-{label[0].upper()}{index + 1:02d}"
                        ),
                        "exercise_id": exercise_id,
                        "instance_id": instance_id,
                        "timestamp": moment.isoformat(),
                        "synthetic": True,
                    }
                )
                if record["kind"] == "endpoint_event":
                    record["user"] = user
                errors = validate_record(record)
                if errors:  # pragma: no cover - template bug guard
                    raise ValueError(
                        f"generated record is invalid: {'; '.join(errors)}"
                    )
                cases.append(
                    {
                        "case_id": f"VAL-{tag}-{label[0].upper()}{index + 1:02d}",
                        "label": label,
                        "technique": technique,
                        "expected_rule_ids": (
                            list(template.get("expected_rule_ids")
                                 or [rule_id])
                            if label == "positive" else []
                        ),
                        "record": record,
                        "synthetic": True,
                    }
                )
            # Move past this block (plus a gap) so blocks for one
            # technique never share a threshold window with the next.
            cursor += timedelta(
                seconds=template["spacing_seconds"] * count + 3600
            )
    return cases


def _metrics(tp: int, fp: int, fn: int, tn: int) -> dict:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0.0
    )
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def _dataset_hash(cases: list[dict]) -> str:
    canonical = [
        {
            "case_id": case["case_id"],
            "label": case["label"],
            "technique": case.get("technique"),
            "expected_rule_ids": sorted(case.get("expected_rule_ids") or []),
            "record": case["record"],
        }
        for case in cases
    ]
    return hashlib.sha256(
        json.dumps(canonical, sort_keys=True,
                   separators=(",", ":")).encode()
    ).hexdigest()


def _per_technique(per_rule: dict[str, dict]) -> dict[str, dict]:
    """Roll per-rule counts up by rule technique (see module notes)."""
    grouped: dict[str, dict] = {}
    for rule_id, entry in per_rule.items():
        technique = entry.get("technique")
        if not technique:
            continue
        bucket = grouped.setdefault(
            technique,
            {"rule_ids": [], "tp": 0, "fp": 0, "fn": 0, "tn": 0},
        )
        bucket["rule_ids"].append(rule_id)
        for key in ("tp", "fp", "fn", "tn"):
            bucket[key] += entry[key]
    return {
        technique: {
            "rule_ids": sorted(bucket["rule_ids"]),
            **_metrics(bucket["tp"], bucket["fp"],
                       bucket["fn"], bucket["tn"]),
        }
        for technique, bucket in sorted(grouped.items())
    }


def _check_dataset(dataset: Any) -> list[dict]:
    if not isinstance(dataset, list) or not dataset:
        raise ValueError("dataset must be a non-empty list of labelled cases")
    seen_cases: set[str] = set()
    seen_events: set[str] = set()
    for index, case in enumerate(dataset):
        where = f"dataset[{index}]"
        if not isinstance(case, dict):
            raise ValueError(f"{where}: each case must be an object")
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError(f"{where}: case_id must be non-empty text")
        if case_id in seen_cases:
            raise ValueError(f"{where}: case_id {case_id!r} is used twice")
        seen_cases.add(case_id)
        if case.get("label") not in ("positive", "negative"):
            raise ValueError(f"{where}: label must be positive or negative")
        expected = case.get("expected_rule_ids") or []
        if not isinstance(expected, list) or not all(
            isinstance(item, str) for item in expected
        ):
            raise ValueError(f"{where}: expected_rule_ids must be a list of rule IDs")
        record = case.get("record")
        errors = validate_record(record)
        if errors:
            raise ValueError(f"{where}.record: {'; '.join(errors)}")
        event_id = record.get("event_id") or record.get("alert_id")
        if event_id in seen_events:
            raise ValueError(
                f"{where}: record ID {event_id!r} is used twice; "
                "alert evidence could not be mapped back to one case"
            )
        seen_events.add(event_id)
    return dataset


def _run_one_rule(rule: dict, dataset: list[dict]) -> tuple[set[str], float]:
    """Fire one rule in an isolated temp store; return covered case IDs.

    Returns the set of case IDs that appear in the evidence of an
    alert from this rule, plus the evaluation latency in
    milliseconds (insert + evaluate, measured on this machine; a
    rough local figure, not a performance guarantee).
    """
    clean = {
        key: deepcopy(value)
        for key, value in rule.items()
        if key not in ("version", "created_at", "updated_at")
    }
    event_to_case = {
        (case["record"].get("event_id") or case["record"].get("alert_id")):
        case["case_id"]
        for case in dataset
    }
    with tempfile.TemporaryDirectory(prefix="soc-rule-validation-") as tmp:
        db_path = Path(tmp) / "validation.db"
        store = EventStore(db_path)
        engine = DetectionEngine(db_path)
        try:
            engine.create_rule(clean)
            started = time.perf_counter()
            outcome = store.insert_many(
                [deepcopy(case["record"]) for case in dataset]
            )
            if outcome["rejected"]:
                raise ValueError(
                    "dataset records were rejected by the event store: "
                    + "; ".join(outcome["rejected"])
                )
            result = engine.evaluate(store)
            latency_ms = (time.perf_counter() - started) * 1000.0
        finally:
            engine.close()
            store.close()
    covered: set[str] = set()
    for alert in result["alerts"]:
        if alert.get("source_event_id") != rule["rule_id"]:
            continue
        for event_id in alert.get("evidence_event_ids") or []:
            case_id = event_to_case.get(event_id)
            if case_id is not None:
                covered.add(case_id)
    return covered, latency_ms


def validate_rules(
    rules: list[dict],
    dataset: list[dict] | None = None,
    seed: int = 42,
) -> dict:
    """Measure rules against a labelled synthetic dataset.

    ``rules`` are rule dicts in the ``soc.detection`` shape. A
    disabled rule is measured as disabled: it cannot fire, so its
    expected cases count as false negatives. That is deliberate;
    silently enabling it would report coverage the lab does not
    have. Duplicate rule IDs are rejected here; use
    :func:`compare_rule_versions` to compare two versions of one
    rule. When ``dataset`` is None the seeded built-in dataset is
    generated. The result carries ``dataset_hash`` and
    ``per_technique`` as defined in the module notes.
    """
    if not isinstance(rules, list) or not rules:
        raise ValueError("rules must be a non-empty list of rule objects")
    seen: set[str] = set()
    for rule in rules:
        errors = validate_rule(rule)
        if errors:
            raise ValueError("; ".join(errors))
        if rule["rule_id"] in seen:
            raise ValueError(
                f"rule {rule['rule_id']!r} appears twice; compare "
                "versions with compare_rule_versions instead"
            )
        seen.add(rule["rule_id"])
    cases = _check_dataset(
        generate_labelled_dataset(seed=seed) if dataset is None else dataset
    )

    per_rule: dict[str, dict] = {}
    matched_by_case: dict[str, list[str]] = {c["case_id"]: [] for c in cases}
    totals = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for rule in rules:
        rule_id = rule["rule_id"]
        covered, latency_ms = _run_one_rule(rule, cases)
        tp = fp = fn = tn = 0
        for case in cases:
            expected = rule_id in (case.get("expected_rule_ids") or [])
            fired = case["case_id"] in covered
            if fired:
                matched_by_case[case["case_id"]].append(rule_id)
            if expected and fired:
                tp += 1
            elif fired:
                fp += 1
            elif expected:
                fn += 1
            else:
                tn += 1
        entry = _metrics(tp, fp, fn, tn)
        entry.update(
            {
                "latency_ms": round(latency_ms, 3),
                "technique": rule.get("mitre_technique") or None,
                "version": rule.get("version", 1),
                "enabled": rule.get("enabled", True),
            }
        )
        per_rule[rule_id] = entry
        for key in totals:
            totals[key] += entry[key]

    case_rows = []
    validated_ids = {rule["rule_id"] for rule in rules}
    for case in cases:
        matched = sorted(matched_by_case[case["case_id"]])
        expected = sorted(case.get("expected_rule_ids") or [])
        # Correctness is judged against the rules actually
        # validated: a case expecting a rule outside this run is
        # not wrong merely because that rule was not measured.
        case_rows.append(
            {
                "case_id": case["case_id"],
                "label": case["label"],
                "technique": case.get("technique"),
                "expected_rule_ids": expected,
                "matched_rule_ids": matched,
                "correct": matched == [r for r in expected
                                       if r in validated_ids],
            }
        )
    return {
        "generated_at": _now_text(),
        "dataset_size": len(cases),
        "dataset_positives": sum(
            1 for case in cases if case["label"] == "positive"
        ),
        "dataset_negatives": sum(
            1 for case in cases if case["label"] == "negative"
        ),
        "seed": seed if dataset is None else None,
        "dataset_hash": _dataset_hash(cases),
        "synthetic": True,
        "rule_ids": [rule["rule_id"] for rule in rules],
        "per_rule": per_rule,
        "per_technique": _per_technique(per_rule),
        "totals": _metrics(
            totals["tp"], totals["fp"], totals["fn"], totals["tn"]
        ),
        "cases": case_rows,
        "method": METHOD,
    }


def compare_rule_versions(
    rule_a: dict,
    rule_b: dict,
    dataset: list[dict] | None = None,
    seed: int = 42,
) -> dict:
    """Measure two versions of a rule on the same dataset.

    Both versions may share a rule ID (the normal case). Delta is
    version B minus version A, so a positive recall/F1 delta is an
    improvement and a positive false-positive delta is worse.
    """
    cases = (
        generate_labelled_dataset(seed=seed) if dataset is None else dataset
    )
    run_a = validate_rules([rule_a], dataset=cases)
    run_b = validate_rules([rule_b], dataset=cases)
    metrics_a = run_a["per_rule"][rule_a["rule_id"]]
    metrics_b = run_b["per_rule"][rule_b["rule_id"]]
    keys = ("tp", "fp", "fn", "tn", "precision", "recall", "f1", "latency_ms")
    return {
        "generated_at": _now_text(),
        "dataset_size": len(cases),
        "synthetic": True,
        "rule_a": metrics_a,
        "rule_b": metrics_b,
        "delta": {
            key: round(metrics_b[key] - metrics_a[key], 4) for key in keys
        },
        "validation_a": run_a,
        "validation_b": run_b,
        "method": METHOD,
    }


def _per_rule_of(run: Any, name: str) -> dict:
    if not isinstance(run, dict):
        raise ValueError(f"{name} must be a validation run object")
    per_rule = run.get("per_rule")
    if not isinstance(per_rule, dict) and isinstance(run.get("run"), dict):
        per_rule = run["run"].get("per_rule")
    if not isinstance(per_rule, dict):
        raise ValueError(f"{name} has no per_rule results to compare")
    return per_rule


def compare_validation_runs(run_a: dict, run_b: dict) -> dict:
    """Compare two validation runs rule by rule (B against A).

    A regression is a rule whose F1 or recall fell, or a rule that
    was present in run A and is missing from run B. New rules in
    run B are reported as added, not silently treated as gains.
    """
    before = _per_rule_of(run_a, "run_a")
    after = _per_rule_of(run_b, "run_b")
    keys = ("tp", "fp", "fn", "tn", "precision", "recall", "f1")
    per_rule: dict[str, dict] = {}
    regressions: list[dict] = []
    for rule_id in sorted(set(before) | set(after)):
        old = before.get(rule_id)
        new = after.get(rule_id)
        if old is None:
            per_rule[rule_id] = {
                "status": "added", "before": None, "after": new, "delta": None,
            }
            continue
        if new is None:
            per_rule[rule_id] = {
                "status": "removed", "before": old, "after": None,
                "delta": None,
            }
            regressions.append(
                {
                    "rule_id": rule_id,
                    "metric": "presence",
                    "before": "present",
                    "after": "missing",
                    "delta": None,
                    "detail": (
                        "rule was validated in the earlier run and is "
                        "missing from the later run"
                    ),
                }
            )
            continue
        delta = {
            key: round(float(new.get(key, 0)) - float(old.get(key, 0)), 4)
            for key in keys
        }
        regressed = delta["f1"] < -1e-9 or delta["recall"] < -1e-9
        improved = delta["f1"] > 1e-9 or delta["recall"] > 1e-9
        per_rule[rule_id] = {
            "status": (
                "regressed" if regressed
                else "improved" if improved
                else "unchanged"
            ),
            "before": old,
            "after": new,
            "delta": delta,
        }
        for metric in ("f1", "recall"):
            if delta[metric] < -1e-9:
                regressions.append(
                    {
                        "rule_id": rule_id,
                        "metric": metric,
                        "before": old.get(metric),
                        "after": new.get(metric),
                        "delta": delta[metric],
                        "detail": f"{metric} fell from {old.get(metric)} "
                                  f"to {new.get(metric)}",
                    }
                )
    totals_a = (run_a.get("totals") or {}) if isinstance(run_a, dict) else {}
    totals_b = (run_b.get("totals") or {}) if isinstance(run_b, dict) else {}
    return {
        "generated_at": _now_text(),
        "per_rule": per_rule,
        "regressions": regressions,
        "summary": {
            "rules_before": len(before),
            "rules_after": len(after),
            "regressions": len(regressions),
            "improved": sum(
                1 for row in per_rule.values() if row["status"] == "improved"
            ),
            "unchanged": sum(
                1 for row in per_rule.values() if row["status"] == "unchanged"
            ),
            "added": sum(
                1 for row in per_rule.values() if row["status"] == "added"
            ),
            "removed": sum(
                1 for row in per_rule.values() if row["status"] == "removed"
            ),
            "totals_delta": {
                key: round(
                    float(totals_b.get(key, 0)) - float(totals_a.get(key, 0)), 4
                )
                for key in keys
                if key in totals_a or key in totals_b
            },
        },
        "method": (
            "Per-rule F1/recall comparison of two stored validation "
            "runs on labelled synthetic data; a fall is a regression "
            "to investigate, not proof about live traffic."
        ),
    }


class ValidationStore:
    """Store validation runs in the local SQLite file.

    Runs are returned with their store ``id``, ``label`` and
    ``created_at`` merged over the run dict, so a fetched run can be
    passed straight to :func:`compare_validation_runs` or to the
    coverage analysis.
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" \
                and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = NORMAL")
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "ValidationStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @staticmethod
    def _record(row: sqlite3.Row) -> dict:
        run = json.loads(row["run_json"])
        record = dict(run)
        record.update(
            {
                "id": row["id"],
                "label": row["label"],
                "created_at": row["created_at"],
                "run": run,
            }
        )
        return record

    def save_run(self, run: dict, label: str = "") -> int:
        """Store one validation run; return its record ID."""
        _per_rule_of(run, "run")
        if not isinstance(label, str) or len(label) > 200:
            raise ValueError("label must be text of at most 200 characters")
        try:
            encoded = json.dumps(run, sort_keys=True)
        except (TypeError, ValueError):
            raise ValueError("run must be JSON data") from None
        with self._lock:
            with self._db:
                cursor = self._db.execute(
                    "INSERT INTO rule_validation_runs "
                    "(label, created_at, run_json) VALUES (?, ?, ?)",
                    (label.strip(), _now_text(), encoded),
                )
            return int(cursor.lastrowid)

    def list_runs(self, limit: int = 20) -> list[dict]:
        """Newest runs first, at most ``limit`` of them."""
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or not 1 <= limit <= 1000:
            raise ValueError("limit must be a whole number from 1 to 1000")
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM rule_validation_runs "
                "ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._record(row) for row in rows]

    def get_run(self, run_id: int) -> dict | None:
        """One stored run by ID, or None when there is no such run."""
        if not isinstance(run_id, int) or isinstance(run_id, bool):
            raise ValueError("run id must be a whole number")
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM rule_validation_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
        return self._record(row) if row else None
