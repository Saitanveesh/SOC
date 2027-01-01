"""Deterministic correlation rules over normalized monitoring records.

Three explainable rules, no machine learning and no network:

1. Three or more authentication failures for the same user in one
   exercise within ten minutes raise a security alert.
2. A network alert (medium severity or above) with an endpoint
   event in the same exercise within five minutes raises a
   correlated alert linking both.
3. Five or more high/critical records in one exercise raise an
   escalation alert.

Alert IDs and fingerprints are derived from the rule and the
evidence event IDs, so running correlation again over the same
records produces the same alerts and the event store counts them
as duplicates instead of storing them twice. Correlation alerts
themselves are never used as evidence for further correlation.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from .monitoring import validate_record

_AUTH_FAILURE_MARKERS = (
    "authentication_failed",
    "authentication_failure",
    "auth_failure",
    "failed login",
    "failed logon",
    "failed password",
    "logon failure",
    "login failure",
)
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_AUTH_WINDOW = timedelta(minutes=10)
_NETWORK_WINDOW = timedelta(minutes=5)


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


def _record_id(record: dict) -> str:
    return str(record.get("event_id") or record.get("alert_id") or "")


def _is_correlation_alert(record: dict) -> bool:
    return (
        str(record.get("alert_id") or "").startswith("ALERT-CORR-")
        or str(record.get("source_event_id") or "").startswith("correlation-")
    )


def _is_auth_failure(record: dict) -> bool:
    if record.get("kind") != "endpoint_event":
        return False
    text = " ".join(
        str(record.get(key) or "")
        for key in ("event_type", "summary", "title")
    ).lower()
    return any(marker in text for marker in _AUTH_FAILURE_MARKERS)


def _is_network_alert(record: dict) -> bool:
    if _SEVERITY_RANK.get(str(record.get("severity")), 0) < 2:
        return False
    if record.get("kind") == "network_event":
        return True
    return record.get("kind") == "security_alert" and record.get(
        "source"
    ) in ("suricata", "zeek")


def _make_alert(
    *,
    rule: str,
    title: str,
    severity: str,
    evidence: list[dict],
) -> dict:
    evidence_ids = [_record_id(record) for record in evidence]
    first = evidence[0]
    fingerprint = hashlib.sha256(
        json.dumps(
            {
                "rule": rule,
                "instance_id": first.get("instance_id"),
                "exercise_id": first.get("exercise_id"),
                "evidence_event_ids": evidence_ids,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    synthetic = all(record.get("synthetic") is True for record in evidence)
    alert = {
        "kind": "security_alert",
        "alert_id": f"ALERT-CORR-{fingerprint[:16]}",
        "exercise_id": first["exercise_id"],
        "instance_id": first["instance_id"],
        "timestamp": max(record["timestamp"] for record in evidence),
        "title": title,
        "severity": severity,
        "evidence_event_ids": evidence_ids,
        "status": "open",
        "source": "synthetic" if synthetic else "manual",
        "source_event_id": f"correlation-{rule}",
        "fingerprint": fingerprint,
    }
    if synthetic:
        alert["synthetic"] = True
    return alert


def _auth_failure_alerts(records: list[dict]) -> list[dict]:
    groups: dict[tuple, list[dict]] = {}
    for record in records:
        if not _is_auth_failure(record):
            continue
        user = str(record.get("user") or "").strip() or (
            f"role:{record.get('role') or 'unknown'}"
        )
        key = (record.get("instance_id"), record.get("exercise_id"), user)
        groups.setdefault(key, []).append(record)
    alerts = []
    for (instance_id, exercise_id, user), failures in sorted(
        groups.items(), key=lambda item: str(item[0])
    ):
        ordered = sorted(
            failures, key=lambda r: (r["timestamp"], _record_id(r))
        )
        index = 0
        while index < len(ordered):
            start = _parse_time(ordered[index]["timestamp"])
            window = [
                record
                for record in ordered[index:]
                if start is not None
                and _parse_time(record["timestamp"]) is not None
                and _parse_time(record["timestamp"]) - start <= _AUTH_WINDOW
            ]
            if len(window) >= 3:
                # Evidence is the first three failures: stable if a
                # fourth failure is imported into the same window.
                evidence = window[:3]
                display_user = (
                    user if not user.startswith("role:")
                    else "an unnamed account"
                )
                alerts.append(
                    _make_alert(
                        rule="auth-failures",
                        title=(
                            "Repeated authentication failures for "
                            f"{display_user} (3 or more within 10 minutes)"
                        ),
                        severity="high",
                        evidence=evidence,
                    )
                )
                index += len(window)
            else:
                index += 1
    return alerts


def _network_endpoint_alerts(records: list[dict]) -> list[dict]:
    endpoints = [
        record for record in records if record.get("kind") == "endpoint_event"
    ]
    alerts = []
    network_alerts = sorted(
        (r for r in records if _is_network_alert(r)),
        key=lambda r: (r["timestamp"], _record_id(r)),
    )
    for network in network_alerts:
        network_time = _parse_time(network["timestamp"])
        if network_time is None:
            continue
        matches = []
        for endpoint in endpoints:
            if (
                endpoint.get("instance_id") != network.get("instance_id")
                or endpoint.get("exercise_id") != network.get("exercise_id")
            ):
                continue
            endpoint_time = _parse_time(endpoint["timestamp"])
            if endpoint_time is None:
                continue
            if abs(endpoint_time - network_time) <= _NETWORK_WINDOW:
                matches.append(endpoint)
        if not matches:
            continue
        matches.sort(key=lambda r: (r["timestamp"], _record_id(r)))
        severity = (
            network["severity"]
            if _SEVERITY_RANK.get(network["severity"], 0) >= 3
            else "medium"
        )
        alerts.append(
            _make_alert(
                rule="network-endpoint",
                title=(
                    "Network alert correlated with endpoint activity "
                    "in the same exercise (within 5 minutes)"
                ),
                severity=severity,
                evidence=[network, matches[0]],
            )
        )
    return alerts


def _escalation_alerts(records: list[dict]) -> list[dict]:
    groups: dict[tuple, list[dict]] = {}
    for record in records:
        if _SEVERITY_RANK.get(str(record.get("severity")), 0) >= 3:
            key = (record.get("instance_id"), record.get("exercise_id"))
            groups.setdefault(key, []).append(record)
    alerts = []
    for key, serious in sorted(groups.items(), key=lambda item: str(item[0])):
        if len(serious) < 5:
            continue
        ordered = sorted(
            serious, key=lambda r: (r["timestamp"], _record_id(r))
        )
        alerts.append(
            _make_alert(
                rule="escalation",
                title=(
                    "Escalation: 5 or more high or critical records "
                    "in this exercise"
                ),
                severity="critical",
                # First five only, so later imports do not change
                # this alert's identity.
                evidence=ordered[:5],
            )
        )
    return alerts


def correlate(records: list[dict]) -> list[dict]:
    """Apply the correlation rules to records; return new alerts.

    Records without an ID, timestamp, instance or exercise are
    ignored. The result is deterministic for a given input and
    every alert passes ``monitoring.validate_record``.
    """
    usable = [
        record
        for record in records
        if isinstance(record, dict)
        and _record_id(record)
        and record.get("instance_id")
        and record.get("exercise_id")
        and _parse_time(record.get("timestamp")) is not None
        and not _is_correlation_alert(record)
    ]
    alerts = (
        _auth_failure_alerts(usable)
        + _network_endpoint_alerts(usable)
        + _escalation_alerts(usable)
    )
    valid = [alert for alert in alerts if not validate_record(alert)]
    valid.sort(key=lambda a: (a["timestamp"], a["alert_id"]))
    return valid


def run_correlation(store: Any, instance_id: str, exercise_id: str) -> dict:
    """Correlate one exercise in the store and save the new alerts.

    Re-running is safe: identical alerts are counted as duplicates
    by the store, not stored again.
    """
    records: list[dict] = []
    offset = 0
    while True:
        page = store.query(
            instance_id=instance_id,
            exercise_id=exercise_id,
            limit=1000,
            offset=offset,
        )
        records.extend(page)
        if len(page) < 1000:
            break
        offset += 1000
    alerts = correlate(records)
    outcome = store.insert_many(alerts)
    return {
        "alerts_created": outcome["imported"],
        "duplicates": outcome["duplicates"],
        "alerts": alerts,
        "rejected": outcome["rejected"],
        "instance_id": instance_id,
        "exercise_id": exercise_id,
    }
