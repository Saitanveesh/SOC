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

Performance: timestamps are parsed once per record, records are
grouped by (instance, exercise[, user]) and each group is sorted
once; window membership is then a bisect over the group's parsed
times instead of a pairwise scan with per-pair parsing. The sort
key and evidence selection are exactly the historical ones
(timestamp text, then record ID; first three/five in that order),
so alert identities are unchanged. When a group's timestamp text
order disagrees with parsed-time order (mixed UTC offsets), the
group falls back to the original scan over cached parsed times,
which preserves the historical semantics bit for bit.

One deliberate semantics change: an ingest "alert companion" pair
(a network_event plus the security_alert the parser raised for the
same occurrence, e.g. a Suricata alert) used to correlate twice --
once per record -- and count twice toward escalation. When the
security_alert's evidence points at the network_event and both
share source, source_event_id, severity, timestamp, instance and
exercise, only the security_alert is used as correlation evidence.
Sharing a source_event_id alone (a Suricata signature ID repeats
across distinct alerts) never dedupes anything.

Incremental runs (``run_correlation_incremental``) process only
records imported after a stored rowid watermark, plus a lookback
overlap (15 minutes by default, wider than every rule window) so a
new record can complete a window with slightly older ones. The
watermark advances only after the alerts are stored. Two honest
limits: the auth rule's greedy window consumption can in principle
depend on failures older than the lookback (a chain of consumed
windows), and a backfilled record timestamped far in the past
widens the overlap fetch. ``run_correlation`` remains the explicit
full reprocess that reconciles either case; alert dedupe makes it
safe to run at any time.
"""

from __future__ import annotations

import hashlib
import json
from bisect import bisect_left, bisect_right
from datetime import datetime, timedelta, timezone
from typing import Any, NamedTuple

from .monitoring import classify_finding, validate_record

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
DEFAULT_LOOKBACK_MINUTES = 15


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
    ) in ("suricata", "zeek", "firewall")


class _Prepared(NamedTuple):
    """A usable record with its timestamp parsed exactly once."""

    record: dict
    moment: datetime
    record_id: str

    @property
    def sort_key(self) -> tuple:
        # Historical ordering: timestamp text, then record ID.
        return (self.record["timestamp"], self.record_id)


def _drop_companions(prepared: list[_Prepared]) -> list[_Prepared]:
    """Drop the network_event half of an alert-companion pair.

    See the module docstring: the security_alert must point at the
    event through evidence_event_ids and agree on source,
    source_event_id, severity, timestamp, instance and exercise.
    """
    by_id: dict[str, _Prepared] = {}
    for item in prepared:
        by_id.setdefault(item.record_id, item)
    dropped: set[int] = set()
    for item in prepared:
        record = item.record
        if record.get("kind") != "security_alert":
            continue
        if not _is_network_alert(record):
            continue
        evidence = record.get("evidence_event_ids")
        if not isinstance(evidence, list):
            continue
        for evidence_id in evidence:
            target = by_id.get(str(evidence_id))
            if target is None or target is item:
                continue
            other = target.record
            if (
                other.get("kind") == "network_event"
                and _is_network_alert(other)
                and other.get("instance_id") == record.get("instance_id")
                and other.get("exercise_id") == record.get("exercise_id")
                and other.get("source") == record.get("source")
                and record.get("source_event_id")
                and other.get("source_event_id")
                == record.get("source_event_id")
                and other.get("severity") == record.get("severity")
                and target.moment == item.moment
            ):
                dropped.add(id(target))
    if not dropped:
        return prepared
    return [item for item in prepared if id(item) not in dropped]


def _prepare(records: list[dict]) -> list[_Prepared]:
    usable: list[_Prepared] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        record_id = _record_id(record)
        if not record_id:
            continue
        if not record.get("instance_id") or not record.get("exercise_id"):
            continue
        moment = _parse_time(record.get("timestamp"))
        if moment is None or _is_correlation_alert(record):
            continue
        usable.append(_Prepared(record, moment, record_id))
    return _drop_companions(usable)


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
        "source": "correlation",
        "source_event_id": f"correlation-{rule}",
        "category": rule,
        "fingerprint": fingerprint,
    }
    if synthetic:
        alert["synthetic"] = True
    return alert


def _sorted_group(items: list[_Prepared]) -> tuple[list[_Prepared], list, bool]:
    ordered = sorted(items, key=lambda item: item.sort_key)
    times = [item.moment for item in ordered]
    monotonic = all(
        times[index] <= times[index + 1] for index in range(len(times) - 1)
    )
    return ordered, times, monotonic


def _auth_failure_alerts(prepared: list[_Prepared]) -> list[dict]:
    groups: dict[tuple, list[_Prepared]] = {}
    for item in prepared:
        record = item.record
        if not _is_auth_failure(record):
            continue
        user = str(record.get("user") or "").strip() or (
            f"role:{record.get('role') or 'unknown'}"
        )
        key = (record.get("instance_id"), record.get("exercise_id"), user)
        groups.setdefault(key, []).append(item)
    alerts = []
    for (instance_id, exercise_id, user), failures in sorted(
        groups.items(), key=lambda item: str(item[0])
    ):
        ordered, times, monotonic = _sorted_group(failures)
        index = 0
        while index < len(ordered):
            start = times[index]
            if monotonic:
                end = bisect_right(times, start + _AUTH_WINDOW, lo=index)
                window = ordered[index:end]
                consumed = end - index
            else:
                # Timestamp text order != time order (mixed offsets):
                # reproduce the historical scan exactly, over the
                # cached parsed times.
                window = [
                    item
                    for item in ordered[index:]
                    if item.moment - start <= _AUTH_WINDOW
                ]
                consumed = len(window)
            if len(window) >= 3:
                # Evidence is the first three failures: stable if a
                # fourth failure is imported into the same window.
                evidence = [item.record for item in window[:3]]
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
                index += consumed
            else:
                index += 1
    return alerts


def _network_endpoint_alerts(prepared: list[_Prepared]) -> list[dict]:
    endpoint_groups: dict[tuple, tuple[list[_Prepared], list, bool]] = {}
    grouped: dict[tuple, list[_Prepared]] = {}
    for item in prepared:
        if item.record.get("kind") == "endpoint_event":
            key = (
                item.record.get("instance_id"),
                item.record.get("exercise_id"),
            )
            grouped.setdefault(key, []).append(item)
    for key, items in grouped.items():
        endpoint_groups[key] = _sorted_group(items)
    alerts = []
    network_alerts = sorted(
        (item for item in prepared if _is_network_alert(item.record)),
        key=lambda item: item.sort_key,
    )
    for network in network_alerts:
        key = (
            network.record.get("instance_id"),
            network.record.get("exercise_id"),
        )
        group = endpoint_groups.get(key)
        if group is None:
            continue
        ordered, times, monotonic = group
        match: _Prepared | None = None
        if monotonic:
            # First endpoint in historical (timestamp text, ID)
            # order inside the +/-5 minute window.
            position = bisect_left(
                times, network.moment - _NETWORK_WINDOW
            )
            if (
                position < len(ordered)
                and times[position] <= network.moment + _NETWORK_WINDOW
            ):
                match = ordered[position]
        else:
            for endpoint in ordered:
                if abs(endpoint.moment - network.moment) <= _NETWORK_WINDOW:
                    match = endpoint
                    break
        if match is None:
            continue
        severity_value = network.record["severity"]
        severity = (
            severity_value
            if _SEVERITY_RANK.get(severity_value, 0) >= 3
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
                evidence=[network.record, match.record],
            )
        )
    return alerts


def _escalation_alerts(prepared: list[_Prepared]) -> list[dict]:
    groups: dict[tuple, list[_Prepared]] = {}
    for item in prepared:
        if _SEVERITY_RANK.get(str(item.record.get("severity")), 0) >= 3:
            key = (
                item.record.get("instance_id"),
                item.record.get("exercise_id"),
            )
            groups.setdefault(key, []).append(item)
    alerts = []
    for key, serious in sorted(groups.items(), key=lambda item: str(item[0])):
        if len(serious) < 5:
            continue
        ordered = sorted(serious, key=lambda item: item.sort_key)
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
                evidence=[item.record for item in ordered[:5]],
            )
        )
    return alerts


def _correlate_prepared(
    prepared: list[_Prepared],
    escalation_prepared: list[_Prepared] | None = None,
) -> list[dict]:
    alerts = (
        _auth_failure_alerts(prepared)
        + _network_endpoint_alerts(prepared)
        + _escalation_alerts(
            prepared if escalation_prepared is None else escalation_prepared
        )
    )
    valid = [alert for alert in alerts if not validate_record(alert)]
    valid.sort(key=lambda a: (a["timestamp"], a["alert_id"]))
    return valid


def classify_alert(
    alert: dict,
    records: list[dict],
    *,
    human_verified: bool = False,
) -> dict:
    """Classify one alert by the evidence it actually links to.

    A correlation alert is inference, so it never counts as its
    own evidence: only the records named in
    ``evidence_event_ids`` (looked up in ``records``) are passed
    to ``soc.monitoring.classify_finding``. Missing evidence IDs
    are reported, and an alert whose evidence cannot be found is
    ``unverified``, not ``observed``.
    """
    evidence_ids = alert.get("evidence_event_ids") \
        if isinstance(alert, dict) else None
    wanted = [str(item) for item in evidence_ids] \
        if isinstance(evidence_ids, list) else []
    by_id = {
        _record_id(record): record
        for record in records or []
        if isinstance(record, dict) and _record_id(record)
    }
    evidence = [by_id[item] for item in wanted if item in by_id]
    result = classify_finding(
        evidence, human_verified=human_verified)
    result["alert_id"] = alert.get("alert_id") \
        if isinstance(alert, dict) else None
    result["missing_evidence_event_ids"] = [
        item for item in wanted if item not in by_id
    ]
    if result["missing_evidence_event_ids"]:
        result["reasons"].append(
            "some linked evidence was not found in the records "
            "supplied: "
            + ", ".join(result["missing_evidence_event_ids"])
        )
    return result


def correlate(records: list[dict]) -> list[dict]:
    """Apply the correlation rules to records; return new alerts.

    Records without an ID, timestamp, instance or exercise are
    ignored. The result is deterministic for a given input and
    every alert passes ``monitoring.validate_record``.
    """
    return _correlate_prepared(_prepare(records))


def _fetch_all(
    store: Any, instance_id: str | None, exercise_id: str | None
) -> list[dict]:
    records_after = getattr(store, "records_after", None)
    if callable(records_after):
        return [
            record
            for _rowid, record in records_after(
                0, instance_id=instance_id, exercise_id=exercise_id
            )
        ]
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
            return records
        offset += 1000


def run_correlation(store: Any, instance_id: str, exercise_id: str) -> dict:
    """Correlate one exercise in the store and save the new alerts.

    This is the explicit full reprocess: every record of the
    exercise is examined. Re-running is safe: identical alerts are
    counted as duplicates by the store, not stored again.
    """
    records = _fetch_all(store, instance_id, exercise_id)
    alerts = correlate(records)
    outcome = store.insert_many(alerts)
    return {
        "status": "rejected_alerts" if outcome["rejected"] else "ok",
        "detail": (
            f"{len(outcome['rejected'])} alert(s) were rejected by "
            "the store; see rejected"
            if outcome["rejected"] else
            f"examined {len(records)} record(s), "
            f"{outcome['imported']} new alert(s)"
        ),
        "alerts_created": outcome["imported"],
        "duplicates": outcome["duplicates"],
        "alerts": alerts,
        "rejected": outcome["rejected"],
        "instance_id": instance_id,
        "exercise_id": exercise_id,
        "records_examined": len(records),
        "incremental": False,
    }


def _pipeline_name(
    instance_id: str | None, exercise_id: str | None
) -> str:
    if instance_id is None and exercise_id is None:
        return "correlation"
    return f"correlation:{instance_id or '*'}:{exercise_id or '*'}"


def _escalation_supplement(
    store: Any,
    prepared: list[_Prepared],
    new_records: list[dict],
) -> tuple[list[_Prepared], int]:
    """Earliest high/critical records for scopes a new record touched.

    Escalation has no time window ("first five in the exercise"),
    so a lookback alone would miss it when the first four serious
    records are older than the lookback. Fetching the earliest
    serious records per touched scope (indexed query, small pages)
    keeps that rule exact without scanning the exercise. The
    supplement feeds only the escalation rule.
    """
    scopes = {
        (record.get("instance_id"), record.get("exercise_id"))
        for record in new_records
        if _SEVERITY_RANK.get(str(record.get("severity")), 0) >= 3
        and record.get("instance_id")
        and record.get("exercise_id")
    }
    if not scopes or not callable(getattr(store, "query", None)):
        return prepared, 0
    known_ids = {item.record_id for item in prepared}
    supplement: list[dict] = []
    for instance_id, exercise_id in sorted(scopes, key=str):
        offset = 0
        collected: list[dict] = []
        for page_size in (20, 100, 1000, 1000, 1000):
            page = store.query(
                instance_id=instance_id,
                exercise_id=exercise_id,
                min_severity="high",
                limit=page_size,
                offset=offset,
            )
            collected.extend(page)
            offset += len(page)
            # Stop once five distinct occurrences are in hand
            # (companion pairs count once), or the scope is drained.
            distinct = _prepare(collected)
            in_scope = [
                item
                for item in distinct
                if _SEVERITY_RANK.get(
                    str(item.record.get("severity")), 0
                )
                >= 3
            ]
            if len(in_scope) >= 5 or len(page) < page_size:
                break
        supplement.extend(
            record
            for record in collected
            if _record_id(record) not in known_ids
        )
    if not supplement:
        return prepared, 0
    combined = _drop_companions(prepared + _prepare(supplement))
    return combined, len(supplement)


def run_correlation_incremental(
    store: Any,
    instance_id: str | None = None,
    exercise_id: str | None = None,
    *,
    lookback_minutes: float = DEFAULT_LOOKBACK_MINUTES,
    pipeline: str | None = None,
) -> dict:
    """Correlate only records imported since the stored watermark.

    The fetch is the new records (rowid above the watermark, capped
    at a snapshot taken up front) plus older records inside
    ``lookback_minutes`` before the earliest new record, so windows
    that straddle the watermark still fire. Alerts dedupe by
    fingerprint, so overlap reprocessing is idempotent. The
    watermark advances to the snapshot only after the alerts are
    stored without rejection; on failure it stays put and the next
    run retries the same batch. Alerts written by this run get
    rowids above the snapshot and are examined (and ignored as
    evidence) by the next run, which is also how records imported
    concurrently with this run are picked up.

    Scoped runs keep a per-scope watermark
    (``correlation:<instance>:<exercise>``) so processing one
    exercise never skips another; an unscoped run uses
    ``correlation``. Requires a store with the watermark API
    (``soc.storage.EventStore``).
    """
    for method in ("records_after", "max_rowid", "get_watermark",
                   "set_watermark"):
        if not callable(getattr(store, method, None)):
            raise TypeError(
                "run_correlation_incremental needs a store with "
                f"{method}() (soc.storage.EventStore); use "
                "run_correlation for a full reprocess"
            )
    if lookback_minutes < 0:
        raise ValueError("lookback_minutes must be 0 or more")
    name = pipeline or _pipeline_name(instance_id, exercise_id)
    watermark_before = int(store.get_watermark(name))
    snapshot = int(store.max_rowid())
    result: dict[str, Any] = {
        "alerts_created": 0,
        "duplicates": 0,
        "alerts": [],
        "rejected": [],
        "instance_id": instance_id,
        "exercise_id": exercise_id,
        "records_examined": 0,
        "new_records": 0,
        "lookback_records": 0,
        "escalation_supplement_records": 0,
        "watermark_before": watermark_before,
        "watermark_after": watermark_before,
        "pipeline": name,
        "incremental": True,
        "status": "up_to_date",
        "detail": "no records imported since the correlation watermark",
    }
    if snapshot <= watermark_before:
        return result
    rows = store.records_after(
        watermark_before,
        lookback_seconds=float(lookback_minutes) * 60.0,
        instance_id=instance_id,
        exercise_id=exercise_id,
        until_rowid=snapshot,
        # Correlation alerts are never evidence; do not let their
        # (possibly old) timestamps anchor a lookback fetch.
        lookback_anchor_filter=lambda record: not _is_correlation_alert(
            record
        ),
    )
    new_records = [
        record for rowid, record in rows if rowid > watermark_before
    ]
    records = [record for _rowid, record in rows]
    prepared = _prepare(records)
    escalation_prepared, supplement_count = _escalation_supplement(
        store, prepared, new_records
    )
    alerts = _correlate_prepared(prepared, escalation_prepared)
    outcome = store.insert_many(alerts)
    result.update(
        alerts_created=outcome["imported"],
        duplicates=outcome["duplicates"],
        alerts=alerts,
        rejected=outcome["rejected"],
        records_examined=len(records),
        new_records=len(new_records),
        lookback_records=len(records) - len(new_records),
        escalation_supplement_records=supplement_count,
    )
    if not outcome["rejected"]:
        store.set_watermark(name, snapshot)
        result["watermark_after"] = snapshot
        result["status"] = "ok"
        result["detail"] = (
            f"examined {len(records)} record(s) "
            f"({len(new_records)} new), "
            f"{outcome['imported']} new alert(s)"
        )
    else:
        result["status"] = "rejected_alerts"
        result["detail"] = (
            f"{len(outcome['rejected'])} alert(s) were rejected by "
            "the store; watermark not advanced, next run retries"
        )
    return result
