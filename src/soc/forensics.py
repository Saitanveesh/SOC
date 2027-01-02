"""Read-only forensic helpers: file metadata, evidence integrity,
timelines and investigation reports.

Nothing here executes a file or changes stored records. Files are
only read (in chunks) to hash them and guess their type from the
first bytes. Evidence content stays outside the database, matching
``soc.platform``: this module compares a file or byte string the
analyst provides against the hash registered earlier.
"""

from __future__ import annotations

import hashlib
import hmac
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .monitoring import humanize_code, record_presentation, status_label

_SEVERITY_RANK = {
    name: rank
    for rank, name in enumerate(("info", "low", "medium", "high", "critical"))
}
_MAGIC = (
    (b"MZ", "PE"),
    (b"\x7fELF", "ELF"),
    (b"%PDF-", "PDF"),
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"PK\x03\x04", "ZIP"),
    (b"PK\x05\x06", "ZIP"),
    (b"PK\x07\x08", "ZIP"),
)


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


def _guess_type(head: bytes) -> str:
    for magic, name in _MAGIC:
        if head.startswith(magic):
            return name
    if not head:
        return "unknown"
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        return "unknown"
    printable = sum(1 for char in text if char.isprintable() or char in "\r\n\t")
    return "text" if printable / len(text) >= 0.95 else "unknown"


def file_metadata(path: str | Path) -> dict:
    """Hash and describe one file without executing or modifying it.

    ``created_at`` is the filesystem change time (``st_ctime``); on
    Linux that is not a true birth time, so treat it as approximate.
    """
    target = Path(path)
    if not target.exists():
        raise ValueError(f"file not found: {target}")
    if not target.is_file():
        raise ValueError(f"not a regular file: {target}")
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    head = b""
    size = 0
    with target.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            if not head:
                head = chunk[:512]
            size += len(chunk)
            sha256.update(chunk)
            md5.update(chunk)
    stat = target.stat()
    type_guess = _guess_type(head)
    return {
        "name": target.name,
        "path": str(target),
        "size": size,
        "size_bytes": size,
        "sha256": sha256.hexdigest(),
        "md5": md5.hexdigest(),
        "created_at": datetime.fromtimestamp(
            stat.st_ctime, timezone.utc
        ).isoformat(),
        "modified_at": datetime.fromtimestamp(
            stat.st_mtime, timezone.utc
        ).isoformat(),
        "type_guess": type_guess,
        "file_type": type_guess,
        "extension": target.suffix.lower(),
    }


def _find_evidence(platform: Any, evidence_id: str) -> dict | None:
    for record in platform.list_evidence():
        if record.get("evidence_id") == evidence_id or record.get("id") == evidence_id:
            return record
    return None


def _custody_check(platform: Any, evidence_id: str) -> dict:
    """Check the custody chain is in order and starts with registration.

    Custody row IDs are shared across all evidence, so numeric gaps
    between this item's IDs are normal and are not reported; what
    matters is order, a registration first step, and named actors.
    """
    custody_error = None
    try:
        entries = platform.evidence_custody(evidence_id)
    except Exception as exc:
        # Unknown custody is not empty custody.
        entries = []
        custody_error = str(exc)
    problems: list[str] = []
    chronological = custody_error is None
    if custody_error:
        problems.append(
            f"custody chain could not be read: {custody_error}")
    previous_time: datetime | None = None
    previous_id: Any = None
    for entry in entries:
        moment = _parse_time(entry.get("timestamp"))
        if moment is None:
            problems.append(
                f"custody entry {entry.get('id')} has no readable timestamp"
            )
            chronological = False
        elif previous_time is not None and moment < previous_time:
            problems.append(
                f"custody entry {entry.get('id')} is earlier than the "
                "entry before it"
            )
            chronological = False
        if moment is not None:
            previous_time = moment
        entry_id = entry.get("id")
        if isinstance(entry_id, int) and isinstance(previous_id, int):
            if entry_id <= previous_id:
                problems.append("custody entry IDs are not in increasing order")
                chronological = False
        previous_id = entry_id
        if not entry.get("actor") or not entry.get("action"):
            problems.append(
                f"custody entry {entry_id} is missing an actor or action"
            )
    if entries and entries[0].get("action") != "registered":
        problems.append("first custody entry is not the registration step")
    if not entries and not custody_error:
        problems.append("no custody entries recorded")
    return {
        "entries": entries,
        "count": len(entries),
        "chronological": chronological,
        "sequence_ok": not problems,
        "gaps": problems,
        "problems": problems,
    }


def verify_evidence_integrity(
    platform: Any,
    evidence_id: str,
    path: str | Path | None = None,
    content: bytes | None = None,
) -> dict:
    """Compare provided evidence content with its registered hash.

    Status is ``verified`` (hash matches), ``mismatch`` (content was
    provided but the hash differs) or ``missing`` (the evidence
    record, the file, or any content to check is missing). This is
    read-only: it does not add a custody entry. Use
    ``platform.verify_evidence`` when the attempt itself must be
    logged in the custody chain.
    """
    if path is not None and content is not None:
        raise ValueError("provide either path or content, not both")
    if content is not None and not isinstance(content, (bytes, bytearray)):
        raise ValueError("content must be bytes")
    record = _find_evidence(platform, evidence_id)
    if record is None:
        return {
            "evidence_id": evidence_id,
            "status": "missing",
            "status_label": "Missing",
            "detail": f"evidence {evidence_id!r} is not registered",
            "expected_sha256": None,
            "actual_sha256": None,
            "size_bytes": None,
            "custody": {
                "entries": [],
                "count": 0,
                "chronological": True,
                "sequence_ok": False,
                "gaps": ["evidence is not registered"],
                "problems": ["evidence is not registered"],
            },
        }
    expected = (record.get("sha256") or "").lower()
    hash_problem = None
    if len(expected) != 64 or any(
            char not in "0123456789abcdef" for char in expected):
        hash_problem = (
            "the registered SHA-256 is missing or invalid, so "
            "integrity cannot be verified"
        )
    actual: str | None = None
    size: int | None = None
    detail = ""
    if path is not None:
        target = Path(path)
        if not target.is_file():
            status = "missing"
            detail = f"evidence file not found: {target}"
        else:
            metadata = file_metadata(target)
            actual = metadata["sha256"]
            size = metadata["size_bytes"]
            status = (
                "verified" if hmac.compare_digest(actual, expected) else "mismatch"
            )
            detail = (
                "file hash matches the registered hash"
                if status == "verified"
                else "file hash does not match the registered hash"
            )
    elif content is not None:
        actual = hashlib.sha256(bytes(content)).hexdigest()
        size = len(content)
        status = "verified" if hmac.compare_digest(actual, expected) else "mismatch"
        detail = (
            "content hash matches the registered hash"
            if status == "verified"
            else "content hash does not match the registered hash"
        )
    else:
        status = "missing"
        detail = "no file or content was provided to check"
    if hash_problem and status != "missing":
        status = "missing"
        detail = hash_problem
    elif hash_problem:
        detail = f"{detail}; {hash_problem}"
    return {
        "evidence_id": evidence_id,
        "status": status,
        "status_label": status_label(status),
        "detail": detail,
        "name": record.get("name"),
        "expected_sha256": expected,
        "actual_sha256": actual,
        "registered_size_bytes": record.get("size_bytes"),
        "size_bytes": size,
        "custody": _custody_check(platform, evidence_id),
    }


def _all_events(
    store: Any, exercise_id: str | None, instance_id: str | None
) -> list[dict]:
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


def _timeline_entry(**fields: Any) -> dict:
    """One timeline entry with every display field present.

    Raw codes (``severity``, ``source``, ``status``, ``category``,
    ``system``) are preserved exactly; ``*_label`` fields are the
    human-readable forms. Missing values are explicit: the raw
    field is None and its label says "Not recorded", never blank.
    """
    entry = {
        "timestamp": None,
        "type": None,
        "type_label": "Not recorded",
        "kind": None,
        "kind_label": "Not recorded",
        "id": None,
        "title": "",
        "summary": "",
        "severity": None,
        "severity_label": "Not recorded",
        "system": None,
        "system_label": "Not recorded",
        "category": None,
        "category_label": "Not recorded",
        "source": None,
        "source_label": "Not recorded",
        "source_event_id": None,
        "raw_event_id": None,
        "status": None,
        "status_label": "Not recorded",
        "evidence_event_ids": [],
        "evidence_count": 0,
        "evidence_status": "missing",
        "fingerprint": None,
        "synthetic": False,
        "actor": None,
        "exercise_id": None,
        "instance_id": None,
    }
    entry.update(fields)
    if not entry["summary"]:
        entry["summary"] = entry["title"]
    if not entry["title"]:
        entry["title"] = entry["summary"]
    entry["evidence_count"] = len(entry["evidence_event_ids"])
    entry["evidence_status"] = (
        "linked" if entry["evidence_event_ids"] else "missing"
    )
    entry["timestamp_status"] = (
        "recorded" if _parse_time(entry["timestamp"]) else "missing"
    )
    return entry


def build_timeline(
    store: Any,
    platform: Any = None,
    instance_id: str | None = None,
    exercise_id: str | None = None,
    gap_minutes: float = 30,
) -> dict:
    """Merge events, alerts, incidents, evidence, custody and audit.

    Returns ``{"entries": [...], "gaps": [...], "counts": {...},
    "completeness": {...}}``. Every entry carries timestamp,
    severity, system, category, source, status and evidence IDs
    (raw code plus human-readable label; missing values are
    labelled "Not recorded", never blank). Incidents inherit
    severity/system/category/source from their linked alert when
    it is in scope. Entries are chronological; a ``gap`` entry is
    inserted wherever consecutive entries are more than
    ``gap_minutes`` apart, and the same gaps are listed separately.
    Audit entries carry no exercise or instance, so when a filter
    is given only audit entries that mention the filter, an
    incident or an evidence ID are included. When no platform is
    supplied, evidence/custody/audit are absent and
    ``completeness.platform_connected`` says so explicitly instead
    of the timeline silently looking complete.
    """
    if (
        not isinstance(gap_minutes, (int, float))
        or isinstance(gap_minutes, bool)
        or gap_minutes <= 0
    ):
        raise ValueError("gap_minutes must be a positive number")
    entries: list[dict] = []
    events = _all_events(store, exercise_id, instance_id)
    events_by_id = {
        (event.get("alert_id") or event.get("event_id")): event
        for event in events
    }

    for event in events:
        is_alert = event.get("kind") == "security_alert"
        shown = record_presentation(event)
        entries.append(_timeline_entry(
            timestamp=event.get("timestamp"),
            type="alert" if is_alert else "event",
            type_label="Alert" if is_alert else "Event",
            kind=event.get("kind"),
            kind_label=shown["kind_label"],
            id=event.get("alert_id") or event.get("event_id"),
            title=event.get("title") or event.get("summary") or "",
            summary=event.get("summary") or event.get("title") or "",
            severity=shown["severity"],
            severity_label=shown["severity_label"],
            system=shown["system"],
            system_label=shown["system_label"],
            category=shown["category"],
            category_label=shown["category_label"],
            source=shown["source"],
            source_label=shown["source_label"],
            source_event_id=shown["source_event_id"],
            raw_event_id=shown["raw_event_id"],
            status=shown["status"],
            status_label=shown["status_label"],
            evidence_event_ids=shown["evidence_event_ids"],
            fingerprint=shown["fingerprint"],
            synthetic=shown["synthetic"],
            exercise_id=event.get("exercise_id"),
            instance_id=event.get("instance_id"),
            # Raw evidence fields, preserved for inspection.
            role=event.get("role"),
            source_role=event.get("source_role"),
            destination_role=event.get("destination_role"),
            event_type=event.get("event_type"),
            protocol=event.get("protocol"),
            destination_port=event.get("destination_port"),
            user=event.get("user"),
            process_name=event.get("process_name"),
        ))

    incidents = store.list_incidents(exercise_id=exercise_id)
    if instance_id:
        incidents = [i for i in incidents if i.get("instance_id") == instance_id]
    for incident in incidents:
        linked = events_by_id.get(incident.get("alert_id")) or {}
        shown = record_presentation(linked) if linked else {}
        evidence = [incident["alert_id"]] if incident.get("alert_id") else []
        for event_id in shown.get("evidence_event_ids") or []:
            if event_id not in evidence:
                evidence.append(event_id)
        entries.append(_timeline_entry(
            timestamp=incident.get("created_at"),
            type="incident",
            type_label="Incident",
            kind="incident",
            kind_label="Incident",
            id=incident.get("incident_id"),
            title=incident.get("summary") or "",
            severity=shown.get("severity"),
            severity_label=shown.get("severity_label", "Not recorded"),
            system=shown.get("system"),
            system_label=shown.get("system_label", "Not recorded"),
            category=shown.get("category") or "incident",
            category_label=shown.get("category_label", "Incident"),
            source=shown.get("source"),
            source_label=shown.get("source_label", "Not recorded"),
            source_event_id=shown.get("source_event_id"),
            status=incident.get("status"),
            status_label=status_label(incident.get("status")),
            evidence_event_ids=evidence,
            synthetic=incident.get("synthetic") is True,
            actor=incident.get("assigned_to"),
            exercise_id=incident.get("exercise_id"),
            instance_id=incident.get("instance_id"),
            alert_id=incident.get("alert_id"),
            updated_at=incident.get("updated_at"),
            resolution=incident.get("resolution"),
        ))

    evidence_records: list[dict] = []
    audit_total = 0
    audit_included = 0
    if platform is not None:
        evidence_records = platform.list_evidence(
            instance_id=instance_id, exercise_id=exercise_id
        )
        for record in evidence_records:
            entries.append(_timeline_entry(
                timestamp=record.get("registered_at"),
                type="evidence",
                type_label="Evidence",
                kind="evidence",
                kind_label="Evidence",
                id=record.get("evidence_id"),
                title=record.get("name") or "",
                category="evidence",
                category_label="Evidence registration",
                source=record.get("registered_by"),
                source_label=record.get("registered_by") or "Not recorded",
                status="registered",
                status_label="Registered",
                evidence_event_ids=(
                    [record["evidence_id"]]
                    if record.get("evidence_id") else []
                ),
                actor=record.get("registered_by"),
                exercise_id=record.get("exercise_id") or None,
                instance_id=record.get("instance_id"),
                sha256=record.get("sha256"),
                size_bytes=record.get("size_bytes"),
            ))
            for custody in platform.evidence_custody(record["evidence_id"]):
                entries.append(_timeline_entry(
                    timestamp=custody.get("timestamp"),
                    type="custody",
                    type_label="Custody",
                    kind="custody",
                    kind_label="Chain of custody",
                    id=record.get("evidence_id"),
                    title=(
                        f"{custody.get('action')} by "
                        f"{custody.get('actor')}: {custody.get('result')}"
                    ),
                    category=custody.get("action"),
                    category_label=humanize_code(custody.get("action")),
                    source=custody.get("actor"),
                    source_label=custody.get("actor") or "Not recorded",
                    status=custody.get("result"),
                    status_label=status_label(custody.get("result")),
                    evidence_event_ids=(
                        [record["evidence_id"]]
                        if record.get("evidence_id") else []
                    ),
                    actor=custody.get("actor"),
                    exercise_id=record.get("exercise_id") or None,
                    instance_id=record.get("instance_id"),
                    detail=custody.get("detail"),
                ))

        known_ids = {i.get("incident_id") for i in incidents} | {
            r.get("evidence_id") for r in evidence_records
        }
        audit_rows = platform.list_audit(limit=1000)
        audit_total = len(audit_rows)
        for audit in audit_rows:
            if exercise_id or instance_id:
                haystack = " ".join(
                    str(audit.get(field) or "")
                    for field in ("target", "detail", "action")
                )
                needles = [n for n in (exercise_id, instance_id) if n]
                if not any(needle in haystack for needle in needles) and not any(
                    known and known in haystack for known in known_ids
                ):
                    continue
            audit_included += 1
            entries.append(_timeline_entry(
                timestamp=audit.get("timestamp"),
                type="audit",
                type_label="Audit",
                kind="audit",
                kind_label="Audit record",
                id=audit.get("id"),
                title=(
                    f"{audit.get('actor')} {audit.get('action')} "
                    f"{audit.get('target')}: {audit.get('result')}"
                ).strip(),
                category=audit.get("action"),
                category_label=humanize_code(audit.get("action")),
                source=audit.get("actor"),
                source_label=audit.get("actor") or "Not recorded",
                status=audit.get("result"),
                status_label=status_label(audit.get("result")),
                actor=audit.get("actor"),
                exercise_id=exercise_id,
                instance_id=instance_id,
                target=audit.get("target"),
                detail=audit.get("detail"),
            ))

    entries.sort(
        key=lambda entry: (
            _parse_time(entry.get("timestamp"))
            or datetime.max.replace(tzinfo=timezone.utc),
            str(entry.get("type")),
            str(entry.get("id")),
        )
    )

    gaps: list[dict] = []
    with_gaps: list[dict] = []
    previous: dict | None = None
    for entry in entries:
        moment = _parse_time(entry.get("timestamp"))
        if previous is not None and moment is not None:
            before = _parse_time(previous.get("timestamp"))
            if before is not None:
                minutes = (moment - before).total_seconds() / 60.0
                if minutes > gap_minutes:
                    gap = {
                        "after_id": previous.get("id"),
                        "before_id": entry.get("id"),
                        "start": previous.get("timestamp"),
                        "end": entry.get("timestamp"),
                        "minutes": round(minutes, 1),
                    }
                    gaps.append(gap)
                    with_gaps.append(_timeline_entry(
                        timestamp=previous.get("timestamp"),
                        type="gap",
                        type_label="Gap",
                        kind="gap",
                        kind_label="Timeline gap",
                        title=(
                            f"Gap of {gap['minutes']} minutes with no "
                            "recorded activity"
                        ),
                        category="timeline_gap",
                        category_label="Timeline gap",
                        status="unknown",
                        status_label="Unknown",
                        exercise_id=exercise_id,
                        instance_id=instance_id,
                        gap=gap,
                    ))
        with_gaps.append(entry)
        previous = entry

    counts = Counter(entry["type"] for entry in entries)
    completeness = {
        "platform_connected": platform is not None,
        "evidence_included": platform is not None,
        "custody_included": platform is not None,
        "audit_included": platform is not None,
        "audit_rows_read": audit_total,
        "audit_rows_included": audit_included,
        # list_audit is capped at 1000 by the platform; hitting the
        # cap may mean older audit rows are missing from here.
        "audit_limit_reached": audit_total >= 1000,
        "missing_timestamp": sum(
            1 for entry in entries
            if entry["timestamp_status"] == "missing"),
        "missing_evidence": sum(
            1 for entry in entries
            if entry["evidence_status"] == "missing"
            and entry["type"] in ("alert", "incident")),
        "detail": (
            "events, alerts and incidents from the event store; "
            "evidence, custody and audit from the platform"
            if platform is not None else
            "platform not connected: evidence, custody and audit "
            "records are NOT included in this timeline"
        ),
    }
    return {
        "entries": with_gaps,
        "gaps": gaps,
        "counts": dict(counts),
        "gap_minutes": gap_minutes,
        "instance_id": instance_id,
        "exercise_id": exercise_id,
        "completeness": completeness,
    }


def investigation_report(
    store: Any,
    platform: Any = None,
    instance_id: str | None = None,
    exercise_id: str | None = None,
    title: str = "Investigation report",
) -> dict:
    """Build a structured investigation report dict.

    Evidence integrity rows report the registered hash and custody
    state; content itself is not in the database, so without a file
    to check the status is ``missing`` with a plain detail note.
    """
    if not isinstance(title, str) or not title.strip():
        raise ValueError("title must be non-empty text")
    events = _all_events(store, exercise_id, instance_id)
    timeline = build_timeline(
        store, platform, instance_id=instance_id, exercise_id=exercise_id
    )
    incidents = store.list_incidents(exercise_id=exercise_id)
    if instance_id:
        incidents = [i for i in incidents if i.get("instance_id") == instance_id]

    integrity: list[dict] = []
    if platform is not None:
        for record in platform.list_evidence(
            instance_id=instance_id, exercise_id=exercise_id
        ):
            integrity.append(
                verify_evidence_integrity(platform, record["evidence_id"])
            )

    ranked = sorted(
        events,
        key=lambda event: (
            -_SEVERITY_RANK.get(event.get("severity"), -1),
            event.get("timestamp") or "",
        ),
    )
    findings = []
    for event in ranked:
        if _SEVERITY_RANK.get(event.get("severity"), -1) < _SEVERITY_RANK["high"]:
            continue
        shown = record_presentation(event)
        findings.append({
            "id": event.get("alert_id") or event.get("event_id"),
            "kind": event.get("kind"),
            "kind_label": shown["kind_label"],
            "title": event.get("title") or event.get("summary") or "",
            "summary": event.get("summary") or event.get("title") or "",
            "severity": event.get("severity"),
            "severity_label": shown["severity_label"],
            "timestamp": event.get("timestamp"),
            "source": event.get("source"),
            "source_label": shown["source_label"],
            "source_event_id": shown["source_event_id"],
            "category": shown["category"],
            "category_label": shown["category_label"],
            "system": shown["system"],
            "system_label": shown["system_label"],
            "status": shown["status"],
            "status_label": shown["status_label"],
            "evidence_event_ids": shown["evidence_event_ids"],
            "evidence_count": shown["evidence_count"],
            "fingerprint": shown["fingerprint"],
            "synthetic": shown["synthetic"],
        })
        if len(findings) >= 20:
            break

    return {
        "title": title.strip(),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "instance_id": instance_id,
        "exercise_id": exercise_id,
        "summary": {
            "total_events": len(events),
            "by_kind": dict(Counter(e.get("kind") for e in events)),
            "by_severity": dict(Counter(e.get("severity") for e in events)),
            "incidents": len(incidents),
            "evidence_items": len(integrity),
            "timeline_entries": len(timeline["entries"]),
            "timeline_gaps": len(timeline["gaps"]),
            "high_or_critical": len(findings),
        },
        "timeline": timeline["entries"],
        "timeline_completeness": timeline.get("completeness"),
        "gaps": timeline["gaps"],
        "evidence_integrity": integrity,
        "findings": findings,
        "actions": [
            "Review each finding and confirm whether it is expected "
            "exercise activity.",
            "Verify evidence files against their registered hashes "
            "before relying on them.",
            "Record decisions and close or update each incident.",
        ],
    }


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def report_markdown(report: dict) -> str:
    """Render an investigation report dict as plain Markdown."""
    if not isinstance(report, dict) or "summary" not in report:
        raise ValueError("report must come from investigation_report")
    summary = report["summary"]
    lines = [
        f"# {_cell(report.get('title') or 'Investigation report')}",
        "",
        f"- Generated: {_cell(report.get('generated_at'))}",
        f"- Instance: {_cell(report.get('instance_id') or 'all')}",
        f"- Exercise: {_cell(report.get('exercise_id') or 'all')}",
        "",
        "## Summary",
        "",
        f"- Events and alerts: {summary.get('total_events', 0)}",
        f"- By kind: {_cell(summary.get('by_kind'))}",
        f"- By severity: {_cell(summary.get('by_severity'))}",
        f"- Incidents: {summary.get('incidents', 0)}",
        f"- Evidence items: {summary.get('evidence_items', 0)}",
        f"- Timeline entries: {summary.get('timeline_entries', 0)} "
        f"({summary.get('timeline_gaps', 0)} gap(s) over 30 minutes)",
        f"- High or critical findings: {summary.get('high_or_critical', 0)}",
        f"- Timeline completeness: "
        f"{_cell((report.get('timeline_completeness') or {}).get('detail'))}",
        "",
        "## Findings (highest severity first)",
        "",
    ]
    if report.get("findings"):
        lines += [
            "| Severity | Time | System | Category | Source | Status | "
            "Evidence | ID | Title |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for finding in report["findings"]:
            lines.append(
                "| {severity} | {time} | {system} | {category} | "
                "{source} | {status} | {evidence} | {id} | {title} |".format(
                    severity=_cell(finding.get("severity_label")
                                   or finding.get("severity")),
                    time=_cell(finding.get("timestamp")),
                    system=_cell(finding.get("system_label")
                                 or finding.get("system")),
                    category=_cell(finding.get("category_label")
                                   or finding.get("category")),
                    source=_cell(finding.get("source_label")
                                 or finding.get("source")),
                    status=_cell(finding.get("status_label")
                                 or finding.get("status")),
                    evidence=_cell(", ".join(
                        finding.get("evidence_event_ids") or [])
                        or "missing"),
                    id=_cell(finding.get("id")),
                    title=_cell(finding.get("title")),
                )
            )
    else:
        lines.append("No high or critical findings.")
    lines += ["", "## Timeline", ""]
    if report.get("timeline"):
        lines += [
            "| Time | Type | Severity | System | Category | Source | "
            "Status | Evidence | ID | Title |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for entry in report["timeline"]:
            lines.append(
                "| {time} | {type} | {severity} | {system} | "
                "{category} | {source} | {status} | {evidence} | "
                "{id} | {title} |".format(
                    time=_cell(entry.get("timestamp")),
                    type=_cell(entry.get("type_label")
                               or entry.get("type")),
                    severity=_cell(entry.get("severity_label")
                                   or entry.get("severity")),
                    system=_cell(entry.get("system_label")
                                 or entry.get("system")),
                    category=_cell(entry.get("category_label")
                                   or entry.get("category")),
                    source=_cell(entry.get("source_label")
                                 or entry.get("source")),
                    status=_cell(entry.get("status_label")
                                 or entry.get("status")),
                    evidence=_cell(", ".join(
                        str(x) for x in
                        entry.get("evidence_event_ids") or [])
                        or "missing"),
                    id=_cell(entry.get("id")),
                    title=_cell(entry.get("title")),
                )
            )
    else:
        lines.append("No timeline entries.")
    lines += ["", "## Evidence integrity", ""]
    if report.get("evidence_integrity"):
        lines += [
            "| Evidence | Status | Registered SHA-256 | Custody | Detail |",
            "| --- | --- | --- | --- | --- |",
        ]
        for row in report["evidence_integrity"]:
            custody = row.get("custody") or {}
            lines.append(
                "| {id} | {status} | {sha} | {custody} | {detail} |".format(
                    id=_cell(row.get("evidence_id")),
                    status=_cell(row.get("status")),
                    sha=_cell(row.get("expected_sha256")),
                    custody=_cell(
                        "ok" if custody.get("sequence_ok") else "check needed"
                    ),
                    detail=_cell(row.get("detail")),
                )
            )
    else:
        lines.append("No evidence registered for this scope.")
    lines += ["", "## Actions", ""]
    for action in report.get("actions") or []:
        lines.append(f"- {_cell(action)}")
    lines.append("")
    return "\n".join(lines)
