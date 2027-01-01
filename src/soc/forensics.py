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
    try:
        entries = platform.evidence_custody(evidence_id)
    except ValueError:
        entries = []
    problems: list[str] = []
    chronological = True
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
    if not entries:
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
    return {
        "evidence_id": evidence_id,
        "status": status,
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


def build_timeline(
    store: Any,
    platform: Any = None,
    instance_id: str | None = None,
    exercise_id: str | None = None,
    gap_minutes: float = 30,
) -> dict:
    """Merge events, alerts, incidents, evidence, custody and audit.

    Returns ``{"entries": [...], "gaps": [...], "counts": {...}}``.
    Entries are chronological; a ``gap`` entry is inserted wherever
    consecutive entries are more than ``gap_minutes`` apart, and the
    same gaps are listed separately. Audit entries carry no exercise
    or instance, so when a filter is given only audit entries that
    mention the filter, an incident or an evidence ID are included.
    """
    if (
        not isinstance(gap_minutes, (int, float))
        or isinstance(gap_minutes, bool)
        or gap_minutes <= 0
    ):
        raise ValueError("gap_minutes must be a positive number")
    entries: list[dict] = []

    for event in _all_events(store, exercise_id, instance_id):
        is_alert = event.get("kind") == "security_alert"
        entries.append(
            {
                "timestamp": event.get("timestamp"),
                "type": "alert" if is_alert else "event",
                "kind": event.get("kind"),
                "id": event.get("alert_id") or event.get("event_id"),
                "title": event.get("title") or event.get("summary") or "",
                "severity": event.get("severity"),
                "status": event.get("status"),
                "source": event.get("source"),
                "exercise_id": event.get("exercise_id"),
                "instance_id": event.get("instance_id"),
            }
        )

    incidents = store.list_incidents(exercise_id=exercise_id)
    if instance_id:
        incidents = [i for i in incidents if i.get("instance_id") == instance_id]
    for incident in incidents:
        entries.append(
            {
                "timestamp": incident.get("created_at"),
                "type": "incident",
                "kind": "incident",
                "id": incident.get("incident_id"),
                "title": incident.get("summary") or "",
                "severity": None,
                "status": incident.get("status"),
                "source": None,
                "exercise_id": incident.get("exercise_id"),
                "instance_id": incident.get("instance_id"),
            }
        )

    evidence_records: list[dict] = []
    if platform is not None:
        evidence_records = platform.list_evidence(
            instance_id=instance_id, exercise_id=exercise_id
        )
        for record in evidence_records:
            entries.append(
                {
                    "timestamp": record.get("registered_at"),
                    "type": "evidence",
                    "kind": "evidence",
                    "id": record.get("evidence_id"),
                    "title": record.get("name") or "",
                    "severity": None,
                    "status": "registered",
                    "source": record.get("registered_by"),
                    "exercise_id": record.get("exercise_id") or None,
                    "instance_id": record.get("instance_id"),
                }
            )
            for custody in platform.evidence_custody(record["evidence_id"]):
                entries.append(
                    {
                        "timestamp": custody.get("timestamp"),
                        "type": "custody",
                        "kind": "custody",
                        "id": record.get("evidence_id"),
                        "title": (
                            f"{custody.get('action')} by "
                            f"{custody.get('actor')}: {custody.get('result')}"
                        ),
                        "severity": None,
                        "status": custody.get("result"),
                        "source": custody.get("actor"),
                        "exercise_id": record.get("exercise_id") or None,
                        "instance_id": record.get("instance_id"),
                    }
                )

        known_ids = {i.get("incident_id") for i in incidents} | {
            r.get("evidence_id") for r in evidence_records
        }
        for audit in platform.list_audit(limit=1000):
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
            entries.append(
                {
                    "timestamp": audit.get("timestamp"),
                    "type": "audit",
                    "kind": "audit",
                    "id": audit.get("id"),
                    "title": (
                        f"{audit.get('actor')} {audit.get('action')} "
                        f"{audit.get('target')}: {audit.get('result')}"
                    ).strip(),
                    "severity": None,
                    "status": audit.get("result"),
                    "source": audit.get("actor"),
                    "exercise_id": exercise_id,
                    "instance_id": instance_id,
                }
            )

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
                    with_gaps.append(
                        {
                            "timestamp": previous.get("timestamp"),
                            "type": "gap",
                            "kind": "gap",
                            "id": None,
                            "title": (
                                f"Gap of {gap['minutes']} minutes with no "
                                "recorded activity"
                            ),
                            "severity": None,
                            "status": None,
                            "source": None,
                            "exercise_id": exercise_id,
                            "instance_id": instance_id,
                            "gap": gap,
                        }
                    )
        with_gaps.append(entry)
        previous = entry

    counts = Counter(entry["type"] for entry in entries)
    return {
        "entries": with_gaps,
        "gaps": gaps,
        "counts": dict(counts),
        "gap_minutes": gap_minutes,
        "instance_id": instance_id,
        "exercise_id": exercise_id,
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
    findings = [
        {
            "id": event.get("alert_id") or event.get("event_id"),
            "kind": event.get("kind"),
            "title": event.get("title") or event.get("summary") or "",
            "severity": event.get("severity"),
            "timestamp": event.get("timestamp"),
            "source": event.get("source"),
        }
        for event in ranked
        if _SEVERITY_RANK.get(event.get("severity"), -1)
        >= _SEVERITY_RANK["high"]
    ][:20]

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
        "",
        "## Findings (highest severity first)",
        "",
    ]
    if report.get("findings"):
        lines += [
            "| Severity | Time | ID | Title |",
            "| --- | --- | --- | --- |",
        ]
        for finding in report["findings"]:
            lines.append(
                "| {severity} | {time} | {id} | {title} |".format(
                    severity=_cell(finding.get("severity")),
                    time=_cell(finding.get("timestamp")),
                    id=_cell(finding.get("id")),
                    title=_cell(finding.get("title")),
                )
            )
    else:
        lines.append("No high or critical findings.")
    lines += ["", "## Timeline", ""]
    if report.get("timeline"):
        lines += ["| Time | Type | ID | Title |", "| --- | --- | --- | --- |"]
        for entry in report["timeline"]:
            lines.append(
                "| {time} | {type} | {id} | {title} |".format(
                    time=_cell(entry.get("timestamp")),
                    type=_cell(entry.get("type")),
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
