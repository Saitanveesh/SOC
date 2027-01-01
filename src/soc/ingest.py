"""Offline import of exported Wazuh, Suricata and Sysmon logs.

The real tools collect the logs in the lab. This module only reads
log *files* that were exported from them (or synthetic samples in the
same formats) and turns each entry into the shared monitoring record
shapes from :mod:`soc.monitoring`, so the blue team, reports and the
local event store all read the same fields. It opens no network
connection and runs no command.

Safety rules:

- Log text is untrusted data. A summary that says "ignore previous
  instructions" is stored as inert text, never acted on.
- Roles are never invented. The caller supplies a role map
  (address or hostname -> role name). An entry whose machine cannot
  be mapped to a role is rejected with a plain-English reason.
- Every record carries provenance: ``source``, the tool's own
  ``source_event_id`` when it has one, and a SHA-256 ``fingerprint``
  of the original entry. Re-importing the same file therefore
  produces the same event IDs and fingerprints, and the event store
  can recognise duplicates instead of storing everything twice.
- Malformed lines do not stop the import. They are collected as
  rejected entries with line numbers; good entries still import.
- Size guards (line length, entries per file, file size) stop a
  broken or hostile file from exhausting memory.

Formats understood:

- Wazuh alerts: JSON lines, a JSON array, or one JSON object.
  ``rule.level`` 0-15 maps to severity bands; level 10 and above also
  raises a ``security_alert`` record pointing at the event.
- Suricata EVE: JSON lines (alert, flow, dns, http, tls, anomaly).
  Alert severity 1/2/3 maps to high/medium/low; severity 1-2 also
  raises a ``security_alert``.
- Sysmon: JSON lines (Winlogbeat/Wazuh-style ``winlog`` fields or
  flat fields) and Windows Event XML exports. Sysmon ``UtcTime``
  has no time zone; it is UTC by definition and is read as UTC.
"""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .monitoring import MAX_TEXT_LENGTH, ROLES, validate_record

FORMATS = ("wazuh", "suricata", "sysmon")
MAX_LINE_LENGTH = 65_536
MAX_RECORDS_PER_FILE = 100_000
MAX_FILE_BYTES = 64 * 1024 * 1024

_SYSMON_EVENT_TYPES = {
    1: "process_creation",
    2: "file_creation_time_changed",
    3: "network_connection",
    5: "process_terminated",
    6: "driver_loaded",
    7: "image_loaded",
    8: "create_remote_thread",
    9: "raw_access_read",
    10: "process_access",
    11: "file_creation",
    12: "registry_object_added_or_deleted",
    13: "registry_value_set",
    14: "registry_renamed",
    15: "file_create_stream_hash",
    17: "pipe_created",
    18: "pipe_connected",
    19: "wmi_event_filter",
    20: "wmi_event_consumer",
    21: "wmi_event_consumer_to_filter",
    22: "dns_query",
    23: "file_delete",
    25: "process_tampering",
    26: "file_delete_detected",
}
_SYSMON_SEVERITIES = {
    8: "high",
    10: "medium",
    25: "medium",
    6: "low",
    9: "low",
}


@dataclass(frozen=True)
class IngestContext:
    """Where imported records belong and how machines map to roles."""

    instance_id: str
    exercise_id: str
    role_map: dict[str, str] = field(default_factory=dict)
    synthetic: bool = False

    def __post_init__(self) -> None:
        if not self.instance_id.strip() or not self.exercise_id.strip():
            raise ValueError("instance_id and exercise_id must be non-empty text")
        for key, role in self.role_map.items():
            if role not in ROLES:
                raise ValueError(
                    f"role map entry {key!r}: role must be one of "
                    f"{', '.join(ROLES)} (got {role!r})"
                )
        # Built once: role lookup runs for every imported entry, and
        # rebuilding this dict per entry was the parser's main cost
        # in benchmarks/benchmark_pipeline.py.
        object.__setattr__(
            self,
            "_lookup",
            {key.lower(): role for key, role in self.role_map.items()},
        )

    def role_for(self, *candidates: Any) -> str | None:
        """First candidate (address or hostname) found in the role map."""
        for candidate in candidates:
            if isinstance(candidate, str) and candidate.strip():
                role = self._lookup.get(candidate.strip().lower())
                if role is not None:
                    return role
        return None


@dataclass(frozen=True)
class RejectedEntry:
    """One log entry that could not be imported, and why."""

    line: int
    reason: str


@dataclass
class ImportResult:
    records: list[dict] = field(default_factory=list)
    rejected: list[RejectedEntry] = field(default_factory=list)


def load_role_map(path: str | Path) -> dict[str, str]:
    """Load a role map JSON file: {"192.0.2.10": "attacker", ...}."""
    map_path = Path(path)
    try:
        data = json.loads(map_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(f"role map file not found: {map_path}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"{map_path} is not valid JSON (line {exc.lineno}: {exc.msg})"
        ) from None
    if not isinstance(data, dict) or not all(
        isinstance(key, str) and isinstance(value, str)
        for key, value in data.items()
    ):
        raise ValueError(
            f"{map_path}: expected a JSON object mapping addresses or "
            "hostnames to role names"
        )
    # Reuse context validation for the role values.
    IngestContext(instance_id="PTI-01", exercise_id="EX-CHECK", role_map=data)
    return data


def _fingerprint(source: str, raw: Any) -> str:
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(f"{source}\0{canonical}".encode()).hexdigest()


def _truncate(text: str) -> str:
    if len(text) <= MAX_TEXT_LENGTH:
        return text
    return text[: MAX_TEXT_LENGTH - 3] + "..."


def _parse_timestamp(value: Any) -> str | None:
    """Normalize common log timestamps to ISO 8601 UTC, or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    candidates = [text]
    # Wazuh/Suricata write +0000 without a colon; fromisoformat in
    # older Pythons wants +00:00.
    if len(text) > 5 and (text[-5] in "+-") and text[-2] != ":":
        candidates.append(text[:-2] + ":" + text[-2:])
    for candidate in candidates:
        try:
            parsed = datetime.fromisoformat(candidate.replace("Z", "+00:00"))
        except ValueError:
            continue
        if parsed.tzinfo is None:
            # Sysmon UtcTime is UTC by definition.
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            parsed = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            return parsed.isoformat()
        except ValueError:
            continue
    return None


def _base_record(
    ctx: IngestContext,
    *,
    source: str,
    raw: Any,
    timestamp: str,
    severity: str,
    summary: str,
    source_event_id: str,
) -> dict:
    fingerprint = _fingerprint(source, raw)
    record: dict[str, Any] = {
        "exercise_id": ctx.exercise_id,
        "instance_id": ctx.instance_id,
        "timestamp": timestamp,
        "severity": severity,
        "summary": _truncate(summary.strip() or f"{source} event"),
        "source": source,
        "source_event_id": source_event_id[:256],
        "fingerprint": fingerprint,
    }
    if ctx.synthetic:
        record["synthetic"] = True
    return record


def _alert_companion(ctx: IngestContext, event: dict, title: str) -> dict:
    """A security_alert record pointing at its evidence event."""
    fingerprint = hashlib.sha256(
        f"{event['fingerprint']}:alert".encode()
    ).hexdigest()
    alert = {
        "kind": "security_alert",
        "alert_id": f"ALERT-{event['source'].upper()}-{fingerprint[:16]}",
        "exercise_id": ctx.exercise_id,
        "instance_id": ctx.instance_id,
        "timestamp": event["timestamp"],
        "title": _truncate(title.strip() or "Security alert"),
        "severity": event["severity"],
        "evidence_event_ids": [event["event_id"]],
        "status": "open",
        "source": event["source"],
        "source_event_id": event["source_event_id"],
        "fingerprint": fingerprint,
    }
    if ctx.synthetic:
        alert["synthetic"] = True
    return alert


def _finish(result: ImportResult, line: int, records: list[dict]) -> None:
    for record in records:
        errors = validate_record(record)
        if errors:
            result.rejected.append(
                RejectedEntry(line, "normalized record invalid: " + "; ".join(errors))
            )
            return
    result.records.extend(records)


def _json_entries(text: str, result: ImportResult) -> list[tuple[int, Any]]:
    """Split JSON-lines / JSON-array / single-object text into entries."""
    stripped = text.strip()
    if not stripped:
        result.rejected.append(RejectedEntry(1, "file is empty"))
        return []
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            result.rejected.append(
                RejectedEntry(exc.lineno, f"not valid JSON: {exc.msg}")
            )
            return []
        if not isinstance(data, list):
            result.rejected.append(RejectedEntry(1, "expected a JSON array"))
            return []
        entries = list(enumerate(data, start=1))
    else:
        entries = []
        for number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            if len(line) > MAX_LINE_LENGTH:
                result.rejected.append(
                    RejectedEntry(
                        number,
                        f"line is too long (over {MAX_LINE_LENGTH} characters)",
                    )
                )
                continue
            try:
                entries.append((number, json.loads(line)))
            except json.JSONDecodeError as exc:
                result.rejected.append(
                    RejectedEntry(number, f"not valid JSON: {exc.msg}")
                )
    if len(entries) > MAX_RECORDS_PER_FILE:
        result.rejected.append(
            RejectedEntry(
                MAX_RECORDS_PER_FILE + 1,
                f"file has more than {MAX_RECORDS_PER_FILE} entries; "
                "split it and import in parts",
            )
        )
        entries = entries[:MAX_RECORDS_PER_FILE]
    return entries


def _get(data: Any, *keys: str) -> Any:
    current = data
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _wazuh_severity(level: Any) -> str | None:
    if not isinstance(level, int) or isinstance(level, bool):
        return None
    if not 0 <= level <= 15:
        return None
    if level >= 13:
        return "critical"
    if level >= 10:
        return "high"
    if level >= 7:
        return "medium"
    if level >= 4:
        return "low"
    return "info"


def parse_wazuh(text: str, ctx: IngestContext) -> ImportResult:
    """Normalize Wazuh alert JSON into monitoring records."""
    result = ImportResult()
    for line, entry in _json_entries(text, result):
        if not isinstance(entry, dict):
            result.rejected.append(RejectedEntry(line, "entry is not a JSON object"))
            continue
        timestamp = _parse_timestamp(entry.get("timestamp"))
        if timestamp is None:
            result.rejected.append(
                RejectedEntry(line, "missing or unreadable timestamp")
            )
            continue
        level = _get(entry, "rule", "level")
        severity = _wazuh_severity(level)
        if severity is None:
            result.rejected.append(
                RejectedEntry(line, f"rule.level must be 0-15 (got {level!r})")
            )
            continue
        description = _get(entry, "rule", "description")
        summary = (
            description if isinstance(description, str) and description.strip()
            else "Wazuh alert"
        )
        rule_id = _get(entry, "rule", "id")
        data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
        record = _base_record(
            ctx,
            source="wazuh",
            raw=entry,
            timestamp=timestamp,
            severity=severity,
            summary=summary,
            source_event_id=str(rule_id) if rule_id is not None else "wazuh",
        )
        record["event_id"] = f"EVT-WAZUH-{record['fingerprint'][:16]}"
        src_ip, dst_ip = data.get("srcip"), data.get("dstip")
        if isinstance(src_ip, str) and isinstance(dst_ip, str):
            source_role = ctx.role_for(src_ip)
            destination_role = ctx.role_for(dst_ip)
            if source_role is None or destination_role is None:
                unknown = src_ip if source_role is None else dst_ip
                result.rejected.append(
                    RejectedEntry(
                        line,
                        f"address {unknown} is not in the role map; "
                        "add it instead of guessing a role",
                    )
                )
                continue
            record.update(
                kind="network_event",
                source_role=source_role,
                destination_role=destination_role,
                protocol=str(data.get("proto") or "ip").lower(),
            )
            dst_port = data.get("dstport")
            if isinstance(dst_port, int) and not isinstance(dst_port, bool):
                if 0 <= dst_port <= 65535:
                    record["destination_port"] = dst_port
        else:
            agent_name = _get(entry, "agent", "name")
            role = ctx.role_for(agent_name, src_ip)
            if role is None:
                result.rejected.append(
                    RejectedEntry(
                        line,
                        f"agent {agent_name!r} is not in the role map; "
                        "add it instead of guessing a role",
                    )
                )
                continue
            groups = _get(entry, "rule", "groups")
            event_type = (
                str(groups[0])
                if isinstance(groups, list) and groups
                else "wazuh_alert"
            )
            record.update(kind="endpoint_event", role=role, event_type=event_type)
            user = data.get("dstuser") or data.get("srcuser")
            if isinstance(user, str) and user.strip():
                record["user"] = user[:256]
        records = [record]
        if level >= 10:
            records.append(_alert_companion(ctx, record, summary))
        _finish(result, line, records)
    return result


_SURICATA_SEVERITIES = {1: "high", 2: "medium", 3: "low"}


def parse_suricata(text: str, ctx: IngestContext) -> ImportResult:
    """Normalize Suricata EVE JSON lines into network events."""
    result = ImportResult()
    for line, entry in _json_entries(text, result):
        if not isinstance(entry, dict):
            result.rejected.append(RejectedEntry(line, "entry is not a JSON object"))
            continue
        timestamp = _parse_timestamp(entry.get("timestamp"))
        if timestamp is None:
            result.rejected.append(
                RejectedEntry(line, "missing or unreadable timestamp")
            )
            continue
        event_type = entry.get("event_type")
        if not isinstance(event_type, str) or not event_type.strip():
            result.rejected.append(RejectedEntry(line, "missing event_type"))
            continue
        source_role = ctx.role_for(entry.get("src_ip"))
        destination_role = ctx.role_for(entry.get("dest_ip"))
        if source_role is None or destination_role is None:
            unknown = (
                entry.get("src_ip") if source_role is None else entry.get("dest_ip")
            )
            result.rejected.append(
                RejectedEntry(
                    line,
                    f"address {unknown} is not in the role map; "
                    "add it instead of guessing a role",
                )
            )
            continue
        alert = entry.get("alert") if isinstance(entry.get("alert"), dict) else {}
        if event_type == "alert":
            severity = _SURICATA_SEVERITIES.get(alert.get("severity"))
            if severity is None:
                result.rejected.append(
                    RejectedEntry(
                        line,
                        "alert.severity must be 1, 2 or 3 "
                        f"(got {alert.get('severity')!r})",
                    )
                )
                continue
            summary = alert.get("signature") or "Suricata alert"
            source_event_id = str(alert.get("signature_id", "suricata"))
        elif event_type == "anomaly":
            severity = "medium"
            summary = _get(entry, "anomaly", "event") or "Suricata anomaly"
            source_event_id = "suricata-anomaly"
        elif event_type == "dns":
            severity = "info"
            query = _get(entry, "dns", "rrname") or _get(entry, "dns", "query")
            summary = f"DNS query {query}" if query else "DNS event"
            source_event_id = "suricata-dns"
        elif event_type == "http":
            severity = "info"
            hostname = _get(entry, "http", "hostname")
            summary = f"HTTP request to {hostname}" if hostname else "HTTP event"
            source_event_id = "suricata-http"
        else:
            severity = "info"
            summary = f"Suricata {event_type} event"
            source_event_id = f"suricata-{event_type}"
        record = _base_record(
            ctx,
            source="suricata",
            raw=entry,
            timestamp=timestamp,
            severity=severity,
            summary=str(summary),
            source_event_id=source_event_id,
        )
        record["event_id"] = f"EVT-SURICATA-{record['fingerprint'][:16]}"
        record.update(
            kind="network_event",
            source_role=source_role,
            destination_role=destination_role,
            protocol=str(entry.get("proto") or "ip").lower(),
        )
        dest_port = entry.get("dest_port")
        if isinstance(dest_port, int) and not isinstance(dest_port, bool):
            if 0 <= dest_port <= 65535:
                record["destination_port"] = dest_port
        records = [record]
        if event_type == "alert" and alert.get("severity") in (1, 2):
            records.append(_alert_companion(ctx, record, str(summary)))
        _finish(result, line, records)
    return result


def _sysmon_record(
    ctx: IngestContext,
    *,
    raw: Any,
    event_id_value: Any,
    timestamp_value: Any,
    computer: Any,
    fields: dict[str, Any],
) -> dict | str:
    """Build one endpoint_event, or return a rejection reason."""
    try:
        sysmon_id = int(event_id_value)
    except (TypeError, ValueError):
        return f"Sysmon event ID must be a number (got {event_id_value!r})"
    timestamp = _parse_timestamp(timestamp_value)
    if timestamp is None:
        return "missing or unreadable timestamp"
    role = ctx.role_for(computer, fields.get("Computer"))
    if role is None:
        return (
            f"computer {computer!r} is not in the role map; "
            "add it instead of guessing a role"
        )
    event_type = _SYSMON_EVENT_TYPES.get(sysmon_id, f"sysmon_event_{sysmon_id}")
    detail = (
        fields.get("Image")
        or fields.get("TargetFilename")
        or fields.get("QueryName")
        or fields.get("DestinationIp")
        or ""
    )
    summary = f"Sysmon {event_type.replace('_', ' ')}"
    if isinstance(detail, str) and detail.strip():
        summary = f"{summary}: {detail.strip()}"
    record = _base_record(
        ctx,
        source="sysmon",
        raw=raw,
        timestamp=timestamp,
        severity=_SYSMON_SEVERITIES.get(sysmon_id, "info"),
        summary=summary,
        source_event_id=str(sysmon_id),
    )
    record["event_id"] = f"EVT-SYSMON-{record['fingerprint'][:16]}"
    record.update(kind="endpoint_event", role=role, event_type=event_type)
    user = fields.get("User")
    if isinstance(user, str) and user.strip():
        record["user"] = user[:256]
    image = fields.get("Image")
    if isinstance(image, str) and image.strip():
        record["process_name"] = image.replace("\\", "/").rsplit("/", 1)[-1][:256]
    return record


def parse_sysmon_json(text: str, ctx: IngestContext) -> ImportResult:
    """Normalize Sysmon JSON lines (winlog-style or flat fields)."""
    result = ImportResult()
    for line, entry in _json_entries(text, result):
        if not isinstance(entry, dict):
            result.rejected.append(RejectedEntry(line, "entry is not a JSON object"))
            continue
        winlog = entry.get("winlog") if isinstance(entry.get("winlog"), dict) else {}
        fields = winlog.get("event_data")
        if not isinstance(fields, dict):
            fields = (
                entry.get("event_data")
                if isinstance(entry.get("event_data"), dict)
                else entry
            )
        event_id_value = (
            winlog.get("event_id", entry.get("EventID", entry.get("event_id")))
        )
        timestamp_value = (
            entry.get("@timestamp")
            or fields.get("UtcTime")
            or entry.get("UtcTime")
            or winlog.get("timestamp")
        )
        computer = (
            winlog.get("computer_name")
            or _get(entry, "host", "name")
            or entry.get("Computer")
            or fields.get("Computer")
        )
        record = _sysmon_record(
            ctx,
            raw=entry,
            event_id_value=event_id_value,
            timestamp_value=timestamp_value,
            computer=computer,
            fields=fields,
        )
        if isinstance(record, str):
            result.rejected.append(RejectedEntry(line, record))
        else:
            _finish(result, line, [record])
    return result


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_sysmon_xml(text: str, ctx: IngestContext) -> ImportResult:
    """Normalize a Windows Event XML export of Sysmon events."""
    result = ImportResult()
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        result.rejected.append(
            RejectedEntry(1, "XML with DOCTYPE/ENTITY declarations is not accepted")
        )
        return result
    # Event Viewer exports are often several <Event> elements without
    # one root element; wrap them so the parser accepts the file.
    wrapped = text if "<Events" in text[:200] else f"<Events>{text}</Events>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError as exc:
        result.rejected.append(RejectedEntry(1, f"not valid XML: {exc}"))
        return result
    events = [el for el in root.iter() if _local_name(el.tag) == "Event"]
    if len(events) > MAX_RECORDS_PER_FILE:
        result.rejected.append(
            RejectedEntry(
                MAX_RECORDS_PER_FILE + 1,
                f"file has more than {MAX_RECORDS_PER_FILE} entries; "
                "split it and import in parts",
            )
        )
        events = events[:MAX_RECORDS_PER_FILE]
    for line, event in enumerate(events, start=1):
        system: dict[str, Any] = {}
        fields: dict[str, Any] = {}
        for element in event.iter():
            name = _local_name(element.tag)
            if name in ("EventID", "Computer", "Channel"):
                system[name] = (element.text or "").strip()
            elif name == "TimeCreated":
                system["SystemTime"] = element.get("SystemTime")
            elif name == "Data" and element.get("Name"):
                fields[element.get("Name")] = (element.text or "").strip()
        raw = {"system": system, "fields": fields}
        record = _sysmon_record(
            ctx,
            raw=raw,
            event_id_value=system.get("EventID"),
            timestamp_value=fields.get("UtcTime") or system.get("SystemTime"),
            computer=system.get("Computer"),
            fields=fields,
        )
        if isinstance(record, str):
            result.rejected.append(RejectedEntry(line, record))
        else:
            _finish(result, line, [record])
    if not events:
        result.rejected.append(RejectedEntry(1, "no <Event> elements found"))
    return result


_PARSERS = {
    "wazuh": parse_wazuh,
    "suricata": parse_suricata,
}


def parse_log_text(text: str, log_format: str, ctx: IngestContext) -> ImportResult:
    """Parse log text in one of FORMATS into monitoring records."""
    if log_format == "sysmon":
        if text.lstrip().startswith("<"):
            return parse_sysmon_xml(text, ctx)
        return parse_sysmon_json(text, ctx)
    parser = _PARSERS.get(log_format)
    if parser is None:
        raise ValueError(
            f"unknown log format {log_format!r}; use one of {', '.join(FORMATS)}"
        )
    return parser(text, ctx)


def parse_log_file(
    path: str | Path, log_format: str, ctx: IngestContext
) -> ImportResult:
    """Read and parse one exported log file, with size guards."""
    log_path = Path(path)
    try:
        size = log_path.stat().st_size
    except FileNotFoundError:
        raise ValueError(f"log file not found: {log_path}") from None
    if size > MAX_FILE_BYTES:
        raise ValueError(
            f"{log_path} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB; "
            "split it and import in parts"
        )
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ValueError(f"cannot read {log_path}: {exc.strerror}") from None
    return parse_log_text(text, log_format, ctx)
