"""Offline import of exported monitoring logs.

Wazuh, Suricata, Sysmon, Zeek, Linux, firewall, Windows Event and
Proxmox telemetry exports.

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
- Zeek: JSON lines (conn, dns, http, notice) and classic TSV logs
  with a ``#fields`` header. Epoch ``ts`` values are read as UTC.
- Linux: auth.log-style lines (sshd failed/accepted password,
  sudo) with ISO or syslog timestamps, and auditd key=value lines.
  Syslog timestamps carry no year or time zone; they are read as
  UTC in the current year, so prefer ISO timestamps in exports.
- Firewall: iptables/nftables kernel lines (``SRC=``/``DST=``/
  ``PROTO=``/``DPT=`` with a DROP/REJECT/ACCEPT verdict in the log
  prefix) and generic key=value lines (``action=``/``src=``/
  ``dst=``/``proto=``/``dport=``), ISO or syslog timestamps.
  Both addresses must be in the role map; an unmapped external
  address is rejected, never assigned a guessed role.
- Windows Events: Security/System channel JSON lines (winlog-style
  or flat) and Event XML exports for the common IDs (4624/4625
  logon, 4672, 4688, 4698, 4720, 4732, 4740, 7045, 1102 audit-log
  cleared, which also raises an alert). Sysmon-channel exports
  belong to the ``sysmon`` format and are rejected here with that
  instruction instead of being mislabelled.
- Proxmox telemetry: JSON lines/array of exported node/VM/task
  status objects (including the API ``{"data": ...}`` wrapper).
  The node, VM name or VMID must be in the role map. This reads
  exported status only; it never contacts Proxmox.
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .monitoring import MAX_TEXT_LENGTH, ROLES, validate_record

FORMATS = (
    "wazuh", "suricata", "sysmon", "zeek", "linux",
    "firewall", "windows", "proxmox",
)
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


def _port(value: Any) -> int | None:
    """Port from a number or numeric text (Wazuh writes dstport as text)."""
    if isinstance(value, bool):
        return None
    try:
        port = int(value) if isinstance(value, (int, str)) else None
    except ValueError:
        return None
    return port if port is not None and 0 <= port <= 65535 else None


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
    for field in ("category", "category_label", "raw_event_id"):
        if event.get(field):
            alert[field] = event[field]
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
        groups = _get(entry, "rule", "groups")
        record["category"] = (
            str(groups[0])[:256]
            if isinstance(groups, list) and groups and str(groups[0]).strip()
            else "wazuh_alert"
        )
        if entry.get("id") is not None and str(entry["id"]).strip():
            record["raw_event_id"] = str(entry["id"])[:256]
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
            dst_port = _port(data.get("dstport"))
            if dst_port is not None:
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
            severity = (
                _SURICATA_SEVERITIES.get(alert.get("severity"))
                if isinstance(alert.get("severity"), int)
                and not isinstance(alert.get("severity"), bool)
                else None
            )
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
        record["category"] = event_type.strip().lower()[:256]
        if entry.get("flow_id") is not None and str(entry["flow_id"]).strip():
            record["raw_event_id"] = str(entry["flow_id"])[:256]
        record.update(
            kind="network_event",
            source_role=source_role,
            destination_role=destination_role,
            protocol=str(entry.get("proto") or "ip").lower(),
        )
        dest_port = _port(entry.get("dest_port"))
        if dest_port is not None:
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
    if isinstance(event_id_value, bool) or (
        isinstance(event_id_value, float)
        and not event_id_value.is_integer()
    ):
        return f"Sysmon event ID must be a whole number (got {event_id_value!r})"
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
    record.update(kind="endpoint_event", role=role, event_type=event_type,
                  category=event_type)
    record_id_value = fields.get("EventRecordID") or fields.get("RecordNumber")
    if record_id_value is not None and str(record_id_value).strip():
        record["raw_event_id"] = str(record_id_value)[:256]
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
            if name in ("EventID", "Computer", "Channel", "EventRecordID"):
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
            fields={**fields, "EventRecordID": system.get("EventRecordID")},
        )
        if isinstance(record, str):
            result.rejected.append(RejectedEntry(line, record))
        else:
            _finish(result, line, [record])
    if not events:
        result.rejected.append(RejectedEntry(1, "no <Event> elements found"))
    return result


def _epoch_timestamp(value: Any) -> str | None:
    """Zeek/auditd epoch seconds (number or text) to ISO 8601 UTC."""
    if isinstance(value, bool):
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _zeek_record(
    ctx: IngestContext, entry: dict, log_type: str
) -> dict | str:
    """Build one network_event from a Zeek entry, or a rejection reason."""
    timestamp = (
        _epoch_timestamp(entry.get("ts"))
        or _parse_timestamp(entry.get("timestamp"))
        or _parse_timestamp(entry.get("@timestamp"))
    )
    if timestamp is None:
        return "missing or unreadable timestamp (ts)"
    nested = entry.get("id") if isinstance(entry.get("id"), dict) else {}
    orig = (
        entry.get("id.orig_h") or nested.get("orig_h")
        or entry.get("orig_h") or entry.get("src_ip")
    )
    resp = (
        entry.get("id.resp_h") or nested.get("resp_h")
        or entry.get("resp_h") or entry.get("dest_ip")
    )
    if not isinstance(orig, str) or not isinstance(resp, str):
        return "missing originator/responder address (id.orig_h/id.resp_h)"
    source_role = ctx.role_for(orig)
    destination_role = ctx.role_for(resp)
    if source_role is None or destination_role is None:
        unknown = orig if source_role is None else resp
        return (
            f"address {unknown} is not in the role map; "
            "add it instead of guessing a role"
        )
    severity = "info"
    if log_type == "dns":
        query = entry.get("query") or entry.get("qname") or ""
        summary = f"Zeek DNS query {query}".strip()
    elif log_type == "http":
        method = str(entry.get("method") or "GET").upper()
        host = entry.get("host") or ""
        uri = entry.get("uri") or ""
        status = entry.get("status_code")
        summary = f"Zeek HTTP {method} {host}{uri}".strip()
        if status is not None:
            summary = f"{summary} -> {status}"
    elif log_type == "notice":
        severity = "medium"
        note = entry.get("note") or entry.get("msg") or "notice"
        summary = f"Zeek notice: {note}"
    elif log_type == "conn":
        service = entry.get("service") or ""
        state = entry.get("conn_state") or ""
        summary = "Zeek connection"
        if service and service != "-":
            summary = f"{summary} service={service}"
        if state and state != "-":
            summary = f"{summary} state={state}"
    else:
        summary = f"Zeek {log_type} event"
    uid = entry.get("uid")
    record = _base_record(
        ctx,
        source="zeek",
        raw=entry,
        timestamp=timestamp,
        severity=severity,
        summary=summary,
        source_event_id=str(uid) if uid else f"zeek-{log_type}",
    )
    record["event_id"] = f"EVT-ZEEK-{record['fingerprint'][:16]}"
    record.update(
        kind="network_event",
        source_role=source_role,
        destination_role=destination_role,
        protocol=str(entry.get("proto") or "tcp").lower(),
        category=log_type,
    )
    resp_port = (
        entry.get("id.resp_p") or nested.get("resp_p")
        or entry.get("resp_p") or entry.get("dest_port")
    )
    port = _port(resp_port)
    if port is not None:
        record["destination_port"] = port
    return record


def _zeek_log_type(entry: dict) -> str:
    declared = entry.get("_path") or entry.get("log_type") or entry.get("path")
    if isinstance(declared, str) and declared.strip():
        return declared.strip().lower()
    if entry.get("query") or entry.get("qtype_name"):
        return "dns"
    if entry.get("host") or entry.get("uri") or entry.get("method"):
        return "http"
    if entry.get("note") or entry.get("msg"):
        return "notice"
    return "conn"


def parse_zeek(text: str, ctx: IngestContext) -> ImportResult:
    """Normalize Zeek JSON lines or TSV logs into network events."""
    result = ImportResult()
    stripped = text.lstrip()
    if stripped.startswith("#") or (
        "\t" in stripped.splitlines()[0] if stripped else False
    ):
        return _parse_zeek_tsv(text, ctx, result)
    for line, entry in _json_entries(text, result):
        if not isinstance(entry, dict):
            result.rejected.append(
                RejectedEntry(line, "entry is not a JSON object")
            )
            continue
        log_type = _zeek_log_type(entry)
        record = _zeek_record(ctx, entry, log_type)
        if isinstance(record, str):
            result.rejected.append(RejectedEntry(line, record))
            continue
        records = [record]
        if log_type == "notice":
            records.append(_alert_companion(ctx, record, record["summary"]))
        _finish(result, line, records)
    return result


def _parse_zeek_tsv(
    text: str, ctx: IngestContext, result: ImportResult
) -> ImportResult:
    """Classic Zeek TSV: #separator/#path/#fields header, then rows."""
    fields: list[str] | None = None
    log_type = "conn"
    entries = 0
    for line, raw_line in enumerate(text.splitlines(), start=1):
        if not raw_line.strip():
            continue
        if raw_line.startswith("#"):
            parts = raw_line[1:].split(None, 1)
            directive = parts[0].lower() if parts else ""
            value = parts[1].strip() if len(parts) > 1 else ""
            if directive == "fields":
                fields = value.split("\t") if "\t" in value else value.split()
            elif directive == "path" and value:
                log_type = value.split()[0].lower()
            continue
        if len(raw_line) > MAX_LINE_LENGTH:
            result.rejected.append(
                RejectedEntry(
                    line,
                    f"line is too long (over {MAX_LINE_LENGTH} characters)",
                )
            )
            continue
        if fields is None:
            result.rejected.append(
                RejectedEntry(
                    line, "Zeek TSV data before a #fields header line"
                )
            )
            continue
        entries += 1
        if entries > MAX_RECORDS_PER_FILE:
            result.rejected.append(
                RejectedEntry(
                    line,
                    f"file has more than {MAX_RECORDS_PER_FILE} entries; "
                    "split it and import in parts",
                )
            )
            break
        values = raw_line.split("\t")
        if len(values) != len(fields):
            result.rejected.append(
                RejectedEntry(
                    line,
                    f"expected {len(fields)} tab-separated fields from "
                    f"#fields, got {len(values)}",
                )
            )
            continue
        entry = {
            field: (None if value in ("-", "(empty)") else value)
            for field, value in zip(fields, values, strict=True)
        }
        record = _zeek_record(ctx, entry, log_type)
        if isinstance(record, str):
            result.rejected.append(RejectedEntry(line, record))
            continue
        records = [record]
        if log_type == "notice":
            records.append(_alert_companion(ctx, record, record["summary"]))
        _finish(result, line, records)
    if fields is None and not result.records and not result.rejected:
        result.rejected.append(
            RejectedEntry(1, "no #fields header found in Zeek TSV log")
        )
    return result


_LINUX_ISO_LINE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<program>[A-Za-z0-9_.\-]+)"
    r"(?:\[\d+\])?:\s*(?P<message>.*)$"
)
_LINUX_SYSLOG_LINE = re.compile(
    r"^(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<program>[A-Za-z0-9_.\-]+)"
    r"(?:\[\d+\])?:\s*(?P<message>.*)$"
)
_SSHD_RESULT = re.compile(
    r"^(?P<result>Failed|Accepted) (?:password|publickey) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<address>\S+) "
    r"port \d+"
)
_SUDO_COMMAND = re.compile(
    r"^(?P<user>\S+)\s*:\s+.*?\bUSER=(?P<target>\S+)\s*;\s*"
    r"COMMAND=(?P<command>.*)$"
)
_AUDIT_LINE = re.compile(
    r"^type=(?P<type>[A-Z_]+)\s+msg=audit\((?P<epoch>[0-9.]+):\d+\):\s*"
    r"(?P<rest>.*)$"
)
_AUDIT_FIELD = re.compile(r'(\w+)=("[^"]*"|\S+)')


def _linux_syslog_timestamp(month: str, day: str, time: str) -> str | None:
    """Syslog time has no year/zone; read as UTC in the current year."""
    year = datetime.now(timezone.utc).year
    try:
        parsed = datetime.strptime(
            f"{year} {month} {int(day)} {time}", "%Y %b %d %H:%M:%S"
        ).replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return parsed.isoformat()


def _linux_endpoint(
    ctx: IngestContext,
    *,
    raw: str,
    timestamp: str,
    host: str,
    event_type: str,
    severity: str,
    summary: str,
    source_event_id: str,
    user: str | None = None,
) -> dict | str:
    role = ctx.role_for(host)
    if role is None:
        return (
            f"host {host!r} is not in the role map; "
            "add it instead of guessing a role"
        )
    record = _base_record(
        ctx,
        source="linux",
        raw=raw,
        timestamp=timestamp,
        severity=severity,
        summary=summary,
        source_event_id=source_event_id,
    )
    record["event_id"] = f"EVT-LINUX-{record['fingerprint'][:16]}"
    record.update(kind="endpoint_event", role=role, event_type=event_type,
                  category=event_type)
    if user:
        record["user"] = user[:256]
    return record


def _parse_linux_line(
    ctx: IngestContext, line_text: str
) -> dict | str:
    audit = _AUDIT_LINE.match(line_text)
    if audit:
        timestamp = _epoch_timestamp(audit.group("epoch"))
        if timestamp is None:
            return "missing or unreadable audit timestamp"
        fields = {
            key: value.strip("\"'")
            for key, value in _AUDIT_FIELD.findall(audit.group("rest"))
        }
        host = fields.get("hostname") or ""
        if not host:
            return (
                "auditd line has no hostname to map to a role; "
                "add hostname= to the export instead of guessing"
            )
        audit_type = audit.group("type")
        user = fields.get("acct") or fields.get("auid") or None
        if audit_type in ("USER_AUTH", "USER_LOGIN"):
            if fields.get("res") == "failed":
                event_type, severity = "authentication_failure", "low"
                summary = f"Linux audit {audit_type} failed for {user}"
            else:
                event_type, severity = "authentication_success", "info"
                summary = f"Linux audit {audit_type} succeeded for {user}"
        elif audit_type == "USER_CMD":
            event_type, severity = "sudo_command", "medium"
            summary = (
                f"Linux audit USER_CMD by {user}: "
                f"{fields.get('cmd') or fields.get('exe') or ''}".strip()
            )
        else:
            event_type = f"audit_{audit_type.lower()}"
            severity = "info"
            summary = f"Linux audit {audit_type} event"
        return _linux_endpoint(
            ctx,
            raw=line_text,
            timestamp=timestamp,
            host=host,
            event_type=event_type,
            severity=severity,
            summary=summary,
            source_event_id=f"auditd-{audit_type}",
            user=user,
        )

    iso = _LINUX_ISO_LINE.match(line_text)
    syslog = None if iso else _LINUX_SYSLOG_LINE.match(line_text)
    match = iso or syslog
    if match is None:
        return (
            "unrecognized Linux log line; expected auth.log style "
            "(sshd/sudo) or an auditd key=value line"
        )
    if iso:
        timestamp = _parse_timestamp(iso.group("timestamp"))
    else:
        timestamp = _linux_syslog_timestamp(
            syslog.group("month"), syslog.group("day"), syslog.group("time")
        )
    if timestamp is None:
        return "missing or unreadable timestamp"
    host = match.group("host")
    program = match.group("program").lower()
    message = match.group("message").strip()

    sshd = _SSHD_RESULT.match(message) if program == "sshd" else None
    if sshd:
        failed = sshd.group("result") == "Failed"
        return _linux_endpoint(
            ctx,
            raw=line_text,
            timestamp=timestamp,
            host=host,
            event_type=(
                "authentication_failure" if failed
                else "authentication_success"
            ),
            severity="low" if failed else "info",
            summary=(
                f"Linux SSH {'failed' if failed else 'accepted'} "
                f"password for {sshd.group('user')} "
                f"from {sshd.group('address')}"
            ),
            source_event_id="sshd",
            user=sshd.group("user"),
        )
    sudo = _SUDO_COMMAND.match(message) if program == "sudo" else None
    if sudo:
        target = sudo.group("target")
        return _linux_endpoint(
            ctx,
            raw=line_text,
            timestamp=timestamp,
            host=host,
            event_type="sudo_command",
            severity="medium" if target == "root" else "low",
            summary=(
                f"Linux sudo: {sudo.group('user')} ran a command as "
                f"{target}: {sudo.group('command').strip()}"
            ),
            source_event_id="sudo",
            user=sudo.group("user"),
        )
    if program == "sudo" and "session opened for user" in message:
        return _linux_endpoint(
            ctx,
            raw=line_text,
            timestamp=timestamp,
            host=host,
            event_type="sudo_session",
            severity="low",
            summary=f"Linux sudo session: {message}",
            source_event_id="sudo",
        )
    return (
        f"unrecognized {program} log line; only sshd password results "
        "and sudo commands are imported from Linux auth logs"
    )


def parse_linux(text: str, ctx: IngestContext) -> ImportResult:
    """Normalize Linux auth.log / auditd lines into endpoint events."""
    result = ImportResult()
    entries = 0
    for line, raw_line in enumerate(text.splitlines(), start=1):
        if not raw_line.strip():
            continue
        if len(raw_line) > MAX_LINE_LENGTH:
            result.rejected.append(
                RejectedEntry(
                    line,
                    f"line is too long (over {MAX_LINE_LENGTH} characters)",
                )
            )
            continue
        entries += 1
        if entries > MAX_RECORDS_PER_FILE:
            result.rejected.append(
                RejectedEntry(
                    line,
                    f"file has more than {MAX_RECORDS_PER_FILE} entries; "
                    "split it and import in parts",
                )
            )
            break
        record = _parse_linux_line(ctx, raw_line.strip())
        if isinstance(record, str):
            result.rejected.append(RejectedEntry(line, record))
        else:
            _finish(result, line, [record])
    if entries == 0 and not result.rejected:
        result.rejected.append(RejectedEntry(1, "file is empty"))
    return result


# -- Firewall ---------------------------------------------------------

_FIREWALL_VERDICTS = {
    "DROP": ("firewall_drop", "low"),
    "REJECT": ("firewall_reject", "low"),
    "DENY": ("firewall_drop", "low"),
    "BLOCK": ("firewall_drop", "low"),
    "ACCEPT": ("firewall_allow", "info"),
    "ALLOW": ("firewall_allow", "info"),
    "PASS": ("firewall_allow", "info"),
}
_FIREWALL_KV = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\S+)')


def _firewall_record(
    ctx: IngestContext,
    *,
    raw: str,
    timestamp: str,
    fields: dict[str, str],
    verdict: str | None,
) -> dict | str:
    upper = {key.upper(): value.strip("\"'") for key, value in fields.items()}
    src = upper.get("SRC") or upper.get("SRC_IP") or upper.get("SOURCE")
    dst = upper.get("DST") or upper.get("DST_IP") or upper.get("DEST")
    if not src or not dst:
        return "firewall line has no SRC=/DST= (or src=/dst=) addresses"
    action = (verdict or upper.get("ACTION") or "").upper()
    if action not in _FIREWALL_VERDICTS:
        return (
            "firewall line has no recognised verdict "
            "(DROP/REJECT/DENY/BLOCK/ACCEPT/ALLOW/PASS); "
            f"got {action!r}"
        )
    source_role = ctx.role_for(src)
    destination_role = ctx.role_for(dst)
    if source_role is None or destination_role is None:
        unknown = src if source_role is None else dst
        return (
            f"address {unknown} is not in the role map; "
            "add it instead of guessing a role"
        )
    event_type, severity = _FIREWALL_VERDICTS[action]
    protocol = str(upper.get("PROTO") or upper.get("PROTOCOL") or "ip").lower()
    record = _base_record(
        ctx,
        source="firewall",
        raw=raw,
        timestamp=timestamp,
        severity=severity,
        summary=(
            f"Firewall {action} {protocol} {src} -> {dst}"
            + (f":{upper['DPT']}" if upper.get("DPT") else
               f":{upper['DPORT']}" if upper.get("DPORT") else "")
        ),
        source_event_id=event_type,
    )
    record["event_id"] = f"EVT-FIREWALL-{record['fingerprint'][:16]}"
    record.update(
        kind="network_event",
        source_role=source_role,
        destination_role=destination_role,
        protocol=protocol,
        category=event_type,
    )
    port = _port(upper.get("DPT") or upper.get("DPORT")
                 or upper.get("DEST_PORT"))
    if port is not None:
        record["destination_port"] = port
    return record


def _parse_firewall_line(ctx: IngestContext, line_text: str) -> dict | str:
    iso = _LINUX_ISO_LINE.match(line_text)
    syslog = None if iso else _LINUX_SYSLOG_LINE.match(line_text)
    match = iso or syslog
    if match is not None:
        timestamp = (
            _parse_timestamp(iso.group("timestamp")) if iso else
            _linux_syslog_timestamp(
                syslog.group("month"), syslog.group("day"),
                syslog.group("time"))
        )
        message = match.group("message")
    else:
        # Bare key=value export with an ISO timestamp field/prefix.
        stamp = re.match(
            r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
            r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(.*)$", line_text)
        if stamp:
            timestamp = _parse_timestamp(stamp.group(1))
            message = stamp.group(2)
        else:
            fields = dict(_FIREWALL_KV.findall(line_text))
            lowered = {k.lower(): v.strip("\"'") for k, v in fields.items()}
            timestamp = _parse_timestamp(
                lowered.get("timestamp") or lowered.get("time"))
            message = line_text
    if timestamp is None:
        return "missing or unreadable timestamp"
    fields = dict(_FIREWALL_KV.findall(message))
    # iptables puts the verdict in the free-text log prefix, e.g.
    # "[123.456] SOC-FW DROP IN=eth0 OUT= SRC=..."; nftables uses
    # "DROP" in the prefix too. Only look before the first key=.
    prefix = message.split("=", 1)[0].upper()
    verdict = next(
        (word for word in _FIREWALL_VERDICTS
         if re.search(rf"\b{word}\b", prefix)),
        None,
    )
    return _firewall_record(
        ctx, raw=line_text, timestamp=timestamp, fields=fields,
        verdict=verdict,
    )


def parse_firewall(text: str, ctx: IngestContext) -> ImportResult:
    """Normalize firewall log lines into network events."""
    result = ImportResult()
    entries = 0
    for line, raw_line in enumerate(text.splitlines(), start=1):
        if not raw_line.strip():
            continue
        if len(raw_line) > MAX_LINE_LENGTH:
            result.rejected.append(RejectedEntry(
                line,
                f"line is too long (over {MAX_LINE_LENGTH} characters)"))
            continue
        entries += 1
        if entries > MAX_RECORDS_PER_FILE:
            result.rejected.append(RejectedEntry(
                line,
                f"file has more than {MAX_RECORDS_PER_FILE} entries; "
                "split it and import in parts"))
            break
        record = _parse_firewall_line(ctx, raw_line.strip())
        if isinstance(record, str):
            result.rejected.append(RejectedEntry(line, record))
        else:
            _finish(result, line, [record])
    if entries == 0 and not result.rejected:
        result.rejected.append(RejectedEntry(1, "file is empty"))
    return result


# -- Windows Events (Security/System channels, not Sysmon) ------------

_WINDOWS_EVENT_TYPES = {
    4624: ("authentication_success", "info"),
    4625: ("authentication_failure", "low"),
    4634: ("logoff", "info"),
    4647: ("logoff", "info"),
    4672: ("special_logon", "medium"),
    4688: ("process_creation", "info"),
    4698: ("scheduled_task_created", "medium"),
    4720: ("account_created", "medium"),
    4732: ("group_member_added", "medium"),
    4740: ("account_lockout", "medium"),
    7045: ("service_installed", "medium"),
    1102: ("audit_log_cleared", "high"),
}
_WINDOWS_USER_FIELDS = (
    "TargetUserName", "SubjectUserName", "AccountName", "User",
    "user", "target_user_name",
)


def _windows_record(
    ctx: IngestContext,
    *,
    raw: Any,
    event_id_value: Any,
    timestamp_value: Any,
    computer: Any,
    channel: Any,
    fields: dict[str, Any],
) -> list[dict] | str:
    if isinstance(channel, str) and "sysmon" in channel.lower():
        return (
            "Sysmon-channel export; import it with the sysmon "
            "format so Sysmon event IDs are not mislabelled"
        )
    if isinstance(event_id_value, bool) or (
        isinstance(event_id_value, float)
        and not event_id_value.is_integer()
    ):
        return f"Windows event ID must be a whole number (got {event_id_value!r})"
    try:
        windows_id = int(event_id_value)
    except (TypeError, ValueError):
        return f"Windows event ID must be a number (got {event_id_value!r})"
    timestamp = _parse_timestamp(timestamp_value)
    if timestamp is None:
        return "missing or unreadable timestamp"
    user = next(
        (fields[name] for name in _WINDOWS_USER_FIELDS
         if isinstance(fields.get(name), str) and fields[name].strip()),
        None,
    )
    role = ctx.role_for(
        computer, fields.get("Computer"), fields.get("WorkstationName"),
        fields.get("IpAddress"), fields.get("ip_address"),
    )
    if role is None:
        return (
            f"computer {computer!r} is not in the role map; "
            "add it instead of guessing a role"
        )
    event_type, severity = _WINDOWS_EVENT_TYPES.get(
        windows_id, (f"windows_event_{windows_id}", "info"))
    summary = f"Windows event {windows_id} {event_type.replace('_', ' ')}"
    if user:
        summary = f"{summary} for {user.strip()}"
    process = fields.get("NewProcessName") or fields.get("ProcessName")
    if isinstance(process, str) and process.strip():
        summary = f"{summary}: {process.strip()}"
    record = _base_record(
        ctx,
        source="windows",
        raw=raw,
        timestamp=timestamp,
        severity=severity,
        summary=summary,
        source_event_id=str(windows_id),
    )
    record["event_id"] = f"EVT-WINDOWS-{record['fingerprint'][:16]}"
    record.update(kind="endpoint_event", role=role, event_type=event_type,
                  category=event_type)
    record_id_value = fields.get("EventRecordID") or fields.get("RecordNumber")
    if record_id_value is not None and str(record_id_value).strip():
        record["raw_event_id"] = str(record_id_value)[:256]
    if user:
        record["user"] = user.strip()[:256]
    if isinstance(process, str) and process.strip():
        record["process_name"] = (
            process.replace("\\", "/").rsplit("/", 1)[-1][:256])
    records = [record]
    if windows_id == 1102:
        records.append(_alert_companion(ctx, record, summary))
    return records


def parse_windows_json(text: str, ctx: IngestContext) -> ImportResult:
    """Normalize Windows Event JSON lines (winlog-style or flat)."""
    result = ImportResult()
    for line, entry in _json_entries(text, result):
        if not isinstance(entry, dict):
            result.rejected.append(
                RejectedEntry(line, "entry is not a JSON object"))
            continue
        winlog = entry.get("winlog") if isinstance(entry.get("winlog"), dict) else {}
        fields = winlog.get("event_data")
        if not isinstance(fields, dict):
            fields = (
                entry.get("event_data")
                if isinstance(entry.get("event_data"), dict) else entry
            )
        records = _windows_record(
            ctx,
            raw=entry,
            event_id_value=winlog.get(
                "event_id", entry.get("EventID", entry.get("event_id"))),
            timestamp_value=(
                entry.get("@timestamp") or entry.get("timestamp")
                or entry.get("TimeCreated") or winlog.get("timestamp")),
            computer=(
                winlog.get("computer_name") or _get(entry, "host", "name")
                or entry.get("Computer") or fields.get("Computer")),
            channel=winlog.get("channel") or entry.get("Channel")
            or fields.get("Channel"),
            fields=fields,
        )
        if isinstance(records, str):
            result.rejected.append(RejectedEntry(line, records))
        else:
            _finish(result, line, records)
    return result


def parse_windows_xml(text: str, ctx: IngestContext) -> ImportResult:
    """Normalize a Windows Event XML export (Security/System)."""
    result = ImportResult()
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        result.rejected.append(RejectedEntry(
            1, "XML with DOCTYPE/ENTITY declarations is not accepted"))
        return result
    wrapped = text if "<Events" in text[:200] else f"<Events>{text}</Events>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError as exc:
        result.rejected.append(RejectedEntry(1, f"not valid XML: {exc}"))
        return result
    events = [el for el in root.iter() if _local_name(el.tag) == "Event"]
    if len(events) > MAX_RECORDS_PER_FILE:
        result.rejected.append(RejectedEntry(
            MAX_RECORDS_PER_FILE + 1,
            f"file has more than {MAX_RECORDS_PER_FILE} entries; "
            "split it and import in parts"))
        events = events[:MAX_RECORDS_PER_FILE]
    for line, event in enumerate(events, start=1):
        system: dict[str, Any] = {}
        fields: dict[str, Any] = {}
        for element in event.iter():
            name = _local_name(element.tag)
            if name in ("EventID", "Computer", "Channel", "EventRecordID"):
                system[name] = (element.text or "").strip()
            elif name == "TimeCreated":
                system["SystemTime"] = element.get("SystemTime")
            elif name == "Provider":
                system["Provider"] = element.get("Name")
            elif name == "Data" and element.get("Name"):
                fields[element.get("Name")] = (element.text or "").strip()
        channel = system.get("Channel") or system.get("Provider")
        records = _windows_record(
            ctx,
            raw={"system": system, "fields": fields},
            event_id_value=system.get("EventID"),
            timestamp_value=system.get("SystemTime"),
            computer=system.get("Computer"),
            channel=channel,
            fields={**fields, "EventRecordID": system.get("EventRecordID")},
        )
        if isinstance(records, str):
            result.rejected.append(RejectedEntry(line, records))
        else:
            _finish(result, line, records)
    if not events:
        result.rejected.append(RejectedEntry(1, "no <Event> elements found"))
    return result


def parse_windows(text: str, ctx: IngestContext) -> ImportResult:
    """Windows Event export: XML if it looks like XML, else JSON."""
    if text.lstrip().startswith("<"):
        return parse_windows_xml(text, ctx)
    return parse_windows_json(text, ctx)


# -- Proxmox telemetry (exported status objects only) -----------------

def _proxmox_record(
    ctx: IngestContext, entry: dict
) -> list[dict] | str:
    data = entry.get("data") if isinstance(entry.get("data"), dict) else entry
    timestamp = (
        _parse_timestamp(data.get("timestamp"))
        or _parse_timestamp(data.get("time"))
        or _parse_timestamp(data.get("@timestamp"))
        or _epoch_timestamp(data.get("ts"))
        or _epoch_timestamp(data.get("endtime"))
        or _epoch_timestamp(data.get("starttime"))
    )
    if timestamp is None:
        return "missing or unreadable timestamp"
    node = data.get("node")
    name = data.get("name")
    vmid = data.get("vmid")
    upid = data.get("upid")
    declared = str(data.get("type") or data.get("kind") or "").lower()
    if upid or declared == "task":
        event_type = "proxmox_task"
        label = f"task {declared or 'task'}"
    elif vmid is not None or declared in ("qemu", "lxc", "vm"):
        event_type = "proxmox_vm_status"
        label = f"VM {name or vmid}"
    elif node or declared == "node":
        event_type = "proxmox_node_status"
        label = f"node {node or name}"
    else:
        return (
            "Proxmox entry has no node, vmid/name or upid to "
            "identify what it describes"
        )
    role = ctx.role_for(
        name, node, str(vmid) if vmid is not None else None)
    if role is None:
        return (
            f"Proxmox {label!r} is not in the role map; "
            "add its node/VM name instead of guessing a role"
        )
    status = str(data.get("status") or "").strip().lower()
    exit_status = str(data.get("exitstatus") or "").strip()
    if not status and not exit_status:
        return "Proxmox entry has no status/exitstatus"
    if event_type == "proxmox_task" and exit_status \
            and exit_status.upper() != "OK":
        severity = "medium"
    elif status in ("offline", "error", "failed"):
        severity = "medium"
    elif status in ("stopped", "paused", "suspended"):
        severity = "low"
    else:
        severity = "info"
    detail = exit_status or status
    summary = f"Proxmox {label} status={detail}"
    cpu = data.get("cpu")
    if isinstance(cpu, (int, float)) and not isinstance(cpu, bool):
        summary += f" cpu={cpu * 100:.1f}%"
    mem, maxmem = data.get("mem"), data.get("maxmem")
    if isinstance(mem, (int, float)) and isinstance(maxmem, (int, float)) \
            and maxmem:
        summary += f" mem={mem / maxmem * 100:.1f}%"
    if node and event_type != "proxmox_node_status":
        summary += f" on node {node}"
    record = _base_record(
        ctx,
        source="proxmox",
        raw=entry,
        timestamp=timestamp,
        severity=severity,
        summary=summary,
        source_event_id=event_type,
    )
    record["event_id"] = f"EVT-PROXMOX-{record['fingerprint'][:16]}"
    record.update(kind="endpoint_event", role=role, event_type=event_type,
                  category=event_type)
    raw_id = upid or (f"vmid-{vmid}" if vmid is not None else node)
    if raw_id is not None and str(raw_id).strip():
        record["raw_event_id"] = str(raw_id)[:256]
    records = [record]
    if severity == "medium" and event_type == "proxmox_task":
        records.append(_alert_companion(ctx, record, summary))
    return records


def parse_proxmox(text: str, ctx: IngestContext) -> ImportResult:
    """Normalize exported Proxmox node/VM/task status JSON."""
    result = ImportResult()
    for line, entry in _json_entries(text, result):
        if not isinstance(entry, dict):
            result.rejected.append(
                RejectedEntry(line, "entry is not a JSON object"))
            continue
        # API list responses wrap entries as {"data": [ ... ]}.
        entries = entry.get("data") if isinstance(
            entry.get("data"), list) else [entry]
        for item in entries:
            if not isinstance(item, dict):
                result.rejected.append(RejectedEntry(
                    line, "entry is not a JSON object"))
                continue
            records = _proxmox_record(ctx, item)
            if isinstance(records, str):
                result.rejected.append(RejectedEntry(line, records))
            else:
                _finish(result, line, records)
    return result


_PARSERS = {
    "wazuh": parse_wazuh,
    "suricata": parse_suricata,
    "zeek": parse_zeek,
    "linux": parse_linux,
    "firewall": parse_firewall,
    "windows": parse_windows,
    "proxmox": parse_proxmox,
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
