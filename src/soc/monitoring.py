"""Common monitoring data formats and a mocked integration.

Wazuh, Suricata and Zeek remain the real monitoring tools. This module
only defines the shared record shapes the rest of the project uses to
talk about what those tools produce, so the blue team view, reports
and the AI foundation all read the same fields. It does not collect
logs, capture packets or replace any monitoring tool.

Record kinds:

- ``endpoint_event``: something happened on a computer (for example a
  Windows logon failure reported by the Wazuh agent or Sysmon).
- ``network_event``: something seen on the network (for example a
  Suricata alert about exercise traffic).
- ``security_alert``: a raised alert that a person should look at.
- ``asset``: a known computer or VM and the role it plays.
- ``monitoring_health``: is the monitoring itself working?
- ``exercise``: identification of one training exercise run.
- ``incident``: the blue team's record of investigating an alert.

Every record is a plain JSON-compatible dict. ``validate_record``
returns plain-English problems instead of raising, matching the
configuration module. ``InMemoryMonitorAdapter`` is a mock integration
for tests and synthetic data; a real adapter would read from Wazuh
later, after the lab exists.
"""

from __future__ import annotations

import json
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

ROLES = ("attacker", "victim", "monitor", "blue_team")
SEVERITIES = ("info", "low", "medium", "high", "critical")
# Where a normalized record came from. "synthetic" and "manual" cover
# made-up samples and records a person typed; the rest are the real
# tools whose exported logs soc.ingest can read.
SOURCES = (
    "wazuh", "suricata", "sysmon", "zeek", "linux", "synthetic", "manual",
)
# Log text is untrusted and can be huge; cap stored text so one bad
# record cannot bloat local storage or a report.
MAX_TEXT_LENGTH = 2000
MAX_ID_LENGTH = 256
RECORD_KINDS = (
    "endpoint_event",
    "network_event",
    "security_alert",
    "asset",
    "monitoring_health",
    "exercise",
    "incident",
)

# Fields every record of a kind must have, beyond "kind".
_REQUIRED: dict[str, tuple[str, ...]] = {
    "endpoint_event": (
        "event_id",
        "exercise_id",
        "instance_id",
        "timestamp",
        "role",
        "event_type",
        "summary",
        "severity",
    ),
    "network_event": (
        "event_id",
        "exercise_id",
        "instance_id",
        "timestamp",
        "source_role",
        "destination_role",
        "protocol",
        "summary",
        "severity",
    ),
    "security_alert": (
        "alert_id",
        "exercise_id",
        "instance_id",
        "timestamp",
        "title",
        "severity",
        "evidence_event_ids",
        "status",
    ),
    "asset": ("asset_id", "instance_id", "role", "name", "operating_system"),
    "monitoring_health": (
        "instance_id",
        "timestamp",
        "component",
        "status",
        "detail",
    ),
    "exercise": ("exercise_id", "instance_id", "scenario_id", "status"),
    "incident": (
        "incident_id",
        "exercise_id",
        "instance_id",
        "alert_id",
        "status",
        "summary",
    ),
}
# Optional fields that are allowed when present. "source",
# "source_event_id" and "fingerprint" are provenance added by the
# offline import pipeline (soc.ingest): which tool produced the
# record, that tool's own ID when it has one, and a SHA-256
# fingerprint of the original log entry used for duplicate detection.
_PROVENANCE = ("source", "source_event_id", "fingerprint")
_OPTIONAL: dict[str, tuple[str, ...]] = {
    "endpoint_event": ("user", "process_name", "synthetic", *_PROVENANCE),
    "network_event": ("destination_port", "synthetic", *_PROVENANCE),
    "security_alert": ("synthetic", *_PROVENANCE),
    "asset": ("synthetic",),
    "monitoring_health": ("synthetic",),
    "exercise": ("started_at", "ended_at", "synthetic"),
    "incident": ("assigned_to", "resolution", "synthetic"),
}
_ALLOWED = {
    kind: {"kind", *_REQUIRED[kind], *_OPTIONAL[kind]} for kind in RECORD_KINDS
}
_ID_FIELDS = (
    "event_id",
    "alert_id",
    "asset_id",
    "exercise_id",
    "incident_id",
    "instance_id",
    "scenario_id",
    "source_event_id",
)
_STATUSES = {
    "security_alert": ("open", "acknowledged", "closed"),
    "monitoring_health": ("healthy", "degraded", "down", "unknown"),
    "exercise": ("planned", "running", "completed", "stopped"),
    "incident": ("open", "investigating", "resolved", "closed"),
}


def _check_timestamp(value: Any, field: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value:
        errors.append(f"{field}: must be an ISO 8601 timestamp text")
        return
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            errors.append(f"{field}: must include a time zone offset")
    except ValueError:
        errors.append(f"{field}: {value!r} is not an ISO 8601 timestamp")


def validate_record(record: Any) -> list[str]:
    """Return plain-English problems with one monitoring record."""
    if not isinstance(record, dict):
        return ["record: must be a JSON object"]
    kind = record.get("kind")
    if kind not in RECORD_KINDS:
        return [
            f"kind: must be one of {', '.join(RECORD_KINDS)} (got {kind!r})"
        ]
    errors: list[str] = []
    if any(not isinstance(key, str) for key in record):
        return ["record: all field names must be text"]
    unknown = set(record) - _ALLOWED[kind]
    for key in sorted(unknown):
        errors.append(f"{key}: unknown field for a {kind} record")
    for field in _REQUIRED[kind]:
        if field not in record:
            errors.append(f"{field}: field is missing")
        elif field != "evidence_event_ids":
            if not isinstance(record[field], str) or not record[field].strip():
                errors.append(f"{field}: must be non-empty text")

    for field in ("user", "process_name", "assigned_to", "resolution"):
        if field in record and not isinstance(record[field], str):
            errors.append(f"{field}: must be text")
    if "synthetic" in record and type(record["synthetic"]) is not bool:
        errors.append("synthetic: must be true or false")
    if "source" in record and record["source"] not in SOURCES:
        errors.append(f"source: must be one of {', '.join(SOURCES)}")
    if "source_event_id" in record and (
        not isinstance(record["source_event_id"], str)
        or not record["source_event_id"].strip()
    ):
        errors.append("source_event_id: must be non-empty text")
    if "fingerprint" in record:
        fingerprint = record["fingerprint"]
        if (
            not isinstance(fingerprint, str)
            or len(fingerprint) != 64
            or any(c not in "0123456789abcdef" for c in fingerprint)
        ):
            errors.append(
                "fingerprint: must be a 64-character lowercase hex SHA-256"
            )
    for field, value in record.items():
        if isinstance(value, str) and len(value) > MAX_TEXT_LENGTH:
            errors.append(
                f"{field}: text is too long (over {MAX_TEXT_LENGTH} "
                "characters); shorten it before storing"
            )
    for field in _ID_FIELDS:
        value = record.get(field)
        if isinstance(value, str) and len(value) > MAX_ID_LENGTH:
            errors.append(
                f"{field}: ID is too long (over {MAX_ID_LENGTH} characters)"
            )

    for field in ("timestamp", "started_at", "ended_at"):
        if field in record and isinstance(record[field], str) and record[field].strip():
            _check_timestamp(record[field], field, errors)
    for field in ("started_at", "ended_at"):
        if field in record and (not isinstance(record[field], str) or not record[field].strip()):
            errors.append(f"{field}: must be non-empty timestamp text")
    if "severity" in record and record["severity"] not in SEVERITIES:
        errors.append(f"severity: must be one of {', '.join(SEVERITIES)}")
    for field in ("role", "source_role", "destination_role"):
        if field in record and record[field] not in ROLES:
            errors.append(f"{field}: must be one of {', '.join(ROLES)}")
    if kind in _STATUSES and "status" in record:
        if record["status"] not in _STATUSES[kind]:
            errors.append(
                f"status: must be one of {', '.join(_STATUSES[kind])}"
            )
    if kind == "security_alert" and "evidence_event_ids" in record:
        evidence = record["evidence_event_ids"]
        if not isinstance(evidence, list) or not all(
            isinstance(item, str) and item for item in evidence
        ):
            errors.append(
                "evidence_event_ids: must be a list of event ID texts"
            )
        elif len(set(evidence)) != len(evidence):
            errors.append("evidence_event_ids: contains duplicate event IDs")
    if kind == "network_event" and "destination_port" in record:
        port = record["destination_port"]
        if not isinstance(port, int) or isinstance(port, bool) or not (
            0 <= port <= 65535
        ):
            errors.append("destination_port: must be a number from 0 to 65535")
    return errors


class MonitorAdapter(Protocol):
    """Interface a real Wazuh-backed adapter would implement later."""

    def submit(self, record: dict) -> None:
        """Store one already-validated record."""
        ...

    def records(
        self, *, kind: str | None = None, exercise_id: str | None = None
    ) -> list[dict]:
        """Return stored records, optionally filtered."""
        ...

    def health(self) -> dict:
        """Return the latest monitoring-health record per component."""
        ...


class InMemoryMonitorAdapter:
    """Mock integration: keeps records in memory. For tests/synthetic data."""

    def __init__(self) -> None:
        self._records: list[dict] = []

    def submit(self, record: dict) -> None:
        errors = validate_record(record)
        if errors:
            raise ValueError("; ".join(errors))
        self._records.append(deepcopy(record))

    def records(
        self, *, kind: str | None = None, exercise_id: str | None = None
    ) -> list[dict]:
        result = self._records
        if kind is not None:
            result = [r for r in result if r["kind"] == kind]
        if exercise_id is not None:
            result = [r for r in result if r.get("exercise_id") == exercise_id]
        return deepcopy(result)

    def health(self) -> dict:
        latest: dict[str, dict] = {}
        for record in self._records:
            if record["kind"] == "monitoring_health":
                latest[record["component"]] = deepcopy(record)
        return latest


def load_synthetic_samples(path: str | Path) -> list[dict]:
    """Load the synthetic sample records file, validating every record.

    Raises ValueError with plain-English messages on any problem.
    """
    sample_path = Path(path)
    try:
        data = json.loads(sample_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(f"sample file not found: {sample_path}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"{sample_path} is not valid JSON (line {exc.lineno}: {exc.msg})"
        ) from None
    records = data.get("records") if isinstance(data, dict) else None
    if not isinstance(records, list):
        raise ValueError(f"{sample_path}: expected an object with a 'records' list")
    problems: list[str] = []
    for index, record in enumerate(records):
        for error in validate_record(record):
            problems.append(f"records[{index}].{error}")
        if isinstance(record, dict) and record.get("synthetic") is not True:
            problems.append(
                f"records[{index}]: sample records must be marked "
                '"synthetic": true'
            )
    if problems:
        raise ValueError("; ".join(problems))
    return records
