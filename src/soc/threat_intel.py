"""Local threat-intelligence indicators (IOCs) and event matching.

An IOC here is a simple indicator a person typed or imported from a
local CSV/JSON file: an IP address, domain, URL, file hash or email
address, always with a named source so the blue team can judge where
it came from. Nothing is fetched from the network. Sample files use
TEST-NET addresses and ``example.invalid`` names only.

Matching scans stored event text for indicator-shaped values and
writes ``security_alert`` records through ``store.insert_many`` with
deterministic IDs, so rerunning a match does not duplicate alerts.
Alert records follow the shared monitoring shape exactly, so IOC
provenance travels in the alert title and ``source_event_id``.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

IOC_TYPES = ("ip", "domain", "url", "sha256", "md5", "email")
_TYPE_LABELS = {
    "ip": "IP address", "domain": "Domain", "url": "URL",
    "sha256": "SHA-256 hash", "md5": "MD5 hash", "email": "Email address",
}
_STATUS_LABELS = {"active": "Active", "expired": "Expired"}
_FIELDS = {
    "ioc_id",
    "type",
    "value",
    "source",
    "confidence",
    "first_seen",
    "last_seen",
    "expires_at",
    "tags",
    "status",
    "created_at",
    "updated_at",
    "expired",
    "active",
    "type_label",
    "status_label",
}
_DOMAIN = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$"
)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MD5 = re.compile(r"^[0-9a-f]{32}$")

# Extraction patterns for event text. Hashes are extracted longest
# first and masked out so a SHA-256 is not also read as an MD5.
_EXTRACT_SHA256 = re.compile(r"\b[0-9a-fA-F]{64}\b")
_EXTRACT_MD5 = re.compile(r"\b[0-9a-fA-F]{32}\b")
_EXTRACT_URL = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_EXTRACT_EMAIL = re.compile(r"\b[^@\s\"'<>]+@[^@\s\"'<>]+\.[a-zA-Z]{2,}\b")
_EXTRACT_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EXTRACT_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")
_EXTRACT_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b"
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS threat_intel_iocs (
    ioc_id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence INTEGER NOT NULL,
    first_seen TEXT,
    last_seen TEXT,
    expires_at TEXT,
    tags_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (type, value, source)
);
CREATE INDEX IF NOT EXISTS idx_threat_intel_type_value
    ON threat_intel_iocs (type, value);
"""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: Any, field: str) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(
                f"{field}: {value!r} is not an ISO 8601 timestamp"
            ) from None
    else:
        raise ValueError(f"{field}: must be an ISO 8601 timestamp text")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _time_text(value: Any, field: str) -> str | None:
    parsed = _parse_time(value, field)
    return parsed.isoformat() if parsed else None


def _valid_domain(value: str) -> bool:
    if "_" in value or ".." in value:
        return False
    try:
        ipaddress.ip_address(value)
        return False  # an IP address is not a domain
    except ValueError:
        pass
    return bool(_DOMAIN.match(value))


def normalize_ioc_value(ioc_type: str, value: Any) -> str:
    """Validate one indicator value and return its normalized form.

    Raises ValueError with a plain message when the value does not
    fit the type.
    """
    if ioc_type not in IOC_TYPES:
        raise ValueError(f"type must be one of {', '.join(IOC_TYPES)}")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("value must be non-empty text")
    text = value.strip()
    if len(text) > 2000:
        raise ValueError("value is too long (over 2000 characters)")
    if ioc_type == "ip":
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            raise ValueError(f"value {text!r} is not a valid IP address") from None
    if ioc_type == "domain":
        lowered = text.lower().rstrip(".")
        if not _valid_domain(lowered):
            raise ValueError(f"value {text!r} is not a valid domain name")
        return lowered
    if ioc_type == "url":
        if any(char.isspace() for char in text):
            raise ValueError("url value must not contain spaces")
        parsed = urlparse(text)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(
                "url value must start with http:// or https:// and name a host"
            )
        if parsed.username or parsed.password:
            # Never silently strip credentials from an indicator:
            # that would store a different URL than the one supplied
            # (and credentials do not belong in threat intel).
            raise ValueError(
                "url value must not contain a username or password"
            )
        host = parsed.hostname.lower()
        is_ip = True
        try:
            ipaddress.ip_address(host)
        except ValueError:
            is_ip = False
            if not _valid_domain(host):
                raise ValueError(
                    f"url host {host!r} is not a valid domain or IP address"
                ) from None
        try:
            port = parsed.port
        except ValueError:
            raise ValueError("url value has an invalid port") from None
        # Rebuild with a lower-case scheme and host; path/query/
        # fragment keep their case because they can be case-sensitive.
        netloc = f"[{host}]" if is_ip and ":" in host else host
        if port:
            netloc = f"{netloc}:{port}"
        rebuilt = f"{parsed.scheme.lower()}://{netloc}{parsed.path or ''}"
        if parsed.query:
            rebuilt += f"?{parsed.query}"
        if parsed.fragment:
            rebuilt += f"#{parsed.fragment}"
        return rebuilt
    if ioc_type == "sha256":
        lowered = text.lower()
        if not _SHA256.match(lowered):
            raise ValueError("sha256 value must be 64 hexadecimal characters")
        return lowered
    if ioc_type == "md5":
        lowered = text.lower()
        if not _MD5.match(lowered):
            raise ValueError("md5 value must be 32 hexadecimal characters")
        return lowered
    # email
    lowered = text.lower()
    if not _EMAIL.match(lowered) or not _valid_domain(lowered.rsplit("@", 1)[1]):
        raise ValueError(f"value {text!r} is not a valid email address")
    return lowered


def validate_ioc(record: Any) -> list[str]:
    """Return plain-English problems with one IOC dict."""
    if not isinstance(record, dict):
        return ["ioc: must be a JSON object"]
    errors: list[str] = []
    for key in sorted(set(record) - _FIELDS):
        errors.append(f"{key}: unknown field for an IOC")
    ioc_type = record.get("type")
    if ioc_type not in IOC_TYPES:
        errors.append(f"type: must be one of {', '.join(IOC_TYPES)}")
    else:
        try:
            normalize_ioc_value(ioc_type, record.get("value"))
        except ValueError as exc:
            errors.append(str(exc))
    source = record.get("source")
    if not isinstance(source, str) or not source.strip():
        errors.append(
            "source: must name where this indicator came from "
            "(provenance is required)"
        )
    elif len(source) > 300:
        errors.append("source: text is too long (over 300 characters)")
    confidence = record.get("confidence", 50)
    if (
        not isinstance(confidence, int)
        or isinstance(confidence, bool)
        or not 0 <= confidence <= 100
    ):
        errors.append("confidence: must be a whole number from 0 to 100")
    for field in ("first_seen", "last_seen", "expires_at"):
        if record.get(field):
            try:
                _parse_time(record[field], field)
            except ValueError as exc:
                errors.append(str(exc))
    status = record.get("status")
    if status is not None and status not in ("active", "expired"):
        errors.append("status: must be 'active' or 'expired'")
    try:
        first = _parse_time(record.get("first_seen"), "first_seen")
        last = _parse_time(record.get("last_seen"), "last_seen")
        expires = _parse_time(record.get("expires_at"), "expires_at")
    except ValueError:
        first = last = expires = None
    if first is not None and last is not None and last < first:
        errors.append("last_seen: must not be earlier than first_seen")
    if first is not None and expires is not None and expires < first:
        errors.append("expires_at: must not be earlier than first_seen")
    tags = record.get("tags", [])
    if isinstance(tags, str):
        tags = [part for part in re.split(r"[;|]", tags) if part.strip()]
    if not isinstance(tags, list) or not all(
        isinstance(tag, str) and tag.strip() for tag in tags
    ):
        errors.append("tags: must be a list of non-empty texts")
    return errors


def _clean_tags(tags: Any) -> list[str]:
    if tags is None:
        return []
    if isinstance(tags, str):
        tags = re.split(r"[;|,]", tags)
    cleaned: list[str] = []
    for tag in tags:
        text = str(tag).strip()
        if text and text not in cleaned:
            cleaned.append(text)
    return cleaned


def extract_indicators(text: str) -> dict[str, set[str]]:
    """Pull indicator-shaped values out of one piece of event text."""
    found: dict[str, set[str]] = {name: set() for name in IOC_TYPES}
    if not text:
        return found
    masked = text
    for match in _EXTRACT_SHA256.findall(text):
        found["sha256"].add(match.lower())
    masked = _EXTRACT_SHA256.sub(" ", masked)
    for match in _EXTRACT_MD5.findall(masked):
        found["md5"].add(match.lower())
    masked = _EXTRACT_MD5.sub(" ", masked)
    for match in _EXTRACT_URL.findall(masked):
        cleaned = match.rstrip(".,;")
        try:
            found["url"].add(normalize_ioc_value("url", cleaned))
        except ValueError:
            continue
        host = urlparse(cleaned).hostname or ""
        try:
            found["ip"].add(str(ipaddress.ip_address(host)))
        except ValueError:
            if _valid_domain(host.lower()):
                found["domain"].add(host.lower())
    masked = _EXTRACT_URL.sub(" ", masked)
    for match in _EXTRACT_EMAIL.findall(masked):
        try:
            found["email"].add(normalize_ioc_value("email", match))
        except ValueError:
            continue
        found["domain"].add(match.rsplit("@", 1)[1].lower())
    masked = _EXTRACT_EMAIL.sub(" ", masked)
    for match in _EXTRACT_IPV4.findall(masked):
        try:
            found["ip"].add(str(ipaddress.ip_address(match)))
        except ValueError:
            continue
    masked = _EXTRACT_IPV4.sub(" ", masked)
    for match in _EXTRACT_IPV6.findall(masked):
        if match.count(":") < 2:
            continue
        try:
            found["ip"].add(str(ipaddress.ip_address(match)))
        except ValueError:
            continue
    for match in _EXTRACT_DOMAIN.findall(masked):
        lowered = match.lower()
        if _valid_domain(lowered):
            found["domain"].add(lowered)
    return found


class ThreatIntel:
    """IOC storage in the shared SQLite file, plus event matching."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "ThreatIntel":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- storage -----------------------------------------------------

    @staticmethod
    def _ioc_id(ioc_type: str, value: str, source: str) -> str:
        digest = hashlib.sha256(
            f"{ioc_type}|{value}|{source}".encode()
        ).hexdigest()
        return f"IOC-{digest[:16].upper()}"

    @staticmethod
    def _record(row: sqlite3.Row, now: datetime) -> dict:
        expires = _parse_time(row["expires_at"], "expires_at")
        expired = row["status"] == "expired" or (
            expires is not None and expires <= now
        )
        return {
            "ioc_id": row["ioc_id"],
            "type": row["type"],
            "value": row["value"],
            "source": row["source"],
            "confidence": row["confidence"],
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "expires_at": row["expires_at"],
            "tags": json.loads(row["tags_json"]),
            "status": "expired" if expired else row["status"],
            "status_label": _STATUS_LABELS.get(
                "expired" if expired else row["status"],
                "expired" if expired else row["status"]),
            "type_label": _TYPE_LABELS.get(row["type"], row["type"]),
            "expired": expired,
            "active": not expired and row["status"] == "active",
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def add_ioc(self, record: dict | None = None, **kwargs: Any) -> dict:
        """Add one IOC, or refresh it if type+value+source exists.

        Accepts a dict or keyword fields. ``source`` (provenance) is
        required. Returns the stored record.
        """
        data = dict(record or {})
        data.update(kwargs)
        errors = validate_ioc(data)
        if errors:
            raise ValueError("; ".join(errors))
        stored, _created = self._add(data)
        return stored

    def _add(self, data: dict) -> tuple[dict, bool]:
        ioc_type = data["type"]
        value = normalize_ioc_value(ioc_type, data["value"])
        source = data["source"].strip()
        ioc_id = self._ioc_id(ioc_type, value, source)
        now_text = _now().isoformat()
        with self._lock:
            existing = self._db.execute(
                "SELECT * FROM threat_intel_iocs WHERE ioc_id = ?", (ioc_id,)
            ).fetchone()
            if existing is None:
                with self._db:
                    self._db.execute(
                        "INSERT INTO threat_intel_iocs (ioc_id, type, "
                        "value, source, confidence, first_seen, "
                        "last_seen, expires_at, tags_json, status, "
                        "created_at, updated_at) VALUES "
                        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            ioc_id,
                            ioc_type,
                            value,
                            source,
                            data.get("confidence", 50),
                            _time_text(data.get("first_seen"), "first_seen"),
                            _time_text(data.get("last_seen"), "last_seen"),
                            _time_text(data.get("expires_at"), "expires_at"),
                            json.dumps(_clean_tags(data.get("tags"))),
                            data.get("status") or "active",
                            now_text,
                            now_text,
                        ),
                    )
                created = True
            else:
                with self._db:
                    self._db.execute(
                        # A refresh reactivates the indicator: an
                        # omitted expiry clears the old one instead
                        # of leaving status='active' on a record that
                        # still computes as expired.
                        "UPDATE threat_intel_iocs SET confidence = ?, "
                        "first_seen = COALESCE(first_seen, ?), "
                        "last_seen = COALESCE(?, last_seen), "
                        "expires_at = ?, "
                        "tags_json = ?, status = ?, "
                        "updated_at = ? WHERE ioc_id = ?",
                        (
                            data.get("confidence", existing["confidence"]),
                            _time_text(data.get("first_seen"), "first_seen"),
                            _time_text(data.get("last_seen"), "last_seen"),
                            _time_text(data.get("expires_at"), "expires_at"),
                            json.dumps(
                                _clean_tags(
                                    json.loads(existing["tags_json"])
                                    + _clean_tags(data.get("tags"))
                                )
                            ),
                            data.get("status") or "active",
                            now_text,
                            ioc_id,
                        ),
                    )
                created = False
            row = self._db.execute(
                "SELECT * FROM threat_intel_iocs WHERE ioc_id = ?", (ioc_id,)
            ).fetchone()
        return self._record(row, _now()), created

    def get_ioc(self, ioc_id: str, *, now: datetime | None = None) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM threat_intel_iocs WHERE ioc_id = ?", (ioc_id,)
            ).fetchone()
        return self._record(row, now or _now()) if row else None

    def list_iocs(
        self,
        *,
        active_only: bool = False,
        ioc_type: str | None = None,
        type: str | None = None,  # noqa: A002 - mirrors the IOC field name
        now: datetime | None = None,
    ) -> list[dict]:
        """List IOCs; ``expired``/``active`` are computed against ``now``."""
        wanted = ioc_type or type
        if wanted is not None and wanted not in IOC_TYPES:
            raise ValueError(f"type must be one of {', '.join(IOC_TYPES)}")
        moment = now or _now()
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        query = "SELECT * FROM threat_intel_iocs"
        params: list[Any] = []
        if wanted:
            query += " WHERE type = ?"
            params.append(wanted)
        query += " ORDER BY type, value, source"
        with self._lock:
            rows = self._db.execute(query, params).fetchall()
        records = [self._record(row, moment) for row in rows]
        if active_only:
            records = [record for record in records if record["active"]]
        return records

    def delete_ioc(self, ioc_id: str) -> bool:
        with self._lock:
            with self._db:
                cursor = self._db.execute(
                    "DELETE FROM threat_intel_iocs WHERE ioc_id = ?", (ioc_id,)
                )
        return cursor.rowcount > 0

    def expire_iocs(self, now: datetime | None = None) -> dict:
        """Mark every IOC past its expiry time as expired (a sweep)."""
        moment = now or _now()
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        with self._lock:
            rows = self._db.execute(
                "SELECT ioc_id, expires_at FROM threat_intel_iocs "
                "WHERE status = 'active' AND expires_at IS NOT NULL"
            ).fetchall()
            due = [
                row["ioc_id"]
                for row in rows
                if (_parse_time(row["expires_at"], "expires_at") or moment) <= moment
            ]
            with self._db:
                self._db.executemany(
                    "UPDATE threat_intel_iocs SET status = 'expired', "
                    "updated_at = ? WHERE ioc_id = ?",
                    [(moment.isoformat(), ioc_id) for ioc_id in due],
                )
        return {"expired": len(due), "ioc_ids": due}

    def expire_sweep(self, now: datetime | None = None) -> dict:
        return self.expire_iocs(now)

    # -- import --------------------------------------------------------

    def _import_records(self, records: list[Any]) -> dict:
        imported = updated = 0
        rejected: list[dict] = []
        for index, record in enumerate(records):
            if isinstance(record, dict) and isinstance(record.get("confidence"), str):
                record = dict(record)
                text = record["confidence"].strip()
                record["confidence"] = int(text) if text.lstrip("-").isdigit() else text
            errors = validate_ioc(record)
            if errors:
                rejected.append({"index": index, "errors": errors})
                continue
            _stored, created = self._add(record)
            if created:
                imported += 1
            else:
                updated += 1
        return {"imported": imported, "updated": updated, "rejected": rejected}

    def import_csv(self, path: str | Path) -> dict:
        """Import IOCs from a CSV file with a header row.

        Columns: type,value,source,confidence,first_seen,last_seen,
        expires_at,tags (tags separated by ``;``). Bad rows are
        reported in ``rejected`` and skipped.
        """
        target = Path(path)
        try:
            text = target.read_text(encoding="utf-8-sig")
        except FileNotFoundError:
            raise ValueError(f"IOC file not found: {target}") from None
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames or not {"type", "value", "source"} <= set(
            reader.fieldnames
        ):
            raise ValueError(
                "IOC CSV needs a header row with at least type,value,source"
            )
        records = []
        for row in reader:
            if not any(isinstance(v, str) and v.strip()
                       for v in row.values()):
                continue  # blank line, not a rejected indicator
            record = {
                key: (value.strip() if isinstance(value, str) else value)
                for key, value in row.items()
                if key and value not in (None, "")
            }
            records.append(record)
        return self._import_records(records)

    def import_json(self, data: Any) -> dict:
        """Import IOCs from a list, ``{"iocs": [...]}``, JSON text or path."""
        if isinstance(data, (str, Path)):
            text = str(data)
            candidate = Path(text)
            if candidate.exists():
                text = candidate.read_text(encoding="utf-8")
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"IOC import is not valid JSON (line {exc.lineno}: {exc.msg})"
                ) from None
        if isinstance(data, dict):
            data = data.get("iocs")
        if not isinstance(data, list):
            raise ValueError("IOC import must be a list or an object with 'iocs'")
        return self._import_records(data)

    # -- matching --------------------------------------------------------

    @staticmethod
    def _matches(ioc: dict, found: dict[str, set[str]]) -> str | None:
        """Return the extracted value that matched this IOC, if any."""
        values = found.get(ioc["type"], set())
        if ioc["type"] == "domain":
            for value in sorted(values):
                if value == ioc["value"] or value.endswith("." + ioc["value"]):
                    return value
            return None
        return ioc["value"] if ioc["value"] in values else None

    def match_events(
        self,
        store: Any,
        exercise_id: str | None = None,
        instance_id: str | None = None,
        now: datetime | None = None,
    ) -> dict:
        """Match active IOCs against stored endpoint/network events.

        Creates one deterministic alert per (IOC, event) pair, so a
        rerun dedupes. Returns the matches with IOC provenance plus
        how many alerts were new.
        """
        iocs = self.list_iocs(active_only=True, now=now)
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
                break
            offset += len(batch)

        matches: list[dict] = []
        alerts: list[dict] = []
        for event in events:
            if event.get("kind") == "security_alert":
                # Our own alerts name the IOC in their title; never
                # match alerts, or every rerun would feed itself.
                continue
            text = " ".join(
                str(event.get(field) or "")
                for field in ("summary", "title", "user", "process_name")
            )
            found = extract_indicators(text)
            if not any(found.values()):
                continue
            for ioc in iocs:
                matched_value = self._matches(ioc, found)
                if matched_value is None:
                    continue
                event_id = event.get("event_id") or event.get("alert_id")
                fingerprint = hashlib.sha256(
                    json.dumps(
                        {"ioc_id": ioc["ioc_id"], "event_id": event_id},
                        sort_keys=True,
                    ).encode()
                ).hexdigest()
                alert_id = f"IOC-ALERT-{fingerprint[:16].upper()}"
                severity = (
                    "high"
                    if ioc["confidence"] >= 80
                    else "medium"
                    if ioc["confidence"] >= 50
                    else "low"
                )
                synthetic = event.get("synthetic") is True
                title = (
                    f"Threat intel match: {ioc['type']} {ioc['value']} "
                    f"(source {ioc['source']}, confidence "
                    f"{ioc['confidence']}) seen in event {event_id}"
                )[:2000]
                alerts.append(
                    {
                        "kind": "security_alert",
                        "alert_id": alert_id,
                        "exercise_id": event["exercise_id"],
                        "instance_id": event["instance_id"],
                        "timestamp": event["timestamp"],
                        "title": title,
                        "severity": severity,
                        "evidence_event_ids": [event_id],
                        "status": "open",
                        "source": "threat_intel",
                        "source_event_id": ioc["ioc_id"],
                        "category": f"threat_intel_{ioc['type']}",
                        "category_label": (
                            f"Threat intelligence {_TYPE_LABELS[ioc['type']]} match"
                        ),
                        "fingerprint": fingerprint,
                        **({"synthetic": True} if synthetic else {}),
                    }
                )
                matches.append(
                    {
                        "ioc_id": ioc["ioc_id"],
                        "type": ioc["type"],
                        "type_label": ioc.get("type_label"),
                        "category": f"threat_intel_{ioc['type']}",
                        "severity": severity,
                        "status": "open",
                        "status_label": "Open",
                        "system": (
                            event.get("role")
                            or (f"{event.get('source_role')} -> "
                                f"{event.get('destination_role')}"
                                if event.get("source_role") else None)
                        ),
                        "event_source": event.get("source"),
                        "value": ioc["value"],
                        "matched_value": matched_value,
                        "source": ioc["source"],
                        "confidence": ioc["confidence"],
                        "tags": list(ioc["tags"]),
                        "event_id": event_id,
                        "exercise_id": event.get("exercise_id"),
                        "instance_id": event.get("instance_id"),
                        "timestamp": event.get("timestamp"),
                        "alert_id": alert_id,
                    }
                )
        outcome = (
            store.insert_many(alerts)
            if alerts
            else {"imported": 0, "duplicates": 0, "rejected": []}
        )
        return {
            "matches": matches,
            "alerts": alerts,
            "alerts_created": outcome["imported"],
            "imported": outcome["imported"],
            "duplicates": outcome["duplicates"],
            "rejected": outcome["rejected"],
            "iocs_checked": len(iocs),
            "events_examined": len(events),
            "status": (
                "no_active_iocs" if not iocs
                else "rejected_alerts" if outcome["rejected"] else "ok"
            ),
            "detail": (
                "no active indicators; matching checked nothing and "
                "absence of matches means nothing"
                if not iocs else
                f"{len(outcome['rejected'])} alert(s) were rejected "
                "by the store; see rejected"
                if outcome["rejected"] else
                f"checked {len(iocs)} active indicator(s) against "
                f"{len(events)} record(s), {len(matches)} match(es)"
            ),
        }
