"""Enterprise twin entity store: stable identity, per-field provenance.

This is the entity layer under the enterprise digital twin. It stores
typed entities (hosts, VMs, agents, identities, segments, ...) and
relationships between them in SQLite tables of its own
(``twin_entities``, ``twin_relationships``, ``twin_field_provenance``,
``twin_conflicts``) so it can share the platform database file without
touching any existing table.

Honesty rules, same as the rest of the twin:

- Every field carries provenance: ``observed``, ``configured``,
  ``inferred``, ``stale`` (derived on read, never stored) or
  ``unknown``. Provenance is never upgraded by repetition: an inferred
  value stays inferred until a genuinely observed/configured source
  supplies the field, and inferred is never presented as confirmed.
- A newer timestamp does not let a weaker claim overwrite a stronger
  one, and an older (delayed) claim never overwrites a newer one.
  Contradictory values for the same field from different sources
  inside the conflict window produce a conflict record; the existing
  value is kept and the disagreement is reported, never silent.
- Deleted entities are tombstoned. A tombstone never reappears as a
  placeholder, is excluded from listings and attribution, and a plain
  upsert does not resurrect it (pass ``resurrect=True`` explicitly).
- Attribution is by natural key only (agent_id, hostname, vmid, mac).
  Role alone never attributes an event to an asset, so one event can
  never fan out to every asset sharing a role.

Nothing here probes the network or modifies infrastructure. Standard
library only, fully offline.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from contextlib import contextmanager
from functools import lru_cache
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .topology import CONFIGURED_PATHS, segment_for_role

PROVENANCE_LABELS = ("observed", "configured", "inferred", "stale", "unknown")

ENTITY_TYPES = (
    "host", "physical_host", "hypervisor", "vm", "endpoint",
    "operating_system", "service", "application", "agent",
    "identity", "network", "segment", "switch", "firewall",
    "control", "incident", "alert", "evidence",
)

# Relationship vocabulary. Unknown types are still stored (collectors
# may name a link this list has not caught up with) but are reported
# as unregistered by representation_summary, never silently blessed.
RELATIONSHIP_TYPES = (
    "hosted_on", "runs_on", "runs_os", "member_of", "allowed_path",
    "connected_to", "depends_on", "requires", "uses", "monitors",
    "monitored_by", "has_control", "protected_by", "has_permission",
    "member_of_group", "authenticates_to", "provides", "exposes",
    "affects", "involves", "evidence_for", "alert_for",
    "incident_for", "caused_by", "mitigated_by",
)

# Display labels distinguish the five honesty states the workspace
# shows. Canonical stored labels stay observed/configured/inferred/
# stale/unknown; "registered" is configured, "inferred-unconfirmed"
# is inferred, "outdated" is stale, and "unavailable" is an unknown
# entity whose recorded status says the source is unreachable --
# which is different from merely having no record at all.
PROVENANCE_ALIASES = {
    "registered": "configured",
    "inferred-unconfirmed": "inferred",
    "inferred_unconfirmed": "inferred",
    "unavailable": "unknown",
}
PROVENANCE_DISPLAY = {
    "observed": "observed",
    "configured": "registered",
    "inferred": "inferred-unconfirmed",
    "stale": "outdated",
    "unknown": "unknown",
}
UNAVAILABLE_STATUSES = (
    "disconnected", "down", "unavailable", "offline",
    "never_connected", "not_connected",
)
# A claim dated further than this into the future is clock skew, not
# evidence about the present.
DEFAULT_MAX_CLOCK_SKEW_SECONDS = 300

# What the twin can represent, by operational category. A category
# with no records is "unavailable" (we have no evidence), never
# implicitly healthy/empty-by-design.
REPRESENTATION_CATEGORIES = {
    "physical": ("physical_host", "host", "switch", "firewall"),
    "virtual_machines": ("vm", "hypervisor"),
    "operating_systems": ("operating_system",),
    "network": ("network", "segment", "switch", "firewall"),
    "services": ("service", "application"),
    "identities": ("identity",),
    "agents": ("agent",),
    "controls": ("control",),
    "incidents": ("incident", "alert", "evidence"),
    "endpoints": ("endpoint",),
}

# Strength of a claim about a field. ``stale`` is derived on read from
# an observed claim, so it is not accepted as an input provenance.
_PROVENANCE_RANK = {"unknown": 0, "inferred": 1, "configured": 2,
                    "observed": 3}

# Natural-key attribute names, in priority order, per identification.
NATURAL_KEY_FIELDS = ("vmid", "agent_id", "incident_id", "alert_id",
                      "evidence_id", "mac", "hostname", "name")

_CONFIDENCE_WORDS = {"high": 0.9, "medium": 0.6, "low": 0.3,
                     "unknown": 0.0}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS twin_entities (
    entity_id TEXT PRIMARY KEY,
    entity_type TEXT NOT NULL,
    natural_key TEXT NOT NULL,
    attributes_json TEXT NOT NULL,
    version INTEGER NOT NULL,
    created_at TEXT,
    updated_at TEXT,
    last_seen TEXT,
    deleted INTEGER NOT NULL DEFAULT 0,
    deleted_at TEXT,
    UNIQUE (entity_type, natural_key)
);
CREATE INDEX IF NOT EXISTS idx_twin_entities_type
    ON twin_entities (entity_type, deleted);
CREATE TABLE IF NOT EXISTS twin_relationships (
    relationship_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    rel_type TEXT NOT NULL,
    attributes_json TEXT NOT NULL,
    provenance TEXT NOT NULL,
    source TEXT,
    confidence REAL,
    observed_at TEXT,
    version INTEGER NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_twin_rel_source
    ON twin_relationships (source_id, deleted);
CREATE INDEX IF NOT EXISTS idx_twin_rel_target
    ON twin_relationships (target_id, deleted);
CREATE TABLE IF NOT EXISTS twin_field_provenance (
    entity_id TEXT NOT NULL,
    field TEXT NOT NULL,
    source TEXT,
    provenance TEXT NOT NULL,
    confidence REAL,
    observed_at TEXT,
    value_json TEXT,
    PRIMARY KEY (entity_id, field)
);
CREATE TABLE IF NOT EXISTS twin_conflicts (
    conflict_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL,
    field TEXT NOT NULL,
    kept_value_json TEXT,
    rejected_value_json TEXT,
    kept_source TEXT,
    rejected_source TEXT,
    kept_at TEXT,
    rejected_at TEXT,
    detected_at TEXT
);
"""


@lru_cache(maxsize=4096)
def _parse_time_text(text: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(
            text.replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_time(value: Any) -> datetime | None:
    """Parse ISO-8601 text (or a datetime) to an aware UTC datetime.

    Naive timestamps are assumed UTC, matching the rest of the
    platform. Unparseable values return ``None``; ordering always uses
    the parsed instant, never string comparison, so offsets such as
    ``+05:30`` order correctly against ``Z``.
    """
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        return _parse_time_text(value.strip())
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@lru_cache(maxsize=4096)
def time_text(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _now(value: Any = None) -> datetime:
    return parse_time(value) or datetime.now(timezone.utc)


def _confidence(value: Any) -> float:
    if isinstance(value, str):
        return _CONFIDENCE_WORDS.get(value.strip().lower(), 0.0)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return max(0.0, min(1.0, float(value)))
    return 0.0


def _check_provenance(value: Any) -> str:
    if isinstance(value, str) and value in _PROVENANCE_RANK:
        return value
    label = str(value or "unknown").strip().lower()
    label = PROVENANCE_ALIASES.get(label, label)
    if label in ("stale", "outdated"):
        raise ValueError(
            "stale/outdated is derived from an old observed claim; "
            "record the claim as observed with its timestamp")
    if label not in _PROVENANCE_RANK:
        raise ValueError(
            f"provenance must be one of {', '.join(PROVENANCE_LABELS)}"
            " (aliases: registered, inferred-unconfirmed, unavailable)")
    return label


def _is_future(moment: datetime | None, now: Any = None,
               max_skew_seconds: float =
               DEFAULT_MAX_CLOCK_SKEW_SECONDS) -> bool:
    return moment is not None and (
        moment - _now(now)).total_seconds() > max_skew_seconds


def normalise_mac(value: Any) -> str:
    text = re.sub(r"[^0-9a-fA-F]", "", str(value or ""))
    if len(text) != 12:
        return str(value or "").strip().lower()
    return ":".join(text[i:i + 2] for i in range(0, 12, 2)).lower()


def normalise_natural_key(entity_type: str, natural_key: Any) -> str:
    """Normalise a natural key: ``field=value`` or a bare value.

    Hostnames and MACs are case-insensitive; vmid/agent_id keep their
    exact text (trimmed). A bare value is kept as-is (trimmed).
    """
    text = str(natural_key or "").strip()
    if not text:
        raise ValueError("natural_key must be non-empty")
    if "=" in text:
        field, _, raw = text.partition("=")
        field = field.strip().lower()
        raw = raw.strip()
        if field == "mac":
            raw = normalise_mac(raw)
        elif field in ("hostname", "host", "name"):
            raw = raw.lower()
            field = "hostname" if field == "host" else field
        if not raw:
            raise ValueError("natural_key value must be non-empty")
        return f"{field}={raw}"
    return text


def entity_id_for(entity_type: str, natural_key: Any) -> str:
    """Stable deterministic ID from type + natural key."""
    etype = str(entity_type or "").strip().lower()
    if etype not in ENTITY_TYPES:
        raise ValueError(
            f"entity_type must be one of {', '.join(ENTITY_TYPES)}")
    return f"{etype}:{normalise_natural_key(etype, natural_key)}"


def natural_key_from_attributes(entity_type: str,
                                attributes: dict) -> str | None:
    """Pick the natural key from attributes, in priority order."""
    for field in NATURAL_KEY_FIELDS:
        value = attributes.get(field)
        if value is None or (isinstance(value, str) and not value.strip()):
            continue
        return normalise_natural_key(entity_type, f"{field}={value}")
    host = attributes.get("host")
    if isinstance(host, str) and host.strip():
        return normalise_natural_key(entity_type, f"hostname={host}")
    return None


def relationship_id_for(source_id: str, rel_type: str,
                        target_id: str) -> str:
    return f"{source_id}|{str(rel_type).strip().lower()}|{target_id}"


def _field_digest(field: str, value: Any, prov: dict) -> bytes:
    if isinstance(value, (dict, list)):
        value = json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256(
        f"{field}|{value!r}|{prov.get('source')}|"
        f"{prov.get('provenance')}|{prov.get('confidence')}|"
        f"{prov.get('timestamp')}".encode()).digest()


def effective_provenance(entity: dict, now: Any = None,
                         stale_after_seconds: float = 900) -> str:
    """Entity-level provenance derived from its field provenance.

    Observed fields make the entity observed, or stale when the last
    observation is older than the threshold. Otherwise the strongest
    remaining claim wins (configured above inferred above unknown).
    A tombstone reports ``unknown``: it is not a live entity.
    """
    if entity.get("deleted"):
        return "unknown"
    moment = _now(now)
    field_prov = entity.get("field_provenance") or {}
    labels = {str(p.get("provenance") or "unknown")
              for p in field_prov.values()}
    if not labels and entity.get("provenance"):
        labels = {str(entity["provenance"])}
    if "observed" in labels:
        # A future-dated observation is clock skew, not proof of the
        # present: if every observed stamp (and last_seen) is in the
        # future, the entity is unknown, never observed/confirmed.
        stamps = [parse_time(p.get("timestamp"))
                  for p in field_prov.values()
                  if p.get("provenance") == "observed"]
        stamps = [s for s in stamps if s is not None]
        last = parse_time(entity.get("last_seen"))
        if last is not None:
            stamps.append(last)
        if stamps and all(_is_future(s, moment) for s in stamps):
            labels.discard("observed")
        else:
            if last is not None and not _is_future(last, moment) and \
                    (moment - last).total_seconds() \
                    > stale_after_seconds:
                return "stale"
            return "observed"
    for label in ("configured", "inferred"):
        if label in labels:
            return label
    return "unknown"


def provenance_display(entity: Any, now: Any = None,
                       stale_after_seconds: float = 900) -> str:
    """Workspace label: observed / registered / inferred-unconfirmed
    / outdated / unavailable / unknown.

    ``unavailable`` means a record exists but says its source is
    unreachable; plain ``unknown`` means we have no usable claim.
    Accepts an entity/relationship dict or a canonical label.
    """
    if isinstance(entity, str):
        return PROVENANCE_DISPLAY.get(
            PROVENANCE_ALIASES.get(entity, entity), "unknown")
    if not isinstance(entity, dict) or entity.get("deleted"):
        return "unknown"
    if "field_provenance" in entity or "attributes" in entity:
        label = effective_provenance(entity, now, stale_after_seconds)
        status = str((entity.get("attributes") or {}).get("status")
                     or entity.get("status") or "").lower()
    else:  # relationship-shaped
        label = str(entity.get("provenance") or "unknown")
        stamp = parse_time(entity.get("timestamp"))
        if label == "observed" and _is_future(stamp, now):
            label = "unknown"
        elif label == "observed" and stamp is not None and (
                _now(now) - stamp).total_seconds() \
                > stale_after_seconds:
            label = "stale"
        status = ""
    if label == "unknown" and status in UNAVAILABLE_STATUSES:
        return "unavailable"
    return PROVENANCE_DISPLAY.get(label, "unknown")


def is_stale(entity: dict, now: Any = None,
             stale_after_seconds: float = 900) -> bool:
    return effective_provenance(entity, now, stale_after_seconds) == "stale"


class EntityStore:
    """SQLite entity/relationship store with per-field provenance.

    Reads are served from an in-memory cache loaded once; writes are
    buffered and flushed in one transaction (immediately for a single
    upsert, at the end of a :meth:`batch` block for bulk work). The
    same database file may be shared with the platform/event stores:
    only the ``twin_*`` tables above are touched.
    """

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and \
                self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        if str(self.db_path) != ":memory:":
            self._db.execute("PRAGMA page_size=8192")
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA cache_size=-32000")
            self._db.execute("PRAGMA busy_timeout=5000")
            # WAL + NORMAL: durable across process crash, fsync only
            # at checkpoint; keeps bulk sync inside latency budget.
            self._db.execute("PRAGMA synchronous=NORMAL")
        with self._lock, self._db:
            self._db.executescript(_SCHEMA)
        self._entities: dict[str, dict] = {}
        self._relationships: dict[str, dict] = {}
        self._conflicts: list[dict] = []
        self._dirty_entities: set[str] = set()
        self._dirty_relationships: set[str] = set()
        self._dirty_provenance: set[tuple[str, str]] = set()
        self._pending_conflicts: list[dict] = []
        self._batch_depth = 0
        self._key_index: dict | None = None
        self._hash_cache: dict = {}
        self._load()

    # -- plumbing ---------------------------------------------------
    @property
    def connection(self) -> sqlite3.Connection:
        """Shared connection for sibling twin tables (sync state)."""
        return self._db

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    def close(self) -> None:
        with self._lock:
            self.flush()
            self._db.close()

    def __enter__(self) -> "EntityStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def batch(self) -> Iterator["EntityStore"]:
        """Defer flushing until the block ends (one transaction)."""
        with self._lock:
            self._batch_depth += 1
            try:
                yield self
            finally:
                self._batch_depth -= 1
                if self._batch_depth == 0:
                    self.flush()

    def _load(self) -> None:
        with self._lock:
            for row in self._db.execute("SELECT * FROM twin_entities"):
                self._entities[row["entity_id"]] = {
                    "id": row["entity_id"],
                    "entity_id": row["entity_id"],
                    "type": row["entity_type"],
                    "entity_type": row["entity_type"],
                    "natural_key": row["natural_key"],
                    "attributes": json.loads(row["attributes_json"]),
                    "field_provenance": {},
                    "version": row["version"],
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                    "last_seen": row["last_seen"],
                    "deleted": bool(row["deleted"]),
                    "deleted_at": row["deleted_at"],
                }
            for row in self._db.execute(
                    "SELECT * FROM twin_field_provenance"):
                entity = self._entities.get(row["entity_id"])
                if entity is not None:
                    entity["field_provenance"][row["field"]] = {
                        "source": row["source"],
                        "provenance": row["provenance"],
                        "confidence": row["confidence"],
                        "timestamp": row["observed_at"],
                    }
            for entity in self._entities.values():
                entity["_field_digests"] = {
                    field: _field_digest(
                        field, entity["attributes"].get(field), prov)
                    for field, prov in entity["field_provenance"].items()}
            for row in self._db.execute("SELECT * FROM twin_relationships"):
                self._relationships[row["relationship_id"]] = {
                    "id": row["relationship_id"],
                    "relationship_id": row["relationship_id"],
                    "source_id": row["source_id"],
                    "target_id": row["target_id"],
                    "type": row["rel_type"],
                    "rel_type": row["rel_type"],
                    "attributes": json.loads(row["attributes_json"]),
                    "provenance": row["provenance"],
                    "source": row["source"],
                    "confidence": row["confidence"],
                    "timestamp": row["observed_at"],
                    "version": row["version"],
                    "deleted": bool(row["deleted"]),
                    "deleted_at": row["deleted_at"],
                    # Inferred is never confirmed, by construction.
                    "confirmed": row["provenance"] == "observed",
                }
            for row in self._db.execute(
                    "SELECT * FROM twin_conflicts ORDER BY detected_at"):
                self._conflicts.append(self._conflict_record(row))

    @staticmethod
    def _conflict_record(row: sqlite3.Row) -> dict:
        return {
            "conflict_id": row["conflict_id"],
            "entity_id": row["entity_id"],
            "field": row["field"],
            "kept_value": json.loads(row["kept_value_json"] or "null"),
            "rejected_value": json.loads(
                row["rejected_value_json"] or "null"),
            "kept_source": row["kept_source"],
            "rejected_source": row["rejected_source"],
            "kept_at": row["kept_at"],
            "rejected_at": row["rejected_at"],
            "detected_at": row["detected_at"],
            "provenance": "unknown",
            "basis": "contradictory values from different sources; "
                     "kept value is not confirmed over the rejected one",
        }

    def flush(self) -> None:
        """Write buffered changes in one transaction."""
        with self._lock:
            if not (self._dirty_entities or self._dirty_relationships
                    or self._dirty_provenance or self._pending_conflicts):
                return
            dumps = lambda v: json.dumps(v, default=str)
            entity_rows = []
            for entity_id in self._dirty_entities:
                e = self._entities[entity_id]
                entity_rows.append(
                    (e["id"], e["type"], e["natural_key"],
                     dumps(e["attributes"]), e["version"],
                     e["created_at"], e["updated_at"], e["last_seen"],
                     int(e["deleted"]), e["deleted_at"]))
            prov_rows = []
            for entity_id, field in self._dirty_provenance:
                e = self._entities[entity_id]
                p = e["field_provenance"][field]
                prov_rows.append(
                    (entity_id, field, p.get("source"), p["provenance"],
                     p.get("confidence"), p.get("timestamp"),
                     dumps(e["attributes"].get(field))))
            rel_rows = []
            for rel_id in self._dirty_relationships:
                r = self._relationships[rel_id]
                rel_rows.append(
                    (r["id"], r["source_id"], r["target_id"], r["type"],
                     dumps(r["attributes"]), r["provenance"],
                     r.get("source"), r.get("confidence"),
                     r.get("timestamp"), r["version"],
                     int(r["deleted"]), r["deleted_at"]))
            conflict_rows = [
                (c["conflict_id"], c["entity_id"], c["field"],
                 dumps(c["kept_value"]), dumps(c["rejected_value"]),
                 c["kept_source"], c["rejected_source"], c["kept_at"],
                 c["rejected_at"], c["detected_at"])
                for c in self._pending_conflicts]
            with self._db:
                self._db.executemany(
                    "INSERT INTO twin_entities (entity_id, entity_type,"
                    " natural_key, attributes_json, version, created_at,"
                    " updated_at, last_seen, deleted, deleted_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?)"
                    " ON CONFLICT(entity_id) DO UPDATE SET"
                    " attributes_json=excluded.attributes_json,"
                    " version=excluded.version,"
                    " updated_at=excluded.updated_at,"
                    " last_seen=excluded.last_seen,"
                    " deleted=excluded.deleted,"
                    " deleted_at=excluded.deleted_at", entity_rows)
                self._db.executemany(
                    "INSERT INTO twin_field_provenance (entity_id,"
                    " field, source, provenance, confidence,"
                    " observed_at, value_json) VALUES (?,?,?,?,?,?,?)"
                    " ON CONFLICT(entity_id, field) DO UPDATE SET"
                    " source=excluded.source,"
                    " provenance=excluded.provenance,"
                    " confidence=excluded.confidence,"
                    " observed_at=excluded.observed_at,"
                    " value_json=excluded.value_json", prov_rows)
                self._db.executemany(
                    "INSERT INTO twin_relationships (relationship_id,"
                    " source_id, target_id, rel_type, attributes_json,"
                    " provenance, source, confidence, observed_at,"
                    " version, deleted, deleted_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"
                    " ON CONFLICT(relationship_id) DO UPDATE SET"
                    " attributes_json=excluded.attributes_json,"
                    " provenance=excluded.provenance,"
                    " source=excluded.source,"
                    " confidence=excluded.confidence,"
                    " observed_at=excluded.observed_at,"
                    " version=excluded.version,"
                    " deleted=excluded.deleted,"
                    " deleted_at=excluded.deleted_at", rel_rows)
                self._db.executemany(
                    "INSERT OR IGNORE INTO twin_conflicts (conflict_id,"
                    " entity_id, field, kept_value_json,"
                    " rejected_value_json, kept_source, rejected_source,"
                    " kept_at, rejected_at, detected_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?)", conflict_rows)
            self._dirty_entities.clear()
            self._dirty_relationships.clear()
            self._dirty_provenance.clear()
            self._pending_conflicts.clear()

    def _maybe_flush(self) -> None:
        if self._batch_depth == 0:
            self.flush()

    # -- entities ---------------------------------------------------
    def upsert_entity(
        self,
        entity_type: str,
        attributes: dict | None = None,
        *,
        natural_key: Any = None,
        entity_id: str | None = None,
        source: str = "unknown",
        provenance: str = "unknown",
        confidence: Any = None,
        timestamp: Any = None,
        conflict_window_seconds: float = 300,
        resurrect: bool = False,
        detail: bool = True,
        now: Any = None,
        max_clock_skew_seconds: float = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    ) -> dict:
        """Insert or merge one entity; returns a result record.

        Result: ``{entity, created, changed, conflicts, rejected_fields,
        tombstoned, clock_skew}``. Field merge rules: a claim is
        accepted when the field is new, or its provenance rank is at
        least the stored rank and its timestamp is not older than the
        stored one. Equal-rank differing values from different sources
        within ``conflict_window_seconds`` keep the stored value and
        emit a conflict. Identical re-upserts change nothing and do
        not bump the version (idempotent replay). A claim dated more
        than ``max_clock_skew_seconds`` after ``now`` is clock skew:
        it is stored as ``unknown`` provenance with ``clock_skew``
        set, never as observed/registered proof of the present, and
        it cannot overwrite a stronger stored claim.
        """
        etype = str(entity_type or "").strip().lower()
        if etype not in ENTITY_TYPES:
            raise ValueError(
                f"entity_type must be one of {', '.join(ENTITY_TYPES)}")
        attrs = attributes or {}
        if not isinstance(attrs, dict):
            raise ValueError("attributes must be an object")
        label = _check_provenance(provenance)
        moment = parse_time(timestamp)
        if timestamp is not None and moment is None:
            raise ValueError(f"unparseable timestamp: {timestamp!r}")
        stamp = time_text(moment) if moment else None
        clock_skew = _is_future(moment, now, max_clock_skew_seconds)
        if clock_skew:
            label = "unknown"
        conf = 0.0 if clock_skew else (
            _confidence(confidence) if confidence is not None else (
                0.9 if label == "observed" else
                0.6 if label == "configured" else
                0.3 if label == "inferred" else 0.0))
        if entity_id:
            eid = str(entity_id)
            key = eid.split(":", 1)[1] if ":" in eid else eid
        else:
            key = (normalise_natural_key(etype, natural_key)
                   if natural_key is not None
                   else natural_key_from_attributes(etype, attrs))
            if key is None:
                raise ValueError(
                    "entity needs a natural_key or one of "
                    + ", ".join(NATURAL_KEY_FIELDS) + " in attributes")
            eid = f"{etype}:{key}"
        with self._lock:
            existing = self._entities.get(eid)
            if existing is not None and existing["deleted"] \
                    and not resurrect:
                return {"entity": self._public(existing), "created": False,
                        "changed": False, "conflicts": [],
                        "rejected_fields": sorted(attrs),
                        "tombstoned": True}
            created = existing is None
            if created:
                existing = {
                    "id": eid, "entity_id": eid, "type": etype,
                    "entity_type": etype, "natural_key": key,
                    "attributes": {}, "field_provenance": {},
                    "_field_digests": {},
                    "version": 0, "created_at": stamp,
                    "updated_at": stamp, "last_seen": None,
                    "deleted": False, "deleted_at": None,
                }
                self._entities[eid] = existing
            if existing["deleted"] and resurrect:
                existing["deleted"] = False
                existing["deleted_at"] = None
            conflicts: list[dict] = []
            rejected: list[str] = []
            changed = created
            for field in sorted(attrs):
                value = attrs[field]
                stored_prov = existing["field_provenance"].get(field)
                if stored_prov is None:
                    self._accept_field(existing, field, value, source,
                                       label, conf, stamp, clock_skew)
                    changed = True
                    continue
                stored_value = existing["attributes"].get(field)
                stored_moment = parse_time(stored_prov.get("timestamp"))
                if stored_value == value:
                    # Same value: provenance may only strengthen with a
                    # genuinely stronger claim, never by repetition.
                    if _PROVENANCE_RANK[label] > _PROVENANCE_RANK[
                            stored_prov["provenance"]] and (
                            moment is None or stored_moment is None
                            or moment >= stored_moment):
                        self._accept_field(existing, field, value, source,
                                           label, conf, stamp,
                                           clock_skew)
                        changed = True
                    continue
                if moment is not None and stored_moment is not None \
                        and moment < stored_moment:
                    rejected.append(field)  # delayed claim, keep newer
                    continue
                if _PROVENANCE_RANK[label] < _PROVENANCE_RANK[
                        stored_prov["provenance"]]:
                    rejected.append(field)  # weaker claim, keep stronger
                    continue
                within_window = (
                    moment is None or stored_moment is None
                    or abs((moment - stored_moment).total_seconds())
                    <= conflict_window_seconds)
                if within_window and _PROVENANCE_RANK[label] == \
                        _PROVENANCE_RANK[stored_prov["provenance"]] \
                        and str(source) != str(stored_prov.get("source")):
                    conflict = self._record_conflict(
                        eid, field, stored_value, value,
                        stored_prov.get("source"), source,
                        stored_prov.get("timestamp"), stamp)
                    conflicts.append(conflict)
                    rejected.append(field)
                    continue
                self._accept_field(existing, field, value, source,
                                   label, conf, stamp, clock_skew)
                changed = True
            if label == "observed" and moment is not None:
                last = parse_time(existing.get("last_seen"))
                if last is None or moment > last:
                    existing["last_seen"] = stamp
                    changed = True
            if changed:
                if created or resurrect or any(
                        f in ("agent_id", "vmid", "mac", "hostname",
                              "host", "name")
                        for f in (attributes or {})):
                    self._key_index = None
                existing["version"] += 1
                if stamp and (existing["updated_at"] is None
                              or stamp > existing["updated_at"]):
                    existing["updated_at"] = stamp
                self._dirty_entities.add(eid)
            self._maybe_flush()
            return {"entity": self._public(existing) if detail else {
                        "id": existing["id"], "type": existing["type"],
                        "attributes": existing["attributes"],
                        "version": existing["version"],
                        "deleted": existing["deleted"]},
                    "created": created,
                    "changed": changed, "conflicts": conflicts,
                    "rejected_fields": rejected, "tombstoned": False,
                    "clock_skew": clock_skew}

    def _accept_field(self, entity: dict, field: str, value: Any,
                      source: str, label: str, conf: float,
                      stamp: str | None,
                      clock_skew: bool = False) -> None:
        entity["attributes"][field] = value
        prov = {"source": str(source), "provenance": label,
                "confidence": conf, "timestamp": stamp}
        if clock_skew:
            prov["clock_skew"] = True
            prov["basis"] = ("future-dated claim; clock skew, not "
                             "evidence about the present")
        entity["field_provenance"][field] = prov
        entity.setdefault("_field_digests", {})[field] = _field_digest(
            field, value, prov)
        self._dirty_provenance.add((entity["id"], field))

    def _record_conflict(self, entity_id: str, field: str,
                         kept: Any, rejected: Any, kept_source: Any,
                         rejected_source: Any, kept_at: Any,
                         rejected_at: Any) -> dict:
        digest = hashlib.sha256(json.dumps(
            [entity_id, field, kept, rejected, kept_source,
             rejected_source, kept_at, rejected_at],
            sort_keys=True, default=str).encode()).hexdigest()[:16]
        conflict = {
            "conflict_id": f"conflict:{digest}",
            "entity_id": entity_id, "field": field,
            "kept_value": kept, "rejected_value": rejected,
            "kept_source": kept_source,
            "rejected_source": rejected_source,
            "kept_at": kept_at, "rejected_at": rejected_at,
            "detected_at": rejected_at or kept_at,
            "provenance": "unknown",
            "basis": "contradictory values from different sources; "
                     "kept value is not confirmed over the rejected one",
        }
        if conflict["conflict_id"] not in {
                c["conflict_id"] for c in self._conflicts}:
            self._conflicts.append(conflict)
            self._pending_conflicts.append(conflict)
        return conflict

    def delete_entity(self, entity_id: str, *, timestamp: Any = None,
                      source: str = "unknown") -> dict:
        """Tombstone an entity (and its relationships). Idempotent."""
        moment = parse_time(timestamp)
        stamp = time_text(moment) if moment else time_text(_now())
        with self._lock:
            entity = self._entities.get(str(entity_id))
            if entity is None:
                return {"entity_id": str(entity_id), "deleted": False,
                        "already_tombstoned": False, "found": False}
            already = entity["deleted"]
            if not already:
                self._key_index = None
                entity["deleted"] = True
                entity["deleted_at"] = stamp
                entity["version"] += 1
                self._dirty_entities.add(entity["id"])
                for rel in self._relationships.values():
                    if not rel["deleted"] and entity["id"] in (
                            rel["source_id"], rel["target_id"]):
                        rel["deleted"] = True
                        rel["deleted_at"] = stamp
                        rel["version"] += 1
                        self._dirty_relationships.add(rel["id"])
            self._maybe_flush()
            return {"entity_id": entity["id"], "deleted": True,
                    "already_tombstoned": already, "found": True,
                    "source": source, "deleted_at": entity["deleted_at"]}

    def _public(self, entity: dict, now: Any = None,
                stale_after_seconds: float = 900) -> dict:
        result = {
            "id": entity["id"], "entity_id": entity["id"],
            "type": entity["type"], "entity_type": entity["type"],
            "natural_key": entity["natural_key"],
            "attributes": dict(entity["attributes"]),
            "field_provenance": {k: dict(v) for k, v in
                                 entity["field_provenance"].items()},
            "version": entity["version"],
            "created_at": entity["created_at"],
            "updated_at": entity["updated_at"],
            "last_seen": entity["last_seen"],
            "deleted": entity["deleted"],
            "deleted_at": entity["deleted_at"],
            "status": entity["attributes"].get("status", "unknown"),
            "confirmed": False,
        }
        result["provenance"] = effective_provenance(
            result, now, stale_after_seconds)
        result["provenance_display"] = provenance_display(
            result, now, stale_after_seconds)
        result["clock_skew"] = any(
            p.get("clock_skew") or _is_future(
                parse_time(p.get("timestamp")), now)
            for p in result["field_provenance"].values())
        # Confirmed only ever means directly observed and fresh.
        result["confirmed"] = result["provenance"] == "observed"
        return result

    def peek(self, entity_id: str) -> dict | None:
        """Internal entity record (read-only; do not mutate).

        For hot paths that only need type/attributes/status and
        cannot afford a public copy per event.
        """
        return self._entities.get(str(entity_id))

    def get_entity(self, entity_id: str, *, now: Any = None,
                   stale_after_seconds: float = 900,
                   include_deleted: bool = False) -> dict | None:
        with self._lock:
            entity = self._entities.get(str(entity_id))
            if entity is None or (entity["deleted"]
                                  and not include_deleted):
                return None
            return self._public(entity, now, stale_after_seconds)

    def list_entities(self, *, entity_type: str | None = None,
                      provenance: str | None = None, now: Any = None,
                      stale_after_seconds: float = 900,
                      include_deleted: bool = False,
                      limit: int = 1000, offset: int = 0) -> list[dict]:
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or not 1 <= limit <= 10000:
            raise ValueError("limit must be a whole number 1..10000")
        if not isinstance(offset, int) or isinstance(offset, bool) \
                or offset < 0:
            raise ValueError("offset must be a whole number >= 0")
        with self._lock:
            result = []
            for entity_id in sorted(self._entities):
                entity = self._entities[entity_id]
                if entity["deleted"] and not include_deleted:
                    continue
                if entity_type and entity["type"] != entity_type:
                    continue
                public = self._public(entity, now, stale_after_seconds)
                if provenance and public["provenance"] != provenance:
                    continue
                result.append(public)
            return result[offset:offset + limit]

    def list_entities_page(self, **kwargs: Any) -> dict:
        """list_entities with explicit totals: truncation is never
        silent. ``truncated`` is True when more rows exist beyond
        the returned page."""
        limit = kwargs.get("limit", 1000)
        offset = kwargs.get("offset", 0)
        # Validate limit/offset through list_entities semantics,
        # then count without its page cap so totals are exact.
        self.list_entities(limit=limit, offset=offset)
        with self._lock:
            rows = []
            for entity_id in sorted(self._entities):
                entity = self._entities[entity_id]
                if entity["deleted"] and not kwargs.get(
                        "include_deleted", False):
                    continue
                if kwargs.get("entity_type") and \
                        entity["type"] != kwargs["entity_type"]:
                    continue
                public = self._public(
                    entity, kwargs.get("now"),
                    kwargs.get("stale_after_seconds", 900))
                if kwargs.get("provenance") and \
                        public["provenance"] != kwargs["provenance"]:
                    continue
                rows.append(public)
        page = rows[offset:offset + limit]
        return {"entities": page, "total": len(rows),
                "returned": len(page), "limit": limit,
                "offset": offset,
                "truncated": offset + len(page) < len(rows)}

    def key_index(self) -> dict:
        """Cached {(field, value): [entity_id]} natural-key index.

        Rebuilt lazily after any entity change; keeps per-event
        attribution O(1) instead of scanning every entity.
        """
        with self._lock:
            if self._key_index is None:
                index: dict[tuple[str, str], list[str]] = {}
                for entity in self._entities.values():
                    if entity["deleted"]:
                        continue
                    for field, value in _entity_keys(entity).items():
                        index.setdefault((field, value), []).append(
                            entity["id"])
                self._key_index = index
            return self._key_index

    def conflicts(self) -> list[dict]:
        with self._lock:
            return [dict(c) for c in self._conflicts]

    # -- relationships ----------------------------------------------
    def upsert_relationship(
        self,
        source_id: str,
        rel_type: str,
        target_id: str,
        attributes: dict | None = None,
        *,
        source: str = "unknown",
        provenance: str = "unknown",
        confidence: Any = None,
        timestamp: Any = None,
        resurrect: bool = False,
        now: Any = None,
        max_clock_skew_seconds: float = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    ) -> dict:
        """Insert/merge a relationship. Endpoints need not exist yet
        (collectors may learn edges first), but an edge to a tombstoned
        entity is refused so deleted entities never reappear. A
        future-dated edge (beyond clock-skew allowance) is stored as
        unknown/unconfirmed with ``clock_skew`` set, never as an
        observed edge, and cannot overwrite a stronger stored edge.
        A weaker or older claim changes nothing, attributes included.
        """
        label = _check_provenance(provenance)
        moment = parse_time(timestamp)
        if timestamp is not None and moment is None:
            raise ValueError(f"unparseable timestamp: {timestamp!r}")
        stamp = time_text(moment) if moment else None
        clock_skew = _is_future(moment, now, max_clock_skew_seconds)
        if clock_skew:
            label = "unknown"
        rel_id = relationship_id_for(str(source_id), rel_type,
                                     str(target_id))
        with self._lock:
            for endpoint in (str(source_id), str(target_id)):
                entity = self._entities.get(endpoint)
                if entity is not None and entity["deleted"]:
                    return {"relationship": None, "created": False,
                            "changed": False, "tombstoned_endpoint": True}
            existing = self._relationships.get(rel_id)
            if existing is not None and existing["deleted"] \
                    and not resurrect:
                return {"relationship": dict(existing), "created": False,
                        "changed": False, "tombstoned_endpoint": False,
                        "tombstoned": True}
            created = existing is None
            if created:
                existing = {
                    "id": rel_id, "relationship_id": rel_id,
                    "source_id": str(source_id),
                    "target_id": str(target_id),
                    "type": str(rel_type).strip().lower(),
                    "rel_type": str(rel_type).strip().lower(),
                    "attributes": {}, "provenance": "unknown",
                    "source": None, "confidence": 0.0, "timestamp": None,
                    "version": 0, "deleted": False, "deleted_at": None,
                    "confirmed": False,
                }
                self._relationships[rel_id] = existing
            changed = created or existing["deleted"]
            existing["deleted"] = False
            existing["deleted_at"] = None
            merged = {**existing["attributes"], **dict(attributes or {})}
            stored_moment = parse_time(existing.get("timestamp"))
            weaker = _PROVENANCE_RANK[label] < _PROVENANCE_RANK[
                existing["provenance"]]
            older = (moment is not None and stored_moment is not None
                     and moment < stored_moment)
            if not created and not existing["deleted"] and (
                    weaker or older):
                return {"relationship": dict(existing), "created": False,
                        "changed": False, "tombstoned_endpoint": False,
                        "rejected": True, "clock_skew": clock_skew,
                        "reason": "weaker or older claim cannot "
                                  "overwrite the stored edge"}
            if merged != existing["attributes"]:
                existing["attributes"] = merged
                changed = True
            if _PROVENANCE_RANK[label] >= _PROVENANCE_RANK[
                    existing["provenance"]] and not older:
                if existing["provenance"] != label or \
                        existing["source"] != str(source) or \
                        existing["timestamp"] != stamp:
                    existing["provenance"] = label
                    existing["source"] = str(source)
                    existing["confidence"] = (
                        _confidence(confidence)
                        if confidence is not None else existing["confidence"])
                    existing["timestamp"] = stamp or existing["timestamp"]
                    changed = True
            if clock_skew:
                existing["clock_skew"] = True
            existing["confirmed"] = (
                existing["provenance"] == "observed"
                and not _is_future(
                    parse_time(existing.get("timestamp")), now))
            existing["provenance_display"] = provenance_display(
                existing, now)
            if changed:
                if created or resurrect or any(
                        f in ("agent_id", "vmid", "mac", "hostname",
                              "host", "name")
                        for f in (attributes or {})):
                    self._key_index = None
                existing["version"] += 1
                self._dirty_relationships.add(rel_id)
            self._maybe_flush()
            return {"relationship": dict(existing), "created": created,
                    "changed": changed, "tombstoned_endpoint": False,
                    "clock_skew": clock_skew}

    def delete_relationship(self, source_id: str, rel_type: str,
                            target_id: str, *,
                            timestamp: Any = None) -> dict:
        rel_id = relationship_id_for(str(source_id), rel_type,
                                     str(target_id))
        moment = parse_time(timestamp)
        stamp = time_text(moment) if moment else time_text(_now())
        with self._lock:
            rel = self._relationships.get(rel_id)
            if rel is None:
                return {"relationship_id": rel_id, "deleted": False,
                        "found": False}
            if not rel["deleted"]:
                rel["deleted"] = True
                rel["deleted_at"] = stamp
                rel["version"] += 1
                self._dirty_relationships.add(rel_id)
                self._maybe_flush()
            return {"relationship_id": rel_id, "deleted": True,
                    "found": True}

    def list_relationships(self, *, provenance: str | None = None,
                           rel_type: str | None = None,
                           include_deleted: bool = False,
                           limit: int = 10000,
                           offset: int = 0) -> list[dict]:
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or not 1 <= limit <= 100000:
            raise ValueError("limit must be a whole number 1..100000")
        if offset < 0:
            raise ValueError("offset must be >= 0")
        with self._lock:
            result = []
            for rel_id in sorted(self._relationships):
                rel = self._relationships[rel_id]
                if rel["deleted"] and not include_deleted:
                    continue
                if provenance and rel["provenance"] != provenance:
                    continue
                if rel_type and rel["type"] != rel_type:
                    continue
                copy = dict(rel)
                copy["attributes"] = dict(rel["attributes"])
                result.append(copy)
            return result[offset:offset + limit]

    def list_relationships_page(self, **kwargs: Any) -> dict:
        """list_relationships with explicit totals (never silent)."""
        limit = kwargs.get("limit", 10000)
        offset = kwargs.get("offset", 0)
        self.list_relationships(limit=limit, offset=offset)
        rows = self.list_relationships(
            **{k: v for k, v in kwargs.items()
               if k not in ("limit", "offset")},
            limit=100000, offset=0)
        # Exact total even beyond the page cap above.
        with self._lock:
            total = sum(
                1 for r in self._relationships.values()
                if (kwargs.get("include_deleted") or not r["deleted"])
                and (not kwargs.get("provenance")
                     or r["provenance"] == kwargs["provenance"])
                and (not kwargs.get("rel_type")
                     or r["type"] == kwargs["rel_type"]))
        page = rows[offset:offset + limit]
        return {"relationships": page, "total": total,
                "returned": len(page), "limit": limit,
                "offset": offset,
                "truncated": offset + len(page) < total}

    # -- whole-state views ------------------------------------------
    def state(self, *, now: Any = None,
              stale_after_seconds: float = 900) -> dict:
        """JSON-able snapshot of ALL live entities + relationships.

        No page cap is applied here (a capped snapshot silently
        losing entities was a known defect); totals and an explicit
        ``truncated: False`` are reported so callers can verify.
        """
        with self._lock:
            entities = [self._public(self._entities[eid], now,
                                     stale_after_seconds)
                        for eid in sorted(self._entities)
                        if not self._entities[eid]["deleted"]]
            relationships = []
            for rel_id in sorted(self._relationships):
                rel = self._relationships[rel_id]
                if rel["deleted"]:
                    continue
                copy = dict(rel)
                copy["attributes"] = dict(rel["attributes"])
                copy["provenance_display"] = provenance_display(
                    copy, now, stale_after_seconds)
                relationships.append(copy)
            tombstones = sorted(
                eid for eid, e in self._entities.items() if e["deleted"])
            return {"entities": entities,
                    "relationships": relationships,
                    "entity_total": len(entities),
                    "relationship_total": len(relationships),
                    "truncated": False,
                    "tombstone_ids": tombstones,
                    "conflicts": self.conflicts()}

    def state_hash(self, *, now: Any = None) -> str:
        """Deterministic hash of content (not of wall-clock labels).

        Provenance is hashed from stored field claims, so replaying
        the same events at a later wall time still hashes identically.
        Per-item digests are cached by version, so hashing after a
        small incremental batch does not re-serialise every entity.
        """
        with self._lock:
            digest = hashlib.sha256()
            for entity_id in sorted(self._entities):
                e = self._entities[entity_id]
                key = ("e", entity_id, e["version"], e["deleted"],
                       e["last_seen"])
                item = self._hash_cache.get(key)
                if item is None:
                    inner = hashlib.sha256()
                    inner.update(
                        f"{e['id']}|{e['version']}|{e['deleted']}|"
                        f"{e['last_seen']}".encode())
                    digests = e.get("_field_digests") or {}
                    for field in sorted(digests):
                        inner.update(digests[field])
                    item = inner.digest()
                    self._hash_cache[key] = item
                digest.update(item)
            for rel_id in sorted(self._relationships):
                r = self._relationships[rel_id]
                key = ("r", rel_id, r["version"], r["deleted"])
                item = self._hash_cache.get(key)
                if item is None:
                    item = hashlib.sha256(json.dumps(
                        {k: r[k] for k in (
                            "id", "source_id", "target_id", "type",
                            "attributes", "provenance", "source",
                            "timestamp", "version", "deleted")},
                        sort_keys=True, separators=(",", ":"),
                        default=str).encode()).digest()
                    self._hash_cache[key] = item
                digest.update(item)
            return digest.hexdigest()

    def counts(self) -> dict:
        with self._lock:
            live = [e for e in self._entities.values()
                    if not e["deleted"]]
            by_type: dict[str, int] = {}
            for entity in live:
                by_type[entity["type"]] = by_type.get(entity["type"], 0) + 1
            return {
                "entities": len(live),
                "tombstones": len(self._entities) - len(live),
                "relationships": sum(
                    1 for r in self._relationships.values()
                    if not r["deleted"]),
                "conflicts": len(self._conflicts),
                "by_type": by_type,
            }


# ----------------------------------------------------------------------
# Attribution: natural keys only, never role fan-out
# ----------------------------------------------------------------------

def _event_keys(event: dict) -> list[tuple[str, str]]:
    """(field, normalised value) identity claims carried by an event."""
    claims: list[tuple[str, str]] = []
    agent = event.get("agent") if isinstance(event.get("agent"), dict) \
        else {}
    raw = {
        "agent_id": event.get("agent_id") or agent.get("id"),
        "vmid": event.get("vmid"),
        "mac": event.get("mac") or event.get("mac_address"),
        "hostname": (event.get("hostname") or event.get("host")
                     or agent.get("name")),
    }
    for field in ("agent_id", "vmid", "mac", "hostname"):
        value = raw.get(field)
        if value is None or (isinstance(value, str)
                             and not value.strip()):
            continue
        if field == "mac":
            value = normalise_mac(value)
        elif field == "hostname":
            value = str(value).strip().lower()
        else:
            value = str(value).strip()
        claims.append((field, value))
    return claims


def _entity_keys(entity: dict) -> dict[str, str]:
    attrs = entity.get("attributes") or {}
    keys: dict[str, str] = {}
    for field in ("agent_id", "vmid", "mac", "hostname"):
        value = attrs.get(field)
        if value is None and field == "hostname":
            value = attrs.get("host") or attrs.get("name")
        if value is None or (isinstance(value, str)
                             and not value.strip()):
            continue
        if field == "mac":
            value = normalise_mac(value)
        elif field == "hostname":
            value = str(value).strip().lower()
        else:
            value = str(value).strip()
        keys[field] = value
    natural = str(entity.get("natural_key") or "")
    if "=" in natural:
        field, _, value = natural.partition("=")
        keys.setdefault(field, value)
    return keys


def map_event_to_asset(event: dict, entities: Any) -> dict:
    """Attribute one event to exactly one entity, or explicit unknown.

    ``entities`` may be an :class:`EntityStore`, a state dict, or a
    list of entity dicts. Matching is by agent_id / hostname / vmid /
    mac only. Role is never used: an event naming only a role is
    ``unknown`` even when exactly one asset has that role, and an
    ambiguous key (several entities) is ``unknown``, never fanned out
    to all of them.
    """
    unknown = {"status": "unknown", "asset_id": None, "entity_id": None,
               "matched_by": None, "provenance": "unknown",
               "confidence": 0.0, "confirmed": False}
    if not isinstance(event, dict):
        return {**unknown, "reason": "event is not an object"}
    claims = _event_keys(event)
    if isinstance(entities, EntityStore):
        if not claims:
            reason = ("event names only a role; role never attributes "
                      "an event to an asset" if event.get("role")
                      or event.get("source_role")
                      else "event carries no agent_id/hostname/vmid/mac")
            return {**unknown, "reason": reason}
        index = entities.key_index()
        for field, value in claims:
            matches = index.get((field, value), [])
            if len(matches) == 1:
                return {"status": "matched", "asset_id": matches[0],
                        "entity_id": matches[0], "matched_by": field,
                        "provenance": "observed",
                        "confidence": 0.95 if field == "agent_id"
                        else 0.85, "confirmed": True,
                        "reason": f"unique {field} match"}
            if len(matches) > 1:
                return {**unknown,
                        "reason": f"{field} matches {len(matches)} "
                                  "entities; ambiguous, not "
                                  "attributed to any of them",
                        "candidates": sorted(matches)}
        return {**unknown,
                "reason": "no entity carries the event's "
                          + "/".join(f for f, _ in claims)}
    if False:
        pool = []
    elif isinstance(entities, dict):
        pool = entities.get("entities") or []
    elif isinstance(entities, (list, tuple)):
        pool = [e for e in entities if isinstance(e, dict)]
    else:
        pool = []
    pool = [e for e in pool if not e.get("deleted")]
    if not claims:
        reason = ("event names only a role; role never attributes an "
                  "event to an asset" if event.get("role")
                  or event.get("source_role")
                  else "event carries no agent_id/hostname/vmid/mac")
        return {**unknown, "reason": reason}
    # Strongest key first: agent_id, then vmid, mac, hostname.
    for field, value in claims:
        matches = [e for e in pool
                   if _entity_keys(e).get(field) == value]
        if len(matches) == 1:
            entity = matches[0]
            return {"status": "matched",
                    "asset_id": entity["id"], "entity_id": entity["id"],
                    "matched_by": field, "provenance": "observed",
                    "confidence": 0.95 if field == "agent_id" else 0.85,
                    "confirmed": True,
                    "reason": f"unique {field} match"}
        if len(matches) > 1:
            return {**unknown,
                    "reason": f"{field} matches {len(matches)} entities; "
                              "ambiguous, not attributed to any of them",
                    "candidates": sorted(e["id"] for e in matches)}
    return {**unknown,
            "reason": "no entity carries the event's "
                      + "/".join(f for f, _ in claims)}


# ----------------------------------------------------------------------
# Migration from the existing asset registry / lab configuration
# ----------------------------------------------------------------------

def entities_from_assets(assets: Any,
                         config: dict | None = None) -> dict:
    """Build configured-provenance entity/relationship specs.

    Returns ``{"entities": [...], "relationships": [...]}`` where each
    spec can be passed to :meth:`EntityStore.upsert_entity` /
    ``upsert_relationship`` (see :func:`load_entities_from_assets`).
    Configured relationships are segment/role level only: an asset is
    ``member_of`` its segment, and intended paths become one
    segment-to-segment ``allowed_path`` edge per segment pair. There
    is deliberately no asset-to-asset cross product.
    """
    if assets is None:
        asset_list: list[dict] = []
    elif hasattr(assets, "list_assets"):
        asset_list = list(assets.list_assets())
    elif isinstance(assets, (list, tuple)):
        asset_list = [a for a in assets if isinstance(a, dict)]
    else:
        raise ValueError("assets must be a Platform, a list, or None")
    config = config if isinstance(config, dict) else {}
    entities: list[dict] = []
    relationships: list[dict] = []
    segments: dict[str, dict] = {}

    def segment_spec(name: str) -> str:
        seg_id = entity_id_for("segment", f"name={name}")
        if name not in segments:
            spec = {"entity_type": "segment", "natural_key": f"name={name}",
                    "attributes": {"name": name, "segment": name},
                    "source": "asset-registry", "provenance": "configured"}
            segments[name] = spec
            entities.append(spec)
        return seg_id

    for asset in asset_list:
        asset_id = str(asset.get("asset_id") or asset.get("id") or "")
        role = str(asset.get("role") or "unknown").strip().lower() \
            .replace("-", "_").replace(" ", "_")
        segment = str(asset.get("segment") or segment_for_role(role))
        if role == "firewall":
            etype = "firewall"
        elif role in ("hypervisor", "proxmox") or \
                asset.get("kind") == "hypervisor":
            etype = "hypervisor"
        elif asset.get("vmid") is not None:
            etype = "vm"
        elif asset.get("physical") is True or \
                asset.get("kind") in ("physical", "physical_host"):
            etype = "physical_host"
        else:
            etype = "endpoint"
        attrs: dict[str, Any] = {
            "name": asset.get("name") or asset_id,
            "role": role, "segment": segment,
            "status": asset.get("status") or "unknown",
            "instance_id": asset.get("instance_id"),
        }
        for field in ("hostname", "host", "vmid", "agent_id", "mac",
                      "address", "operating_system"):
            if asset.get(field) not in (None, "", "unknown"):
                attrs[field] = asset[field]
        if "hostname" not in attrs and attrs.get("host"):
            attrs["hostname"] = attrs["host"]
        natural = natural_key_from_attributes(etype, attrs)
        if natural is None and asset_id:
            natural = f"asset_id={asset_id}"
        if natural is None:
            continue
        if asset_id:
            attrs["asset_id"] = asset_id
        attrs = {k: v for k, v in attrs.items() if v is not None}
        spec = {"entity_type": etype, "natural_key": natural,
                "attributes": attrs, "source": "asset-registry",
                "provenance": "configured"}
        entities.append(spec)
        relationships.append({
            "source_id": f"{etype}:{natural}", "rel_type": "member_of",
            "target_id": segment_spec(segment),
            "attributes": {"role": role},
            "source": "asset-registry", "provenance": "configured"})
        asset_eid = f"{etype}:{natural}"
        # Explicit registry fields only: an operating system, agent
        # or control named on the asset record becomes a registered
        # entity + edge. Nothing is inferred from role alone.
        os_name = asset.get("operating_system")
        if os_name not in (None, "", "unknown"):
            os_id = entity_id_for("operating_system",
                                  f"name={str(os_name).lower()}")
            if os_id not in {e["entity_type"] + ":" + e["natural_key"]
                             for e in entities}:
                entities.append({
                    "entity_type": "operating_system",
                    "natural_key": f"name={str(os_name).lower()}",
                    "attributes": {"name": os_name},
                    "source": "asset-registry",
                    "provenance": "configured"})
            relationships.append({
                "source_id": asset_eid, "rel_type": "runs_os",
                "target_id": os_id, "attributes": {},
                "source": "asset-registry", "provenance": "configured"})
        if asset.get("agent_id") not in (None, ""):
            agent_id = entity_id_for(
                "agent", f"agent_id={asset['agent_id']}")
            if agent_id not in {e["entity_type"] + ":" + e["natural_key"]
                                for e in entities}:
                entities.append({
                    "entity_type": "agent",
                    "natural_key": f"agent_id={asset['agent_id']}",
                    "attributes": {"agent_id": str(asset["agent_id"]),
                                   "status": "unknown"},
                    "source": "asset-registry",
                    "provenance": "configured"})
            relationships.append({
                "source_id": agent_id, "rel_type": "monitors",
                "target_id": asset_eid, "attributes": {},
                "source": "asset-registry", "provenance": "configured"})
        for control in asset.get("controls") or []:
            control_name = str(control.get("name")
                               if isinstance(control, dict)
                               else control).strip()
            if not control_name:
                continue
            control_id = entity_id_for(
                "control", f"name={control_name.lower()}")
            if control_id not in {
                    e["entity_type"] + ":" + e["natural_key"]
                    for e in entities}:
                entities.append({
                    "entity_type": "control",
                    "natural_key": f"name={control_name.lower()}",
                    "attributes": {"name": control_name,
                                   "status": "unknown"},
                    "source": "asset-registry",
                    "provenance": "configured"})
            relationships.append({
                "source_id": asset_eid, "rel_type": "has_control",
                "target_id": control_id, "attributes": {},
                "source": "asset-registry", "provenance": "configured"})

    # Configured role paths collapse to segment pairs, once each.
    seen_pairs: set[tuple[str, str]] = set()
    for source_role, target_role, label in CONFIGURED_PATHS:
        pair = (segment_for_role(source_role),
                segment_for_role(target_role))
        if pair[0] == pair[1] or pair in seen_pairs:
            continue
        seen_pairs.add(pair)
        relationships.append({
            "source_id": segment_spec(pair[0]),
            "rel_type": "allowed_path",
            "target_id": segment_spec(pair[1]),
            "attributes": {"label": label, "scope": "segment"},
            "source": "lab-configuration", "provenance": "configured"})
    # Extra configured segment pairs from config, if supplied.
    network = config.get("network") if isinstance(
        config.get("network"), dict) else {}
    for pair in network.get("allowed_segment_paths") or []:
        if isinstance(pair, (list, tuple)) and len(pair) == 2:
            a, b = str(pair[0]), str(pair[1])
            if (a, b) not in seen_pairs and a != b:
                seen_pairs.add((a, b))
                relationships.append({
                    "source_id": segment_spec(a),
                    "rel_type": "allowed_path",
                    "target_id": segment_spec(b),
                    "attributes": {"scope": "segment"},
                    "source": "lab-configuration",
                    "provenance": "configured"})
    return {"entities": entities, "relationships": relationships}


def load_entities_from_assets(store: EntityStore, assets: Any,
                              config: dict | None = None,
                              *, timestamp: Any = None) -> dict:
    """Upsert :func:`entities_from_assets` specs into ``store``."""
    specs = entities_from_assets(assets, config)
    created = changed = 0
    with store.batch():
        for spec in specs["entities"]:
            result = store.upsert_entity(timestamp=timestamp, **spec)
            created += int(result["created"])
            changed += int(result["changed"])
        rel_created = 0
        for spec in specs["relationships"]:
            result = store.upsert_relationship(timestamp=timestamp, **spec)
            rel_created += int(result["created"])
    return {"entities": len(specs["entities"]), "created": created,
            "changed": changed,
            "relationships": len(specs["relationships"]),
            "relationships_created": rel_created}


# ----------------------------------------------------------------------
# Whole-state comparison and representation audit
# ----------------------------------------------------------------------

def state_parts(value: Any) -> tuple[list[dict], list[dict]]:
    """(entities, relationships) from a store, state dict or list."""
    if isinstance(value, EntityStore):
        state = value.state()
        return state["entities"], state["relationships"]
    if isinstance(value, dict):
        state = value.get("state") if isinstance(
            value.get("state"), dict) else value
        return (list(state.get("entities") or []),
                list(state.get("relationships") or []))
    if isinstance(value, (list, tuple)):
        return [e for e in value if isinstance(e, dict)], []
    return [], []


def _rel_key(rel: dict) -> str:
    return str(rel.get("id") or rel.get("relationship_id") or
               f"{rel.get('source_id')}|{rel.get('type') or rel.get('rel_type')}"
               f"|{rel.get('target_id')}")


def compare_states(before: Any, after: Any, *, now: Any = None,
                   stale_after_seconds: float = 900) -> dict:
    """Before/after comparison of two twin states.

    Entities and relationships added, removed and changed, with
    per-field ``from``/``to`` values and the provenance of each side
    (registered vs observed vs inferred-unconfirmed vs outdated vs
    unavailable are kept distinct). A change whose only evidence is
    inferred is listed but never counted as confirmed. Nothing is
    invented: ids present on neither side do not appear.
    """
    before_entities, before_rels = state_parts(before)
    after_entities, after_rels = state_parts(after)
    old = {str(e["id"]): e for e in before_entities
           if e.get("id") and not e.get("deleted")}
    new = {str(e["id"]): e for e in after_entities
           if e.get("id") and not e.get("deleted")}
    changed_entities = []
    confirmed_changes = 0
    for eid in sorted(set(old) & set(new)):
        old_attrs = old[eid].get("attributes") or {}
        new_attrs = new[eid].get("attributes") or {}
        fields = {}
        for field in sorted(set(old_attrs) | set(new_attrs)):
            if old_attrs.get(field) == new_attrs.get(field):
                continue
            old_prov = (old[eid].get("field_provenance") or {}).get(
                field) or {}
            new_prov = (new[eid].get("field_provenance") or {}).get(
                field) or {}
            fields[field] = {
                "from": old_attrs.get(field),
                "to": new_attrs.get(field),
                "from_provenance": old_prov.get("provenance")
                or old[eid].get("provenance") or "unknown",
                "to_provenance": new_prov.get("provenance")
                or new[eid].get("provenance") or "unknown",
                "from_source": old_prov.get("source"),
                "to_source": new_prov.get("source"),
                "to_timestamp": new_prov.get("timestamp"),
            }
        old_label = effective_provenance(old[eid], now,
                                         stale_after_seconds)
        new_label = effective_provenance(new[eid], now,
                                         stale_after_seconds)
        if fields or old_label != new_label:
            confirmed = new_label == "observed"
            confirmed_changes += int(confirmed)
            changed_entities.append({
                "id": eid,
                "type": new[eid].get("type") or old[eid].get("type"),
                "changed_fields": fields,
                "provenance_from": old_label,
                "provenance_to": new_label,
                "provenance_display_from": provenance_display(
                    old[eid], now, stale_after_seconds),
                "provenance_display_to": provenance_display(
                    new[eid], now, stale_after_seconds),
                "confirmed": confirmed,
            })
    old_rels = {_rel_key(r): r for r in before_rels if not r.get("deleted")}
    new_rels = {_rel_key(r): r for r in after_rels if not r.get("deleted")}
    changed_rels = []
    for rid in sorted(set(old_rels) & set(new_rels)):
        o, n = old_rels[rid], new_rels[rid]
        if (o.get("attributes") or {}) != (n.get("attributes") or {}) \
                or o.get("provenance") != n.get("provenance"):
            changed_rels.append({
                "id": rid,
                "attributes_from": o.get("attributes") or {},
                "attributes_to": n.get("attributes") or {},
                "provenance_from": o.get("provenance") or "unknown",
                "provenance_to": n.get("provenance") or "unknown",
                "confirmed": n.get("provenance") == "observed"
                and not _is_future(parse_time(n.get("timestamp")), now),
            })
    added_entities = sorted(set(new) - set(old))
    removed_entities = sorted(set(old) - set(new))
    added_rels = sorted(set(new_rels) - set(old_rels))
    removed_rels = sorted(set(old_rels) - set(new_rels))
    return {
        "added_entities": added_entities,
        "removed_entities": removed_entities,
        "changed_entities": changed_entities,
        "added_relationships": added_rels,
        "removed_relationships": removed_rels,
        "changed_relationships": changed_rels,
        "identical": not (added_entities or removed_entities
                          or changed_entities or added_rels
                          or removed_rels or changed_rels),
        "summary": {
            "added_entities": len(added_entities),
            "removed_entities": len(removed_entities),
            "changed_entities": len(changed_entities),
            "confirmed_changed_entities": confirmed_changes,
            "added_relationships": len(added_rels),
            "removed_relationships": len(removed_rels),
            "changed_relationships": len(changed_rels),
            "before_entities": len(old), "after_entities": len(new),
            "before_relationships": len(old_rels),
            "after_relationships": len(new_rels),
        },
        "basis": "direct comparison of the two supplied states; "
                 "inferred-only changes are listed unconfirmed",
    }


def representation_summary(value: Any, *, now: Any = None,
                           stale_after_seconds: float = 900) -> dict:
    """What the twin currently represents, category by category.

    Physical hosts, VMs, operating systems, network, services,
    identities, agents, dependencies, incidents and controls.
    A category with no records is ``unavailable`` -- absence of
    evidence, not evidence of a healthy empty category. Dependency
    representation comes from dependency relationships; no
    relationship is invented to fill a category.
    """
    entities, relationships = state_parts(value)
    live = [e for e in entities if not e.get("deleted")]
    rels = [r for r in relationships if not r.get("deleted")]
    categories: dict[str, dict] = {}
    for category, types in REPRESENTATION_CATEGORIES.items():
        members = [e for e in live
                   if str(e.get("type") or e.get("entity_type"))
                   in types]
        if category == "operating_systems":
            # OS also represented as an attribute on a machine; count
            # those separately so attribute-only OS data is visible
            # without pretending an OS entity exists.
            attr_only = [e for e in live
                         if str(e.get("type")) not in types
                         and (e.get("attributes") or {}).get(
                             "operating_system") not in (None, "", "unknown")]
        else:
            attr_only = []
        displays: dict[str, int] = {}
        for entity in members:
            label = provenance_display(entity, now, stale_after_seconds)
            displays[label] = displays.get(label, 0) + 1
        categories[category] = {
            "entity_types": list(types),
            "count": len(members),
            "attribute_only_count": len(attr_only),
            "provenance_display_counts": displays,
            "status": "represented" if members or attr_only
            else "unavailable",
            "basis": ("recorded entities" if members else
                      "attribute values only; no dedicated entity"
                      if attr_only else
                      "no records supplied; state is unavailable, "
                      "not confirmed empty"),
        }
    dependency_types = ("depends_on", "hosted_on", "runs_on",
                        "member_of", "requires", "uses")
    dep_edges = [r for r in rels
                 if str(r.get("type") or r.get("rel_type"))
                 in dependency_types]
    dep_displays: dict[str, int] = {}
    for rel in dep_edges:
        label = provenance_display(rel, now, stale_after_seconds)
        dep_displays[label] = dep_displays.get(label, 0) + 1
    categories["dependencies"] = {
        "entity_types": [],
        "relationship_types": list(dependency_types),
        "count": len(dep_edges),
        "attribute_only_count": 0,
        "provenance_display_counts": dep_displays,
        "status": "represented" if dep_edges else "unavailable",
        "basis": "dependency relationships only; none invented",
    }
    unknown_rel_types = sorted({
        str(r.get("type") or r.get("rel_type"))
        for r in rels
        if str(r.get("type") or r.get("rel_type"))
        not in RELATIONSHIP_TYPES})
    return {
        "categories": categories,
        "entity_total": len(live),
        "relationship_total": len(rels),
        "unavailable_categories": sorted(
            name for name, info in categories.items()
            if info["status"] == "unavailable"),
        "unregistered_relationship_types": unknown_rel_types,
        "truncated": False,
    }
