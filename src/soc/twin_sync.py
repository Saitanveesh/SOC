"""Enterprise twin synchronisation: idempotent apply, collectors.

``SyncEngine`` wraps an :class:`soc.twin_entities.EntityStore` and adds:

- Idempotent event application. Applied event IDs and the sync cursor
  are persisted in ``twin_applied_events`` / ``twin_sync_meta`` in the
  same database, so replaying a batch (or reopening the store after a
  crash) applies nothing twice: state hash and counts are unchanged.
- Duplicate, out-of-order, delayed, contradictory and malformed
  telemetry handling. Malformed events are counted and reported, never
  crash the batch and never invent state. Delayed claims cannot
  overwrite newer field values (entity-store merge rules).
- Read-only collectors for the existing Proxmox and Wazuh clients
  (duck-typed: only ``nodes``/``list_vms``/``health`` and
  ``agents``/``agent_health``/``health`` are called; no write method
  is ever invoked). Unavailable infrastructure is stamped
  ``unknown``/disconnected, never replaced by mock state: laboratory
  mode stays fail-closed.
- Reconciliation reports (conflicts, missing, stale, disconnected,
  unknown) and versioned snapshots with parent links, content hash
  and retention pruning.

Events accepted by :meth:`SyncEngine.apply_events` are dicts in any of
these shapes (all need ``event_id`` or ``id`` for idempotence; events
without one get a content-hash ID so exact replays still dedupe):

- ``{"op": "upsert_entity", "entity_type": ..., "natural_key": ...,
  "attributes": {...}, "source": ..., "provenance": ...,
  "timestamp": ...}`` (or ``"entity": {...spec...}``)
- ``{"op": "upsert_relationship", "source_id": ..., "rel_type": ...,
  "target_id": ..., ...}``
- ``{"op": "delete_entity", "entity_id": ...}`` /
  ``{"op": "delete_relationship", ...}``
- telemetry: ``{"kind": "endpoint_event", "agent_id"/"hostname"/
  "vmid"/"mac": ..., "attributes": {...}}`` attributed by natural key
  only. Unattributed telemetry creates no placeholder entity.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .twin_entities import (
    EntityStore, compare_states, map_event_to_asset, parse_time,
    provenance_display, representation_summary, time_text,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS twin_applied_events (
    event_id TEXT PRIMARY KEY,
    applied_at TEXT,
    event_timestamp TEXT,
    seq INTEGER
);
CREATE TABLE IF NOT EXISTS twin_sync_meta (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS twin_entity_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    parent_id TEXT,
    created_at TEXT NOT NULL,
    label TEXT,
    state_hash TEXT NOT NULL,
    state_json TEXT NOT NULL
);
"""

_DISCONNECTED = ("disconnected", "down", "unavailable", "offline",
                 "not_connected", "never_connected")
_CONNECTED = ("connected", "active", "healthy", "running", "online",
              "up")


def _event_id(event: dict) -> str:
    raw = event.get("event_id") or event.get("id")
    if raw:
        return str(raw)
    digest = hashlib.sha256(json.dumps(
        event, sort_keys=True, default=str).encode()).hexdigest()[:24]
    return f"content:{digest}"


def _as_list(value: Any) -> list[dict]:
    """Normalise client responses: list, {data:[...]}, {affected_items}."""
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    if isinstance(value, dict):
        for key in ("data", "affected_items", "agents", "items", "vms",
                    "nodes"):
            inner = value.get(key)
            if isinstance(inner, list):
                return [v for v in inner if isinstance(v, dict)]
    return []


class SyncEngine:
    """Idempotent sync + collectors + snapshots over an EntityStore."""

    def __init__(self, store: EntityStore | str | Path,
                 *, stale_after_seconds: float = 900) -> None:
        self.store = store if isinstance(store, EntityStore) \
            else EntityStore(store)
        self.stale_after_seconds = stale_after_seconds
        with self.store.lock, self.store.connection:
            self.store.connection.executescript(_SCHEMA)
        self._applied: set[str] = set()
        self._cursor: dict = {"last_event_id": None,
                              "last_timestamp": None, "seq": None,
                              "applied_count": 0}
        self._load_sync_state()

    # -- persistence -------------------------------------------------
    def _load_sync_state(self) -> None:
        db = self.store.connection
        with self.store.lock:
            self._applied = {row[0] for row in db.execute(
                "SELECT event_id FROM twin_applied_events")}
            row = db.execute(
                "SELECT value_json FROM twin_sync_meta WHERE key='cursor'"
            ).fetchone()
            if row is not None:
                saved = json.loads(row[0])
                if isinstance(saved, dict):
                    self._cursor.update(saved)
            self._cursor["applied_count"] = len(self._applied)

    def cursor(self) -> dict:
        return dict(self._cursor)

    def applied_count(self) -> int:
        return len(self._applied)

    def close(self) -> None:
        self.store.close()

    def __enter__(self) -> "SyncEngine":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- event application -------------------------------------------
    def apply_events(self, events: Any, *, now: Any = None) -> dict:
        """Apply a batch idempotently; returns an apply report.

        Replaying the same batch returns ``applied: 0`` with every
        event counted as a duplicate and leaves the state hash and
        entity event counts exactly as they were.
        """
        if isinstance(events, dict):
            events = [events]
        if not isinstance(events, (list, tuple)):
            raise ValueError("events must be a list of event objects")
        report = {"applied": 0, "duplicates": 0, "rejected": 0,
                  "unattributed": 0, "conflicts": [], "errors": [],
                  "transitions": [], "cursor": None, "state_hash": None,
                  "clock_skew": 0, "future_dated_event_ids": []}
        moment = parse_time(now) or datetime.now(timezone.utc)
        new_rows: list[tuple] = []
        with self.store.lock, self.store.batch():
            for event in events:
                if not isinstance(event, dict):
                    report["rejected"] += 1
                    report["errors"].append(
                        {"event_id": None,
                         "error": "event is not an object"})
                    continue
                event_id = _event_id(event)
                if event_id in self._applied:
                    report["duplicates"] += 1
                    continue
                try:
                    outcome = self._apply_one(event, moment, report)
                except (ValueError, TypeError, KeyError) as exc:
                    # Malformed telemetry is reported, not fatal, and
                    # is not marked applied so a corrected resend works.
                    report["rejected"] += 1
                    report["errors"].append(
                        {"event_id": event_id, "error": str(exc)})
                    continue
                stamp_value = event.get("timestamp") or event.get("time")
                parsed_stamp = parse_time(stamp_value)
                if parsed_stamp is not None and (
                        parsed_stamp - moment).total_seconds() > 300:
                    # Future-dated telemetry is recorded as clock
                    # skew and stored unconfirmed (entity layer),
                    # never as observed present state.
                    report["clock_skew"] += 1
                    report["future_dated_event_ids"].append(event_id)
                self._applied.add(event_id)
                stamp = event.get("timestamp") or event.get("time")
                seq = event.get("seq", event.get("rowid"))
                new_rows.append((event_id, time_text(moment),
                                 str(stamp) if stamp else None,
                                 seq if isinstance(seq, int)
                                 and not isinstance(seq, bool) else None))
                report["applied"] += 1
                if outcome == "unattributed":
                    report["unattributed"] += 1
                self._advance_cursor(event_id, stamp, seq)
            if new_rows:
                with self.store.connection:
                    self.store.connection.executemany(
                        "INSERT OR IGNORE INTO twin_applied_events"
                        " (event_id, applied_at, event_timestamp, seq)"
                        " VALUES (?,?,?,?)", new_rows)
                    self.store.connection.execute(
                        "INSERT INTO twin_sync_meta (key, value_json)"
                        " VALUES ('cursor', ?)"
                        " ON CONFLICT(key) DO UPDATE SET"
                        " value_json=excluded.value_json",
                        (json.dumps(self._cursor, sort_keys=True),))
        report["cursor"] = self.cursor()
        report["state_hash"] = self.store.state_hash()
        return report

    def _advance_cursor(self, event_id: str, stamp: Any,
                        seq: Any) -> None:
        self._cursor["applied_count"] = len(self._applied)
        parsed = parse_time(stamp)
        current = getattr(self, "_cursor_moment", None)
        if current is None:
            current = parse_time(self._cursor.get("last_timestamp"))
        if parsed is not None and (current is None or parsed >= current):
            self._cursor["last_timestamp"] = time_text(parsed)
            self._cursor_moment = parsed
            self._cursor["last_event_id"] = event_id
        elif self._cursor.get("last_event_id") is None:
            self._cursor["last_event_id"] = event_id
        if isinstance(seq, int) and not isinstance(seq, bool):
            if self._cursor.get("seq") is None \
                    or seq > self._cursor["seq"]:
                self._cursor["seq"] = seq

    def _apply_one(self, event: dict, moment: datetime,
                   report: dict) -> str:
        op = str(event.get("op") or "").strip().lower()
        stamp = event.get("timestamp") or event.get("time")
        if stamp is not None and parse_time(stamp) is None:
            raise ValueError(f"unparseable timestamp: {stamp!r}")
        source = str(event.get("source") or "telemetry")
        provenance = str(event.get("provenance") or "observed")
        if op in ("upsert_entity", "entity", "") and (
                event.get("entity_type") or event.get("entity")):
            spec = dict(event.get("entity") or {})
            for key in ("entity_type", "natural_key", "entity_id",
                        "attributes"):
                if event.get(key) is not None:
                    spec.setdefault(key, event[key])
            if not spec.get("entity_type"):
                raise ValueError("upsert_entity needs entity_type")
            self._upsert_tracked(spec, source, provenance, stamp,
                                 report, now=moment)
            return "applied"
        if op == "upsert_relationship" or (
                not op and event.get("source_id")
                and event.get("target_id")):
            result = self.store.upsert_relationship(
                str(event["source_id"]),
                str(event.get("rel_type") or event.get("type")
                    or "connected_to"),
                str(event["target_id"]),
                dict(event.get("attributes") or {}),
                source=source, provenance=provenance,
                confidence=event.get("confidence"), timestamp=stamp,
                now=moment)
            if result.get("tombstoned_endpoint"):
                return "unattributed"
            return "applied"
        if op == "delete_entity":
            entity_id = event.get("entity_id") or event.get("id_target")
            if not entity_id:
                raise ValueError("delete_entity needs entity_id")
            self.store.delete_entity(str(entity_id), timestamp=stamp,
                                     source=source)
            return "applied"
        if op == "delete_relationship":
            self.store.delete_relationship(
                str(event["source_id"]),
                str(event.get("rel_type") or "connected_to"),
                str(event["target_id"]), timestamp=stamp)
            return "applied"
        if op:
            raise ValueError(f"unknown op: {op!r}")
        # Telemetry: attribute by natural key only. No placeholder is
        # created for unattributed events and role never fans out.
        attribution = map_event_to_asset(event, self.store)
        if attribution["status"] != "matched":
            return "unattributed"
        entity = self.store.peek(attribution["entity_id"])
        attrs = dict(event.get("attributes") or {})
        attrs["event_count"] = int(
            (entity["attributes"].get("event_count") or 0)) + 1
        attrs["last_event_kind"] = event.get("kind") or "telemetry"
        if event.get("status"):
            attrs["status"] = event["status"]
        self._upsert_tracked(
            {"entity_type": entity["type"],
             "entity_id": entity["id"], "attributes": attrs},
            source, provenance, stamp, report, now=moment)
        return "applied"

    def _upsert_tracked(self, spec: dict, source: str, provenance: str,
                        stamp: Any, report: dict,
                        now: Any = None) -> dict:
        entity_id = spec.get("entity_id")
        if not entity_id and spec.get("natural_key"):
            from .twin_entities import entity_id_for
            entity_id = entity_id_for(spec["entity_type"],
                                      spec["natural_key"])
        before = self.store.peek(entity_id) if entity_id else None
        old_status = (before or {}).get("attributes", {}).get("status")
        result = self.store.upsert_entity(
            spec["entity_type"], dict(spec.get("attributes") or {}),
            natural_key=spec.get("natural_key"),
            entity_id=entity_id,
            source=str(spec.get("source") or source),
            provenance=str(spec.get("provenance") or provenance),
            confidence=spec.get("confidence"),
            timestamp=stamp, detail=False,
            now=now if now is not None else stamp)
        report["conflicts"].extend(result["conflicts"])
        after = result["entity"]
        if before is None and entity_id is None:
            before = None
        new_status = after["attributes"].get("status")
        if old_status != new_status and new_status is not None:
            report["transitions"].append({
                "entity_id": after["id"], "field": "status",
                "from": old_status, "to": new_status,
                "at": stamp,
                "kind": ("disconnect" if str(new_status).lower()
                         in _DISCONNECTED else
                         "reconnect" if str(new_status).lower()
                         in _CONNECTED and old_status is not None
                         else "status_change")})
        return result

    # -- collectors (read-only, fail-closed) -------------------------
    def _stamp_adapter(self, name: str, status: str, provenance: str,
                       detail: str, stamp: str,
                       transitions: list, now: Any = None) -> str:
        report = {"conflicts": [], "transitions": transitions}
        result = self._upsert_tracked(
            {"entity_type": "service", "natural_key": f"name={name}",
             "attributes": {"name": name, "status": status,
                            "detail": detail, "adapter": True}},
            source=f"adapter:{name}", provenance=provenance,
            stamp=stamp, report=report,
            now=now if now is not None else stamp)
        return result["entity"]["id"]

    def collect_adapter_health(self, health: Any, *,
                               now: Any = None) -> dict:
        """Stamp adapter-health entries as service entities.

        Mock / not-connected / unavailable entries are ``unknown``
        provenance: in laboratory mode unavailable infrastructure is
        down/unknown, never substituted with synthetic state.
        """
        moment = parse_time(now) or datetime.now(timezone.utc)
        stamp = time_text(moment)
        entries: list[dict] = []
        if isinstance(health, dict):
            raw = health.get("health") or health.get("services")
            if isinstance(raw, dict):
                entries = [{"name": k, **(v if isinstance(v, dict) else {})}
                           for k, v in raw.items()]
            elif isinstance(raw, list):
                entries = [e for e in raw if isinstance(e, dict)]
            elif health.get("name"):
                entries = [health]
        elif isinstance(health, (list, tuple)):
            entries = [e for e in health if isinstance(e, dict)]
        transitions: list[dict] = []
        stamped = []
        with self.store.batch():
            for entry in entries:
                name = str(entry.get("name")
                           or entry.get("component") or "").strip()
                if not name:
                    continue
                status = str(entry.get("status") or "unknown").lower()
                checked = parse_time(entry.get("last_checked")
                                     or entry.get("timestamp"))
                if entry.get("mock") or status in (
                        "not_connected", "unavailable", "unknown", "down"):
                    provenance = "unknown"
                elif checked is not None and checked <= moment:
                    provenance = "observed"
                else:
                    provenance = "configured"
                stamped.append(self._stamp_adapter(
                    name, status, provenance,
                    str(entry.get("detail") or ""),
                    time_text(checked) if checked else stamp,
                    transitions, now=moment))
        return {"status": "ok", "stamped": stamped,
                "transitions": transitions, "provenance": "observed"
                if stamped else "unknown"}

    def collect_proxmox(self, client: Any, *, now: Any = None) -> dict:
        """Collect hypervisor/VM entities from a Proxmox client.

        Duck-typed read-only: ``nodes()``, ``list_vms(node)`` and
        optionally ``health()``. A missing/failing client stamps the
        adapter disconnected/unknown and invents no VMs.
        """
        moment = parse_time(now) or datetime.now(timezone.utc)
        stamp = time_text(moment)
        transitions: list[dict] = []
        if client is None:
            with self.store.batch():
                self._stamp_adapter(
                    "proxmox", "unavailable", "unknown",
                    "Proxmox client is not configured", stamp,
                    transitions)
            return {"status": "unavailable", "entities": [],
                    "transitions": transitions, "provenance": "unknown",
                    "detail": "Proxmox client is not configured"}
        try:
            nodes = _as_list(client.nodes()) if hasattr(client, "nodes") \
                else []
            if not nodes and hasattr(client, "health"):
                health = client.health() or {}
                node_name = health.get("node")
                if health.get("connected") and node_name:
                    nodes = [{"node": node_name, "status": "online"}]
            vms_by_node: dict[str, list[dict]] = {}
            for node in nodes:
                name = str(node.get("node") or node.get("name") or "")
                if not name:
                    continue
                try:
                    vms = _as_list(client.list_vms(name))
                except TypeError:
                    vms = _as_list(client.list_vms())
                vms_by_node[name] = vms
        except Exception as exc:  # unavailable infra: fail closed
            with self.store.batch():
                self._stamp_adapter("proxmox", "disconnected", "unknown",
                                    f"Proxmox unreachable: {exc}",
                                    stamp, transitions)
            return {"status": "unavailable", "entities": [],
                    "transitions": transitions, "provenance": "unknown",
                    "detail": str(exc)}
        entity_ids: list[str] = []
        report = {"conflicts": [], "transitions": transitions}
        with self.store.batch():
            self._stamp_adapter("proxmox", "connected", "observed",
                                "Proxmox collector reached the client",
                                stamp, transitions)
            for node in nodes:
                name = str(node.get("node") or node.get("name") or "")
                if not name:
                    continue
                hyper = self._upsert_tracked(
                    {"entity_type": "hypervisor",
                     "natural_key": f"hostname={name}",
                     "attributes": {
                         "hostname": name, "name": name,
                         "status": str(node.get("status") or "unknown"),
                         "cpu": node.get("cpu"),
                         "maxcpu": node.get("maxcpu"),
                         "mem": node.get("mem"),
                         "maxmem": node.get("maxmem")}},
                    "proxmox", "observed", stamp, report)
                hyper_id = hyper["entity"]["id"]
                entity_ids.append(hyper_id)
                for vm in vms_by_node.get(name, []):
                    vmid = vm.get("vmid")
                    if vmid is None:
                        continue
                    attrs = {"vmid": vmid,
                             "name": vm.get("name") or f"vm-{vmid}",
                             "status": str(vm.get("status") or "unknown"),
                             "cpus": vm.get("cpus"),
                             "maxmem": vm.get("maxmem"),
                             "node": name}
                    if vm.get("hostname"):
                        attrs["hostname"] = vm["hostname"]
                    if vm.get("mac") or vm.get("mac_address"):
                        attrs["mac"] = vm.get("mac") or vm["mac_address"]
                    result = self._upsert_tracked(
                        {"entity_type": "vm",
                         "natural_key": f"vmid={vmid}",
                         "attributes": attrs},
                        "proxmox", "observed", stamp, report)
                    entity_ids.append(result["entity"]["id"])
                    self.store.upsert_relationship(
                        result["entity"]["id"], "hosted_on", hyper_id,
                        {"node": name}, source="proxmox",
                        provenance="observed", timestamp=stamp,
                        now=stamp)
        return {"status": "ok", "entities": entity_ids,
                "transitions": transitions,
                "conflicts": report["conflicts"],
                "provenance": "observed"}

    def collect_wazuh(self, client: Any, *, now: Any = None) -> dict:
        """Collect agent entities from a Wazuh client (read-only).

        Duck-typed: ``agents()`` or ``agent_health()``. Agents link to
        an existing endpoint by hostname only; no placeholder endpoint
        is invented for an unmatched agent.
        """
        moment = parse_time(now) or datetime.now(timezone.utc)
        stamp = time_text(moment)
        transitions: list[dict] = []
        if client is None:
            with self.store.batch():
                self._stamp_adapter("wazuh", "unavailable", "unknown",
                                    "Wazuh client is not configured",
                                    stamp, transitions)
            return {"status": "unavailable", "entities": [],
                    "transitions": transitions, "provenance": "unknown",
                    "detail": "Wazuh client is not configured"}
        try:
            if hasattr(client, "agents"):
                agents = _as_list(client.agents())
            elif hasattr(client, "agent_health"):
                agents = _as_list(client.agent_health())
            else:
                raise ValueError("client has no agents()/agent_health()")
        except Exception as exc:
            with self.store.batch():
                self._stamp_adapter("wazuh", "disconnected", "unknown",
                                    f"Wazuh unreachable: {exc}",
                                    stamp, transitions)
            return {"status": "unavailable", "entities": [],
                    "transitions": transitions, "provenance": "unknown",
                    "detail": str(exc)}
        entity_ids: list[str] = []
        report = {"conflicts": [], "transitions": transitions}
        with self.store.batch():
            self._stamp_adapter("wazuh", "connected", "observed",
                                "Wazuh collector reached the client",
                                stamp, transitions)
            for agent in agents:
                agent_id = agent.get("id", agent.get("agent_id"))
                if agent_id is None or str(agent_id).strip() == "":
                    continue
                status = str(agent.get("status") or "unknown").lower()
                os_info = agent.get("os")
                attrs = {"agent_id": str(agent_id),
                         "name": agent.get("name"),
                         "hostname": agent.get("name"),
                         "status": status,
                         "address": agent.get("ip"),
                         "operating_system": (
                             os_info.get("name")
                             if isinstance(os_info, dict)
                             else agent.get("os"))}
                attrs = {k: v for k, v in attrs.items() if v is not None}
                result = self._upsert_tracked(
                    {"entity_type": "agent",
                     "natural_key": f"agent_id={agent_id}",
                     "attributes": attrs},
                    "wazuh", "observed", stamp, report)
                agent_entity_id = result["entity"]["id"]
                entity_ids.append(agent_entity_id)
                if agent.get("name"):
                    # Match a machine entity by hostname, excluding
                    # agent entities (the agent itself carries the
                    # same hostname and must not make it ambiguous).
                    hosts = [e for e in self.store.list_entities(
                        limit=10000)
                        if e["type"] in ("endpoint", "host", "vm")
                        and str(e["attributes"].get("hostname")
                                or "").lower()
                        == str(agent["name"]).lower()]
                    match = ({"status": "matched",
                              "entity_id": hosts[0]["id"]}
                             if len(hosts) == 1
                             else {"status": "unknown",
                                   "entity_id": None})
                    if match["status"] == "matched" and \
                            match["entity_id"] != agent_entity_id:
                        self.store.upsert_relationship(
                            agent_entity_id, "monitors",
                            match["entity_id"], {"agent_status": status},
                            source="wazuh", provenance="observed",
                            timestamp=stamp, now=stamp)
        return {"status": "ok", "entities": entity_ids,
                "transitions": transitions,
                "conflicts": report["conflicts"],
                "provenance": "observed"}

    # -- reconciliation ----------------------------------------------
    def reconcile(self, *, now: Any = None,
                  expected_ids: Any = None,
                  stale_after_seconds: float | None = None) -> dict:
        """Report conflicts/missing/stale/disconnected/unknown entities."""
        threshold = self.stale_after_seconds \
            if stale_after_seconds is None else stale_after_seconds
        page = self.store.list_entities_page(
            now=now, stale_after_seconds=threshold, limit=10000)
        entities = page["entities"]
        live_ids = {e["id"] for e in entities}
        tombstones = set(self.store.state()["tombstone_ids"])
        expected = [str(x) for x in (expected_ids or [])]
        missing = [eid for eid in expected if eid not in live_ids]
        stale = [e["id"] for e in entities
                 if e["provenance"] == "stale"]
        disconnected = [
            e["id"] for e in entities
            if str(e["attributes"].get("status") or "").lower()
            in _DISCONNECTED]
        unknown = [e["id"] for e in entities
                   if e["provenance"] == "unknown"]
        displays: dict[str, int] = {}
        for entity in entities:
            label = provenance_display(entity, now, threshold)
            displays[label] = displays.get(label, 0) + 1
        return {
            "truncated": page["truncated"],
            "entity_total": page["total"],
            "provenance_display_counts": displays,
            "unavailable": [e["id"] for e in entities
                            if provenance_display(e, now, threshold)
                            == "unavailable"],
            "outdated": stale,
            "representation": representation_summary(
                self.store, now=now, stale_after_seconds=threshold),
            "generated_at": time_text(parse_time(now)
                                      or datetime.now(timezone.utc)),
            "entity_count": len(entities),
            "conflicts": self.store.conflicts(),
            "missing": missing,
            "missing_tombstoned": [eid for eid in missing
                                   if eid in tombstones],
            "stale": stale,
            "disconnected": disconnected,
            "unknown": unknown,
            "cursor": self.cursor(),
            "summary": {
                "conflicts": len(self.store.conflicts()),
                "missing": len(missing), "stale": len(stale),
                "disconnected": len(disconnected),
                "unknown": len(unknown)},
        }

    # -- snapshots ----------------------------------------------------
    def snapshot(self, *, label: str | None = None, now: Any = None,
                 retention: int | None = None) -> dict:
        """Save a versioned snapshot (parent_id + content hash)."""
        moment = parse_time(now) or datetime.now(timezone.utc)
        state = self.store.state(now=moment,
                                 stale_after_seconds=
                                 self.stale_after_seconds)
        state["cursor"] = self.cursor()
        digest = self.store.state_hash()
        db = self.store.connection
        with self.store.lock:
            row = db.execute(
                "SELECT snapshot_id FROM twin_entity_snapshots"
                " ORDER BY created_at DESC, snapshot_id DESC LIMIT 1"
            ).fetchone()
            parent_id = row[0] if row else None
            seq = db.execute(
                "SELECT COUNT(*) FROM twin_entity_snapshots"
            ).fetchone()[0] + 1
            snapshot_id = f"etwin-{seq:06d}-{digest[:12]}"
            record = {"snapshot_id": snapshot_id, "parent_id": parent_id,
                      "created_at": time_text(moment), "label": label,
                      "state_hash": digest}
            with db:
                db.execute(
                    "INSERT INTO twin_entity_snapshots (snapshot_id,"
                    " parent_id, created_at, label, state_hash, state_json)"
                    " VALUES (?,?,?,?,?,?)",
                    (snapshot_id, parent_id, record["created_at"], label,
                     digest, json.dumps(state, sort_keys=True,
                                        default=str)))
            if retention is not None:
                record["pruned"] = self.prune_snapshots(retention)
            return record

    def list_snapshots(self, limit: int = 50) -> list[dict]:
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or not 1 <= limit <= 1000:
            raise ValueError("limit must be a whole number 1..1000")
        with self.store.lock:
            rows = self.store.connection.execute(
                "SELECT snapshot_id, parent_id, created_at, label,"
                " state_hash FROM twin_entity_snapshots"
                " ORDER BY created_at, snapshot_id LIMIT ?",
                (limit,)).fetchall()
        return [dict(zip(("snapshot_id", "parent_id", "created_at",
                           "label", "state_hash"), row)) for row in rows]

    def get_snapshot(self, snapshot_id: str) -> dict | None:
        with self.store.lock:
            row = self.store.connection.execute(
                "SELECT snapshot_id, parent_id, created_at, label,"
                " state_hash, state_json FROM twin_entity_snapshots"
                " WHERE snapshot_id = ?", (str(snapshot_id),)).fetchone()
        if row is None:
            return None
        return {"snapshot_id": row[0], "parent_id": row[1],
                "created_at": row[2], "label": row[3],
                "state_hash": row[4], "state": json.loads(row[5])}

    def compare_snapshots(self, before_id: str,
                          after_id: str) -> dict:
        """Before/after comparison of two saved snapshots."""
        before = self.get_snapshot(before_id)
        after = self.get_snapshot(after_id)
        if before is None:
            raise ValueError(f"snapshot {before_id!r} does not exist")
        if after is None:
            raise ValueError(f"snapshot {after_id!r} does not exist")
        result = compare_states(before["state"], after["state"])
        result["from_snapshot_id"] = before_id
        result["to_snapshot_id"] = after_id
        return result

    def configuration_drift(self, registered: Any, *,
                            now: Any = None) -> dict:
        """Registered baseline vs current observed twin drift."""
        from .exposure import configuration_drift
        return configuration_drift(
            registered, self.store, now=now,
            stale_after_seconds=self.stale_after_seconds)

    def prune_snapshots(self, retention: int) -> int:
        """Keep the newest ``retention`` snapshots; return pruned count."""
        if not isinstance(retention, int) or isinstance(retention, bool) \
                or retention < 1:
            raise ValueError("retention must be a whole number >= 1")
        db = self.store.connection
        with self.store.lock, db:
            rows = db.execute(
                "SELECT snapshot_id FROM twin_entity_snapshots"
                " ORDER BY created_at DESC, snapshot_id DESC").fetchall()
            doomed = [r[0] for r in rows[retention:]]
            db.executemany(
                "DELETE FROM twin_entity_snapshots WHERE snapshot_id = ?",
                [(sid,) for sid in doomed])
            return len(doomed)
