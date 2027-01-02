"""Cyber digital twin: an honest read model of the lab range.

The twin combines the asset registry, the lab configuration, stored
events and service health into one state dict. It never probes the
network and never invents infrastructure. Every node, edge, service
and control carries a provenance label:

- ``observed``: recent stored events or a recent health check show it.
- ``configured``: an asset record or the configuration says it should
  exist. This is a plan, not proof that it is running.
- ``inferred``: a relationship we think exists, with the basis written
  down. Inferred is never presented as confirmed.
- ``stale``: it was observed, but the last observation is older than
  ``stale_after_seconds``.
- ``unknown``: we do not know. Unknown fields are ``None`` and are
  listed in ``unknown_fields`` with a reason.

Snapshots of the state can be saved with :class:`TwinStore` and
compared with :func:`diff_states`. :func:`update_twin` applies new
records to a previous state without a full rebuild.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .topology import build_topology, segment_for_role

PROVENANCE_LABELS = ("observed", "configured", "inferred", "stale", "unknown")
# Workspace display labels: registered=configured,
# inferred-unconfirmed=inferred, outdated=stale, and unavailable is
# an unknown node whose recorded status says unreachable.
PROVENANCE_DISPLAY = {
    "observed": "observed", "configured": "registered",
    "inferred": "inferred-unconfirmed", "stale": "outdated",
    "unknown": "unknown",
}
_UNAVAILABLE_STATUSES = ("disconnected", "down", "unavailable",
                         "offline", "never_connected",
                         "not_connected")


def provenance_display(item: Any) -> str:
    if isinstance(item, str):
        return PROVENANCE_DISPLAY.get(item, "unknown")
    if not isinstance(item, dict):
        return "unknown"
    label = str(item.get("provenance") or "unknown")
    status = str(item.get("status") or "").lower()
    if label == "unknown" and status in _UNAVAILABLE_STATUSES:
        return "unavailable"
    return PROVENANCE_DISPLAY.get(label, "unknown")

_ENDPOINT_SOURCES = ("wazuh", "sysmon", "linux")
_NETWORK_SOURCES = ("suricata", "zeek")
# Service registry names that belong to the monitor role in the lab
# design. Matching a service to a monitor node is labelled inferred
# unless the service record names the asset or role itself.
_MONITOR_SERVICE_PREFIXES = (
    "wazuh", "suricata", "zeek", "database", "proxmox", "ai-model",
    "ai_model", "ingestion",
)


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _time_text(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _now(value: Any = None) -> datetime:
    parsed = _parse_time(value)
    return parsed if parsed is not None else datetime.now(timezone.utc)


def _clean_role(value: Any) -> str:
    if not isinstance(value, str):
        return "unknown"
    role = value.strip().lower().replace("-", "_").replace(" ", "_")
    return role or "unknown"


def _is_stale(moment: datetime | None, now: datetime, stale_after: float) -> bool:
    return moment is not None and (now - moment).total_seconds() > stale_after


def _records_from(store: Any, instance_id: str, exercise_id: str | None) -> list[dict]:
    if store is None:
        return []
    if isinstance(store, (list, tuple)):
        records = [r for r in store if isinstance(r, dict)]
    elif hasattr(store, "query"):
        records = []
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
        return records
    else:
        raise ValueError("store must be an EventStore, a list of records, or None")
    return [
        r for r in records
        if r.get("instance_id", instance_id) == instance_id
        and (exercise_id is None or r.get("exercise_id", exercise_id) == exercise_id)
    ]


def _assets_from(platform: Any, instance_id: str) -> list[dict]:
    if platform is None:
        return []
    if isinstance(platform, (list, tuple)):
        return [a for a in platform if isinstance(a, dict)]
    if hasattr(platform, "list_assets"):
        return [a for a in platform.list_assets(instance_id) if isinstance(a, dict)]
    raise ValueError("platform must be a Platform, a list of asset records, or None")


def _normalise_health(adapter_health: Any) -> list[dict]:
    """Accept a dict, a list, or an adapters.health() shaped dict."""
    entries: list[dict] = []
    if adapter_health is None:
        return entries
    if isinstance(adapter_health, dict):
        raw = adapter_health.get("health") or adapter_health.get("services")
        if isinstance(raw, dict):
            raw = [{"name": name, **(v if isinstance(v, dict) else {})}
                   for name, v in raw.items()]
        if isinstance(raw, list):
            entries = [e for e in raw if isinstance(e, dict)]
        elif adapter_health.get("name") or adapter_health.get("component"):
            entries = [adapter_health]
        else:
            entries = [
                {"name": name, **(v if isinstance(v, dict) else {"status": v})}
                for name, v in adapter_health.items()
            ]
    elif isinstance(adapter_health, (list, tuple)):
        entries = [e for e in adapter_health if isinstance(e, dict)]
    else:
        raise ValueError("adapter_health must be a dict, a list, or None")
    normalised = []
    for entry in entries:
        name = str(entry.get("name") or entry.get("component") or "").strip()
        if not name:
            continue
        normalised.append({
            "name": name,
            "status": str(entry.get("status") or "unknown"),
            "detail": str(entry.get("detail") or ""),
            "mock": bool(entry.get("mock")),
            "last_checked": (
                entry.get("last_checked") or entry.get("timestamp")
                or entry.get("checked_at")
            ),
            "role": entry.get("role"),
            "asset_id": entry.get("asset_id") or entry.get("node_id"),
            "host": entry.get("host"),
        })
    return normalised


def _service_provenance(service: dict, now: datetime, stale_after: float) -> str:
    status = str(service.get("status") or "unknown").lower()
    checked = _parse_time(service.get("last_checked"))
    if service.get("mock") or status in ("not_connected", "unavailable", "unknown", ""):
        return "unknown"
    if checked is not None:
        if checked > now:
            # A check time in the future cannot prove the state now.
            return "unknown"
        return "stale" if _is_stale(checked, now, stale_after) else "observed"
    # A registry status with no check time is a configured claim only.
    return "configured"


def _services_from(platform: Any, adapter_health: Any, now: datetime,
                   stale_after: float) -> list[dict]:
    by_name: dict[str, dict] = {}
    if platform is not None and hasattr(platform, "list_services"):
        for service in platform.list_services():
            if isinstance(service, dict) and service.get("name"):
                by_name[str(service["name"])] = dict(service)
    for entry in _normalise_health(adapter_health):
        merged = {**by_name.get(entry["name"], {}), **entry}
        by_name[entry["name"]] = merged
    services = []
    for name in sorted(by_name):
        service = by_name[name]
        provenance = _service_provenance(service, now, stale_after)
        services.append({
            "name": name,
            "status": str(service.get("status") or "unknown"),
            "detail": str(service.get("detail") or ""),
            "mock": bool(service.get("mock")),
            "last_checked": service.get("last_checked"),
            "provenance": provenance,
            "role": _clean_role(service["role"]) if service.get("role") else None,
            "asset_id": service.get("asset_id"),
            "host": service.get("host"),
            "basis": (
                "mock or not connected, so the real state is unknown"
                if provenance == "unknown"
                else "service registry / adapter health record"
            ),
        })
    return services


def _config_controls(config: dict | None) -> list[dict]:
    """Configured controls from the shapes a lab config may carry."""
    controls: list[dict] = []
    if not isinstance(config, dict):
        return controls

    def add(name: Any, role: Any, basis: str) -> None:
        name = str(name or "").strip()
        if name:
            controls.append({
                "name": name,
                "role": _clean_role(role) if role else None,
                "basis": basis,
            })

    for key in ("controls", "security_controls", "agents"):
        value = config.get(key)
        if isinstance(value, dict):
            for name, entry in value.items():
                role = entry.get("role") if isinstance(entry, dict) else None
                add(name, role, f"named in config {key}")
        elif isinstance(value, list):
            for entry in value:
                if isinstance(entry, dict):
                    add(entry.get("name") or entry.get("control"),
                        entry.get("role"), f"named in config {key}")
                else:
                    add(entry, None, f"named in config {key}")
    monitoring = config.get("monitoring")
    if isinstance(monitoring, dict):
        for tool in monitoring.get("tools") or []:
            add(tool, "monitor", "named in config monitoring tools")
    roles = config.get("roles")
    if isinstance(roles, dict):
        for role, entry in roles.items():
            if not isinstance(entry, dict):
                continue
            for key in ("controls", "agents", "tools"):
                value = entry.get(key)
                if isinstance(value, list):
                    for item in value:
                        name = item.get("name") if isinstance(item, dict) else item
                        add(name, role, f"named in config role {role} {key}")
    return controls


def _role_activity(records: list[dict], now: datetime | None = None) -> dict[str, dict]:
    """Per-role event counts, sources and first/last seen times."""
    activity: dict[str, dict] = {}

    def bucket(role: str) -> dict:
        return activity.setdefault(role, {
            "count": 0, "endpoint": 0, "network": 0, "alert": 0,
            "sources": {}, "first_seen": None, "last_seen": None,
            "endpoint_sources": {}, "network_sources": {},
            "clock_skew": False, "future_count": 0,
        })

    def touch(entry: dict, record: dict, kind_key: str) -> None:
        entry["count"] += 1
        entry[kind_key] += 1
        stamp = record.get("timestamp")
        moment = _parse_time(stamp)
        future = bool(now is not None and moment is not None and moment > now)
        if future:
            # Future-dated records are clock skew, not observation:
            # counted, flagged, but they never set last-seen.
            entry["clock_skew"] = True
            entry["future_count"] += 1
        source = str(record.get("source") or "").strip().lower()
        if source:
            entry["sources"][source] = entry["sources"].get(source, 0) + 1
            for key, allowed in (("endpoint_sources", _ENDPOINT_SOURCES),
                                 ("network_sources", _NETWORK_SOURCES)):
                if kind_key == key.split("_")[0] and source in allowed:
                    seen = entry[key].setdefault(
                        source, {"count": 0, "last_seen": None})
                    seen["count"] += 1
                    if moment is not None and not future and (
                            seen["last_seen"] is None
                            or moment > _parse_time(seen["last_seen"])):
                        seen["last_seen"] = stamp
        if moment is not None and not future:
            # Parsed-instant ordering, never text ordering (offsets).
            if entry["first_seen"] is None or moment < _parse_time(
                    entry["first_seen"]):
                entry["first_seen"] = stamp
            if entry["last_seen"] is None or moment > _parse_time(
                    entry["last_seen"]):
                entry["last_seen"] = stamp

    by_id = {}
    for record in records:
        rid = record.get("event_id") or record.get("alert_id")
        if rid:
            by_id[rid] = record
    for record in records:
        kind = record.get("kind")
        if kind == "endpoint_event":
            touch(bucket(_clean_role(record.get("role"))), record, "endpoint")
        elif kind == "network_event":
            for field in ("source_role", "destination_role"):
                touch(bucket(_clean_role(record.get(field))), record, "network")
        elif kind == "security_alert":
            # An alert is only attributed to a role through the events
            # it cites as evidence. No evidence, no attribution.
            roles = set()
            for evidence_id in record.get("evidence_event_ids") or []:
                event = by_id.get(evidence_id)
                if event is None:
                    continue
                if event.get("kind") == "endpoint_event":
                    roles.add(_clean_role(event.get("role")))
                elif event.get("kind") == "network_event":
                    roles.add(_clean_role(event.get("source_role")))
                    roles.add(_clean_role(event.get("destination_role")))
            for role in roles:
                touch(bucket(role), record, "alert")
        elif kind == "monitoring_health":
            role = _clean_role(record.get("role") or "monitor")
            touch(bucket(role), record, "endpoint")
    return activity


def _match_services(services: list[dict], nodes: list[dict]) -> None:
    """Attach services to nodes where the match is defensible."""
    role_counts: dict[str, int] = {}
    for node in nodes:
        role_counts[node["role"]] = role_counts.get(node["role"], 0) + 1
    for service in services:
        matched: list[dict] = []
        basis = None
        assignment = "unknown"
        for node in nodes:
            if service.get("asset_id") and service["asset_id"] == node["id"]:
                matched, basis, assignment = [node], "service names this asset", "observed"
                break
            if service.get("host") and node.get("host") == service["host"]:
                matched, basis, assignment = [node], "service host matches asset host", "observed"
                break
        if not matched and service.get("role"):
            candidates = [n for n in nodes if n["role"] == service["role"]]
            if len(candidates) == 1:
                matched = candidates
                basis = "service names this role and only one node has it"
                assignment = "configured"
        if not matched:
            name = service["name"].lower()
            for node in nodes:
                if name in (node["id"].lower(), node["label"].lower(),
                            str(node.get("host") or "").lower(), node["role"]):
                    matched, basis, assignment = [node], "service name matches node", "inferred"
                    break
        if not matched and service["name"].lower().startswith(_MONITOR_SERVICE_PREFIXES):
            candidates = [n for n in nodes if n["role"] == "monitor"]
            if len(candidates) == 1:
                matched = candidates
                basis = ("monitor services run on the monitor role in the "
                         "lab design; the record does not name the host")
                assignment = "inferred"
        service["node_ids"] = [n["id"] for n in matched]
        service["match_basis"] = basis
        service["assignment_provenance"] = assignment if matched else "unknown"
        for node in matched:
            node["services"].append({
                "name": service["name"],
                "status": service["status"],
                "provenance": service["provenance"],
                "last_checked": service["last_checked"],
                "match_basis": basis,
                "assignment_provenance": assignment,
            })


def _add_control(node: dict, control: dict) -> None:
    for existing in node["controls"]:
        if existing["name"].lower() == control["name"].lower():
            if control["provenance"] == "observed" and existing["provenance"] != "observed":
                existing.update(control)
                existing["configured"] = True
            elif control["provenance"] == "configured":
                existing["configured"] = True
            return
    node["controls"].append(control)


def _record_identity(record: dict) -> str:
    """Stable identity for idempotent update application."""
    rid = record.get("event_id") or record.get("alert_id") or record.get("id")
    if rid:
        return f"{record.get('kind') or 'record'}:{rid}"
    return "hash:" + hashlib.sha256(
        json.dumps(record, sort_keys=True, default=str).encode()
    ).hexdigest()


def _is_tombstone_asset(asset: dict) -> bool:
    return str(asset.get("status") or "").strip().lower() in (
        "deleted", "tombstone", "tombstoned") or bool(
        asset.get("deleted") or asset.get("tombstone"))


def build_twin(
    platform: Any = None,
    store: Any = None,
    instance_id: str = "PTI-01",
    exercise_id: str | None = None,
    config: dict | None = None,
    now: Any = None,
    stale_after_seconds: float = 900,
    adapter_health: Any = None,
) -> dict:
    """Build the digital twin state for one lab instance.

    ``platform`` is a Platform or asset list, ``store`` an EventStore
    or record list. ``now`` may be a datetime or ISO text (for tests
    and replay). Nothing is probed; only stored records are read.
    """
    if not isinstance(instance_id, str) or not instance_id.strip():
        raise ValueError("instance_id must be non-empty text")
    if config is not None and not isinstance(config, dict):
        raise ValueError("config must be an object or None")
    if (not isinstance(stale_after_seconds, (int, float))
            or isinstance(stale_after_seconds, bool) or stale_after_seconds <= 0):
        raise ValueError("stale_after_seconds must be a positive number")
    moment = _now(now)
    all_assets = _assets_from(platform, instance_id)
    # Deleted assets become tombstones: they do not reappear as
    # nodes or placeholders, and update_twin honours the tombstone.
    tombstones = [{
        "asset_id": str(a.get("asset_id") or a.get("id") or ""),
        "role": _clean_role(a.get("role")),
        "status": "deleted",
        "deleted_at": a.get("deleted_at") or a.get("updated_at"),
    } for a in all_assets if _is_tombstone_asset(a)]
    assets = [a for a in all_assets if not _is_tombstone_asset(a)]
    records = _records_from(store, instance_id, exercise_id)
    network_records = [r for r in records if r.get("kind") == "network_event"]
    topology = build_topology(assets, network_records,
                              instance_id=instance_id, config=config)
    activity = _role_activity(records, moment)
    services = _services_from(platform, adapter_health, moment, stale_after_seconds)
    configured_controls = _config_controls(config)
    notes = list(topology["source_notes"])

    raw_nodes = [n for n in topology["nodes"] if n["kind"] != "segment"]
    role_counts: dict[str, int] = {}
    for node in raw_nodes:
        role_counts[node["role"]] = role_counts.get(node["role"], 0) + 1

    nodes: list[dict] = []
    for raw in raw_nodes:
        role = raw["role"]
        seen = activity.get(role, {})
        last_seen = seen.get("last_seen")
        last_moment = _parse_time(last_seen)
        # Health records matched to this node by asset, host or role.
        health_entries = [
            s for s in services
            if s.get("asset_id") == raw["id"]
            or (s.get("host") and raw.get("host") and s["host"] == raw["host"])
            or (s.get("role") == role and role_counts.get(role) == 1)
            or (role == "monitor" and role_counts.get(role) == 1
                and s["name"].lower().startswith(_MONITOR_SERVICE_PREFIXES)
                and s.get("provenance") in ("observed", "stale"))
        ]
        health_moments = [(_parse_time(s.get("last_checked")), s)
                          for s in health_entries]
        health_moments = [(m, s) for m, s in health_moments
                          if m is not None and m <= moment]
        health_last = max((m for m, _ in health_moments), default=None)
        if health_last is not None and (last_moment is None or health_last > last_moment):
            last_moment = health_last
            last_seen = _time_text(health_last)

        placeholder = raw["kind"] == "role" and raw["source"] in (
            "observed_events", "configured_role")
        # Role activity names a role, not an asset. When several
        # assets share the role and no asset-specific health check
        # backs this node, attribution is role-scoped/inferred --
        # never observed/high for every asset at once.
        role_scope = bool(
            raw["kind"] in ("asset", "firewall")
            and role_counts.get(role, 0) > 1
            and not (health_last is not None and not _is_stale(
                health_last, moment, stale_after_seconds))
            and seen.get("count"))
        clock_skew = bool(seen.get("clock_skew"))
        if last_moment is not None and last_moment > moment:
            provenance = ("configured" if raw["source"] in
                          ("asset", "config") else "unknown")
            clock_skew = True
            last_seen, last_moment = None, None
        elif last_moment is not None and _is_stale(
                last_moment, moment, stale_after_seconds):
            provenance = "stale"
        elif last_moment is not None and role_scope:
            provenance = "inferred"
        elif last_moment is not None:
            provenance = "observed"
        elif raw["source"] in ("asset", "config", "configured_role"):
            provenance = "configured"
        else:
            provenance = "unknown"

        if health_moments:
            latest = max(health_moments, key=lambda pair: pair[0])[1]
            health = {
                "status": latest["status"],
                "provenance": latest["provenance"],
                "last_seen": latest.get("last_checked"),
                "detail": latest.get("detail") or "from service health record",
            }
        elif last_moment is not None:
            health = {
                "status": "unknown",
                "provenance": "stale" if provenance == "stale" else "unknown",
                "last_seen": last_seen,
                "detail": ("events were stored for this role, but no health "
                           "check is recorded, so health is unknown"
                           + ("; several assets share the role, so the "
                              "events are role-scoped, not asset proof"
                              if role_scope else "")
                           + ("; future-dated records indicate clock skew"
                              if clock_skew else "")),
            }
        elif raw["source"] in ("asset", "config"):
            health = {
                "status": raw.get("status") or "unknown",
                "provenance": "configured",
                "last_seen": None,
                "detail": "status comes from the asset/config record only",
            }
        else:
            health = {
                "status": "unknown", "provenance": "unknown",
                "last_seen": None, "detail": "no health information recorded",
            }

        os_value = raw.get("operating_system")
        if not os_value or str(os_value).lower() == "unknown":
            os_value, os_provenance = None, "unknown"
        else:
            os_provenance = "configured"
        address = raw.get("address") or None
        host = raw.get("host") or None

        node = {
            "id": raw["id"],
            "asset_id": raw["id"] if raw["kind"] == "asset" else None,
            "label": raw["label"],
            "kind": raw["kind"],
            "role": role,
            "segment": raw["segment"],
            "status": raw.get("status") or "unknown",
            "address": address,
            "host": host,
            "operating_system": os_value,
            "os_provenance": os_provenance,
            "source": raw["source"],
            "provenance": provenance,
            "placeholder": placeholder,
            "last_seen": last_seen,
            "first_seen": seen.get("first_seen"),
            "last_seen_scope": (
                None if last_seen is None
                else "asset" if role_counts.get(role) == 1 else "role"
            ),
            "health": health,
            "services": [],
            "agents": [],
            "controls": [],
            "role_scope": role_scope,
            "clock_skew": clock_skew,
            "event_counts": {
                "total": seen.get("count", 0),
                "endpoint": seen.get("endpoint", 0),
                "network": seen.get("network", 0),
                "alert": seen.get("alert", 0),
            },
            # Counts are role-level whenever the role is shared;
            # the asset-level count is then honestly unknown.
            "event_counts_scope": "role" if role_scope else "asset",
            "role_event_counts": {
                "total": seen.get("count", 0),
                "endpoint": seen.get("endpoint", 0),
                "network": seen.get("network", 0),
                "alert": seen.get("alert", 0),
            },
            "asset_event_counts": None if role_scope else {
                "total": seen.get("count", 0),
                "endpoint": seen.get("endpoint", 0),
                "network": seen.get("network", 0),
                "alert": seen.get("alert", 0),
            },
            "event_sources": sorted(seen.get("sources", {})),
            "unknown_fields": [],
            "unknown_reasons": {},
            "confidence": (
                "high" if provenance == "observed" and not placeholder
                and not role_scope and not clock_skew
                else "medium" if provenance in ("observed", "configured",
                                                "stale") and not role_scope
                else "low"
            ),
        }
        nodes.append(node)

    _match_services(services, nodes)
    by_role: dict[str, list[dict]] = {}
    for node in nodes:
        by_role.setdefault(node["role"], []).append(node)

    # Observed endpoint agents, from endpoint event sources per role.
    for role, seen in activity.items():
        for source, info in sorted(seen.get("endpoint_sources", {}).items()):
            stamp = _parse_time(info.get("last_seen"))
            provenance = (
                "unknown" if stamp is None or stamp > moment
                else "stale" if _is_stale(stamp, moment, stale_after_seconds)
                else "observed"
            )
            control = {
                "name": f"{source} endpoint agent",
                "type": "endpoint_agent",
                "source": source,
                "provenance": provenance,
                "configured": False,
                "last_seen": info.get("last_seen"),
                "event_count": info["count"],
                "basis": f"{info['count']} endpoint event(s) from {source} "
                         f"for the {role} role",
                "assignment_provenance": (
                    "observed" if len(by_role.get(role, [])) == 1 else "inferred"
                ),
                "scope": "asset" if len(by_role.get(role, [])) == 1 else "role",
                "event_count_scope": (
                    "asset" if len(by_role.get(role, [])) == 1 else "role"),
                "clock_skew": bool(stamp is not None and stamp > moment),
            }
            for node in by_role.get(role, []):
                _add_control(node, dict(control))
    # Observed network sensors. The sensor host is not recorded in the
    # events, so it is attached to the monitor role as inferred
    # placement, and always listed at range level.
    range_controls: list[dict] = []
    sensor_sources: dict[str, dict] = {}
    for seen in activity.values():
        for source, info in seen.get("network_sources", {}).items():
            merged = sensor_sources.setdefault(
                source, {"count": 0, "last_seen": None})
            merged["count"] += info["count"]
            if info.get("last_seen") and (
                    merged["last_seen"] is None
                    or _parse_time(info["last_seen"])
                    > _parse_time(merged["last_seen"])):
                merged["last_seen"] = info["last_seen"]
    for source, info in sorted(sensor_sources.items()):
        stamp = _parse_time(info.get("last_seen"))
        control = {
            "name": f"{source} network sensor",
            "type": "network_sensor",
            "source": source,
            "provenance": (
                "unknown" if stamp is None or stamp > moment
                else "stale" if _is_stale(stamp, moment, stale_after_seconds)
                else "observed"
            ),
            "configured": False,
            "last_seen": info.get("last_seen"),
            "event_count": info["count"],
            "event_count_scope": "role",
            "scope": "role",
            "clock_skew": bool(stamp is not None and stamp > moment),
            "basis": f"network events from {source} are stored; the "
                     "sensor host itself is not recorded",
            "assignment_provenance": "inferred",
        }
        range_controls.append(dict(control))
        for node in by_role.get("monitor", []):
            _add_control(node, dict(control))
    # Configured controls from the lab configuration.
    for entry in configured_controls:
        control = {
            "name": entry["name"],
            "type": "configured_control",
            "source": None,
            "provenance": "configured",
            "configured": True,
            "last_seen": None,
            "event_count": 0,
            "basis": entry["basis"] + "; configured is not proof it runs",
            "assignment_provenance": "configured",
            "scope": "role",
            "event_count_scope": "role",
        }
        targets = by_role.get(entry["role"], []) if entry["role"] else []
        if targets:
            for node in targets:
                _add_control(node, dict(control))
        else:
            range_controls.append(dict(control))

    for node in nodes:
        node["agents"] = [c for c in node["controls"]
                          if c["type"] in ("endpoint_agent", "network_sensor")]
        unknowns: dict[str, str] = {}
        if node["operating_system"] is None:
            unknowns["operating_system"] = "no operating system is recorded"
        if node["address"] is None:
            unknowns["address"] = "no address is recorded"
        if node["host"] is None:
            unknowns["host"] = "no host name is recorded"
        if node["last_seen"] is None:
            unknowns["last_seen"] = "no events or health checks are stored for this role"
        elif node["last_seen_scope"] == "role":
            unknowns["asset_last_seen"] = (
                "events name the role, not this asset, and several nodes "
                "share the role")
        if node["health"]["status"] == "unknown":
            unknowns["health"] = node["health"]["detail"]
        if not node["services"]:
            unknowns["services"] = "no service record matched this node"
        if not node["controls"]:
            unknowns["controls"] = (
                "no agent or control is observed or configured for this node")
        if node.get("clock_skew"):
            unknowns["clock_skew"] = (
                "future-dated records for this role indicate clock "
                "skew; they are not counted as observed")
        if node.get("role_scope"):
            unknowns["asset_event_counts"] = (
                "event counts are role-level; several assets share "
                "the role and asset-level counts are unknown")
        if node["placeholder"]:
            unknowns["asset_identity"] = (
                "this role was seen in events but no asset is registered for it")
        node["unknown_reasons"] = unknowns
        node["unknown_fields"] = [
            {"field": field, "reason": reason, "provenance": "unknown"}
            for field, reason in sorted(unknowns.items())
        ]

    edges: list[dict] = []
    for raw in topology["edges"]:
        if raw["kind"] == "configured_and_observed":
            provenance, confidence = "observed", "high"
            basis = "configured lab path and stored network events both support it"
        elif raw["kind"] == "observed":
            provenance, confidence = "observed", "high"
            basis = f"{raw['count']} stored network event(s) for this role pair"
        else:
            provenance, confidence = "configured", "medium"
            basis = "intended lab path from the design; no traffic is stored for it"
        edges.append({
            **raw,
            "provenance": provenance,
            "inferred": False,
            "confirmed": provenance == "observed",
            "confidence": confidence,
            "basis": basis,
        })
    existing_pairs = {(e["source"], e["target"]) for e in edges}

    def add_inferred(source_node: dict, target_node: dict, label: str,
                     basis: str, confidence: str, last_seen: Any) -> None:
        pair = (source_node["id"], target_node["id"])
        if pair in existing_pairs or source_node["id"] == target_node["id"]:
            return
        existing_pairs.add(pair)
        edges.append({
            "id": f"{pair[0]}->{pair[1]}",
            "source": pair[0], "target": pair[1],
            "source_role": source_node["role"],
            "target_role": target_node["role"],
            "kind": "inferred",
            "configured": False, "observed": False, "inferred": True,
            "confirmed": False,
            "label": label,
            "count": 0, "ports": [], "protocols": [],
            "first_seen": None, "last_seen": last_seen,
            "via": None,
            "provenance": "inferred",
            "confidence": confidence,
            "basis": basis,
        })

    monitors = by_role.get("monitor", [])
    if len(monitors) == 1:
        monitor = monitors[0]
        for role, seen in sorted(activity.items()):
            if role == "monitor":
                continue
            targets = by_role.get(role, [])
            if len(targets) != 1:
                continue
            endpoint = seen.get("endpoint_sources", {})
            if endpoint:
                sources = ", ".join(sorted(endpoint))
                total = sum(i["count"] for i in endpoint.values())
                add_inferred(
                    monitor, targets[0],
                    f"Monitor observes {role} (inferred)",
                    f"{total} endpoint event(s) from {sources} for the "
                    f"{role} role reached the store, so the monitor is "
                    "inferred to observe it; this link itself was not "
                    "directly recorded",
                    "medium" if total >= 3 else "low",
                    seen.get("last_seen"),
                )
            elif seen.get("network_sources"):
                sources = ", ".join(sorted(seen["network_sources"]))
                add_inferred(
                    monitor, targets[0],
                    f"Monitor observes {role} traffic (inferred)",
                    f"network events from {sources} involve the {role} "
                    "role, so a sensor reporting to the monitor is "
                    "inferred; this link itself was not directly recorded",
                    "low",
                    seen.get("last_seen"),
                )

    segments = []
    node_by_id = {n["id"]: n for n in nodes}
    for segment in topology["segments"]:
        members = [node_by_id[i] for i in segment["node_ids"] if i in node_by_id]
        provenances = [m["provenance"] for m in members]
        if "observed" in provenances:
            provenance = "observed"
        elif provenances and all(p == "stale" for p in provenances):
            provenance = "stale"
        elif "configured" in provenances or "stale" in provenances:
            provenance = "configured"
        else:
            provenance = "unknown"
        subnet = segment.get("subnet") or None
        segments.append({
            "id": segment["id"],
            "label": segment["label"],
            "subnet": subnet,
            "subnet_provenance": "configured" if subnet else "unknown",
            "node_ids": segment["node_ids"],
            "provenance": provenance,
            "unknown_fields": (
                [] if subnet else
                [{"field": "subnet", "reason": "no subnet is configured",
                  "provenance": "unknown"}]
            ),
        })

    # Range-level controls: node controls plus unattached ones.
    controls_by_key: dict[tuple, dict] = {}
    for control in range_controls:
        key = (control["name"].lower(), control["provenance"])
        controls_by_key.setdefault(key, {**control, "node_ids": []})
    for node in nodes:
        for control in node["controls"]:
            key = (control["name"].lower(), control["provenance"])
            entry = controls_by_key.setdefault(key, {**control, "node_ids": []})
            if node["id"] not in entry["node_ids"]:
                entry["node_ids"].append(node["id"])
    controls = sorted(controls_by_key.values(),
                      key=lambda c: (c["name"].lower(), c["provenance"]))

    if not records:
        notes.append(
            "No stored events were read, so nothing in this twin is "
            "observed; configured nodes are a plan only.")
    if any(n["provenance"] == "stale" for n in nodes):
        notes.append(
            f"Stale means the last observation is older than "
            f"{int(stale_after_seconds)} seconds.")
    if any(e["provenance"] == "inferred" for e in edges):
        notes.append(
            "Inferred edges are a reasoned guess with the basis shown; "
            "they are not confirmed links.")

    state = {
        "instance_id": instance_id,
        "exercise_id": exercise_id,
        "generated_at": _time_text(moment),
        "stale_after_seconds": stale_after_seconds,
        "nodes": nodes,
        "edges": sorted(edges, key=lambda e: (e["source"], e["target"])),
        "segments": segments,
        "services": services,
        "controls": controls,
        "summary": {},
        "source_notes": notes,
        "tombstones": tombstones,
        "applied_record_ids": sorted(
            {_record_identity(r) for r in records}),
    }
    state["summary"] = _summarise(state, record_count=len(records))
    return state


def _summarise(state: dict, record_count: int | None = None) -> dict:
    nodes = state.get("nodes", [])
    edges = state.get("edges", [])

    def counts(items: list[dict]) -> dict:
        result = {label: 0 for label in PROVENANCE_LABELS}
        for item in items:
            label = item.get("provenance", "unknown")
            result[label] = result.get(label, 0) + 1
        return result

    unknown_total = sum(len(n.get("unknown_fields", [])) for n in nodes)
    previous = state.get("summary") or {}
    return {
        "node_count": len(nodes),
        "edge_count": len(edges),
        "segment_count": len(state.get("segments", [])),
        "service_count": len(state.get("services", [])),
        "control_count": len(state.get("controls", [])),
        "record_count": (
            record_count if record_count is not None
            else previous.get("record_count", 0)
        ),
        "nodes_by_provenance": counts(nodes),
        "nodes_by_provenance_display": {
            label: sum(1 for n in nodes
                       if provenance_display(n) == label)
            for label in ("observed", "registered",
                          "inferred-unconfirmed", "outdated",
                          "unavailable", "unknown")},
        "representation": {
            "physical_or_asset_nodes": sum(
                1 for n in nodes if n.get("kind") in ("asset", "firewall")),
            "role_placeholders": sum(
                1 for n in nodes if n.get("placeholder")),
            "segments": len(state.get("segments", [])),
            "services": len(state.get("services", [])),
            "controls": len(state.get("controls", [])),
            "agents": sum(len(n.get("agents", [])) for n in nodes),
            "operating_systems_known": sum(
                1 for n in nodes if n.get("operating_system")),
            "operating_systems_unavailable": sum(
                1 for n in nodes if not n.get("operating_system")),
            "dependencies": sum(
                1 for e in edges if e.get("kind") in (
                    "depends_on", "hosted_on", "member_of")),
        },
        "edges_by_provenance": counts(edges),
        "services_by_provenance": counts(state.get("services", [])),
        "controls_by_provenance": counts(state.get("controls", [])),
        "stale_nodes": [n["id"] for n in nodes if n.get("provenance") == "stale"],
        "unknown_field_count": unknown_total,
        "nodes_with_unknown_fields": [
            n["id"] for n in nodes if n.get("unknown_fields")
        ],
    }


def update_twin(
    previous_state: dict,
    new_records: Any,
    now: Any = None,
    stale_after_seconds: float = 900,
) -> dict:
    """Apply new records to a twin state. Pure: input is not changed.

    Endpoint, network and alert records update last-seen times,
    provenance, event counts, observed agents/sensors and observed
    edges. Nodes that were observed and are now older than the stale
    threshold become ``stale``. A role seen for the first time gets a
    placeholder node labelled as such; no asset is invented.
    """
    if not isinstance(previous_state, dict):
        raise ValueError("previous_state must be a twin state object")
    if isinstance(new_records, dict):
        records = [new_records]
    elif isinstance(new_records, (list, tuple)):
        records = [r for r in new_records if isinstance(r, dict)]
    else:
        raise ValueError("new_records must be a record or a list of records")
    state = copy.deepcopy(previous_state)
    moment = _now(now)
    # Idempotency: records already applied (by stable identity) are
    # skipped, so re-applying the same batch changes nothing.
    applied = set(state.get("applied_record_ids") or [])
    fresh_records = []
    for record in records:
        identity = _record_identity(record)
        if identity in applied:
            continue
        applied.add(identity)
        fresh_records.append(record)
    records = fresh_records
    # Parsed-timestamp order (offsets honoured), stable for ties.
    records.sort(key=lambda r: (
        _parse_time(r.get("timestamp")) is None,
        _parse_time(r.get("timestamp")) or moment))
    tombstones = list(state.get("tombstones") or [])
    tombstoned_roles = {t.get("role") for t in tombstones
                        if isinstance(t, dict)}
    state.setdefault("nodes", [])
    state.setdefault("edges", [])
    state.setdefault("segments", [])
    state.setdefault("services", [])
    state.setdefault("controls", [])
    nodes_by_role: dict[str, list[dict]] = {}
    for node in state["nodes"]:
        nodes_by_role.setdefault(node.get("role", "unknown"), []).append(node)

    def ensure_role_node(role: str) -> dict | None:
        existing = nodes_by_role.get(role)
        if not existing and role in tombstoned_roles:
            # A deleted asset's role does not reappear as a fresh
            # placeholder from later role-scoped records.
            return None
        if existing:
            return existing[0] if len(existing) == 1 else _role_placeholder(state, nodes_by_role, role)
        node = {
            "id": f"role:{role}", "asset_id": None,
            "label": f"{role.replace('_', ' ')} (seen in events, no asset registered)",
            "kind": "role", "role": role, "segment": segment_for_role(role),
            "status": "unknown", "address": None, "host": None,
            "operating_system": None, "os_provenance": "unknown",
            "source": "observed_events", "provenance": "unknown",
            "placeholder": True, "last_seen": None, "first_seen": None,
            "last_seen_scope": None,
            "health": {"status": "unknown", "provenance": "unknown",
                       "last_seen": None,
                       "detail": "no health information recorded"},
            "services": [], "agents": [], "controls": [],
            "event_counts": {"total": 0, "endpoint": 0, "network": 0, "alert": 0},
            "event_sources": [], "unknown_fields": [], "unknown_reasons": {},
            "confidence": "low",
        }
        state["nodes"].append(node)
        nodes_by_role.setdefault(role, []).append(node)
        segment_id = node["segment"]
        for segment in state["segments"]:
            if segment["id"] == segment_id:
                if node["id"] not in segment["node_ids"]:
                    segment["node_ids"].append(node["id"])
                break
        else:
            state["segments"].append({
                "id": segment_id,
                "label": f"{segment_id.replace('_', ' ')} segment",
                "subnet": None, "subnet_provenance": "unknown",
                "node_ids": [node["id"]], "provenance": "unknown",
                "unknown_fields": [{"field": "subnet",
                                    "reason": "no subnet is configured",
                                    "provenance": "unknown"}],
            })
        return node

    def touch_node(node: dict, record: dict, kind_key: str) -> None:
        counts = node.setdefault(
            "event_counts", {"total": 0, "endpoint": 0, "network": 0, "alert": 0})
        counts["total"] = counts.get("total", 0) + 1
        counts[kind_key] = counts.get(kind_key, 0) + 1
        source = str(record.get("source") or "").strip().lower()
        if source and source not in node.setdefault("event_sources", []):
            node["event_sources"].append(source)
            node["event_sources"].sort()
        stamp = record.get("timestamp")
        stamp_at = _parse_time(stamp)
        if stamp_at is not None and stamp_at > moment:
            node["clock_skew"] = True
        elif stamp_at is not None:
            if node.get("first_seen") is None or stamp_at < _parse_time(
                    node["first_seen"]):
                node["first_seen"] = stamp
            if node.get("last_seen") is None or stamp_at > _parse_time(
                    node["last_seen"]):
                node["last_seen"] = stamp
            node["last_seen_scope"] = (
                "asset" if len(nodes_by_role.get(node["role"], [])) == 1
                else "role")

    activity = _role_activity(records, moment)

    def role_targets(role: str) -> list[dict]:
        """Nodes a role-scoped record may be attributed to.

        Several assets sharing a role: only the role placeholder
        carries the counts; assets are flagged role-scoped instead
        of each claiming the full role activity.
        """
        nodes = list(nodes_by_role.get(role, []))
        assets = [n for n in nodes if n.get("kind") in ("asset", "firewall")]
        if len(assets) > 1:
            for node in assets:
                node["role_scope"] = True
                node["event_counts_scope"] = "role"
                node["asset_event_counts"] = None
            placeholder = ensure_role_node(role)
            return [placeholder] if placeholder is not None else []
        if nodes:
            return nodes
        node = ensure_role_node(role)
        return [node] if node is not None else []

    for record in records:
        kind = record.get("kind")
        if kind in ("asset_deleted", "asset_tombstone", "tombstone") or (
                kind == "asset" and _is_tombstone_asset(record)):
            asset_id = str(record.get("asset_id") or record.get("id") or "")
            role = _clean_role(record.get("role"))
            removed = [n for n in state["nodes"]
                       if asset_id and n.get("id") == asset_id]
            for node in removed:
                state["nodes"].remove(node)
                nodes_by_role[node["role"]] = [
                    n for n in nodes_by_role.get(node["role"], [])
                    if n is not node]
                role = node["role"]
                for segment in state["segments"]:
                    if node["id"] in segment.get("node_ids", []):
                        segment["node_ids"].remove(node["id"])
            state["edges"] = [e for e in state["edges"]
                              if e.get("source") != asset_id
                              and e.get("target") != asset_id]
            tombstone = {"asset_id": asset_id, "role": role,
                         "status": "deleted",
                         "deleted_at": record.get("timestamp")
                         or record.get("deleted_at")}
            if tombstone not in tombstones:
                tombstones.append(tombstone)
            tombstoned_roles.add(role)
            continue
        if kind == "endpoint_event":
            role = _clean_role(record.get("role"))
            for node in role_targets(role):
                touch_node(node, record, "endpoint")
        elif kind == "network_event":
            source_role = _clean_role(record.get("source_role"))
            dest_role = _clean_role(record.get("destination_role"))
            source_node = ensure_role_node(source_role)
            dest_node = ensure_role_node(dest_role)
            if source_node is None or dest_node is None:
                continue
            for node in {id(source_node): source_node,
                         id(dest_node): dest_node}.values():
                touch_node(node, record, "network")
            edge_id = f"{source_node['id']}->{dest_node['id']}"
            edge = next((e for e in state["edges"] if e.get("id") == edge_id), None)
            if edge is None:
                edge = {
                    "id": edge_id, "source": source_node["id"],
                    "target": dest_node["id"], "source_role": source_role,
                    "target_role": dest_role, "kind": "observed",
                    "configured": False, "observed": True, "inferred": False,
                    "confirmed": True, "label": "Observed network traffic",
                    "count": 0, "ports": [], "protocols": [],
                    "first_seen": None, "last_seen": None, "via": None,
                    "provenance": "observed", "confidence": "high",
                    "basis": "stored network event(s) for this role pair",
                }
                state["edges"].append(edge)
            stamp_at = _parse_time(record.get("timestamp"))
            if stamp_at is not None and stamp_at > moment:
                edge["clock_skew"] = True
                if not edge.get("count"):
                    edge["observed"] = False
                    edge["confirmed"] = False
                    edge["provenance"] = "unknown"
                    edge["confidence"] = "low"
            else:
                edge["observed"] = True
                edge["confirmed"] = True
                edge["provenance"] = "observed"
                edge["confidence"] = "high"
            edge["kind"] = (
                "configured_and_observed" if edge.get("configured")
                and edge.get("observed") else
                "observed" if edge.get("observed") else "configured"
                if edge.get("configured") else "unknown")
            edge["count"] = edge.get("count", 0) + 1
            port = record.get("destination_port")
            if isinstance(port, int) and not isinstance(port, bool):
                edge["ports"] = sorted(set(edge.get("ports", [])) | {port})
            protocol = record.get("protocol")
            if isinstance(protocol, str) and protocol.strip():
                edge["protocols"] = sorted(
                    set(edge.get("protocols", [])) | {protocol.strip()})
            stamp = record.get("timestamp")
            stamp_at = _parse_time(stamp)
            if stamp_at is not None and stamp_at <= moment:
                if edge.get("first_seen") is None or stamp_at < _parse_time(
                        edge["first_seen"]):
                    edge["first_seen"] = stamp
                if edge.get("last_seen") is None or stamp_at > _parse_time(
                        edge["last_seen"]):
                    edge["last_seen"] = stamp
        elif kind == "security_alert":
            # Alert counts are applied once below from activity, so a
            # single alert is not counted once per record loop pass.
            pass
        elif kind == "monitoring_health":
            role = _clean_role(record.get("role") or "monitor")
            for node in role_targets(role):
                touch_node(node, record, "endpoint")
                stamp = _parse_time(record.get("timestamp"))
                node["health"] = {
                    "status": str(record.get("status") or "unknown"),
                    "provenance": (
                        "unknown" if stamp is None or stamp > moment
                        else "stale" if _is_stale(
                            stamp, moment, stale_after_seconds)
                        else "observed"),
                    "last_seen": record.get("timestamp"),
                    "detail": str(record.get("detail") or "monitoring health record"),
                }

    # Alert attribution through cited evidence, counted once.
    for role, seen in activity.items():
        if seen.get("alert"):
            for node in role_targets(role):
                counts = node.setdefault(
                    "event_counts",
                    {"total": 0, "endpoint": 0, "network": 0, "alert": 0})
                counts["alert"] = counts.get("alert", 0) + seen["alert"]
                counts["total"] = counts.get("total", 0) + seen["alert"]
                stamp = seen.get("last_seen")
                if stamp and (node.get("last_seen") is None
                              or _parse_time(stamp)
                              > _parse_time(node["last_seen"])):
                    node["last_seen"] = stamp

    # Observed agents/sensors from the new records.
    for role, seen in activity.items():
        for source, info in sorted(seen.get("endpoint_sources", {}).items()):
            stamp = _parse_time(info.get("last_seen"))
            for node in role_targets(role):
                _add_control(node, {
                    "name": f"{source} endpoint agent", "type": "endpoint_agent",
                    "source": source,
                    "provenance": (
                        "unknown" if stamp is None or stamp > moment
                        else "stale" if _is_stale(
                            stamp, moment, stale_after_seconds)
                        else "observed"),
                    "event_count_scope": "role", "scope": "role",
                    "clock_skew": bool(stamp is not None and stamp > moment),
                    "configured": False, "last_seen": info.get("last_seen"),
                    "event_count": info["count"],
                    "basis": f"endpoint event(s) from {source} for the {role} role",
                    "assignment_provenance": (
                        "observed" if len(nodes_by_role.get(role, [])) == 1
                        else "inferred"),
                })
        for source, info in sorted(seen.get("network_sources", {}).items()):
            stamp = _parse_time(info.get("last_seen"))
            for node in nodes_by_role.get("monitor", []):
                _add_control(node, {
                    "name": f"{source} network sensor", "type": "network_sensor",
                    "source": source,
                    "provenance": (
                        "unknown" if stamp is None or stamp > moment
                        else "stale" if _is_stale(
                            stamp, moment, stale_after_seconds)
                        else "observed"),
                    "event_count_scope": "role", "scope": "role",
                    "clock_skew": bool(stamp is not None and stamp > moment),
                    "configured": False, "last_seen": info.get("last_seen"),
                    "event_count": info["count"],
                    "basis": f"network events from {source} are stored; the "
                             "sensor host itself is not recorded",
                    "assignment_provenance": "inferred",
                })

    for node in state["nodes"]:
        node["agents"] = [c for c in node.get("controls", [])
                          if c.get("type") in ("endpoint_agent", "network_sensor")]
        last = _parse_time(node.get("last_seen"))
        if last is not None and last > moment:
            node["clock_skew"] = True
            node["provenance"] = (
                "configured" if node.get("source") in ("asset", "config")
                else "unknown")
            node["confidence"] = "low"
        elif last is not None:
            node["provenance"] = (
                "stale" if _is_stale(last, moment, stale_after_seconds)
                else "inferred" if node.get("role_scope")
                else "observed")
            node["confidence"] = (
                "high" if node["provenance"] == "observed"
                and not node.get("placeholder")
                and not node.get("role_scope")
                and not node.get("clock_skew")
                else "medium" if node["provenance"] in (
                    "observed", "configured", "stale")
                and not node.get("role_scope")
                else "low")
            if node.get("health", {}).get("status") == "unknown":
                node["health"]["provenance"] = (
                    "stale" if node["provenance"] == "stale" else "unknown")
                node["health"]["last_seen"] = node.get("last_seen")
        # Refresh unknown fields that the new records may have closed.
        unknowns = dict(node.get("unknown_reasons") or {})
        if node.get("last_seen") is not None:
            unknowns.pop("last_seen", None)
        if node.get("controls"):
            unknowns.pop("controls", None)
        if node.get("health", {}).get("status") != "unknown":
            unknowns.pop("health", None)
        node["unknown_reasons"] = unknowns
        node["unknown_fields"] = [
            {"field": field, "reason": reason, "provenance": "unknown"}
            for field, reason in sorted(unknowns.items())
        ]

    controls_by_key: dict[tuple, dict] = {}
    for control in state.get("controls", []):
        key = (str(control.get("name", "")).lower(), control.get("provenance"))
        controls_by_key.setdefault(key, {**control, "node_ids": list(control.get("node_ids", []))})
    for node in state["nodes"]:
        for control in node.get("controls", []):
            key = (control["name"].lower(), control["provenance"])
            entry = controls_by_key.setdefault(key, {**control, "node_ids": []})
            if node["id"] not in entry["node_ids"]:
                entry["node_ids"].append(node["id"])
    state["controls"] = sorted(controls_by_key.values(),
                                key=lambda c: (c["name"].lower(), c["provenance"]))
    state["generated_at"] = _time_text(moment)
    state["stale_after_seconds"] = stale_after_seconds
    previous_count = (previous_state.get("summary") or {}).get("record_count", 0)
    state["summary"] = _summarise(state, record_count=previous_count + len(records))
    state["applied_record_ids"] = sorted(applied)
    state["tombstones"] = tombstones
    return state


def _role_placeholder(state: dict, nodes_by_role: dict, role: str) -> dict:
    for node in nodes_by_role.get(role, []):
        if node["id"] == f"role:{role}":
            return node
    node = {
        "id": f"role:{role}", "asset_id": None,
        "label": f"{role.replace('_', ' ')} (role)", "kind": "role",
        "role": role, "segment": segment_for_role(role), "status": "unknown",
        "address": None, "host": None, "operating_system": None,
        "os_provenance": "unknown", "source": "observed_events",
        "provenance": "unknown", "placeholder": True, "last_seen": None,
        "first_seen": None, "last_seen_scope": "role",
        "health": {"status": "unknown", "provenance": "unknown",
                   "last_seen": None, "detail": "no health information recorded"},
        "services": [], "agents": [], "controls": [],
        "event_counts": {"total": 0, "endpoint": 0, "network": 0, "alert": 0},
        "event_sources": [], "unknown_fields": [], "unknown_reasons": {},
        "confidence": "low",
    }
    state["nodes"].append(node)
    nodes_by_role.setdefault(role, []).append(node)
    for segment in state.get("segments", []):
        if segment.get("id") == node["segment"]:
            if node["id"] not in segment.setdefault("node_ids", []):
                segment["node_ids"].append(node["id"])
            break
    return node


def _canonical_json(state: dict) -> str:
    return json.dumps(state, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)


def state_hash(state: dict) -> str:
    """SHA-256 of the canonical JSON form of a twin state."""
    return hashlib.sha256(_canonical_json(state).encode("utf-8")).hexdigest()


def diff_states(a: dict, b: dict) -> dict:
    """Compare two twin states (``a`` is older, ``b`` is newer).

    Node/edge twin states diff by node/edge; entity/relationship
    enterprise states delegate to the provenance-aware entity
    comparison (see compare_before_after).
    """
    if not isinstance(a, dict) or not isinstance(b, dict):
        raise ValueError("both states must be twin state objects")
    if "entities" in a or "entities" in b:
        from .twin_entities import compare_states
        return compare_states(a, b)

    def index(items: list[dict], fallback: Any) -> dict[str, dict]:
        result = {}
        for item in items or []:
            if isinstance(item, dict):
                result[str(item.get("id") or fallback(item))] = item
        return result

    def diff_items(old: dict, new: dict) -> tuple[list, list, list]:
        added = sorted(set(new) - set(old))
        removed = sorted(set(old) - set(new))
        changed = []
        for key in sorted(set(old) & set(new)):
            changes = {}
            for field in sorted(set(old[key]) | set(new[key])):
                if old[key].get(field) != new[key].get(field):
                    changes[field] = {"from": old[key].get(field),
                                      "to": new[key].get(field)}
            if changes:
                changed.append({"id": key, "changes": changes})
        return added, removed, changed

    added_nodes, removed_nodes, changed_nodes = diff_items(
        index(a.get("nodes", []), lambda n: n.get("label")),
        index(b.get("nodes", []), lambda n: n.get("label")))
    added_edges, removed_edges, changed_edges = diff_items(
        index(a.get("edges", []), lambda e: f"{e.get('source')}->{e.get('target')}"),
        index(b.get("edges", []), lambda e: f"{e.get('source')}->{e.get('target')}"))
    return {
        "added_nodes": added_nodes,
        "removed_nodes": removed_nodes,
        "changed_nodes": changed_nodes,
        "added_edges": added_edges,
        "removed_edges": removed_edges,
        "changed_edges": changed_edges,
        "summary": {
            "added_nodes": len(added_nodes),
            "removed_nodes": len(removed_nodes),
            "changed_nodes": len(changed_nodes),
            "added_edges": len(added_edges),
            "removed_edges": len(removed_edges),
            "changed_edges": len(changed_edges),
        },
    }


def compare_before_after(before: dict, after: dict) -> dict:
    """Before/after comparison for either twin state format.

    Entity states return the provenance-aware entity/relationship
    comparison; node/edge states return the node/edge diff plus
    provenance-display movement, so a node going observed ->
    outdated or registered -> unavailable is explicit.
    """
    result = diff_states(before, after)
    if "entities" in before or "entities" in after:
        result["format"] = "entities"
        return result
    def displays(state):
        return {str(n.get("id")): provenance_display(n)
                for n in state.get("nodes", []) if isinstance(n, dict)}
    old, new = displays(before), displays(after)
    result["format"] = "nodes"
    result["provenance_movement"] = [
        {"id": nid, "from": old[nid], "to": new[nid]}
        for nid in sorted(set(old) & set(new)) if old[nid] != new[nid]]
    result["identical"] = not (
        result["summary"]["added_nodes"]
        or result["summary"]["removed_nodes"]
        or result["summary"]["changed_nodes"]
        or result["summary"]["added_edges"]
        or result["summary"]["removed_edges"]
        or result["summary"]["changed_edges"])
    return result


class TwinStore:
    """SQLite store for twin snapshots, in the shared local database."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock, self._db:
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS twin_snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    instance_id TEXT NOT NULL,
                    exercise_id TEXT,
                    state_json TEXT NOT NULL,
                    state_hash TEXT NOT NULL
                )
                """
            )

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "TwinStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def save_snapshot(self, state: dict) -> dict:
        if not isinstance(state, dict):
            raise ValueError("state must be a twin state object")
        instance_id = state.get("instance_id")
        if not isinstance(instance_id, str) or not instance_id.strip():
            raise ValueError("state must carry an instance_id")
        record = {
            "snapshot_id": f"TWIN-{uuid.uuid4().hex[:12].upper()}",
            "created_at": _time_text(datetime.now(timezone.utc)),
            "instance_id": instance_id,
            "exercise_id": state.get("exercise_id"),
            "state_hash": state_hash(state),
        }
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO twin_snapshots (snapshot_id, created_at, "
                "instance_id, exercise_id, state_json, state_hash) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (record["snapshot_id"], record["created_at"], instance_id,
                 record["exercise_id"], _canonical_json(state),
                 record["state_hash"]),
            )
        return record

    def list_snapshots(self, instance_id: str | None = None,
                       exercise_id: str | None = None,
                       limit: int = 50) -> list[dict]:
        if (not isinstance(limit, int) or isinstance(limit, bool)
                or not 1 <= limit <= 1000):
            raise ValueError("limit must be a whole number from 1 to 1000")
        clauses, params = [], []
        if instance_id is not None:
            clauses.append("instance_id = ?")
            params.append(instance_id)
        if exercise_id is not None:
            clauses.append("exercise_id = ?")
            params.append(exercise_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._db.execute(
                "SELECT snapshot_id, created_at, instance_id, exercise_id, "
                f"state_hash FROM twin_snapshots {where} "
                "ORDER BY created_at, snapshot_id LIMIT ?",
                (*params, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_snapshot(self, snapshot_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM twin_snapshots WHERE snapshot_id = ?",
                (snapshot_id,),
            ).fetchone()
        if row is None:
            return None
        record = {key: row[key] for key in
                  ("snapshot_id", "created_at", "instance_id",
                   "exercise_id", "state_hash")}
        record["state"] = json.loads(row["state_json"])
        return record

    def diff_snapshots(self, a_id: str, b_id: str) -> dict:
        a = self.get_snapshot(a_id)
        b = self.get_snapshot(b_id)
        if a is None:
            raise ValueError(f"snapshot {a_id!r} does not exist")
        if b is None:
            raise ValueError(f"snapshot {b_id!r} does not exist")
        result = diff_states(a["state"], b["state"])
        result["from_snapshot_id"] = a_id
        result["to_snapshot_id"] = b_id
        return result
