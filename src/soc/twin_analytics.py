"""Advanced analytics over digital-twin states. Pure functions only.

Nothing here probes infrastructure, writes storage or mutates its
inputs: every function deep-copies what it returns or derives new
records from supplied snapshots, changes, claims and observations.

Honesty rules, matching ``twin`` / ``twin_entities`` / ``whatif`` /
``exposure``:

- Provenance is reported with the workspace display labels
  ``observed``, ``registered``, ``inferred-unconfirmed``,
  ``outdated`` and ``unavailable`` (plus ``unknown`` when there is
  simply no usable claim). Canonical stored labels
  (``configured``/``inferred``/``stale``) are accepted as input.
- Analytics never upgrade provenance. Reconciliation takes the
  weakest claim, propagation and isolation results are
  ``predicted`` / inferred-unconfirmed, and a what-if result is kept
  strictly separate from any measured state supplied beside it.
- Missing evidence is ``unavailable``, never healthy, empty or zero:
  state accuracy with no reference records returns no match rate.

Accepted state shapes: enterprise states
``{"entities": [...], "relationships": [...]}`` (optionally wrapped
as ``{"state": {...}}`` or as a snapshot record carrying one), node
states ``{"nodes": [...], "edges": [...]}``, or a bare entity list.
"""

from __future__ import annotations

import copy
import json
from collections import deque
from typing import Any

from .exposure import analyze_exposure
from .exposure import configuration_drift as _exposure_drift
from .twin_entities import compare_states, parse_time, time_text
from .whatif import simulate as _simulate

PROVENANCE_DISPLAY_LABELS = (
    "observed", "registered", "inferred-unconfirmed", "outdated",
    "unavailable", "unknown",
)

_CANONICAL_TO_DISPLAY = {
    "observed": "observed",
    "configured": "registered",
    "registered": "registered",
    "inferred": "inferred-unconfirmed",
    "inferred-unconfirmed": "inferred-unconfirmed",
    "inferred_unconfirmed": "inferred-unconfirmed",
    "stale": "outdated",
    "outdated": "outdated",
    "unavailable": "unavailable",
    "unknown": "unknown",
}
# Weakest-first strength order used wherever claims are combined.
# An outdated observation is weaker than a current registration for
# deciding what is true *now*; neither is ever upgraded by combining.
_DISPLAY_RANK = {
    "unknown": 0, "unavailable": 0, "inferred-unconfirmed": 1,
    "outdated": 2, "registered": 3, "observed": 4,
}
_UNAVAILABLE_STATUSES = (
    "disconnected", "down", "unavailable", "offline",
    "never_connected", "not_connected",
)
# Relationship types read as "source depends on target".
_DEPENDENCY_TYPES = (
    "depends_on", "requires", "uses", "hosted_on", "runs_on",
    "runs_os", "member_of", "protected_by", "has_control",
    "monitored_by", "authenticates_to", "member_of_group",
)
# Relationship types read as "target depends on source".
_REVERSED_DEPENDENCY_TYPES = ("monitors", "provides")
_SECURITY_FIELDS = (
    "status", "agent_status", "monitored", "controls", "mfa",
    "permissions", "privileged", "role", "segment", "services",
    "operating_system", "isolated",
)


def display_provenance(item: Any, *, at: Any = None,
                       stale_after_seconds: float = 900) -> str:
    """Workspace display label for a label, entity or relationship.

    An ``observed`` claim whose timestamp is older than
    ``stale_after_seconds`` before ``at`` reads ``outdated``; one
    dated after ``at`` is clock skew and reads ``unknown``. An
    unknown item whose status says unreachable reads ``unavailable``.
    """
    if isinstance(item, str):
        return _CANONICAL_TO_DISPLAY.get(item.strip().lower(), "unknown")
    if not isinstance(item, dict):
        return "unknown"
    if item.get("deleted"):
        return "unknown"
    label = _CANONICAL_TO_DISPLAY.get(
        str(item.get("provenance_display")
            or item.get("provenance") or "unknown").strip().lower(),
        "unknown")
    status = str((item.get("attributes") or {}).get("status")
                 or item.get("status") or "").lower()
    if label == "unknown" and status in _UNAVAILABLE_STATUSES:
        return "unavailable"
    moment = parse_time(at)
    if label == "observed" and moment is not None:
        stamp = parse_time(item.get("timestamp")
                           or item.get("last_seen")
                           or item.get("updated_at"))
        if stamp is not None and stamp > moment:
            return "unknown"
        if stamp is not None and (
                moment - stamp).total_seconds() > stale_after_seconds:
            return "outdated"
    return label


def weakest_provenance(labels: Any) -> str:
    """Weakest display label among ``labels``; never an upgrade."""
    displays = [display_provenance(label) for label in labels or []]
    if not displays:
        return "unknown"
    return min(displays, key=lambda label: _DISPLAY_RANK[label])


def _require_time(value: Any, name: str):
    moment = parse_time(value)
    if moment is None:
        raise ValueError(f"{name} must be an ISO-8601 timestamp")
    return moment


def _entity_id(entity: dict) -> str | None:
    value = (entity.get("id") or entity.get("entity_id")
             or entity.get("asset_id"))
    return str(value) if value else None


def _normalise_entity(entity: dict) -> dict:
    result = copy.deepcopy(entity)
    eid = _entity_id(result)
    if eid:
        result["id"] = eid
        result.setdefault("entity_id", eid)
    if not isinstance(result.get("attributes"), dict):
        # Node-shaped record: lift descriptive fields into attributes
        # so field-level analytics see one shape.
        skip = {"id", "entity_id", "provenance", "provenance_display",
                "field_provenance", "unknown_fields", "unknown_reasons",
                "services", "controls", "agents", "health",
                "event_counts", "role_event_counts",
                "asset_event_counts"}
        result["attributes"] = {
            key: copy.deepcopy(value)
            for key, value in result.items()
            if key not in skip and value is not None}
    result.setdefault("type", result.get("entity_type") or result.get("kind"))
    return result


def _normalise_relationship(rel: dict) -> dict:
    result = copy.deepcopy(rel)
    result["source_id"] = str(result.get("source_id")
                              or result.get("source") or "")
    result["target_id"] = str(result.get("target_id")
                              or result.get("target") or "")
    result["type"] = str(result.get("type") or result.get("rel_type")
                         or result.get("kind") or "connected_to")
    result.setdefault("rel_type", result["type"])
    result.setdefault(
        "id", f"{result['source_id']}|{result['type']}|{result['target_id']}")
    return result


def _state_parts(value: Any) -> tuple[list[dict], list[dict]]:
    """(entities, relationships) normalised from any accepted shape."""
    if isinstance(value, (list, tuple)):
        return ([_normalise_entity(e) for e in value
                 if isinstance(e, dict)], [])
    if not isinstance(value, dict):
        return [], []
    inner = value.get("state") if isinstance(value.get("state"), dict) \
        else value
    entities = inner.get("entities")
    if entities is None:
        entities = inner.get("nodes") or []
    relationships = inner.get("relationships")
    if relationships is None:
        relationships = inner.get("edges") or []
    return (
        [_normalise_entity(e) for e in entities if isinstance(e, dict)],
        [_normalise_relationship(r) for r in relationships
         if isinstance(r, dict)],
    )


def _snapshot_time(record: dict):
    for key in ("timestamp", "created_at", "generated_at", "at",
                "snapshot_at"):
        moment = parse_time(record.get(key))
        if moment is not None:
            return moment
    inner = record.get("state")
    if isinstance(inner, dict):
        return _snapshot_time(inner)
    return None


def _rel_key(rel: dict) -> str:
    return str(rel.get("id")
               or f"{rel['source_id']}|{rel['type']}|{rel['target_id']}")


# ----------------------------------------------------------------------
# Historical reconstruction and temporal graph
# ----------------------------------------------------------------------

def reconstruct_state_at(snapshots: Any, changes: Any = None, *,
                         at: Any,
                         stale_after_seconds: float = 900) -> dict:
    """Reconstruct the twin state as known at time ``at``.

    Starts from the latest snapshot at or before ``at`` and applies
    timestamped changes after that snapshot and at or before ``at``
    (in timestamp order). With no such snapshot, changes up to ``at``
    are applied to an empty state and the result is labelled
    accordingly; with neither, the state is empty and
    ``unavailable`` -- history before the first record is not
    invented. Changes after ``at`` are ignored and counted.

    Change records: ``{"timestamp", "op", ...}`` where ``op`` is
    ``upsert_entity`` (``entity`` dict, or ``entity_id`` +
    ``attributes``), ``set_field`` (``entity_id``, ``field``,
    ``value``), ``delete_entity`` (``entity_id``),
    ``add_relationship`` (``relationship`` dict or
    ``source_id``/``type``/``target_id``) or
    ``remove_relationship`` (same addressing). Each may carry
    ``provenance`` and ``source``; applied provenance is recorded
    as supplied, never upgraded, and observed entities older than
    ``stale_after_seconds`` at ``at`` display as ``outdated``.
    """
    moment = _require_time(at, "at")
    if snapshots is None:
        snapshots = []
    if isinstance(snapshots, dict):
        snapshots = [snapshots]
    if not isinstance(snapshots, (list, tuple)):
        raise ValueError("snapshots must be a list of snapshot records")
    if changes is None:
        changes = []
    if isinstance(changes, dict):
        changes = [changes]
    if not isinstance(changes, (list, tuple)):
        raise ValueError("changes must be a list of change records")

    usable, untimestamped = [], 0
    for record in snapshots:
        if not isinstance(record, dict):
            continue
        stamp = _snapshot_time(record)
        if stamp is None:
            untimestamped += 1
        elif stamp <= moment:
            usable.append((stamp, record))
    usable.sort(key=lambda pair: pair[0])
    if usable:
        base_stamp, base = usable[-1]
        entities, relationships = _state_parts(base)
        snapshot_at = time_text(base_stamp)
    else:
        base_stamp, entities, relationships = None, [], []
        snapshot_at = None

    by_id = {_entity_id(e): e for e in entities if _entity_id(e)}
    rel_by_key = {_rel_key(r): r for r in relationships}
    ordered, ignored_future, ignored_untimestamped = [], 0, 0
    for change in changes:
        if not isinstance(change, dict):
            continue
        stamp = parse_time(change.get("timestamp")
                           or change.get("at") or change.get("created_at"))
        if stamp is None:
            ignored_untimestamped += 1
        elif stamp > moment:
            ignored_future += 1
        elif base_stamp is None or stamp > base_stamp:
            ordered.append((stamp, change))
    ordered.sort(key=lambda pair: pair[0])

    applied = 0
    for stamp, change in ordered:
        op = str(change.get("op") or change.get("kind")
                 or "upsert_entity").strip().lower()
        provenance = str(change.get("provenance") or "unknown")
        if op in ("upsert_entity", "set_field", "update_entity"):
            if isinstance(change.get("entity"), dict):
                incoming = _normalise_entity(change["entity"])
                eid = _entity_id(incoming)
                if not eid:
                    continue
                entity = by_id.setdefault(eid, {
                    "id": eid, "entity_id": eid,
                    "type": incoming.get("type"), "attributes": {},
                    "field_provenance": {}})
                entity["attributes"].update(incoming["attributes"])
                if incoming.get("type"):
                    entity["type"] = incoming["type"]
                fields = list(incoming["attributes"])
            else:
                eid = str(change.get("entity_id") or change.get("id")
                          or "")
                if not eid:
                    continue
                entity = by_id.setdefault(eid, {
                    "id": eid, "entity_id": eid,
                    "type": change.get("entity_type")
                    or change.get("type"),
                    "attributes": {}, "field_provenance": {}})
                if op == "set_field":
                    if not change.get("field"):
                        continue
                    entity["attributes"][str(change["field"])] = \
                        copy.deepcopy(change.get("value"))
                    fields = [str(change["field"])]
                else:
                    attrs = change.get("attributes") or {}
                    if not isinstance(attrs, dict):
                        raise ValueError(
                            "change attributes must be an object")
                    entity["attributes"].update(copy.deepcopy(attrs))
                    fields = list(attrs)
            entity.setdefault("field_provenance", {})
            for field in fields:
                entity["field_provenance"][field] = {
                    "source": change.get("source"),
                    "provenance": provenance,
                    "timestamp": time_text(stamp),
                }
            entity["provenance"] = provenance
            entity["last_seen"] = time_text(stamp)
            entity["deleted"] = False
        elif op in ("delete_entity", "tombstone"):
            eid = str(change.get("entity_id") or change.get("id") or "")
            if eid in by_id:
                by_id[eid]["deleted"] = True
                by_id[eid]["deleted_at"] = time_text(stamp)
            else:
                continue
        elif op in ("add_relationship", "upsert_relationship"):
            raw = change.get("relationship") if isinstance(
                change.get("relationship"), dict) else change
            rel = _normalise_relationship(raw)
            if not rel["source_id"] or not rel["target_id"]:
                continue
            rel["provenance"] = str(raw.get("provenance") or provenance)
            rel["timestamp"] = time_text(stamp)
            rel["deleted"] = False
            rel_by_key[_rel_key(rel)] = rel
        elif op in ("remove_relationship", "delete_relationship"):
            raw = change.get("relationship") if isinstance(
                change.get("relationship"), dict) else change
            rel = _normalise_relationship(raw)
            key = str(raw.get("id") or _rel_key(rel))
            if key not in rel_by_key:
                continue
            rel_by_key[key]["deleted"] = True
            rel_by_key[key]["deleted_at"] = time_text(stamp)
        else:
            raise ValueError(f"unknown change op: {op!r}")
        applied += 1

    live_entities = []
    for eid in sorted(by_id):
        entity = by_id[eid]
        if entity.get("deleted"):
            continue
        entity["provenance_display"] = display_provenance(
            entity, at=moment, stale_after_seconds=stale_after_seconds)
        entity["confirmed"] = entity["provenance_display"] == "observed"
        live_entities.append(entity)
    live_rels = []
    for key in sorted(rel_by_key):
        rel = rel_by_key[key]
        if rel.get("deleted"):
            continue
        rel["provenance_display"] = display_provenance(
            rel, at=moment, stale_after_seconds=stale_after_seconds)
        rel["confirmed"] = rel["provenance_display"] == "observed"
        live_rels.append(rel)

    if snapshot_at is not None:
        basis = ("latest snapshot at or before the requested time, "
                 "plus later changes up to that time")
        label = weakest_provenance(
            [e["provenance_display"] for e in live_entities]
            ) if live_entities else "unknown"
    elif applied:
        basis = ("no snapshot at or before the requested time; "
                 "reconstructed from changes only, so entities with "
                 "no change record are absent, not confirmed absent")
        label = weakest_provenance(
            [e["provenance_display"] for e in live_entities]
            ) if live_entities else "unknown"
    else:
        basis = ("no snapshot or change at or before the requested "
                 "time; historical state is unavailable")
        label = "unavailable"
    return {
        "at": time_text(moment),
        "state": {"entities": live_entities,
                  "relationships": live_rels},
        "snapshot_at": snapshot_at,
        "applied_changes": applied,
        "ignored_future_changes": ignored_future,
        "ignored_untimestamped_changes": ignored_untimestamped,
        "untimestamped_snapshots": untimestamped,
        "provenance_display": label,
        "confirmed": label == "observed",
        "basis": basis,
        "summary": {"entities": len(live_entities),
                    "relationships": len(live_rels)},
    }


def _edge_valid_at(rel: dict, moment) -> tuple[bool, str]:
    if rel.get("deleted"):
        return False, "deleted"
    if moment is None:
        return True, "no evaluation time supplied"
    start = parse_time(rel.get("valid_from") or rel.get("starts_at")
                       or rel.get("timestamp")
                       or rel.get("observed_at"))
    end = parse_time(rel.get("valid_to") or rel.get("ends_at")
                     or rel.get("deleted_at"))
    if start is not None and start > moment:
        return False, "starts after the evaluation time"
    if end is not None and moment >= end:
        return False, "ended at or before the evaluation time"
    return True, "valid at the evaluation time"


def _dependency_direction(rel: dict) -> tuple[str, str] | None:
    """(dependent_id, dependency_id) for a relationship, or None."""
    rel_type = rel["type"]
    if rel_type in _DEPENDENCY_TYPES:
        return rel["source_id"], rel["target_id"]
    if rel_type in _REVERSED_DEPENDENCY_TYPES:
        return rel["target_id"], rel["source_id"]
    return None


def temporal_dependency_graph(state: Any, relationships: Any = None, *,
                              at: Any = None,
                              dependency_types: Any = None,
                              stale_after_seconds: float = 900) -> dict:
    """Dependency graph using only edges valid at time ``at``.

    An edge is valid when it is not deleted, its
    ``valid_from``/``starts_at``/``timestamp`` is at or before
    ``at``, and its ``valid_to``/``ends_at``/``deleted_at`` (if any)
    is after ``at``. With ``at=None`` no time filter is applied.
    Direction is normalised to dependent -> dependency
    (``monitors``/``provides`` are reversed; see module constants).
    Non-dependency edges are excluded unless named in
    ``dependency_types``.
    """
    moment = parse_time(at) if at is not None else None
    if at is not None and moment is None:
        raise ValueError("at must be an ISO-8601 timestamp")
    entities, rels = _state_parts(state)
    if relationships is not None:
        rels = [_normalise_relationship(r) for r in relationships
                if isinstance(r, dict)]
    allowed = None
    if dependency_types is not None:
        allowed = {str(t) for t in dependency_types}
    nodes = {}
    for entity in entities:
        eid = _entity_id(entity)
        if eid and not entity.get("deleted"):
            nodes[eid] = {
                "id": eid, "type": entity.get("type"),
                "provenance_display": display_provenance(
                    entity, at=moment,
                    stale_after_seconds=stale_after_seconds),
            }
    edges, excluded = [], []
    dependents_of: dict[str, list[str]] = {}
    dependencies_of: dict[str, list[str]] = {}
    for rel in rels:
        direction = _dependency_direction(rel)
        if allowed is not None and rel["type"] not in allowed:
            excluded.append({"id": _rel_key(rel),
                             "reason": "not a requested dependency type"})
            continue
        if direction is None and allowed is None:
            excluded.append({"id": _rel_key(rel),
                             "reason": "not a dependency relationship"})
            continue
        valid, reason = _edge_valid_at(rel, moment)
        if not valid:
            excluded.append({"id": _rel_key(rel), "reason": reason})
            continue
        dependent, dependency = direction or (
            rel["source_id"], rel["target_id"])
        label = display_provenance(
            rel, at=moment, stale_after_seconds=stale_after_seconds)
        edges.append({
            "id": _rel_key(rel), "dependent_id": dependent,
            "dependency_id": dependency, "type": rel["type"],
            "source_id": rel["source_id"],
            "target_id": rel["target_id"],
            "valid_at": time_text(moment) if moment else None,
            "provenance_display": label,
            "confirmed": label == "observed",
        })
        for node_id in (dependent, dependency):
            nodes.setdefault(node_id, {
                "id": node_id, "type": None,
                "provenance_display": "unknown"})
        dependents_of.setdefault(dependency, [])
        if dependent not in dependents_of[dependency]:
            dependents_of[dependency].append(dependent)
        dependencies_of.setdefault(dependent, [])
        if dependency not in dependencies_of[dependent]:
            dependencies_of[dependent].append(dependency)
    for mapping in (dependents_of, dependencies_of):
        for key in mapping:
            mapping[key].sort()
    edges.sort(key=lambda e: (e["dependent_id"], e["dependency_id"],
                              e["type"]))
    return {
        "at": time_text(moment) if moment else None,
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": edges,
        "excluded_edges": excluded,
        "dependents_of": dependents_of,
        "dependencies_of": dependencies_of,
        "summary": {"nodes": len(nodes), "edges": len(edges),
                    "excluded_edges": len(excluded)},
        "basis": "only dependency edges valid at the evaluation "
                 "time; inferred edges stay inferred-unconfirmed",
    }


def _dependents_bfs(graph: dict, seeds: list[str], max_depth):
    """Yield (node_id, depth, path, weakest_label) per dependent."""
    edge_label = {}
    for edge in graph["edges"]:
        key = (edge["dependency_id"], edge["dependent_id"])
        label = edge["provenance_display"]
        if key not in edge_label or _DISPLAY_RANK[label] < \
                _DISPLAY_RANK[edge_label[key]]:
            edge_label[key] = label
    seen = {seed: (0, [seed], "observed") for seed in seeds}
    queue = deque(seeds)
    while queue:
        current = queue.popleft()
        depth, path, weakest = seen[current]
        if max_depth is not None and depth >= max_depth:
            continue
        for dependent in graph["dependents_of"].get(current, []):
            if dependent in seen:
                continue
            label = weakest_provenance(
                [weakest, edge_label.get((current, dependent),
                                         "unknown")])
            seen[dependent] = (depth + 1, path + [dependent], label)
            queue.append(dependent)
    return seen


# ----------------------------------------------------------------------
# Transitions, propagation, isolation
# ----------------------------------------------------------------------

def security_state_transitions(history: Any, *,
                               security_fields: Any = None,
                               stale_after_seconds: float = 900) -> dict:
    """Ordered security-relevant transitions between snapshots.

    ``history`` is a list of timestamped snapshot/state records.
    Consecutive snapshots are compared: entities and relationships
    added or removed, security-field changes (status, monitoring,
    controls, MFA, permissions, segment, ...) and provenance
    movement. Each transition carries the weakest provenance of the
    two sides; it is ``confirmed`` only when the newer side is
    freshly observed. Untimestamped snapshots are skipped and
    counted, never ordered by guesswork.
    """
    if isinstance(history, dict):
        history = [history]
    if not isinstance(history, (list, tuple)):
        raise ValueError("history must be a list of snapshot records")
    fields = tuple(security_fields) if security_fields is not None \
        else _SECURITY_FIELDS
    stamped, skipped = [], 0
    for record in history:
        if not isinstance(record, dict):
            skipped += 1
            continue
        stamp = _snapshot_time(record)
        if stamp is None:
            skipped += 1
        else:
            stamped.append((stamp, record))
    stamped.sort(key=lambda pair: pair[0])

    transitions: list[dict] = []
    for (old_stamp, old), (new_stamp, new) in zip(stamped, stamped[1:]):
        old_entities, old_rels = _state_parts(old)
        new_entities, new_rels = _state_parts(new)
        old_by_id = {_entity_id(e): e for e in old_entities
                     if _entity_id(e) and not e.get("deleted")}
        new_by_id = {_entity_id(e): e for e in new_entities
                     if _entity_id(e) and not e.get("deleted")}

        def add(kind, entity_id, field, before, after,
                old_item, new_item):
            old_label = display_provenance(
                old_item, at=old_stamp,
                stale_after_seconds=stale_after_seconds) \
                if old_item else "unavailable"
            new_label = display_provenance(
                new_item, at=new_stamp,
                stale_after_seconds=stale_after_seconds) \
                if new_item else "unavailable"
            transitions.append({
                "kind": kind, "entity_id": entity_id, "field": field,
                "from": copy.deepcopy(before),
                "to": copy.deepcopy(after),
                "from_at": time_text(old_stamp),
                "at": time_text(new_stamp),
                "provenance_display": weakest_provenance(
                    [old_label, new_label]),
                "provenance_from": old_label,
                "provenance_to": new_label,
                "confirmed": new_label == "observed",
            })

        for eid in sorted(set(new_by_id) - set(old_by_id)):
            add("entity_added", eid, None, None,
                (new_by_id[eid].get("attributes") or {}).get("status"),
                None, new_by_id[eid])
        for eid in sorted(set(old_by_id) - set(new_by_id)):
            add("entity_removed", eid, None,
                (old_by_id[eid].get("attributes") or {}).get("status"),
                None, old_by_id[eid], None)
        for eid in sorted(set(old_by_id) & set(new_by_id)):
            old_attrs = old_by_id[eid].get("attributes") or {}
            new_attrs = new_by_id[eid].get("attributes") or {}
            for field in fields:
                if old_attrs.get(field) != new_attrs.get(field):
                    add("field_changed", eid, field,
                        old_attrs.get(field), new_attrs.get(field),
                        old_by_id[eid], new_by_id[eid])
            old_label = display_provenance(
                old_by_id[eid], at=old_stamp,
                stale_after_seconds=stale_after_seconds)
            new_label = display_provenance(
                new_by_id[eid], at=new_stamp,
                stale_after_seconds=stale_after_seconds)
            if old_label != new_label:
                add("provenance_changed", eid, "provenance",
                    old_label, new_label,
                    old_by_id[eid], new_by_id[eid])
        old_rel = {_rel_key(r): r for r in old_rels
                   if not r.get("deleted")}
        new_rel = {_rel_key(r): r for r in new_rels
                   if not r.get("deleted")}
        for key in sorted(set(new_rel) - set(old_rel)):
            add("relationship_added", new_rel[key]["source_id"],
                new_rel[key]["type"], None, new_rel[key]["target_id"],
                None, new_rel[key])
        for key in sorted(set(old_rel) - set(new_rel)):
            add("relationship_removed", old_rel[key]["source_id"],
                old_rel[key]["type"], old_rel[key]["target_id"], None,
                old_rel[key], None)
    transitions.sort(key=lambda t: (t["at"], t["entity_id"] or "",
                                    t["kind"], t["field"] or ""))
    by_kind: dict[str, int] = {}
    for transition in transitions:
        by_kind[transition["kind"]] = \
            by_kind.get(transition["kind"], 0) + 1
    return {
        "transitions": transitions,
        "snapshots_compared": max(0, len(stamped) - 1),
        "skipped_untimestamped": skipped,
        "summary": {"total": len(transitions), "by_kind": by_kind,
                    "confirmed": sum(1 for t in transitions
                                     if t["confirmed"])},
        "basis": "direct comparison of consecutive timestamped "
                 "snapshots; unconfirmed sides stay unconfirmed",
    }


def incident_impact_propagation(state: Any, incident_entity_ids: Any, *,
                                relationships: Any = None,
                                max_depth: int = 3,
                                decay: float = 0.5,
                                initial_impact: float = 1.0,
                                at: Any = None) -> dict:
    """Predicted impact spread from incident entities to dependents.

    Impact flows from a dependency to everything that depends on it
    (transitively, over edges valid at ``at``). A dependent at depth
    ``d`` scores ``initial_impact * decay ** d`` along its shortest
    path. Every propagated entry is labelled ``predicted`` with
    inferred-unconfirmed provenance and ``confirmed: False`` -- even
    over observed edges, the *impact* has not been measured. Seed
    entities are reported separately as reported, not predicted.
    Unknown seeds are listed as unavailable, never invented.
    """
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) \
            or max_depth < 0:
        raise ValueError("max_depth must be a whole number >= 0")
    if not isinstance(decay, (int, float)) or isinstance(decay, bool) \
            or not 0 < decay <= 1:
        raise ValueError("decay must be a number in (0, 1]")
    if not isinstance(initial_impact, (int, float)) \
            or isinstance(initial_impact, bool) or initial_impact <= 0:
        raise ValueError("initial_impact must be a positive number")
    if isinstance(incident_entity_ids, str):
        incident_entity_ids = [incident_entity_ids]
    seeds = [str(s) for s in incident_entity_ids or []]
    if not seeds:
        raise ValueError("incident_entity_ids must name at least one entity")
    graph = temporal_dependency_graph(state, relationships, at=at)
    known = {node["id"] for node in graph["nodes"]}
    unknown_seeds = sorted({s for s in seeds if s not in known})
    live_seeds = sorted({s for s in seeds if s in known})
    reached = _dependents_bfs(graph, live_seeds, max_depth)
    impacted = []
    for node_id, (depth, path, weakest) in reached.items():
        if depth == 0:
            continue
        impacted.append({
            "entity_id": node_id, "depth": depth, "path": path,
            "impact_score": round(
                float(initial_impact) * float(decay) ** depth, 6),
            "label": "predicted", "predicted": True,
            "provenance_display": "inferred-unconfirmed",
            "edge_provenance_weakest": weakest,
            "confirmed": False,
        })
    impacted.sort(key=lambda item: (-item["impact_score"],
                                    item["depth"], item["entity_id"]))
    return {
        "label": "predicted", "predicted": True, "confirmed": False,
        "provenance_display": "inferred-unconfirmed",
        "seeds": [{"entity_id": seed, "label": "reported",
                   "depth": 0,
                   "impact_score": float(initial_impact)}
                  for seed in live_seeds],
        "unknown_seeds": unknown_seeds,
        "impacted": impacted,
        "parameters": {"max_depth": max_depth, "decay": decay,
                       "initial_impact": initial_impact,
                       "at": graph["at"]},
        "summary": {"impacted": len(impacted),
                    "max_depth_reached": max(
                        (i["depth"] for i in impacted), default=0)},
        "basis": "dependency traversal with depth decay; predicted "
                 "impact only, no dependent was measured",
    }


def isolation_impact(state: Any, node_id: str, *,
                     relationships: Any = None,
                     max_depth: int | None = None,
                     at: Any = None) -> dict:
    """Predicted defensive impact of isolating one node.

    Reports assets that depend on the node (transitively), the
    dependencies and monitoring the node itself would lose, and
    neighbours left with no other recorded connection. This is a
    prediction about a defensive action, labelled as such; nothing
    is isolated. An unknown node returns ``unavailable`` with no
    invented assets.
    """
    if max_depth is not None and (
            not isinstance(max_depth, int)
            or isinstance(max_depth, bool) or max_depth < 0):
        raise ValueError("max_depth must be a whole number >= 0 or None")
    node_id = str(node_id)
    entities, rels = _state_parts(state)
    if relationships is not None:
        rels = [_normalise_relationship(r) for r in relationships
                if isinstance(r, dict)]
    graph = temporal_dependency_graph(
        {"entities": entities, "relationships": rels}, at=at)
    known = {node["id"] for node in graph["nodes"]}
    if node_id not in known:
        return {
            "node_id": node_id, "label": "predicted",
            "predicted": True, "confirmed": False,
            "provenance_display": "unavailable",
            "affected_assets": [], "dependencies_lost": [],
            "monitoring_lost": [], "neighbours_left_isolated": [],
            "summary": {"affected_assets": 0},
            "basis": "node is not in the supplied state; its "
                     "isolation impact is unavailable, not zero-risk",
        }
    reached = _dependents_bfs(graph, [node_id], max_depth)
    affected = [{
        "entity_id": node, "depth": depth, "path": path,
        "reason": "depends on the isolated node",
        "label": "predicted", "predicted": True, "confirmed": False,
        "edge_provenance_weakest": weakest,
    } for node, (depth, path, weakest) in reached.items() if depth > 0]
    affected.sort(key=lambda item: (item["depth"], item["entity_id"]))
    dependencies_lost = sorted(
        graph["dependencies_of"].get(node_id, []))
    monitoring_lost = sorted({
        rel["source_id"] if rel["type"] == "monitors"
        else rel["target_id"]
        for rel in rels
        if not rel.get("deleted")
        and ((rel["type"] == "monitors"
              and rel["target_id"] == node_id)
             or (rel["type"] == "monitored_by"
                 and rel["source_id"] == node_id))})
    degree: dict[str, int] = {}
    neighbours: set[str] = set()
    for rel in rels:
        if rel.get("deleted"):
            continue
        for endpoint in (rel["source_id"], rel["target_id"]):
            degree[endpoint] = degree.get(endpoint, 0) + 1
        if node_id in (rel["source_id"], rel["target_id"]):
            neighbours.update({rel["source_id"], rel["target_id"]})
    neighbours.discard(node_id)
    left_isolated = sorted(
        n for n in neighbours if degree.get(n, 0) <= 1)
    return {
        "node_id": node_id, "label": "predicted", "predicted": True,
        "confirmed": False,
        "provenance_display": "inferred-unconfirmed",
        "affected_assets": affected,
        "dependencies_lost": dependencies_lost,
        "monitoring_lost": monitoring_lost,
        "neighbours_left_isolated": left_isolated,
        "summary": {
            "affected_assets": len(affected),
            "dependencies_lost": len(dependencies_lost),
            "monitoring_lost": len(monitoring_lost),
            "neighbours_left_isolated": len(left_isolated),
        },
        "basis": "dependency traversal over the supplied state; "
                 "predicted effect of isolation, nothing was isolated",
    }


# ----------------------------------------------------------------------
# Drift, telemetry, reconciliation
# ----------------------------------------------------------------------

def _mapping_to_state(value: Any, provenance: str) -> Any:
    """{entity_id: {field: value}} -> entity state, else unchanged."""
    if isinstance(value, dict) and value and all(
            isinstance(v, dict) for v in value.values()) \
            and not ({"entities", "nodes", "state"} & set(value)):
        return {"entities": [
            {"id": str(eid), "entity_id": str(eid), "type": None,
             "attributes": copy.deepcopy(fields),
             "provenance": provenance,
             "field_provenance": {
                 field: {"provenance": provenance, "source": None,
                         "timestamp": None}
                 for field in fields}}
            for eid, fields in sorted(value.items())],
            "relationships": []}
    return value


def detect_configuration_drift(expected: Any, observed: Any, *,
                               now: Any = None,
                               stale_after_seconds: float = 900,
                               ignore_fields: Any = (
                                   "event_count", "last_event_kind")
                               ) -> dict:
    """Expected (registered) vs observed field-level drift.

    Each side is a twin state or an ``{entity_id: {field: value}}``
    mapping. Delegates the comparison to
    :func:`soc.exposure.configuration_drift`, so only a fresh
    observed value differing from the registered value is confirmed
    drift; outdated, inferred-unconfirmed and missing-observed
    differences stay unconfirmed, with both sides' provenance shown.
    """
    result = _exposure_drift(
        _mapping_to_state(expected, "configured"),
        _mapping_to_state(observed, "observed"),
        now=now, stale_after_seconds=stale_after_seconds,
        ignore_fields=ignore_fields)
    result = copy.deepcopy(result)
    for item in result["drift"]:
        for side in ("registered", "observed"):
            if isinstance(item.get(side), dict):
                item[side]["provenance_display"] = display_provenance(
                    item[side].get("provenance_display")
                    or item[side].get("provenance"))
    result["label"] = "measured" if result["summary"][
        "confirmed_drift"] else "unconfirmed"
    return result


def missing_telemetry(expected_sources: Any, observations: Any, *,
                      at: Any, threshold_seconds: float = 900) -> dict:
    """Expected telemetry sources silent beyond a threshold.

    ``expected_sources``: names, or dicts with ``source`` (or
    ``entity_id``/``name``) and an optional per-source
    ``threshold_seconds``. ``observations``: records with
    ``source``/``entity_id`` and ``timestamp``, or a
    ``{source: timestamp-or-list}`` mapping. A source is missing
    when its latest observation at or before ``at`` is older than
    its threshold (exactly at the threshold is not missing), or it
    has never been observed (``unavailable``, silence unknown --
    not zero). Future-dated observations are clock skew and do not
    count as fresh telemetry.
    """
    moment = _require_time(at, "at")
    if not isinstance(threshold_seconds, (int, float)) \
            or isinstance(threshold_seconds, bool) \
            or threshold_seconds <= 0:
        raise ValueError("threshold_seconds must be a positive number")
    expected: list[tuple[str, float]] = []
    for entry in expected_sources or []:
        if isinstance(entry, dict):
            name = str(entry.get("source") or entry.get("entity_id")
                       or entry.get("name") or "").strip()
            limit = entry.get("threshold_seconds", threshold_seconds)
        else:
            name, limit = str(entry).strip(), threshold_seconds
        if not name:
            raise ValueError("each expected source needs a name")
        if not isinstance(limit, (int, float)) \
                or isinstance(limit, bool) or limit <= 0:
            raise ValueError(
                "per-source threshold_seconds must be positive")
        expected.append((name, float(limit)))

    seen: dict[str, list] = {}
    if isinstance(observations, dict):
        records = []
        for source, value in observations.items():
            values = value if isinstance(value, (list, tuple)) else [value]
            records.extend({"source": source, "timestamp": v}
                           for v in values)
    else:
        records = [r for r in observations or [] if isinstance(r, dict)]
    for record in records:
        name = str(record.get("source") or record.get("entity_id")
                   or record.get("name") or "").strip()
        stamp = parse_time(record.get("timestamp")
                           or record.get("last_seen")
                           or record.get("at"))
        if name and stamp is not None:
            seen.setdefault(name, []).append(stamp)

    checked, missing = [], []
    for name, limit in expected:
        stamps = seen.get(name, [])
        past = [s for s in stamps if s <= moment]
        clock_skew = any(s > moment for s in stamps)
        last = max(past) if past else None
        silence = (moment - last).total_seconds() if last else None
        if last is None:
            status, label = "never_seen", "unavailable"
        elif silence > limit:
            status, label = "silent", "outdated"
        else:
            status, label = "reporting", "observed"
        entry = {
            "source": name, "status": status,
            "last_seen": time_text(last) if last else None,
            "silence_seconds": silence,
            "threshold_seconds": limit,
            "clock_skew": clock_skew,
            "provenance_display": label,
            "confirmed": status == "reporting",
        }
        checked.append(entry)
        if status != "reporting":
            missing.append(entry)
    return {
        "at": time_text(moment),
        "missing": missing,
        "checked": checked,
        "summary": {
            "expected": len(expected), "missing": len(missing),
            "never_seen": sum(1 for m in missing
                              if m["status"] == "never_seen"),
            "silent": sum(1 for m in missing
                          if m["status"] == "silent"),
        },
        "basis": "latest observation at or before the evaluation "
                 "time per expected source; silence is unavailable "
                 "evidence, not proof the source is down",
    }


def reconcile_conflicting_state(claims: Any) -> dict:
    """Reconcile per-field claims from multiple sources.

    Claims are ``{"entity_id", "field", "value", "source",
    "provenance", "timestamp"}`` records, or entity-shaped
    ``{"entity_id"/"id", "attributes", "source", "provenance"}``
    records expanded per field. Rules:

    - Disagreement: the field is unconfirmed, its value is ``None``
      in the reconciled entity, every candidate is listed, and the
      weakest provenance among the claims wins. No winner is picked.
    - Agreement (including a single claim): the value is kept with
      the weakest provenance among its claims -- repetition never
      upgrades a claim.
    """
    if isinstance(claims, dict):
        claims = [claims]
    if not isinstance(claims, (list, tuple)):
        raise ValueError("claims must be a list of claim records")
    grouped: dict[tuple[str, str], list[dict]] = {}
    for claim in claims:
        if not isinstance(claim, dict):
            continue
        eid = str(claim.get("entity_id") or claim.get("id") or "")
        if not eid:
            continue
        provenance = display_provenance(
            claim.get("provenance_display")
            or claim.get("provenance") or "unknown")
        base = {"source": claim.get("source"),
                "provenance_display": provenance,
                "timestamp": claim.get("timestamp")}
        if isinstance(claim.get("attributes"), dict):
            items = claim["attributes"].items()
        elif claim.get("field"):
            items = [(str(claim["field"]), claim.get("value"))]
        else:
            continue
        for field, value in items:
            grouped.setdefault((eid, str(field)), []).append(
                {**base, "value": copy.deepcopy(value)})

    entities: dict[str, dict] = {}
    conflicts: list[dict] = []
    agreed = 0
    for (eid, field), field_claims in sorted(grouped.items()):
        entity = entities.setdefault(eid, {
            "id": eid, "entity_id": eid, "attributes": {},
            "field_provenance": {}, "unconfirmed_fields": []})
        weakest = weakest_provenance(
            [c["provenance_display"] for c in field_claims])
        distinct: list[Any] = []
        for claim in field_claims:
            if claim["value"] not in distinct:
                distinct.append(claim["value"])
        if len(distinct) > 1:
            entity["attributes"][field] = None
            entity["unconfirmed_fields"].append(field)
            entity["field_provenance"][field] = {
                "provenance_display": weakest, "confirmed": False,
                "sources": [c["source"] for c in field_claims],
                "basis": "sources disagree; weakest provenance "
                         "wins and no value is confirmed"}
            conflicts.append({
                "entity_id": eid, "field": field,
                "candidates": copy.deepcopy(field_claims),
                "provenance_display": weakest,
                "confirmed": False, "status": "unconfirmed",
                "basis": "sources disagree; no winner is picked and "
                         "provenance is not upgraded"})
        else:
            agreed += 1
            entity["attributes"][field] = copy.deepcopy(distinct[0])
            entity["field_provenance"][field] = {
                "provenance_display": weakest,
                "confirmed": weakest == "observed",
                "sources": [c["source"] for c in field_claims],
                "basis": "weakest claim provenance; repetition does "
                         "not upgrade it"}
    entity_list = []
    for eid in sorted(entities):
        entity = entities[eid]
        entity["unconfirmed_fields"].sort()
        labels = [p["provenance_display"]
                  for p in entity["field_provenance"].values()]
        entity["provenance_display"] = weakest_provenance(labels)
        entity["confirmed"] = bool(labels) and all(
            label == "observed" for label in labels) \
            and not entity["unconfirmed_fields"]
        entity_list.append(entity)
    return {
        "entities": entity_list,
        "conflicts": conflicts,
        "summary": {"entities": len(entity_list),
                    "fields": len(grouped), "agreed_fields": agreed,
                    "conflicting_fields": len(conflicts)},
        "basis": "weakest provenance wins; disagreement is "
                 "unconfirmed with no value selected",
    }


# ----------------------------------------------------------------------
# Pre/post response, what-if, accuracy
# ----------------------------------------------------------------------

def compare_pre_post_response(before: Any, after: Any, *,
                              response_at: Any = None,
                              now: Any = None,
                              stale_after_seconds: float = 900) -> dict:
    """Compare twin state before and after a response action.

    Direct comparison of the two supplied states (entity/relationship
    and field changes via :func:`soc.twin_entities.compare_states`)
    plus exposure findings on each side. This is a measured
    comparison of supplied records, not a prediction; changes whose
    newer side is not freshly observed are counted unconfirmed.
    """
    before_entities, before_rels = _state_parts(before)
    after_entities, after_rels = _state_parts(after)
    comparison = compare_states(
        {"entities": before_entities, "relationships": before_rels},
        {"entities": after_entities, "relationships": after_rels},
        now=now, stale_after_seconds=stale_after_seconds)
    exposure_before = analyze_exposure(
        before_entities, before_rels, now=now,
        stale_after_seconds=stale_after_seconds)
    exposure_after = analyze_exposure(
        after_entities, after_rels, now=now,
        stale_after_seconds=stale_after_seconds)

    def finding_keys(result):
        return {(f["type"], f["entity_id"], f["title"]): f
                for f in result["findings"]}

    old_keys, new_keys = finding_keys(exposure_before), \
        finding_keys(exposure_after)
    status_transitions = []
    for changed in comparison["changed_entities"]:
        field = changed["changed_fields"].get("status")
        if field:
            status_transitions.append({
                "entity_id": changed["id"], "from": field["from"],
                "to": field["to"], "confirmed": changed["confirmed"]})
    return {
        "label": "measured", "predicted": False,
        "response_at": time_text(parse_time(response_at))
        if parse_time(response_at) else None,
        "comparison": comparison,
        "status_transitions": status_transitions,
        "exposure": {
            "before": exposure_before["summary"],
            "after": exposure_after["summary"],
            "delta": exposure_after["summary"]["total"]
                     - exposure_before["summary"]["total"],
            "weighted_score_delta":
                exposure_after["summary"]["weighted_score"]
                - exposure_before["summary"]["weighted_score"],
            "findings_resolved": [old_keys[k] for k in
                                  sorted(set(old_keys) - set(new_keys),
                                         key=str)],
            "findings_introduced": [new_keys[k] for k in
                                    sorted(set(new_keys) - set(old_keys),
                                           key=str)],
        },
        "summary": {
            "changed_entities":
                comparison["summary"]["changed_entities"],
            "confirmed_changed_entities":
                comparison["summary"]["confirmed_changed_entities"],
            "added_entities": comparison["summary"]["added_entities"],
            "removed_entities":
                comparison["summary"]["removed_entities"],
        },
        "basis": "direct comparison of the supplied pre/post "
                 "states; not a prediction of response effect",
    }


def what_if_analysis(state: Any, changes: Any, *,
                     measured_state: Any = None,
                     coverage: Any = None, baseline: Any = None,
                     service_baseline: Any = None,
                     vulnerabilities: Any = None, now: Any = None,
                     stale_after_seconds: float = 900) -> dict:
    """What-if simulation kept strictly apart from measured state.

    Wraps :func:`soc.whatif.simulate` on a clone. The result's
    ``predicted`` section is the simulation (labelled predicted,
    never confirmed); ``measured`` is ``None`` unless a real
    measured state is supplied, in which case it is summarised
    separately and diffed against the prediction. Predicted values
    are never merged into, or presented as, measured ones:
    ``predicted_is_measured`` is always ``False``.
    """
    entities, relationships = _state_parts(state)
    simulation = _simulate(
        {"entities": entities, "relationships": relationships},
        changes, coverage=coverage, baseline=baseline,
        service_baseline=service_baseline,
        vulnerabilities=vulnerabilities, now=now,
        stale_after_seconds=stale_after_seconds)
    result: dict[str, Any] = {
        "predicted": simulation,
        "measured": None,
        "predicted_is_measured": False,
        "basis": "simulation on a cloned state; predicted outcomes "
                 "are not measurements and do not upgrade provenance",
    }
    if measured_state is not None:
        measured_entities, measured_rels = _state_parts(measured_state)
        measured_exposure = analyze_exposure(
            measured_entities, measured_rels, now=now,
            stale_after_seconds=stale_after_seconds)
        result["measured"] = {
            "label": "measured", "predicted": False,
            "state": {"entities": measured_entities,
                      "relationships": measured_rels},
            "exposure": measured_exposure["summary"],
            "basis": "caller-supplied measured state, kept separate "
                     "from the prediction",
        }
        result["predicted_vs_measured"] = compare_states(
            simulation["simulated_state"],
            {"entities": measured_entities,
             "relationships": measured_rels},
            now=now, stale_after_seconds=stale_after_seconds)
    return result


def state_accuracy(state: Any, reference_records: Any = None, *,
                   fields: Any = None) -> dict:
    """Field-level accuracy against independently verified records.

    ``reference_records`` are caller-supplied records verified
    independently of the twin: entity-shaped dicts or an
    ``{entity_id: {field: value}}`` mapping. Only reference fields
    are scored; a missing entity or field in the twin is a mismatch,
    and extra twin fields are not penalised. With no reference
    records the result is ``unavailable`` with ``match_rate: None``
    -- accuracy is never reported as 0% or 100% without a reference.
    Independence of the reference is the caller's responsibility
    and is not checked here.
    """
    entities, _ = _state_parts(state)
    by_id = {_entity_id(e): e for e in entities
             if _entity_id(e) and not e.get("deleted")}
    reference: dict[str, dict] = {}
    if isinstance(reference_records, dict) and reference_records \
            and all(isinstance(v, dict)
                    for v in reference_records.values()) \
            and not ({"entities", "nodes", "state"}
                     & set(reference_records)):
        reference = {str(eid): dict(values) for eid, values
                     in reference_records.items()}
    elif reference_records is not None:
        ref_entities, _ = _state_parts(reference_records)
        for entity in ref_entities:
            eid = _entity_id(entity)
            if eid:
                reference[eid] = dict(entity.get("attributes") or {})
    wanted = {str(f) for f in fields} if fields is not None else None
    if wanted is not None:
        reference = {eid: {f: v for f, v in values.items()
                           if f in wanted}
                     for eid, values in reference.items()}
        reference = {eid: v for eid, v in reference.items() if v}
    if not reference or not any(reference.values()):
        return {
            "available": False, "match_rate": None,
            "provenance_display": "unavailable",
            "matches": 0, "mismatches": 0, "fields_compared": 0,
            "per_entity": [], "mismatch_detail": [],
            "basis": "no independently verified reference records "
                     "supplied; accuracy is unavailable, not 0 or 1",
        }
    matches = mismatches = 0
    per_entity, detail = [], []
    for eid in sorted(reference):
        entity = by_id.get(eid)
        attrs = (entity.get("attributes") or {}) if entity else {}
        entity_matches = entity_total = 0
        for field in sorted(reference[eid]):
            expected = reference[eid][field]
            actual = attrs.get(field)
            present = entity is not None and field in attrs
            entity_total += 1
            if present and actual == expected:
                matches += 1
                entity_matches += 1
            else:
                mismatches += 1
                detail.append({
                    "entity_id": eid, "field": field,
                    "reference_value": copy.deepcopy(expected),
                    "twin_value": copy.deepcopy(actual)
                    if present else None,
                    "kind": "value_mismatch" if present
                            else "missing_in_twin",
                    "twin_provenance_display": display_provenance(entity)
                    if entity else "unavailable",
                })
        per_entity.append({
            "entity_id": eid, "fields_compared": entity_total,
            "matches": entity_matches,
            "match_rate": round(entity_matches / entity_total, 6)
            if entity_total else None,
            "present_in_twin": entity is not None,
        })
    total = matches + mismatches
    return {
        "available": True,
        "match_rate": round(matches / total, 6) if total else None,
        "matches": matches, "mismatches": mismatches,
        "fields_compared": total,
        "reference_entities": len(reference),
        "per_entity": per_entity,
        "mismatch_detail": detail,
        "provenance_display": "observed",
        "basis": "field-level comparison against caller-supplied "
                 "independently verified reference records; only "
                 "reference fields are scored",
    }


# ----------------------------------------------------------------------
# Per-level accuracy against an independent reference
# ----------------------------------------------------------------------

TWIN_ACCURACY_LEVELS = ("asset", "service", "configuration",
                        "relationship")
_SERVICE_TYPES = ("service", "application")
_STATE_KEYS = {"entities", "nodes", "state", "relationships",
               "edges", "services"}


def _canonical_value(value: Any) -> str:
    """Stable hashable form of a configuration value.

    ``1`` and ``1.0`` are the same claim; ``True`` and ``1`` are
    not. Dict key order does not matter.
    """
    if isinstance(value, bool) or value is None \
            or isinstance(value, str):
        return json.dumps(value, sort_keys=True)
    if isinstance(value, (int, float)):
        return json.dumps(int(value) if float(value).is_integer()
                          else float(value))
    if isinstance(value, dict):
        return json.dumps(
            {str(k): json.loads(_canonical_value(v))
             for k, v in value.items()}, sort_keys=True)
    if isinstance(value, (list, tuple)):
        return json.dumps([json.loads(_canonical_value(v))
                           for v in value])
    return json.dumps(str(value))


def _level_items(value: Any, *, configuration_fields: Any = None
                 ) -> tuple[dict[str, dict[tuple, list]], set[str] | None]:
    """({level: {item_key: display}}, asserted_levels or None).

    ``asserted`` says which levels the supplied record actually
    makes claims about, so an unasserted level is unavailable
    rather than scored against an invented empty reference:

    - a state dict (entities/nodes/relationships/services keys)
      asserts all four levels, including asserting a level empty;
    - a bare entity list asserts asset/service/configuration;
    - an ``{entity_id: {field: value}}`` mapping asserts only
      asset/configuration;
    - anything else (None, a roles-only dict, ...) asserts
      nothing and returns ``None``.
    """
    empty = {level: {} for level in TWIN_ACCURACY_LEVELS}
    if value is None:
        return empty, None
    if isinstance(value, dict) and value and all(
            isinstance(v, dict) for v in value.values()) \
            and not (_STATE_KEYS & set(value)):
        value = _mapping_to_state(value, "observed")
        asserted = {"asset", "configuration"}
    elif isinstance(value, (list, tuple)):
        asserted = {"asset", "service", "configuration"}
    elif isinstance(value, dict) and (_STATE_KEYS & set(value)):
        asserted = set(TWIN_ACCURACY_LEVELS)
    else:
        return empty, None

    inner = value.get("state") if isinstance(value, dict) \
        and isinstance(value.get("state"), dict) else value
    if isinstance(inner, dict):
        for key in ("entities", "nodes", "relationships", "edges",
                    "services"):
            if inner.get(key) is not None and not isinstance(
                    inner[key], (list, tuple)):
                raise ValueError(f"state {key} must be a list")
    entities, relationships = _state_parts(value)
    wanted = ({str(f) for f in configuration_fields}
              if configuration_fields is not None else None)
    items: dict[str, dict[tuple, list]] = {
        level: {} for level in TWIN_ACCURACY_LEVELS}

    def add_service(owner: Any, name: Any) -> None:
        name_text = str(name or "").strip()
        if not name_text:
            return
        owner_text = str(owner or "").strip()
        key = (owner_text, name_text.lower())
        items["service"].setdefault(key, [owner_text, name_text])

    for entity in entities:
        eid = _entity_id(entity)
        if not eid or entity.get("deleted"):
            continue
        attrs = entity.get("attributes") or {}
        entity_type = str(entity.get("type") or "").strip().lower()
        if entity_type in _SERVICE_TYPES:
            owner = (attrs.get("asset_id") or attrs.get("host")
                     or attrs.get("owner_id")
                     or entity.get("asset_id") or entity.get("host"))
            add_service(owner, attrs.get("name") or entity.get("name")
                        or eid)
        else:
            items["asset"].setdefault((eid,), [eid])
            for field, field_value in attrs.items():
                if field == "services" or (
                        wanted is not None and field not in wanted):
                    continue
                key = (eid, str(field), _canonical_value(field_value))
                items["configuration"].setdefault(
                    key, [eid, str(field),
                          copy.deepcopy(field_value)])
        for raw_services in (entity.get("services"),
                             attrs.get("services")):
            if isinstance(raw_services, (list, tuple)):
                for service in raw_services:
                    if isinstance(service, dict):
                        add_service(
                            service.get("asset_id")
                            or service.get("host") or eid,
                            service.get("name"))
                    else:
                        add_service(eid, service)
    if isinstance(inner, dict):
        for service in inner.get("services") or []:
            if not isinstance(service, dict) or service.get("deleted"):
                continue
            owners = service.get("node_ids")
            if isinstance(owners, (list, tuple)) and owners:
                for owner in owners:
                    add_service(owner, service.get("name"))
            else:
                add_service(service.get("asset_id")
                            or service.get("host"),
                            service.get("name"))
    for rel in relationships:
        if rel.get("deleted") or not rel["source_id"] \
                or not rel["target_id"]:
            continue
        key = (rel["source_id"], rel["type"], rel["target_id"])
        items["relationship"].setdefault(key, list(key))
    return items, asserted


def twin_accuracy_by_level(state: Any, reference_records: Any = None,
                           *, configuration_fields: Any = None
                           ) -> dict:
    """Precision/recall per level vs an independent reference.

    Four levels are scored separately -- never folded into one
    number that could hide a broken level:

    - ``asset``: non-service entity ids present;
    - ``service``: (owning asset, service name) pairs, from
      service entities, a top-level ``services`` list, or
      per-entity ``services`` (existence only; a service's status
      is a configuration claim);
    - ``configuration``: (entity, field, value) attribute claims,
      optionally restricted with ``configuration_fields``; extra
      twin claims count against precision, unlike
      :func:`state_accuracy`, which scores reference fields only;
    - ``relationship``: (source, type, target) triples.

    Items are sets: a duplicated claim is one claim. Deleted
    records claim nothing on either side. A level the reference
    does not assert (see :func:`_level_items`), or where both
    sides are empty, is ``unavailable`` with precision/recall/F1
    ``None`` -- never 0 and never 1. Where exactly one side is
    empty, the defined rate is a measured 0 and the undefined
    rate stays ``None`` with its reason. Independence of the
    reference is the caller's responsibility and is not checked.
    """
    predicted, twin_asserted = _level_items(
        state, configuration_fields=configuration_fields)
    reference, reference_asserted = _level_items(
        reference_records, configuration_fields=configuration_fields)
    levels: dict[str, dict] = {}
    for level in TWIN_ACCURACY_LEVELS:
        twin_items, ref_items = predicted[level], reference[level]
        matched = sorted(set(twin_items) & set(ref_items), key=str)
        extra = sorted(set(twin_items) - set(ref_items), key=str)
        missing = sorted(set(ref_items) - set(twin_items), key=str)
        entry: dict[str, Any] = {
            "level": level,
            "true_positives": len(matched),
            "false_positives": len(extra),
            "false_negatives": len(missing),
            "twin_count": len(twin_items),
            "reference_count": len(ref_items),
            "matched": [twin_items[key] for key in matched],
            "extra_in_twin": [twin_items[key] for key in extra],
            "missing_from_twin": [ref_items[key] for key in missing],
            "precision": None, "recall": None, "f1": None,
            "precision_undefined_reason": None,
            "recall_undefined_reason": None,
        }
        if reference_asserted is None:
            reason = ("no independently verified reference state "
                      "supplied; accuracy is unavailable, not 0 or 1")
        elif level not in reference_asserted:
            reason = (f"the supplied reference does not assert the "
                      f"{level} level, so it is unavailable rather "
                      "than scored against an invented empty "
                      "reference")
        elif twin_asserted is None:
            reason = ("the twin state supplied is not an entity "
                      "state, so its claims cannot be scored")
        elif not twin_items and not ref_items:
            reason = (f"neither twin nor reference claims any "
                      f"{level} item; with no evidence the level "
                      "is unavailable, not perfect")
        else:
            reason = None
        if reason is not None:
            entry.update(available=False, status="unavailable",
                         undefined_reason=reason,
                         precision_undefined_reason=reason,
                         recall_undefined_reason=reason)
            levels[level] = entry
            continue
        if twin_items:
            entry["precision"] = round(
                len(matched) / len(twin_items), 6)
        else:
            entry["precision_undefined_reason"] = (
                "the twin claims no item at this level, so "
                "precision is undefined (recall is a measured 0)")
        if ref_items:
            entry["recall"] = round(len(matched) / len(ref_items), 6)
        else:
            entry["recall_undefined_reason"] = (
                "the reference asserts no item at this level, so "
                "recall is undefined (precision is a measured 0)")
        precision, recall = entry["precision"], entry["recall"]
        if precision is not None and recall is not None:
            entry["f1"] = round(
                2 * len(matched)
                / (2 * len(matched) + len(extra) + len(missing)), 6)
        entry.update(available=True, status="available",
                     undefined_reason=None)
        levels[level] = entry
    available_levels = [level for level in TWIN_ACCURACY_LEVELS
                        if levels[level]["available"]]
    return {
        "available": bool(available_levels),
        "status": "available" if available_levels else "unavailable",
        "levels": levels,
        "available_levels": available_levels,
        "unavailable_levels": [level for level in TWIN_ACCURACY_LEVELS
                               if level not in available_levels],
        "provenance_display": "observed" if available_levels
                              else "unavailable",
        "basis": "per-level precision/recall of twin claims "
                 "against caller-supplied independently verified "
                 "reference records; levels are reported "
                 "separately and unavailable levels are explicit, "
                 "never zero or perfect",
    }
