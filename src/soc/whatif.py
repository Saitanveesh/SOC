"""What-if simulation over a cloned enterprise-twin state.

Pure simulation: the input state (and coverage input) is deep-copied
first and never mutated; nothing is executed against real
infrastructure. Every changed item and the whole result are labelled
``predicted``; simulated changes never upgrade provenance (an inferred
edge removed/kept stays inferred, a predicted monitoring link is
configured/predicted, never observed/confirmed).

Change-set operations (list of dicts):

- ``{"op": "remove_connection", "source_id": ..., "target_id": ...,
  "rel_type": optional}``
- ``{"op": "firewall_policy", "source_segment": ..., "target_segment":
  ..., "action": "block"}`` — removes edges crossing that segment
  pair and records a predicted configured block policy.
- ``{"op": "disable_service", "entity_id"/"service": ...}``
- ``{"op": "isolate_vm", "entity_id": ...}`` — removes all incident
  edges, marks the entity isolated (predicted).
- ``{"op": "restore_snapshot", "state"/"snapshot": {...}}`` — replaces
  the clone with the supplied snapshot state.
- ``{"op": "add_monitoring", "entity_id": ...}`` — predicted agent
  monitoring link + monitored flag.
- ``{"op": "add_rule", "technique": ..., "rule_id": optional}`` —
  coverage clone: technique becomes ``configured`` (predicted), never
  ``validated``; validation still requires a labelled test.

Posture-like score (documented, deliberately simple): start at 100
and subtract severity weights (critical 25, high 15, medium 8, low 3,
info 1) for exposure findings, floored at 0. It is a comparison aid
for the simulation, not the platform posture score.
"""

from __future__ import annotations

import copy
from typing import Any

from .exposure import SEVERITY_WEIGHT, analyze_exposure
from .knowledge_graph import KnowledgeGraph
from .twin_entities import EntityStore


def _clone_state(state: Any) -> dict:
    if isinstance(state, EntityStore):
        return copy.deepcopy(state.state())
    if isinstance(state, KnowledgeGraph):
        return {"entities": copy.deepcopy(list(state.nodes.values())),
                "relationships": copy.deepcopy(list(state.edges))}
    if isinstance(state, dict):
        inner = state.get("state") if isinstance(
            state.get("state"), dict) else state
        return {"entities": copy.deepcopy(
                    list(inner.get("entities") or [])),
                "relationships": copy.deepcopy(
                    list(inner.get("relationships") or []))}
    if isinstance(state, (list, tuple)):
        return {"entities": copy.deepcopy(list(state)),
                "relationships": []}
    raise ValueError("state must be a state dict, EntityStore, "
                     "KnowledgeGraph or entity list")


def posture_like_score(findings: list[dict]) -> float:
    """100 minus severity weights, floored at 0 (see module docstring)."""
    penalty = sum(SEVERITY_WEIGHT.get(f.get("severity"), 1)
                  for f in findings)
    return float(max(0, 100 - penalty))


def _segment_of(entity: dict | None, member_of: dict) -> str | None:
    if not entity:
        return None
    attrs = entity.get("attributes") or {}
    if attrs.get("segment"):
        return str(attrs["segment"])
    if entity.get("type") == "segment":
        return str(attrs.get("name") or entity["id"].split("=", 1)[-1])
    target = member_of.get(entity["id"])
    return target.split("=", 1)[-1] if target and "=" in target \
        else target


def simulate(state: Any, changes: Any, *, coverage: Any = None,
             baseline: Any = None, service_baseline: Any = None,
             vulnerabilities: Any = None, now: Any = None,
             stale_after_seconds: float = 900) -> dict:
    """Apply ``changes`` to a clone; report predicted impact.

    Returns before/after exposure counts, posture-like score delta,
    dependency impact, per-change risks/recovery, and the simulated
    state. The input is guaranteed unmutated.
    """
    if isinstance(changes, dict):
        changes = [changes]
    if not isinstance(changes, (list, tuple)):
        raise ValueError("changes must be a list of change objects")
    original = _clone_state(state)
    simulated = _clone_state(state)
    coverage_before = copy.deepcopy(coverage)
    coverage_after = copy.deepcopy(coverage)

    def exposure_of(snapshot: dict, cov: Any) -> dict:
        return analyze_exposure(
            snapshot["entities"], snapshot["relationships"],
            coverage=cov, baseline=baseline,
            service_baseline=service_baseline,
            vulnerabilities=vulnerabilities, now=now,
            stale_after_seconds=stale_after_seconds)

    before = exposure_of(original, coverage_before)
    applied: list[dict] = []
    risks: list[str] = []
    recovery: list[str] = []
    affected: set[str] = set()

    entities = {e["id"]: e for e in simulated["entities"] if e.get("id")}

    for change in changes:
        if not isinstance(change, dict):
            raise ValueError("each change must be an object")
        op = str(change.get("op") or "").strip().lower()
        record: dict[str, Any] = {"op": op, "predicted": True,
                                  "provenance": "inferred",
                                  "confirmed": False}
        if op == "remove_connection":
            source_id = str(change.get("source_id") or "")
            target_id = str(change.get("target_id") or "")
            rel_type = change.get("rel_type") or change.get("type")
            kept, removed = [], []
            for rel in simulated["relationships"]:
                if str(rel.get("source_id")) == source_id \
                        and str(rel.get("target_id")) == target_id \
                        and (rel_type is None
                             or str(rel.get("type")) == str(rel_type)):
                    removed.append(rel)
                else:
                    kept.append(rel)
            simulated["relationships"] = kept
            record.update({"removed": len(removed),
                           "source_id": source_id,
                           "target_id": target_id})
            affected.update({source_id, target_id})
            risks.append("Removing a connection may break dependent "
                         "services or monitoring paths.")
            recovery.append("Re-add the connection and verify the "
                            "dependent service recovers.")
        elif op == "firewall_policy":
            action = str(change.get("action") or "block").lower()
            if action != "block":
                raise ValueError("firewall_policy only simulates "
                                 "action='block'")
            seg_a = str(change.get("source_segment") or "")
            seg_b = str(change.get("target_segment") or "")
            if not seg_a or not seg_b:
                raise ValueError("firewall_policy needs source_segment "
                                 "and target_segment")
            member_of = {
                str(r.get("source_id")): str(r.get("target_id"))
                for r in simulated["relationships"]
                if str(r.get("type")) == "member_of"}
            kept, removed = [], 0
            for rel in simulated["relationships"]:
                if str(rel.get("type")) in ("member_of", "allowed_path"):
                    kept.append(rel)
                    continue
                a = _segment_of(entities.get(str(rel.get("source_id"))),
                                member_of)
                b = _segment_of(entities.get(str(rel.get("target_id"))),
                                member_of)
                if (a, b) == (seg_a, seg_b) or (a, b) == (seg_b, seg_a) \
                        and change.get("bidirectional", True):
                    removed += 1
                    affected.add(str(rel.get("source_id")))
                    affected.add(str(rel.get("target_id")))
                else:
                    kept.append(rel)
            simulated["relationships"] = kept
            simulated["relationships"].append({
                "id": f"segment:name={seg_a}|firewall_block|"
                      f"segment:name={seg_b}",
                "source_id": f"segment:name={seg_a}",
                "target_id": f"segment:name={seg_b}",
                "type": "firewall_block", "rel_type": "firewall_block",
                "attributes": {"action": "block", "predicted": True},
                "provenance": "configured", "predicted": True,
                "confirmed": False})
            record.update({"removed": removed, "source_segment": seg_a,
                           "target_segment": seg_b, "action": "block"})
            risks.append("Blocking a segment pair may cut legitimate "
                         "management/monitoring traffic.")
            recovery.append("Remove the block rule and confirm "
                            "legitimate flows resume.")
        elif op == "disable_service":
            target = change.get("entity_id") or change.get("service")
            matched = []
            for entity in simulated["entities"]:
                attrs = entity.setdefault("attributes", {})
                if entity["id"] == target or (
                        entity.get("type") == "service"
                        and attrs.get("name") == target):
                    attrs["status"] = "disabled"
                    attrs["predicted"] = True
                    matched.append(entity["id"])
                services = attrs.get("services")
                if isinstance(services, list) and target in services:
                    attrs["services"] = [s for s in services
                                         if s != target]
                    attrs["predicted"] = True
                    matched.append(entity["id"])
            record.update({"disabled": matched, "service": target})
            affected.update(matched)
            risks.append("Disabling a service may break dependents "
                         "that rely on it.")
            recovery.append("Re-enable the service and check "
                            "dependents recover.")
        elif op == "isolate_vm":
            entity_id = str(change.get("entity_id") or "")
            entity = entities.get(entity_id)
            if entity is None:
                raise ValueError(f"unknown entity: {entity_id!r}")
            before_edges = len(simulated["relationships"])
            simulated["relationships"] = [
                r for r in simulated["relationships"]
                if entity_id not in (str(r.get("source_id")),
                                     str(r.get("target_id")))]
            entity.setdefault("attributes", {})["status"] = "isolated"
            entity["attributes"]["predicted"] = True
            record.update({
                "entity_id": entity_id,
                "removed_edges": before_edges
                - len(simulated["relationships"])})
            affected.add(entity_id)
            risks.append("Isolation cuts monitoring and management "
                         "access to the VM as well as attacker paths.")
            recovery.append("Reconnect the VM to its segment and "
                            "verify agent telemetry resumes.")
        elif op == "restore_snapshot":
            snapshot = change.get("state") or change.get("snapshot")
            if snapshot is None:
                raise ValueError("restore_snapshot needs state/snapshot")
            simulated = _clone_state(snapshot)
            for entity in simulated["entities"]:
                entity.setdefault("attributes", {})["predicted"] = True
            entities = {e["id"]: e for e in simulated["entities"]
                        if e.get("id")}
            record.update({"restored_entities":
                           len(simulated["entities"])})
            affected.update(entities)
            risks.append("Restoring a snapshot may reintroduce "
                         "vulnerabilities fixed since it was taken.")
            recovery.append("Take a fresh snapshot before restoring; "
                            "re-apply patches after restore.")
        elif op == "add_monitoring":
            entity_id = str(change.get("entity_id") or "")
            entity = entities.get(entity_id)
            if entity is None:
                raise ValueError(f"unknown entity: {entity_id!r}")
            agent_id = f"agent:agent_id=predicted-{entity_id}"
            if agent_id not in entities:
                agent = {"id": agent_id, "entity_id": agent_id,
                         "type": "agent", "entity_type": "agent",
                         "natural_key": f"agent_id=predicted-{entity_id}",
                         "attributes": {"name": "predicted agent",
                                        "status": "predicted",
                                        "predicted": True},
                         "field_provenance": {},
                         "provenance": "configured",
                         "predicted": True, "confirmed": False}
                simulated["entities"].append(agent)
                entities[agent_id] = agent
            entity.setdefault("attributes", {})["monitored"] = True
            entity["attributes"]["predicted"] = True
            simulated["relationships"].append({
                "id": f"{agent_id}|monitors|{entity_id}",
                "source_id": agent_id, "target_id": entity_id,
                "type": "monitors", "rel_type": "monitors",
                "attributes": {"predicted": True},
                "provenance": "configured", "predicted": True,
                "confirmed": False})
            record.update({"entity_id": entity_id, "agent_id": agent_id})
            affected.add(entity_id)
            risks.append("Predicted monitoring is not evidence: the "
                         "agent must be installed and telemetry seen.")
            recovery.append("Remove the predicted agent link if "
                            "installation is abandoned.")
        elif op == "add_rule":
            technique = str(change.get("technique") or "")
            if not technique:
                raise ValueError("add_rule needs technique")
            if not isinstance(coverage_after, dict):
                coverage_after = {"matrix": []}
            matrix = coverage_after.setdefault("matrix", [])
            updated = False
            for row in matrix:
                if isinstance(row, dict) and str(
                        row.get("technique") or row.get("id")) == technique:
                    # Configured/predicted only: never validated here.
                    row["status"] = "configured"
                    row["predicted"] = True
                    updated = True
            if not updated:
                matrix.append({"technique": technique,
                               "status": "configured",
                               "rule_id": change.get("rule_id"),
                               "predicted": True})
            for key in ("blind", "telemetry_missing"):
                if isinstance(coverage_after.get(key), list):
                    coverage_after[key] = [
                        t for t in coverage_after[key]
                        if str(t) != technique]
            record.update({"technique": technique,
                           "new_status": "configured"})
            risks.append("A configured rule is not validated "
                         "detection; telemetry may still be missing.")
            recovery.append("Disable the rule if it produces false "
                            "positives; validate with a labelled test.")
        else:
            raise ValueError(f"unknown what-if op: {op!r}")
        applied.append(record)

    after = exposure_of(simulated, coverage_after)
    score_before = posture_like_score(before["findings"])
    score_after = posture_like_score(after["findings"])

    # Dependency impact: dependents of affected entities in the
    # original graph, plus entities left with no edges at all.
    graph = KnowledgeGraph(original["entities"],
                           original["relationships"])
    dependents: set[str] = set()
    for entity_id in affected:
        if entity_id in graph.nodes:
            try:
                dependents.update(
                    graph.blast_radius(entity_id, limit=1000)
                    ["dependents"])
            except ValueError:
                pass
    connected_after = set()
    for rel in simulated["relationships"]:
        connected_after.add(str(rel.get("source_id")))
        connected_after.add(str(rel.get("target_id")))
    isolated_after = sorted(
        e["id"] for e in simulated["entities"]
        if e["id"] not in connected_after
        and e.get("type") not in ("segment",))

    return {
        "predicted": True,
        "label": "predicted",
        "provenance": "inferred",
        "confirmed": False,
        "basis": "simulation on a cloned state; no infrastructure "
                 "was modified and no outcome is confirmed",
        "changes": applied,
        "exposure": {
            "before": before["summary"], "after": after["summary"],
            "delta": after["summary"]["total"]
                     - before["summary"]["total"],
            "findings_before": before["findings"],
            "findings_after": after["findings"],
        },
        "posture_like": {
            "score_before": score_before, "score_after": score_after,
            "delta": score_after - score_before,
            "method": "100 - severity weights (critical 25, high 15, "
                      "medium 8, low 3, info 1), floored at 0; "
                      "comparison aid only, not platform posture",
        },
        "dependency_impact": {
            "affected": sorted(affected),
            "dependents": sorted(dependents),
            "isolated_after": isolated_after,
        },
        "risks": sorted(set(risks)),
        "recovery": sorted(set(recovery)),
        "simulated_state": simulated,
        "simulated_coverage": coverage_after,
    }
