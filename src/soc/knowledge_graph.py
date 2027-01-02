"""Adjacency-indexed knowledge graph over twin entities/relationships.

Pure read model: built from entity + relationship dicts (or an
``EntityStore`` / state dict), never modifies anything. Every query is
bounded: ``limit``/``offset`` pagination on node lists and a
``max_nodes`` guard so a traversal can never return an unbounded
result. Provenance filtering can exclude inferred edges; inferred
edges are labelled and never counted as confirmed.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from typing import Any

from .twin_entities import (
    EntityStore, parse_time, provenance_display,
)

MAX_LIMIT = 1000
DEFAULT_MAX_NODES = 1000

# Edge types that mean "source depends on target" for dependency and
# blast-radius queries.
DEPENDENCY_TYPES = ("depends_on", "hosted_on", "runs_on", "member_of",
                    "requires", "uses")


def _check_page(limit: int, offset: int) -> None:
    if not isinstance(limit, int) or isinstance(limit, bool) \
            or not 1 <= limit <= MAX_LIMIT:
        raise ValueError(f"limit must be a whole number 1..{MAX_LIMIT}")
    if not isinstance(offset, int) or isinstance(offset, bool) \
            or offset < 0:
        raise ValueError("offset must be a whole number >= 0")


def _check_depth(depth: int) -> None:
    if not isinstance(depth, int) or isinstance(depth, bool) \
            or not 0 <= depth <= 32:
        raise ValueError("depth must be a whole number 0..32")


class KnowledgeGraph:
    """Directed multigraph with out/in adjacency indexes."""

    def __init__(self, entities: Any = None,
                 relationships: Any = None,
                 *, max_nodes: int = DEFAULT_MAX_NODES,
                 now: Any = None) -> None:
        self._now = now
        if isinstance(entities, EntityStore):
            state = entities.state()
            entities, relationships = state["entities"], \
                state["relationships"]
        elif isinstance(entities, dict) and relationships is None:
            relationships = entities.get("relationships") or []
            entities = entities.get("entities") or []
        if not isinstance(max_nodes, int) or isinstance(max_nodes, bool) \
                or max_nodes < 1:
            raise ValueError("max_nodes must be a whole number >= 1")
        self.max_nodes = max_nodes
        self.nodes: dict[str, dict] = {}
        for entity in entities or []:
            if isinstance(entity, dict) and entity.get("id") \
                    and not entity.get("deleted"):
                self.nodes[str(entity["id"])] = entity
        self.edges: list[dict] = []
        # Edges whose endpoint is unknown/tombstoned are counted and
        # named, never silently dropped.
        self.dropped_edges: list[dict] = []
        self._out: dict[str, list[dict]] = {nid: [] for nid in self.nodes}
        self._in: dict[str, list[dict]] = {nid: [] for nid in self.nodes}
        for rel in relationships or []:
            if not isinstance(rel, dict) or rel.get("deleted"):
                continue
            source = str(rel.get("source_id") or rel.get("source") or "")
            target = str(rel.get("target_id") or rel.get("target") or "")
            if source not in self.nodes or target not in self.nodes:
                self.dropped_edges.append({
                    "id": rel.get("id")
                    or f"{source}|{rel.get('type')}|{target}",
                    "source_id": source, "target_id": target,
                    "type": str(rel.get("type") or rel.get("rel_type")
                                or "connected_to"),
                    "reason": "endpoint unknown or tombstoned; "
                              "relationship not shown, not invented",
                })
                continue
            provenance = str(rel.get("provenance") or "unknown")
            stamp = parse_time(rel.get("timestamp"))
            # A future-dated edge is clock skew, never confirmed.
            moment = parse_time(self._now) or datetime.now(timezone.utc)
            clock_skew = bool(
                stamp is not None
                and (stamp - moment).total_seconds() > 300)
            if clock_skew:
                provenance = "unknown"
            edge = {
                "id": rel.get("id") or f"{source}|{rel.get('type')}|{target}",
                "source_id": source, "target_id": target,
                "type": str(rel.get("type") or rel.get("rel_type")
                            or "connected_to"),
                "provenance": provenance,
                "provenance_display": provenance_display(
                    {**rel, "provenance": provenance}, self._now),
                "confirmed": provenance == "observed" and not clock_skew,
                "clock_skew": clock_skew,
                "timestamp": rel.get("timestamp"),
                "source": rel.get("source"),
                "attributes": dict(rel.get("attributes") or {}),
            }
            self.edges.append(edge)
            self._out[source].append(edge)
            self._in[target].append(edge)
        for index in (self._out, self._in):
            for edges in index.values():
                edges.sort(key=lambda e: (e["type"], e["source_id"],
                                          e["target_id"]))

    # -- helpers ------------------------------------------------------
    def __len__(self) -> int:
        return len(self.nodes)

    def node(self, node_id: str) -> dict | None:
        return self.nodes.get(str(node_id))

    def _require(self, node_id: str) -> str:
        nid = str(node_id)
        if nid not in self.nodes:
            raise ValueError(f"unknown node: {nid!r}")
        return nid

    @staticmethod
    def _edge_ok(edge: dict, provenance: Any,
                 rel_types: Any) -> bool:
        if provenance is not None:
            allowed = {provenance} if isinstance(provenance, str) \
                else set(provenance)
            if edge["provenance"] not in allowed:
                return False
        if rel_types is not None and edge["type"] not in set(rel_types):
            return False
        return True

    def _traverse(self, start: str, depth: int, direction: str,
                  provenance: Any = None, rel_types: Any = None,
                  max_nodes: int | None = None) -> tuple[dict, list]:
        """BFS returning ({node_id: distance}, [edges used],
        guard_truncated). Guard truncation is reported, never silent:
        hitting max_nodes means the result is a lower bound."""
        guard = self.max_nodes if max_nodes is None else max_nodes
        if guard < 1:
            raise ValueError("max_nodes must be >= 1")
        distances = {start: 0}
        used: list[dict] = []
        guard_truncated = False
        queue = deque([start])
        while queue:
            current = queue.popleft()
            if distances[current] >= depth:
                continue
            pools = []
            if direction in ("out", "both"):
                pools.append(self._out[current])
            if direction in ("in", "both"):
                pools.append(self._in[current])
            for pool in pools:
                for edge in pool:
                    if not self._edge_ok(edge, provenance, rel_types):
                        continue
                    neighbour = edge["target_id"] \
                        if edge["source_id"] == current \
                        else edge["source_id"]
                    if neighbour not in distances:
                        if len(distances) >= guard:
                            guard_truncated = True
                            continue
                        distances[neighbour] = distances[current] + 1
                        queue.append(neighbour)
                    if neighbour in distances and edge not in used:
                        used.append(edge)
        return distances, used, guard_truncated

    def _page(self, distances: dict, edges: list, limit: int,
              offset: int, *, exclude: str | None = None) -> dict:
        ordered = sorted(
            (nid for nid in distances if nid != exclude),
            key=lambda nid: (distances[nid], nid))
        total = len(ordered)
        page_ids = ordered[offset:offset + limit]
        page_set = set(page_ids) | ({exclude} if exclude else set())
        return {
            "nodes": [self.nodes[nid] for nid in page_ids],
            "node_ids": page_ids,
            "distances": {nid: distances[nid] for nid in page_ids},
            "edges": [e for e in edges
                      if e["source_id"] in page_set
                      and e["target_id"] in page_set],
            "total": total, "limit": limit, "offset": offset,
            "truncated": offset + len(page_ids) < total,
        }

    # -- queries ------------------------------------------------------
    def neighbours(self, node_id: str, *, depth: int = 1,
                   direction: str = "both", provenance: Any = None,
                   rel_types: Any = None, limit: int = 100,
                   offset: int = 0,
                   max_nodes: int | None = None) -> dict:
        """Nodes within ``depth`` hops (paginated, guard-bounded)."""
        _check_page(limit, offset)
        _check_depth(depth)
        if direction not in ("out", "in", "both"):
            raise ValueError("direction must be out, in or both")
        start = self._require(node_id)
        distances, edges, guard_hit = self._traverse(
            start, depth, direction, provenance, rel_types, max_nodes)
        result = self._page(distances, edges, limit, offset,
                            exclude=start)
        result["start"] = start
        result["depth"] = depth
        result["direction"] = direction
        result["guard_truncated"] = guard_hit
        result["truncated"] = result["truncated"] or guard_hit
        return result

    def subgraph(self, node_ids: Any, *, depth: int = 1,
                 direction: str = "both", provenance: Any = None,
                 limit: int = 100, offset: int = 0,
                 max_nodes: int | None = None) -> dict:
        """Induced subgraph around seed nodes, expanded ``depth`` hops."""
        _check_page(limit, offset)
        _check_depth(depth)
        seeds = [self._require(nid) for nid in (node_ids or [])]
        if not seeds:
            raise ValueError("subgraph needs at least one seed node")
        distances: dict[str, int] = {}
        edges: list[dict] = []
        guard_hit = False
        for seed in seeds:
            found, used, hit = self._traverse(
                seed, depth, direction, provenance, None, max_nodes)
            guard_hit = guard_hit or hit
            for nid, dist in found.items():
                if nid not in distances or dist < distances[nid]:
                    distances[nid] = dist
            edges.extend(used)
        unique_edges = {e["id"]: e for e in edges}
        result = self._page(distances, list(unique_edges.values()),
                            limit, offset)
        result["seeds"] = seeds
        result["depth"] = depth
        result["guard_truncated"] = guard_hit
        result["truncated"] = result["truncated"] or guard_hit
        return result

    def shortest_path(self, source_id: str, target_id: str, *,
                      direction: str = "out", provenance: Any = None,
                      max_nodes: int | None = None) -> dict:
        """BFS shortest path; ``found: False`` when unreachable."""
        if direction not in ("out", "in", "both"):
            raise ValueError("direction must be out, in or both")
        source = self._require(source_id)
        target = self._require(target_id)
        guard = self.max_nodes if max_nodes is None else max_nodes
        previous: dict[str, tuple[str, dict] | None] = {source: None}
        guard_hit = False
        queue = deque([source])
        while queue and target not in previous:
            current = queue.popleft()
            pools = []
            if direction in ("out", "both"):
                pools.append(self._out[current])
            if direction in ("in", "both"):
                pools.append(self._in[current])
            for pool in pools:
                for edge in pool:
                    if not self._edge_ok(edge, provenance, None):
                        continue
                    neighbour = edge["target_id"] \
                        if edge["source_id"] == current \
                        else edge["source_id"]
                    if neighbour not in previous:
                        if len(previous) >= guard:
                            guard_hit = True
                            continue
                        previous[neighbour] = (current, edge)
                        queue.append(neighbour)
        if target not in previous:
            return {"found": False, "path": [], "edges": [],
                    "length": None, "provenance": "unknown",
                    "confirmed": False, "guard_truncated": guard_hit,
                    "truncated": guard_hit,
                    "reason": "no path within the searched graph; "
                              "reachability is unknown, not disproven "
                              "outside it"}
        path, edges = [target], []
        cursor = target
        while previous[cursor] is not None:
            parent, edge = previous[cursor]  # type: ignore[misc]
            edges.append(edge)
            path.append(parent)
            cursor = parent
        path.reverse()
        edges.reverse()
        provenances = {e["provenance"] for e in edges}
        # A path is only as strong as its weakest edge.
        weakest = ("unknown" if "unknown" in provenances else
                   "inferred" if "inferred" in provenances else
                   "configured" if "configured" in provenances else
                   "observed")
        return {"found": True, "path": path, "edges": edges,
                "length": len(edges), "provenance": weakest,
                "confirmed": weakest == "observed" and bool(edges),
                "guard_truncated": guard_hit, "truncated": guard_hit}

    def blast_radius(self, node_id: str, *, depth: int = 8,
                     provenance: Any = None, limit: int = 100,
                     offset: int = 0,
                     max_nodes: int | None = None) -> dict:
        """Dependents: nodes that (transitively) depend on this node.

        Follows dependency edges backwards (dependent -> dependency),
        so the result is what would be affected if this node failed
        or were isolated. Inferred dependency edges stay labelled
        inferred in the returned edges.
        """
        _check_page(limit, offset)
        _check_depth(depth)
        start = self._require(node_id)
        distances, edges, guard_hit = self._traverse(
            start, depth, "in", provenance, DEPENDENCY_TYPES, max_nodes)
        result = self._page(distances, edges, limit, offset,
                            exclude=start)
        result["start"] = start
        result["dependents"] = result["node_ids"]
        result["guard_truncated"] = guard_hit
        result["truncated"] = result["truncated"] or guard_hit
        result["basis"] = ("reverse traversal of dependency edges "
                           + ", ".join(DEPENDENCY_TYPES))
        return result

    def dependencies(self, node_id: str, *, depth: int = 8,
                     provenance: Any = None, limit: int = 100,
                     offset: int = 0,
                     max_nodes: int | None = None) -> dict:
        """What this node (transitively) depends on."""
        _check_page(limit, offset)
        _check_depth(depth)
        start = self._require(node_id)
        distances, edges, guard_hit = self._traverse(
            start, depth, "out", provenance, DEPENDENCY_TYPES, max_nodes)
        result = self._page(distances, edges, limit, offset,
                            exclude=start)
        result["start"] = start
        result["dependencies"] = result["node_ids"]
        result["guard_truncated"] = guard_hit
        result["truncated"] = result["truncated"] or guard_hit
        return result

    # Descriptive alias.
    dependency_query = dependencies


    def incident_visualization(self, incident: Any, *,
                               depth: int = 2, limit: int = 200,
                               offset: int = 0) -> dict:
        """Affected nodes/edges for one incident, ready to render.

        ``incident`` is an incident entity id present in the graph,
        or a dict naming ``incident_id``/``id`` plus any of
        ``entity_ids``/``affected_entity_ids``/``asset_ids``,
        ``alert_id`` and ``evidence_ids``. Only nodes and edges that
        exist in the graph are returned; named ids with no node are
        listed under ``missing`` as unavailable -- no node or
        relationship is invented to complete the picture. Edges keep
        their provenance display label (observed / registered /
        inferred-unconfirmed / outdated / unavailable) and incident
        edges are flagged, with a legend for the renderer.
        """
        _check_page(limit, offset)
        _check_depth(depth)
        named: list[str] = []
        incident_id = None
        if isinstance(incident, dict):
            incident_id = incident.get("incident_id") or incident.get("id")
            for key in ("entity_ids", "affected_entity_ids",
                        "asset_ids", "evidence_ids"):
                for value in incident.get(key) or []:
                    named.append(str(value))
            if incident.get("alert_id"):
                named.append(str(incident["alert_id"]))
            if incident_id:
                named.append(str(incident_id))
                # Incident entities are keyed incident:<key> when the
                # bare id is not itself a node.
                named.append(f"incident:incident_id={incident_id}")
                named.append(f"incident:name={incident_id}")
        elif incident is not None:
            incident_id = str(incident)
            named = [incident_id,
                     f"incident:incident_id={incident_id}",
                     f"incident:name={incident_id}"]
        seeds = []
        missing = []
        for nid in dict.fromkeys(named):
            if nid in self.nodes:
                if nid not in seeds:
                    seeds.append(nid)
            elif not nid.startswith("incident:") and not (
                    incident_id is not None and nid == str(incident_id)
                    and any(seed.startswith("incident:")
                            for seed in
                            [n for n in named if n in self.nodes])):
                missing.append({
                    "id": nid, "status": "unavailable",
                    "provenance_display": "unavailable",
                    "reason": "named by the incident but no twin "
                              "entity exists; not invented"})
        if not seeds:
            return {
                "incident_id": incident_id, "nodes": [], "edges": [],
                "affected_node_ids": [], "missing": missing,
                "total": 0, "truncated": False,
                "provenance": "unknown", "confirmed": False,
                "legend": _incident_legend(),
                "basis": "no incident entity or affected entity "
                         "exists in the twin; nothing invented",
            }
        distances: dict[str, int] = {}
        edges: list[dict] = []
        guard_hit = False
        for seed in seeds:
            found, used, hit = self._traverse(seed, depth, "both")
            guard_hit = guard_hit or hit
            for nid, dist in found.items():
                if nid not in distances or dist < distances[nid]:
                    distances[nid] = dist
            edges.extend(used)
        unique_edges = {e["id"]: e for e in edges}
        page = self._page(distances, list(unique_edges.values()),
                          limit, offset)
        seed_set = set(seeds)
        nodes = []
        for node in page["nodes"]:
            nid = str(node["id"])
            nodes.append({
                **node,
                "affected": nid in seed_set or distances[nid] <= 1,
                "is_incident": str(node.get("type")) == "incident"
                or nid in seed_set and incident_id is not None
                and str(incident_id) in nid,
                "distance": distances[nid],
                "provenance_display": provenance_display(
                    node, self._now),
                "symbol": str(node.get("type")
                              or node.get("entity_type") or "unknown"),
            })
        out_edges = [{
            **edge,
            "incident_edge": edge["source_id"] in seed_set
            or edge["target_id"] in seed_set,
            "style": edge.get("provenance_display")
            or edge["provenance"],
        } for edge in page["edges"]]
        return {
            "incident_id": incident_id,
            "nodes": nodes,
            "node_ids": page["node_ids"],
            "edges": out_edges,
            "affected_node_ids": [n["id"] for n in nodes
                                  if n["affected"]],
            "seed_node_ids": seeds,
            "missing": missing,
            "total": page["total"], "limit": limit, "offset": offset,
            "truncated": page["truncated"] or guard_hit,
            "guard_truncated": guard_hit,
            "legend": _incident_legend(),
            "basis": "existing twin nodes/edges around the incident "
                     "and its named affected entities only",
        }

    # Descriptive alias.
    incident_subgraph = incident_visualization

    def summary(self) -> dict:
        by_provenance: dict[str, int] = {}
        for edge in self.edges:
            by_provenance[edge["provenance"]] = \
                by_provenance.get(edge["provenance"], 0) + 1
        by_type: dict[str, int] = {}
        for node in self.nodes.values():
            kind = str(node.get("type") or node.get("entity_type")
                       or "unknown")
            by_type[kind] = by_type.get(kind, 0) + 1
        return {"nodes": len(self.nodes), "edges": len(self.edges),
                "nodes_by_type": by_type,
                "edges_by_provenance": by_provenance,
                "confirmed_edges": sum(1 for e in self.edges
                                       if e["confirmed"]),
                "dropped_edges": len(self.dropped_edges),
                "dropped_edge_ids": [e["id"]
                                     for e in self.dropped_edges],
                "truncated": bool(self.dropped_edges)}


def build_graph(entities: Any = None,
                relationships: Any = None, **kwargs: Any) -> KnowledgeGraph:
    return KnowledgeGraph(entities, relationships, **kwargs)


def _incident_legend() -> dict:
    return {
        "edge_styles": {
            "observed": "solid: directly observed relationship",
            "registered": "dashed: configured/registered, not "
                          "observed running",
            "inferred-unconfirmed": "dotted: inferred, never "
                                    "confirmed",
            "outdated": "faded: observed once, now stale",
            "unavailable": "grey: source unreachable, state unknown",
            "unknown": "grey: no usable claim",
        },
        "node_symbols": "symbol field carries the entity type "
                        "(physical_host, vm, operating_system, "
                        "network, service, identity, agent, "
                        "control, incident, ...)",
    }
