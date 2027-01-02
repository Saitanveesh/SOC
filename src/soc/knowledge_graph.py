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
from typing import Any

from .twin_entities import EntityStore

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
                 *, max_nodes: int = DEFAULT_MAX_NODES) -> None:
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
        self._out: dict[str, list[dict]] = {nid: [] for nid in self.nodes}
        self._in: dict[str, list[dict]] = {nid: [] for nid in self.nodes}
        for rel in relationships or []:
            if not isinstance(rel, dict) or rel.get("deleted"):
                continue
            source = str(rel.get("source_id") or rel.get("source") or "")
            target = str(rel.get("target_id") or rel.get("target") or "")
            if source not in self.nodes or target not in self.nodes:
                continue  # edge to unknown/tombstoned entity: not shown
            edge = {
                "id": rel.get("id") or f"{source}|{rel.get('type')}|{target}",
                "source_id": source, "target_id": target,
                "type": str(rel.get("type") or rel.get("rel_type")
                            or "connected_to"),
                "provenance": str(rel.get("provenance") or "unknown"),
                "confirmed": rel.get("provenance") == "observed",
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
        """BFS returning ({node_id: distance}, [edges used])."""
        guard = self.max_nodes if max_nodes is None else max_nodes
        if guard < 1:
            raise ValueError("max_nodes must be >= 1")
        distances = {start: 0}
        used: list[dict] = []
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
                            continue
                        distances[neighbour] = distances[current] + 1
                        queue.append(neighbour)
                    if neighbour in distances and edge not in used:
                        used.append(edge)
        return distances, used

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
        distances, edges = self._traverse(
            start, depth, direction, provenance, rel_types, max_nodes)
        result = self._page(distances, edges, limit, offset,
                            exclude=start)
        result["start"] = start
        result["depth"] = depth
        result["direction"] = direction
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
        for seed in seeds:
            found, used = self._traverse(seed, depth, direction,
                                         provenance, None, max_nodes)
            for nid, dist in found.items():
                if nid not in distances or dist < distances[nid]:
                    distances[nid] = dist
            edges.extend(used)
        unique_edges = {e["id"]: e for e in edges}
        result = self._page(distances, list(unique_edges.values()),
                            limit, offset)
        result["seeds"] = seeds
        result["depth"] = depth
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
                            continue
                        previous[neighbour] = (current, edge)
                        queue.append(neighbour)
        if target not in previous:
            return {"found": False, "path": [], "edges": [],
                    "length": None, "provenance": "unknown",
                    "confirmed": False,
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
                "confirmed": weakest == "observed" and bool(edges)}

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
        distances, edges = self._traverse(
            start, depth, "in", provenance, DEPENDENCY_TYPES, max_nodes)
        result = self._page(distances, edges, limit, offset,
                            exclude=start)
        result["start"] = start
        result["dependents"] = result["node_ids"]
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
        distances, edges = self._traverse(
            start, depth, "out", provenance, DEPENDENCY_TYPES, max_nodes)
        result = self._page(distances, edges, limit, offset,
                            exclude=start)
        result["start"] = start
        result["dependencies"] = result["node_ids"]
        return result

    # Descriptive alias.
    dependency_query = dependencies

    def summary(self) -> dict:
        by_provenance: dict[str, int] = {}
        for edge in self.edges:
            by_provenance[edge["provenance"]] = \
                by_provenance.get(edge["provenance"], 0) + 1
        return {"nodes": len(self.nodes), "edges": len(self.edges),
                "edges_by_provenance": by_provenance,
                "confirmed_edges": sum(1 for e in self.edges
                                       if e["confirmed"])}


def build_graph(entities: Any = None,
                relationships: Any = None, **kwargs: Any) -> KnowledgeGraph:
    return KnowledgeGraph(entities, relationships, **kwargs)
