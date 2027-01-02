"""Unified evidence graph: one traceable chain, originals preserved.

Pure in-memory model over plain dicts. Nothing here probes, executes
or writes anywhere; callers supply records and get validated dicts
back.

Node types form the end-to-end chain an exercise should be able to
show, in order::

    experiment -> asset -> event -> alert -> incident -> infra_state
    -> evidence -> analyst_decision -> recommendation -> response
    -> recovery -> retest

Three rules are enforced, not merely documented:

- Every relationship carries a provenance ``source``, a ``timestamp``
  and a written ``basis``. A relationship missing any of the three
  (or pointing at an unknown node) is rejected with ``ValueError``;
  it is never stored half-described.
- Original log text is immutable evidence. When a node carries
  ``original_text`` its SHA-256 is computed here and stored beside
  it; a caller-supplied hash that does not match is rejected, and
  no later update may change the original text or its hash.
- A human description is a separate field (``human_description``).
  Writing or rewriting it can never overwrite the original text,
  and a plain ``description`` supplied by a caller is treated as
  the human description, never as the original.

Traceability queries report what is actually connected. A stage
with no node, or with nodes unreachable from the experiment, is
listed as missing/unreachable -- the gap is named, never filled in.

Relevance verification (:meth:`EvidenceGraph.relevance_report`) is
strict: an evidence node counts as relevant only when it is linked
from the experiment through an asset and its timestamp falls inside
the experiment time window. Anything else -- orphaned, unanchored,
linked to the wrong experiment/asset, outside the window, with an
unverifiable window or a failed original hash -- is flagged
irrelevant with the reason named. Unverifiable is never counted as
relevant, and a hash that cannot be checked is never counted as
verified.
"""

from __future__ import annotations

import hashlib
from collections import deque
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Iterable

# The end-to-end chain, in order. Also the full set of node types.
NODE_TYPES = (
    "experiment",
    "asset",
    "event",
    "alert",
    "incident",
    "infra_state",
    "evidence",
    "analyst_decision",
    "recommendation",
    "response",
    "recovery",
    "retest",
)
TRACE_STAGES = NODE_TYPES

# How a relationship is known. ``confirmed`` means a stored record
# directly states it; ``inferred`` is a reasoned link whose basis
# must say why; ``unknown`` is recorded but not yet classified.
# Inferred is never silently upgraded.
CLASSIFICATIONS = ("confirmed", "inferred", "unknown")

# Fields that, once set on a node, may never change.
_IMMUTABLE_FIELDS = ("original_text", "original_sha256")
_RESERVED_ATTRIBUTE_KEYS = frozenset(
    _IMMUTABLE_FIELDS + ("human_description", "id", "type"))


def parse_time(value: Any) -> datetime | None:
    """Parse an ISO 8601 timestamp (or pass a datetime through)."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(
                value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def sha256_text(text: str) -> str:
    """SHA-256 hex digest of text exactly as supplied (UTF-8)."""
    if not isinstance(text, str):
        raise ValueError("original_text must be text")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _text(value: Any, field: str, *, required: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be non-empty text")
    return value.strip()


def make_node(node: dict | None = None, **fields: Any) -> dict:
    """Validate one node dict and return a normalized copy.

    Required: ``id`` and ``type`` (one of :data:`NODE_TYPES`).
    Optional: ``timestamp`` (ISO 8601), ``source``, ``title``,
    ``original_text`` / ``original_sha256``, ``human_description``
    (alias ``description``) and an ``attributes`` dict for the rest.
    Extra top-level keys are kept under ``attributes`` so nothing a
    caller supplied is silently dropped.
    """
    raw: dict[str, Any] = {}
    if node is not None:
        if not isinstance(node, dict):
            raise ValueError("node must be a dict")
        raw.update(node)
    raw.update(fields)

    node_id = _text(raw.pop("id", None), "id")
    node_type = _text(raw.pop("type", None), "type").lower()
    if node_type not in NODE_TYPES:
        raise ValueError(
            f"type must be one of {', '.join(NODE_TYPES)}; "
            f"got {node_type!r}")

    timestamp = raw.pop("timestamp", None)
    if timestamp is not None:
        parsed = parse_time(timestamp)
        if parsed is None:
            raise ValueError("timestamp must be an ISO 8601 timestamp")
        timestamp = parsed.isoformat()

    # Original text and its hash: computed here, checked if given.
    original_text = raw.pop("original_text", None)
    supplied_hash = raw.pop("original_sha256", None)
    if supplied_hash is None:
        supplied_hash = raw.pop("sha256", None)
    else:
        raw.pop("sha256", None)
    original_sha256 = None
    if original_text is not None:
        if not isinstance(original_text, str):
            raise ValueError("original_text must be text")
        original_sha256 = sha256_text(original_text)
        if supplied_hash is not None and \
                str(supplied_hash).strip().lower() != original_sha256:
            raise ValueError(
                "original_sha256 does not match original_text; "
                "the original is kept as supplied, so fix the hash "
                "or the text at the source, not here")
    elif supplied_hash is not None:
        supplied_hash = str(supplied_hash).strip().lower()
        if len(supplied_hash) != 64 or any(
                c not in "0123456789abcdef" for c in supplied_hash):
            raise ValueError(
                "original_sha256 must be a 64-character hex digest")
        original_sha256 = supplied_hash

    # Human description: separate field, never the original.
    human = raw.pop("human_description", None)
    description = raw.pop("description", None)
    if human is not None and description is not None \
            and str(human) != str(description):
        raise ValueError(
            "human_description and description disagree; supply one "
            "human description (the original text is separate)")
    if human is None:
        human = description
    if human is not None and not isinstance(human, str):
        raise ValueError("human_description must be text")

    attributes = raw.pop("attributes", None) or {}
    if not isinstance(attributes, dict):
        raise ValueError("attributes must be a dict")
    attributes = deepcopy(attributes)
    for key in list(attributes):
        if key in _RESERVED_ATTRIBUTE_KEYS:
            raise ValueError(
                f"attributes may not contain {key!r}; it is a "
                "top-level field with its own rules")
    # Anything else the caller supplied is preserved, not dropped.
    for key, value in raw.items():
        attributes.setdefault(key, deepcopy(value))

    result: dict[str, Any] = {
        "id": node_id,
        "type": node_type,
        "timestamp": timestamp,
        "source": _text(attributes.pop("source", None), "source",
                        required=False) or None,
        "title": attributes.pop("title", None),
        "original_text": original_text,
        "original_sha256": original_sha256,
        "human_description": human,
        "attributes": attributes,
    }
    if result["title"] is not None \
            and not isinstance(result["title"], str):
        raise ValueError("title must be text")
    return result


def make_relationship(relationship: dict | None = None,
                      **fields: Any) -> dict:
    """Validate one relationship dict and return a normalized copy.

    Required: ``source_id`` and ``target_id`` (the two nodes),
    ``type``, and the provenance triple ``source`` (where this link
    is recorded), ``timestamp`` and ``basis`` (why the link is
    believed). Missing or blank provenance is rejected outright.
    """
    raw: dict[str, Any] = {}
    if relationship is not None:
        if not isinstance(relationship, dict):
            raise ValueError("relationship must be a dict")
        raw.update(relationship)
    raw.update(fields)

    source_id = raw.pop("source_id", None) or raw.pop("from_id", None)
    target_id = raw.pop("target_id", None) or raw.pop("to_id", None)
    source_id = _text(source_id, "source_id")
    target_id = _text(target_id, "target_id")
    if source_id == target_id:
        raise ValueError("a relationship may not point at itself")
    rel_type = _text(raw.pop("type", None), "type").lower() \
        .replace("-", "_").replace(" ", "_")

    # Provenance triple: all three, or the relationship is refused.
    source = _text(raw.pop("source", None), "source")
    basis = _text(raw.pop("basis", None), "basis")
    timestamp = raw.pop("timestamp", None)
    parsed = parse_time(timestamp)
    if parsed is None:
        raise ValueError(
            "timestamp is required and must be an ISO 8601 timestamp")

    classification = raw.pop("classification", None) or "inferred"
    classification = str(classification).strip().lower()
    if classification not in CLASSIFICATIONS:
        raise ValueError(
            f"classification must be one of "
            f"{', '.join(CLASSIFICATIONS)}")

    rel_id = raw.pop("id", None)
    if rel_id is not None:
        rel_id = _text(rel_id, "id")
    return {
        "id": rel_id,
        "source_id": source_id,
        "target_id": target_id,
        "type": rel_type,
        "source": source,
        "timestamp": parsed.isoformat(),
        "basis": basis,
        "classification": classification,
        "attributes": deepcopy(raw),
    }


def verify_original(node: dict) -> dict:
    """Check a node's original text against its stored hash.

    Returns ``verified`` True/False, or ``None`` when there is no
    original text to check (a hash alone cannot be verified here,
    and that is said plainly instead of guessed).
    """
    if not isinstance(node, dict):
        raise ValueError("node must be a dict")
    text = node.get("original_text")
    digest = node.get("original_sha256") or node.get("sha256")
    if text is not None and not isinstance(text, str):
        return {
            "node_id": node.get("id"),
            "verified": False,
            "detail": "original_text is not text; treat this "
                      "record as altered",
        }
    if digest is not None and not isinstance(digest, str):
        return {
            "node_id": node.get("id"),
            "verified": False,
            "detail": "stored hash is not text; treat this record "
                      "as altered",
        }
    if text is None:
        return {
            "node_id": node.get("id"),
            "verified": None,
            "detail": "no original text stored; "
                      + ("a hash is registered but cannot be checked "
                         "without the text" if digest
                         else "no hash is registered either"),
        }
    if not digest:
        return {
            "node_id": node.get("id"),
            "verified": None,
            "detail": "original text stored without a hash; "
                      "nothing to check it against",
        }
    ok = sha256_text(text) == str(digest).strip().lower()
    return {
        "node_id": node.get("id"),
        "verified": ok,
        "detail": "original text matches its SHA-256 hash" if ok
                  else "original text does NOT match its SHA-256 "
                       "hash; treat this record as altered",
    }


class EvidenceGraph:
    """Directed graph of evidence nodes and provenanced links."""

    def __init__(self, nodes: Iterable[dict] | None = None,
                 relationships: Iterable[dict] | None = None) -> None:
        self._nodes: dict[str, dict] = {}
        self._relationships: dict[str, dict] = {}
        self._out: dict[str, list[str]] = {}
        self._in: dict[str, list[str]] = {}
        self._counter = 0
        for node in nodes or []:
            self.add_node(node)
        for relationship in relationships or []:
            self.add_relationship(relationship)

    # -- construction ------------------------------------------------

    def add_node(self, node: dict | None = None, **fields: Any) -> dict:
        """Add a node; duplicate ids are rejected, never overwritten."""
        normalized = make_node(node, **fields)
        if normalized["id"] in self._nodes:
            raise ValueError(
                f"node {normalized['id']!r} already exists; "
                "existing evidence is not overwritten")
        self._nodes[normalized["id"]] = normalized
        self._out[normalized["id"]] = []
        self._in[normalized["id"]] = []
        return deepcopy(normalized)

    def add_relationship(self, relationship: dict | None = None,
                         **fields: Any) -> dict:
        """Add a relationship; provenance and endpoints are checked."""
        normalized = make_relationship(relationship, **fields)
        for endpoint in ("source_id", "target_id"):
            if normalized[endpoint] not in self._nodes:
                raise ValueError(
                    f"{endpoint} {normalized[endpoint]!r} is not a "
                    "node in this graph; add the node first or fix "
                    "the reference -- links are not invented")
        if normalized["id"] is None:
            self._counter += 1
            while f"rel-{self._counter}" in self._relationships:
                self._counter += 1
            normalized["id"] = f"rel-{self._counter}"
        elif normalized["id"] in self._relationships:
            raise ValueError(
                f"relationship {normalized['id']!r} already exists")
        self._relationships[normalized["id"]] = normalized
        self._out[normalized["source_id"]].append(normalized["id"])
        self._in[normalized["target_id"]].append(normalized["id"])
        return deepcopy(normalized)

    # -- updates (originals are immutable) ---------------------------

    def set_human_description(self, node_id: str,
                              text: str | None) -> dict:
        """Set/replace the human description; the original is untouched."""
        node = self._require(node_id)
        if text is not None and not isinstance(text, str):
            raise ValueError("human_description must be text")
        node["human_description"] = text
        return deepcopy(node)

    def update_node(self, node_id: str, **fields: Any) -> dict:
        """Update mutable fields; original text/hash can never change."""
        node = self._require(node_id)
        for field in _IMMUTABLE_FIELDS + ("id", "type"):
            if field in fields and fields[field] != node.get(field):
                raise ValueError(
                    f"{field} cannot be changed once recorded; "
                    "add a new node and link it instead")
        if "description" in fields:
            description = fields.pop("description")
            if "human_description" in fields and \
                    fields["human_description"] != description:
                raise ValueError(
                    "human_description and description disagree; "
                    "supply one human description")
            fields.setdefault("human_description", description)
        for field in ("source", "title", "human_description"):
            if field in fields and fields[field] is not None \
                    and not isinstance(fields[field], str):
                raise ValueError(f"{field} must be text")
        if fields.get("source") is not None \
                and not fields["source"].strip():
            raise ValueError("source must be non-empty text")
        allowed = {"timestamp", "source", "title", "human_description"}
        unknown = set(fields) - allowed - set(_IMMUTABLE_FIELDS) \
            - {"id", "type"}
        if unknown:
            raise ValueError(
                f"cannot update {', '.join(sorted(unknown))} directly; "
                "use attributes via a new node or set_human_description")
        if "timestamp" in fields and fields["timestamp"] is not None:
            parsed = parse_time(fields["timestamp"])
            if parsed is None:
                raise ValueError(
                    "timestamp must be an ISO 8601 timestamp")
            fields["timestamp"] = parsed.isoformat()
        for key, value in fields.items():
            if key in allowed:
                node[key] = value
        return deepcopy(node)

    # -- reads ---------------------------------------------------------

    def _require(self, node_id: str) -> dict:
        node = self._nodes.get(node_id)
        if node is None:
            raise ValueError(f"unknown node {node_id!r}")
        return node

    def get_node(self, node_id: str) -> dict | None:
        node = self._nodes.get(node_id)
        return deepcopy(node) if node is not None else None

    def nodes(self, node_type: str | None = None) -> list[dict]:
        result = [n for n in self._nodes.values()
                  if node_type is None or n["type"] == node_type]
        return deepcopy(result)

    def relationships(self) -> list[dict]:
        return deepcopy(list(self._relationships.values()))

    def neighbors(self, node_id: str, *, direction: str = "out",
                  ) -> list[dict]:
        """Nodes one step away, each with the relationship used."""
        self._require(node_id)
        if direction not in ("out", "in", "both"):
            raise ValueError("direction must be out, in or both")
        result = []
        if direction in ("out", "both"):
            for rel_id in self._out[node_id]:
                rel = self._relationships[rel_id]
                result.append({
                    "node": deepcopy(self._nodes[rel["target_id"]]),
                    "relationship": deepcopy(rel),
                    "direction": "out",
                })
        if direction in ("in", "both"):
            for rel_id in self._in[node_id]:
                rel = self._relationships[rel_id]
                result.append({
                    "node": deepcopy(self._nodes[rel["source_id"]]),
                    "relationship": deepcopy(rel),
                    "direction": "in",
                })
        return result

    def reachable(self, start_id: str) -> set[str]:
        """All node ids reachable from ``start_id`` following links."""
        self._require(start_id)
        seen = {start_id}
        queue = deque([start_id])
        while queue:
            current = queue.popleft()
            for rel_id in self._out[current]:
                target = self._relationships[rel_id]["target_id"]
                if target not in seen:
                    seen.add(target)
                    queue.append(target)
        return seen

    def find_path(self, start_id: str, end_id: str) -> dict | None:
        """Shortest directed path, or None when none exists."""
        self._require(start_id)
        self._require(end_id)
        if start_id == end_id:
            return {"nodes": [deepcopy(self._nodes[start_id])],
                    "relationships": []}
        previous: dict[str, tuple[str, str]] = {}
        queue = deque([start_id])
        seen = {start_id}
        while queue:
            current = queue.popleft()
            for rel_id in self._out[current]:
                rel = self._relationships[rel_id]
                target = rel["target_id"]
                if target in seen:
                    continue
                seen.add(target)
                previous[target] = (current, rel_id)
                if target == end_id:
                    queue.clear()
                    break
                queue.append(target)
        if end_id not in previous:
            return None
        node_ids, rel_ids = [end_id], []
        while node_ids[-1] != start_id:
            parent, rel_id = previous[node_ids[-1]]
            rel_ids.append(rel_id)
            node_ids.append(parent)
        node_ids.reverse()
        rel_ids.reverse()
        return {
            "nodes": deepcopy([self._nodes[i] for i in node_ids]),
            "relationships": deepcopy(
                [self._relationships[i] for i in rel_ids]),
        }

    # -- traceability --------------------------------------------------

    def _experiment_id(self, experiment_id: str | None) -> str | None:
        if experiment_id is not None:
            node = self._require(experiment_id)
            if node["type"] != "experiment":
                raise ValueError(
                    f"node {experiment_id!r} is a {node['type']}, "
                    "not an experiment")
            return experiment_id
        experiments = [n["id"] for n in self._nodes.values()
                       if n["type"] == "experiment"]
        return experiments[0] if len(experiments) == 1 else None

    def trace_chain(self, experiment_id: str | None = None) -> dict:
        """Longest ordered chain experiment -> ... -> retest.

        Walks directed links, advancing one stage at a time (a link
        may skip stages, in which case the skipped stages are the
        missing ones). Returns the chain found plus the stages it
        could not cover; it never fabricates a link to complete it.
        """
        start = self._experiment_id(experiment_id)
        if start is None:
            return {
                "experiment_id": None,
                "chain": [],
                "relationships": [],
                "stages_covered": [],
                "missing_stages": list(TRACE_STAGES),
                "complete": False,
                "detail": "no single experiment node to start from; "
                          "name one with experiment_id",
            }
        # BFS over (node, next stage index to cover); keep the state
        # covering the most stages, earliest found on ties.
        start_state = (start, 1)  # experiment itself covers stage 0
        parents: dict[tuple[str, int],
                      tuple[tuple[str, int], str] | None] = {
                          start_state: None}
        queue = deque([start_state])
        best = start_state
        while queue:
            node_id, next_stage = queue.popleft()
            if next_stage > best[1]:
                best = (node_id, next_stage)
            for rel_id in self._out[node_id]:
                rel = self._relationships[rel_id]
                target = self._nodes[rel["target_id"]]
                stage = TRACE_STAGES.index(target["type"])
                # Only advance: the target must be a later stage.
                if stage < next_stage:
                    continue
                state = (target["id"], stage + 1)
                if state not in parents:
                    parents[state] = ((node_id, next_stage), rel_id)
                    queue.append(state)
        chain_ids, rel_ids = [], []
        state: tuple[str, int] | None = best
        while state is not None:
            chain_ids.append(state[0])
            parent = parents[state]
            if parent is None:
                break
            rel_ids.append(parent[1])
            state = parent[0]
        chain_ids.reverse()
        rel_ids.reverse()
        covered = [self._nodes[i]["type"] for i in chain_ids]
        missing = [s for s in TRACE_STAGES if s not in covered]
        return {
            "experiment_id": start,
            "chain": deepcopy([self._nodes[i] for i in chain_ids]),
            "relationships": deepcopy(
                [self._relationships[i] for i in rel_ids]),
            "stages_covered": covered,
            "missing_stages": missing,
            "complete": not missing,
            "detail": ("complete chain from experiment to retest"
                       if not missing else
                       "chain stops short; missing stages: "
                       + ", ".join(missing)),
        }

    def completeness_report(self,
                            experiment_id: str | None = None) -> dict:
        """Which stages exist, which are reachable, which are missing."""
        start = self._experiment_id(experiment_id)
        by_stage: dict[str, list[str]] = {s: [] for s in TRACE_STAGES}
        for node in self._nodes.values():
            by_stage[node["type"]].append(node["id"])
        reachable_ids = self.reachable(start) if start else set()
        stages = []
        for stage in TRACE_STAGES:
            ids = by_stage[stage]
            reachable_here = [i for i in ids if i in reachable_ids]
            if not ids:
                status = "missing"
            elif start is None:
                status = "present_unanchored"
            elif reachable_here:
                status = "present_reachable"
            else:
                status = "present_unreachable"
            stages.append({
                "stage": stage,
                "status": status,
                "node_ids": ids,
                "reachable_node_ids": reachable_here,
            })
        chain = self.trace_chain(start) if start else None
        missing = [s["stage"] for s in stages
                   if s["status"] == "missing"]
        unreachable = [s["stage"] for s in stages
                       if s["status"] == "present_unreachable"]
        return {
            "experiment_id": start,
            "stages": stages,
            "node_counts": {s: len(ids) for s, ids in by_stage.items()},
            "relationship_count": len(self._relationships),
            "missing_stages": missing,
            "unreachable_stages": unreachable,
            "chain": chain,
            "complete": bool(chain and chain["complete"]),
            "detail": (
                "every stage is present and linked in one chain "
                "from experiment to retest"
                if chain and chain["complete"] else
                "traceability is incomplete; "
                + ("missing: " + ", ".join(missing) + ". "
                   if missing else "")
                + ("present but not reachable from the experiment: "
                   + ", ".join(unreachable) + ". "
                   if unreachable else "")
                + ("no single experiment node anchors the chain."
                   if start is None else
                   "see chain.missing_stages for the break point.")),
        }

    # -- relevance verification ------------------------------------------

    def _ancestors(self, node_id: str) -> set[str]:
        """Node ids that can reach ``node_id`` following links."""
        seen: set[str] = set()
        queue = deque([node_id])
        while queue:
            current = queue.popleft()
            for rel_id in self._in[current]:
                source = self._relationships[rel_id]["source_id"]
                if source not in seen:
                    seen.add(source)
                    queue.append(source)
        return seen

    def relevance_report(self, experiment_id: str | None = None, *,
                         asset_ids: Iterable[str] | None = None,
                         window_start: Any = None,
                         window_end: Any = None) -> dict:
        """Strict per-evidence relevance verification.

        An evidence node is ``relevant`` only when all of these
        hold; otherwise it is flagged irrelevant with named flags:

        - linked from the experiment (reachable by directed links);
        - linked through an asset on that path
          (experiment -> ... -> asset -> ... -> evidence), and,
          when ``asset_ids`` is given, through one of those assets;
        - its timestamp lies inside the experiment time window
          (``window_start``/``window_end``, or the experiment
          node's ``window_start``/``start_time`` and
          ``window_end``/``end_time`` attributes; bounds inclusive);
        - any ``experiment_id``/``asset_id`` claimed in its
          attributes agrees with the anchor and the linked assets
          (a claim without a graph link is a mismatch, not proof);
        - its original hash does not fail verification.

        Orphan evidence (no relationships at all, or none reaching
        it from the experiment) and mismatched evidence (wrong
        experiment/asset claim, outside the window) are listed
        separately. A missing window or missing timestamp makes
        relevance unverifiable, which is flagged irrelevant, never
        assumed relevant. ``verified_relevant`` additionally
        requires the original hash to check out; a hash-only or
        hash-less original is integrity-unverifiable, not verified.
        """
        allowed_assets: set[str] | None = None
        if asset_ids is not None:
            if isinstance(asset_ids, (str, bytes)):
                raise ValueError(
                    "asset_ids must be a list of asset ids, not text")
            allowed_assets = set()
            for asset_id in asset_ids:
                allowed_assets.add(_text(asset_id, "asset_id"))
            if not allowed_assets:
                raise ValueError("asset_ids must not be empty")
        start = self._experiment_id(experiment_id)
        experiment = self._nodes[start] if start else None
        exp_attrs = experiment["attributes"] if experiment else {}

        def window_bound(value, attr_names, field):
            if value is None:
                for name in attr_names:
                    if exp_attrs.get(name) is not None:
                        value = exp_attrs[name]
                        break
            if value is None:
                return None
            parsed = parse_time(value)
            if parsed is None:
                raise ValueError(
                    f"{field} must be an ISO 8601 timestamp")
            return parsed

        win_start = window_bound(
            window_start, ("window_start", "start_time", "started_at"),
            "window_start")
        win_end = window_bound(
            window_end, ("window_end", "end_time", "ended_at"),
            "window_end")
        if win_start is not None and win_end is not None \
                and win_end < win_start:
            raise ValueError(
                "window_end is before window_start; the experiment "
                "time window is invalid")
        window_known = win_start is not None and win_end is not None

        reachable_ids = self.reachable(start) if start else set()
        evidence_nodes = [n for n in self._nodes.values()
                          if n["type"] == "evidence"]
        entries = []
        for node in evidence_nodes:
            node_id = node["id"]
            flags: list[str] = []
            reasons: list[str] = []
            degree = len(self._in[node_id]) + len(self._out[node_id])
            orphan = degree == 0
            if orphan:
                flags.append("orphan")
                reasons.append("evidence has no relationships")
            ancestors = self._ancestors(node_id)
            linked_from_experiment = bool(
                start and node_id in reachable_ids)
            if start is None:
                flags.append("no_experiment_anchor")
                reasons.append(
                    "no single experiment anchors this evidence")
            elif not linked_from_experiment:
                flags.append("not_linked_to_experiment")
                reasons.append(
                    f"no directed link path from experiment "
                    f"{start!r} to this evidence")
                if not orphan:
                    flags.append("orphan_from_experiment")
            linked_assets = sorted(
                aid for aid in ancestors
                if self._nodes[aid]["type"] == "asset"
                and start is not None
                and (aid in reachable_ids))
            if start is not None and linked_from_experiment \
                    and not linked_assets:
                flags.append("missing_asset_link")
                reasons.append(
                    "no asset lies on a link path from the "
                    "experiment to this evidence")
            if allowed_assets is not None and linked_assets \
                    and not allowed_assets.intersection(linked_assets):
                flags.append("mismatched_asset")
                reasons.append(
                    "evidence is linked through asset(s) "
                    + ", ".join(linked_assets)
                    + ", none of which is an expected asset")
            attrs = node["attributes"]
            claimed_experiment = attrs.get("experiment_id") or \
                attrs.get("experiment_ref")
            if claimed_experiment is not None and start is not None \
                    and str(claimed_experiment) != start:
                flags.append("mismatched_experiment")
                reasons.append(
                    f"evidence claims experiment "
                    f"{claimed_experiment!r}, not {start!r}")
            claimed_asset = attrs.get("asset_id") or \
                attrs.get("asset_ref")
            if claimed_asset is not None \
                    and str(claimed_asset) not in linked_assets:
                flags.append("mismatched_asset")
                reasons.append(
                    f"evidence claims asset {claimed_asset!r} but "
                    "no link path from the experiment through that "
                    "asset reaches it")
            timestamp = parse_time(node.get("timestamp"))
            if timestamp is None:
                flags.append("missing_timestamp")
                reasons.append(
                    "evidence has no timestamp, so it cannot be "
                    "placed in the experiment time window")
                time_status = "unverifiable"
            elif not window_known:
                flags.append("time_window_unverifiable")
                reasons.append(
                    "the experiment time window is not fully known, "
                    "so relevance in time cannot be verified")
                time_status = "unverifiable"
                if (win_start is not None and timestamp < win_start) \
                        or (win_end is not None
                            and timestamp > win_end):
                    flags.append("outside_time_window")
                    reasons.append(
                        "evidence timestamp is outside the known "
                        "bound of the experiment time window")
                    time_status = "outside_window"
            elif win_start <= timestamp <= win_end:
                time_status = "inside_window"
            else:
                flags.append("outside_time_window")
                reasons.append(
                    "evidence timestamp is outside the experiment "
                    "time window")
                time_status = "outside_window"
            integrity = verify_original(node)
            if integrity["verified"] is False:
                flags.append("integrity_failed")
                reasons.append(integrity["detail"])
                integrity_status = "failed"
            elif integrity["verified"] is True:
                integrity_status = "verified"
            else:
                flags.append("integrity_unverifiable")
                reasons.append(integrity["detail"])
                integrity_status = "unverifiable"
            # Integrity-unverifiable alone does not make evidence
            # irrelevant, but it can never count as verified.
            flags = list(dict.fromkeys(flags))
            blocking = [f for f in flags
                        if f != "integrity_unverifiable"]
            relevant = not blocking
            entries.append({
                "evidence_id": node_id,
                "relevant": relevant,
                "verified_relevant": bool(
                    relevant and integrity_status == "verified"),
                "status": "relevant" if relevant else "irrelevant",
                "flags": flags,
                "reasons": reasons,
                "orphan": orphan,
                "linked_from_experiment": linked_from_experiment,
                "linked_asset_ids": linked_assets,
                "claimed_experiment_id": (
                    str(claimed_experiment)
                    if claimed_experiment is not None else None),
                "claimed_asset_id": (
                    str(claimed_asset)
                    if claimed_asset is not None else None),
                "timestamp": node.get("timestamp"),
                "time_status": time_status,
                "integrity_status": integrity_status,
            })

        def ids_where(predicate):
            return [e["evidence_id"] for e in entries if predicate(e)]

        orphan_nodes = [n["id"] for n in self._nodes.values()
                        if n["type"] != "experiment"
                        and not self._in[n["id"]]
                        and not self._out[n["id"]]]
        unreachable_nodes = [
            n["id"] for n in self._nodes.values()
            if start is not None and n["id"] not in reachable_ids]
        relevant_ids = ids_where(lambda e: e["relevant"])
        return {
            "experiment_id": start,
            "window": {
                "start": win_start.isoformat() if win_start else None,
                "end": win_end.isoformat() if win_end else None,
                "status": "known" if window_known else "unavailable",
                "reason": (None if window_known else
                           "experiment time window start and/or end "
                           "not supplied or recorded on the "
                           "experiment node"),
            },
            "expected_asset_ids": (
                sorted(allowed_assets)
                if allowed_assets is not None else None),
            "evidence": entries,
            "evidence_count": len(entries),
            "relevant_count": len(relevant_ids),
            "irrelevant_count": len(entries) - len(relevant_ids),
            "verified_relevant_count": len(
                ids_where(lambda e: e["verified_relevant"])),
            "relevant_ids": relevant_ids,
            "irrelevant_ids": ids_where(lambda e: not e["relevant"]),
            "orphan_evidence_ids": ids_where(lambda e: e["orphan"]),
            "mismatched_evidence_ids": ids_where(
                lambda e: any(f.startswith("mismatched")
                              or f == "outside_time_window"
                              for f in e["flags"])),
            "integrity_failed_ids": ids_where(
                lambda e: e["integrity_status"] == "failed"),
            "integrity_unverifiable_ids": ids_where(
                lambda e: e["integrity_status"] == "unverifiable"),
            "orphan_node_ids": orphan_nodes,
            "unreachable_node_ids": unreachable_nodes,
            "detail": (
                "no evidence nodes in this graph; relevance is "
                "unavailable, not zero-relevant by measurement"
                if not entries else
                f"{len(relevant_ids)} of {len(entries)} evidence "
                "node(s) are linked to the experiment through an "
                "asset inside the time window; the rest are "
                "flagged irrelevant with reasons"),
        }

    # -- serialization ---------------------------------------------------

    def to_dict(self) -> dict:
        return {"nodes": self.nodes(),
                "relationships": self.relationships()}

    @classmethod
    def from_dict(cls, data: dict) -> "EvidenceGraph":
        if not isinstance(data, dict):
            raise ValueError("graph data must be a dict")
        nodes = data.get("nodes")
        relationships = data.get("relationships")
        for field, value in (("nodes", nodes),
                             ("relationships", relationships)):
            if value is not None and not isinstance(
                    value, (list, tuple)):
                raise ValueError(f"{field} must be a list")
        return cls(nodes or [], relationships or [])


def build_graph(nodes: Iterable[dict] | None = None,
                relationships: Iterable[dict] | None = None,
                ) -> EvidenceGraph:
    """Build (and fully validate) an :class:`EvidenceGraph`."""
    return EvidenceGraph(nodes, relationships)


def _as_graph(graph: Any) -> EvidenceGraph:
    if isinstance(graph, EvidenceGraph):
        return graph
    if isinstance(graph, dict):
        return EvidenceGraph.from_dict(graph)
    raise ValueError("graph must be an EvidenceGraph or a dict with "
                     "nodes and relationships")


def traceability_report(graph: Any,
                        experiment_id: str | None = None) -> dict:
    """Completeness report for a graph object or plain dict."""
    return _as_graph(graph).completeness_report(experiment_id)


def trace_chain(graph: Any,
                experiment_id: str | None = None) -> dict:
    """Ordered experiment->retest chain for a graph or plain dict."""
    return _as_graph(graph).trace_chain(experiment_id)


def relevance_report(graph: Any, experiment_id: str | None = None,
                     **kwargs: Any) -> dict:
    """Strict evidence relevance report for a graph or plain dict.

    See :meth:`EvidenceGraph.relevance_report` for the rules.
    """
    return _as_graph(graph).relevance_report(experiment_id, **kwargs)
