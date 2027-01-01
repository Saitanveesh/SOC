"""Network topology view built from assets, config and stored events.

This module is a pure read model for drawing the lab network (for
example as SVG in the web UI). It never probes the network, never
contacts a host and never changes anything. It combines three honest
sources and labels each one:

- ``configured``: assets registered in the platform, roles named in
  the lab configuration, and the allowed paths between roles that the
  lab design intends (attacker to victim, victim to monitor,
  blue team to monitor, management to monitor/victim).
- ``observed``: ``network_event`` records already in the event store,
  aggregated by source role and destination role with a count, the
  ports and protocols seen, and first/last seen timestamps.
- ``inferred``: a firewall/boundary node is only shown when the
  configuration or the asset list implies one; it is marked as
  configured, not observed.

When there are no assets, no configuration roles and no network
events the result is honestly empty: no nodes, no edges, no segments.
Nothing is invented to make the picture look complete.

Role names are used everywhere. Addresses, when shown, come from the
asset/config records the caller already holds (TEST-NET example
addresses in the fictional configuration).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

# Role -> network segment. Attacker and victim sit on the exercise
# segment; monitor and blue team sit on the SOC segment; management
# roles sit on the management segment; a firewall sits on the
# boundary between segments. Anything else is honestly "unknown".
ROLE_SEGMENTS = {
    "attacker": "exercise",
    "victim": "exercise",
    "monitor": "soc",
    "blue_team": "soc",
    "admin": "management",
    "management": "management",
    "firewall": "boundary",
}

SEGMENT_LABELS = {
    "exercise": "Exercise segment",
    "soc": "SOC segment",
    "management": "Management segment",
    "boundary": "Boundary",
    "unknown": "Unknown segment",
}

# Left-to-right column order for layout_positions().
SEGMENT_ORDER = ("exercise", "boundary", "management", "soc", "unknown")

_ROLE_ORDER = {
    "attacker": 0,
    "victim": 1,
    "firewall": 2,
    "admin": 3,
    "management": 4,
    "monitor": 5,
    "blue_team": 6,
}

# Intended paths between roles in the lab design. These are
# "configured" edges: they say traffic is allowed/planned, not that
# any traffic was seen. Observed traffic is reported separately and
# merged into the same edge when the endpoints match.
CONFIGURED_PATHS = (
    ("attacker", "victim", "Exercise traffic (configured)"),
    ("victim", "monitor", "Monitoring / log forwarding (configured)"),
    ("blue_team", "monitor", "Blue team access to monitor (configured)"),
    ("admin", "monitor", "Management access (configured)"),
    ("management", "monitor", "Management access (configured)"),
    ("admin", "victim", "Management access (configured)"),
    ("management", "victim", "Management access (configured)"),
)


def segment_for_role(role: Any) -> str:
    """Return the network segment name for a role ('unknown' if new)."""
    if not isinstance(role, str):
        return "unknown"
    return ROLE_SEGMENTS.get(role.strip().lower().replace("-", "_"), "unknown")


def _clean_role(value: Any) -> str:
    if not isinstance(value, str):
        return "unknown"
    role = value.strip().lower().replace("-", "_").replace(" ", "_")
    return role or "unknown"


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_time(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _assets_from(platform: Any, instance_id: str) -> list[dict]:
    if platform is None:
        return []
    if isinstance(platform, (list, tuple)):
        assets = list(platform)
    elif hasattr(platform, "list_assets"):
        assets = platform.list_assets(instance_id)
    else:
        raise ValueError(
            "platform must be a Platform, a list of asset records, or None"
        )
    if not isinstance(assets, list):
        raise ValueError("platform.list_assets must return a list")
    return [asset for asset in assets if isinstance(asset, dict)]


def _network_events_from(store: Any, instance_id: str) -> list[dict]:
    if store is None:
        return []
    if isinstance(store, (list, tuple)):
        records = list(store)
    elif hasattr(store, "query"):
        records = []
        offset = 0
        while True:
            page = store.query(
                kind="network_event",
                instance_id=instance_id,
                limit=1000,
                offset=offset,
            )
            records.extend(page)
            if len(page) < 1000:
                break
            offset += 1000
    else:
        raise ValueError(
            "store must be an EventStore, a list of records, or None"
        )
    return [
        record
        for record in records
        if isinstance(record, dict) and record.get("kind") == "network_event"
    ]


def _config_roles(config: dict | None) -> dict[str, dict]:
    if not isinstance(config, dict):
        return {}
    roles = config.get("roles")
    if not isinstance(roles, dict):
        return {}
    result: dict[str, dict] = {}
    for role, entry in roles.items():
        if not isinstance(entry, dict):
            continue
        host = str(entry.get("host") or "").strip()
        address = str(
            entry.get("address") or entry.get("management_address") or ""
        ).strip()
        name = str(entry.get("vm_name") or "").strip() or host
        if not name and not address:
            continue  # blank template placeholder; nothing configured yet
        result[_clean_role(role)] = {
            "name": name,
            "host": host,
            "address": address,
        }
    return result


def _config_implies_firewall(config: dict | None) -> bool:
    if not isinstance(config, dict):
        return False
    if config.get("firewall"):
        return True
    network = config.get("network")
    if isinstance(network, dict):
        if network.get("firewall"):
            return True
        # Separate exercise and management subnets imply a boundary
        # device between them in the lab design.
        if network.get("exercise_subnet") and network.get("management_subnet"):
            return True
    return False


def _segment_subnets(config: dict | None) -> dict[str, str]:
    subnets: dict[str, str] = {}
    if isinstance(config, dict) and isinstance(config.get("network"), dict):
        network = config["network"]
        if network.get("exercise_subnet"):
            subnets["exercise"] = str(network["exercise_subnet"])
        if network.get("management_subnet"):
            subnets["management"] = str(network["management_subnet"])
        if network.get("soc_subnet"):
            subnets["soc"] = str(network["soc_subnet"])
    return subnets


def build_topology(
    platform: Any = None,
    store: Any = None,
    instance_id: str = "PTI-01",
    config: dict | None = None,
) -> dict:
    """Build the topology dict for one lab instance.

    ``platform`` is a :class:`soc.platform.Platform` (or a plain list
    of asset dicts, or ``None``); ``store`` is a
    :class:`soc.storage.EventStore` (or a list of records, or
    ``None``); ``config`` is an optional lab configuration dict.

    Returns ``{"instance_id", "nodes", "edges", "segments",
    "generated_at", "source_notes"}``. Node kinds are ``asset``,
    ``role`` (a role seen only in events or config), ``firewall`` and
    ``segment``. Edge ``kind`` is ``configured``, ``observed`` or
    ``configured_and_observed``; the ``configured``/``observed``
    booleans say which sources support the edge, and observed edges
    carry ``count``, ``ports``, ``protocols``, ``first_seen`` and
    ``last_seen``.
    """
    if not isinstance(instance_id, str) or not instance_id.strip():
        raise ValueError("instance_id must be non-empty text")
    if config is not None and not isinstance(config, dict):
        raise ValueError("config must be an object or None")

    assets = _assets_from(platform, instance_id)
    events = _network_events_from(store, instance_id)
    config_roles = _config_roles(config)
    notes: list[str] = []

    nodes: dict[str, dict] = {}
    role_node_ids: dict[str, list[str]] = {}

    def add_node(node: dict) -> dict:
        existing = nodes.get(node["id"])
        if existing is not None:
            return existing
        nodes[node["id"]] = node
        role = node.get("role")
        if role and node["kind"] in ("asset", "role", "firewall"):
            role_node_ids.setdefault(role, []).append(node["id"])
        return node

    for asset in assets:
        asset_id = str(asset.get("asset_id") or asset.get("id") or "").strip()
        if not asset_id:
            continue
        role = _clean_role(asset.get("role"))
        name = str(asset.get("name") or asset_id)
        add_node(
            {
                "id": asset_id,
                "label": name,
                "kind": "firewall" if role == "firewall" else "asset",
                "role": role,
                "segment": segment_for_role(role),
                "status": str(asset.get("status") or "unknown"),
                "address": str(asset.get("address") or ""),
                "host": str(asset.get("host") or ""),
                "operating_system": str(
                    asset.get("operating_system") or "unknown"
                ),
                "source": "asset",
                "observed": False,
            }
        )

    # Roles named in the configuration but with no registered asset
    # still belong on the picture, clearly marked as configured only.
    for role in sorted(config_roles):
        if role in role_node_ids:
            continue
        entry = config_roles[role]
        add_node(
            {
                "id": f"role:{role}",
                "label": entry["name"] or role.replace("_", " "),
                "kind": "firewall" if role == "firewall" else "role",
                "role": role,
                "segment": segment_for_role(role),
                "status": "planned",
                "address": entry["address"],
                "host": entry["host"],
                "operating_system": "unknown",
                "source": "config",
                "observed": False,
            }
        )

    # Aggregate observed network events by role pair first, so role
    # placeholder nodes can be created for roles with no asset/config.
    observed: dict[tuple[str, str], dict] = {}
    for record in events:
        source_role = _clean_role(record.get("source_role"))
        dest_role = _clean_role(record.get("destination_role"))
        bucket = observed.setdefault(
            (source_role, dest_role),
            {
                "count": 0,
                "ports": set(),
                "protocols": set(),
                "first_seen": None,
                "last_seen": None,
            },
        )
        bucket["count"] += 1
        port = record.get("destination_port")
        if isinstance(port, int) and not isinstance(port, bool):
            bucket["ports"].add(port)
        protocol = record.get("protocol")
        if isinstance(protocol, str) and protocol.strip():
            bucket["protocols"].add(protocol.strip())
        timestamp = record.get("timestamp")
        moment = _parse_time(timestamp)
        if moment is not None:
            # Compare parsed instants, not text: the same moment in
            # different UTC offsets must order correctly.
            if bucket["first_seen"] is None or moment < _parse_time(
                    bucket["first_seen"]):
                bucket["first_seen"] = timestamp
            if bucket["last_seen"] is None or moment > _parse_time(
                    bucket["last_seen"]):
                bucket["last_seen"] = timestamp

    for source_role, dest_role in sorted(observed):
        for role in (source_role, dest_role):
            if role not in role_node_ids:
                add_node(
                    {
                        "id": f"role:{role}",
                        "label": (
                            f"{role.replace('_', ' ')} "
                            "(seen in events, no asset registered)"
                        ),
                        "kind": "role",
                        "role": role,
                        "segment": segment_for_role(role),
                        "status": "unknown",
                        "address": "",
                        "host": "",
                        "operating_system": "unknown",
                        "source": "observed_events",
                        "observed": True,
                    }
                )

    # Firewall node only when the config or assets imply one, and
    # only when there is something for it to sit between.
    firewall_id = None
    if "firewall" in role_node_ids:
        firewall_id = role_node_ids["firewall"][0]
    elif nodes and _config_implies_firewall(config):
        node = add_node(
            {
                "id": "firewall",
                "label": "Firewall / boundary (configured)",
                "kind": "firewall",
                "role": "firewall",
                "segment": "boundary",
                "status": "planned",
                "address": "",
                "host": "",
                "operating_system": "unknown",
                "source": "config",
                "observed": False,
            }
        )
        firewall_id = node["id"]
        notes.append(
            "Firewall node is implied by the configuration (separate "
            "exercise and management subnets); it was not observed in "
            "events."
        )

    def endpoints_for_role(role: str) -> list[str]:
        return list(role_node_ids.get(role, []))

    edges: dict[tuple[str, str], dict] = {}

    def edge_for(source_id: str, target_id: str) -> dict:
        key = (source_id, target_id)
        if key not in edges:
            source = nodes[source_id]
            target = nodes[target_id]
            edges[key] = {
                "id": f"{source_id}->{target_id}",
                "source": source_id,
                "target": target_id,
                "source_role": source.get("role", "unknown"),
                "target_role": target.get("role", "unknown"),
                "kind": "configured",
                "configured": False,
                "observed": False,
                "label": "",
                "count": 0,
                "ports": [],
                "protocols": [],
                "first_seen": None,
                "last_seen": None,
                "via": None,
                "scope": ("role" if "role" in (source["kind"],
                                                target["kind"])
                          else "asset"),
            }
        return edges[key]

    def configured_endpoint(role: str) -> str | None:
        """One endpoint for a configured path.

        Configured paths are role/segment-level design intent, so
        several assets sharing a role get ONE role-level edge, never
        the asset cross-product (which grows quadratically and
        claims a path to every individual asset).
        """
        ids = endpoints_for_role(role)
        if not ids:
            return None
        if len(ids) == 1:
            return ids[0]
        return add_node(
            {
                "id": f"role:{role}",
                "label": f"{role.replace('_', ' ')} (role)",
                "kind": "role",
                "role": role,
                "segment": segment_for_role(role),
                "status": "unknown",
                "address": "",
                "host": "",
                "operating_system": "unknown",
                "source": "configured_role",
                "observed": False,
            }
        )["id"]

    for source_role, target_role, label in CONFIGURED_PATHS:
        source_id = configured_endpoint(source_role)
        target_id = configured_endpoint(target_role)
        if source_id is None or target_id is None or source_id == target_id:
            continue
        edge = edge_for(source_id, target_id)
        edge["configured"] = True
        if not edge["label"]:
            edge["label"] = label
        # Cross-segment configured paths pass the boundary
        # when a firewall node exists.
        if (
            firewall_id
            and nodes[source_id]["segment"]
            != nodes[target_id]["segment"]
            and source_id != firewall_id
            and target_id != firewall_id
        ):
            edge["via"] = firewall_id

    for (source_role, dest_role), bucket in sorted(observed.items()):
        source_ids = endpoints_for_role(source_role)
        target_ids = endpoints_for_role(dest_role)
        # Events name roles, not individual assets. When several
        # assets share a role the traffic cannot be attributed to one
        # of them, so it is attached to a role node instead of
        # guessing an asset.
        if len(source_ids) != 1:
            source_ids = [
                add_node(
                    {
                        "id": f"role:{source_role}",
                        "label": f"{source_role.replace('_', ' ')} (role)",
                        "kind": "role",
                        "role": source_role,
                        "segment": segment_for_role(source_role),
                        "status": "unknown",
                        "address": "",
                        "host": "",
                        "operating_system": "unknown",
                        "source": "observed_events",
                        "observed": True,
                    }
                )["id"]
            ]
        if len(target_ids) != 1:
            target_ids = [
                add_node(
                    {
                        "id": f"role:{dest_role}",
                        "label": f"{dest_role.replace('_', ' ')} (role)",
                        "kind": "role",
                        "role": dest_role,
                        "segment": segment_for_role(dest_role),
                        "status": "unknown",
                        "address": "",
                        "host": "",
                        "operating_system": "unknown",
                        "source": "observed_events",
                        "observed": True,
                    }
                )["id"]
            ]
        edge = edge_for(source_ids[0], target_ids[0])
        edge["observed"] = True
        edge["count"] += bucket["count"]
        edge["ports"] = sorted(set(edge["ports"]) | bucket["ports"])
        edge["protocols"] = sorted(
            set(edge["protocols"]) | bucket["protocols"]
        )
        for field in ("first_seen", "last_seen"):
            value = bucket[field]
            if value is None:
                continue
            current = edge[field]
            value_at, current_at = _parse_time(value), _parse_time(current)
            if current is None or (
                value_at < current_at if field == "first_seen"
                else value_at > current_at
            ):
                edge[field] = value
        nodes[source_ids[0]]["observed"] = True
        nodes[target_ids[0]]["observed"] = True

    for edge in edges.values():
        if edge["configured"] and edge["observed"]:
            edge["kind"] = "configured_and_observed"
        elif edge["observed"]:
            edge["kind"] = "observed"
            if not edge["label"]:
                edge["label"] = "Observed network traffic"
        else:
            edge["kind"] = "configured"

    # Segment nodes and segment summaries for the segments that
    # actually contain a node.
    subnets = _segment_subnets(config)
    segments: list[dict] = []
    present_segments = []
    for segment in SEGMENT_ORDER:
        member_ids = [
            node_id
            for node_id, node in nodes.items()
            if node["segment"] == segment and node["kind"] != "segment"
        ]
        if not member_ids:
            continue
        present_segments.append(segment)
        member_ids.sort(
            key=lambda node_id: (
                _ROLE_ORDER.get(nodes[node_id].get("role", ""), 99),
                nodes[node_id]["label"].lower(),
                node_id,
            )
        )
        segments.append(
            {
                "id": segment,
                "label": SEGMENT_LABELS[segment],
                "subnet": subnets.get(segment, ""),
                "node_ids": member_ids,
            }
        )
        nodes[f"segment:{segment}"] = {
            "id": f"segment:{segment}",
            "label": SEGMENT_LABELS[segment],
            "kind": "segment",
            "role": "",
            "segment": segment,
            "status": "",
            "address": subnets.get(segment, ""),
            "host": "",
            "operating_system": "",
            "source": "derived",
            "observed": False,
        }

    node_list = sorted(
        nodes.values(),
        key=lambda node: (
            SEGMENT_ORDER.index(node["segment"])
            if node["segment"] in SEGMENT_ORDER
            else len(SEGMENT_ORDER),
            0 if node["kind"] == "segment" else 1,
            _ROLE_ORDER.get(node.get("role", ""), 99),
            node["label"].lower(),
            node["id"],
        ),
    )
    edge_list = sorted(
        edges.values(),
        key=lambda edge: (edge["source"], edge["target"]),
    )

    if not assets and not config_roles and not events:
        notes.append(
            "No assets are registered, no roles are configured and no "
            "network events are stored for this instance, so the "
            "topology is empty. Nothing has been invented."
        )
    if assets:
        notes.append(
            f"{len(assets)} asset(s) from the platform registry; "
            "configured edges are the intended lab paths, not proof "
            "of traffic."
        )
    if config_roles:
        notes.append(
            "Roles named in the configuration are shown as planned "
            "nodes until matching assets are registered."
        )
    if events:
        notes.append(
            f"{len(events)} stored network event(s) aggregated into "
            "observed edges by source and destination role."
        )
    elif assets or config_roles:
        notes.append(
            "No stored network events for this instance, so there "
            "are no observed edges yet."
        )

    return {
        "instance_id": instance_id,
        "nodes": node_list,
        "edges": edge_list,
        "segments": segments,
        "generated_at": _now_text(),
        "source_notes": notes,
    }


def layout_positions(nodes: list[dict]) -> dict[str, dict]:
    """Deterministic x/y positions for drawing nodes as SVG.

    One column per segment (exercise, boundary, management, SOC,
    unknown), segment header nodes at the top of their column and
    the remaining nodes stacked below in role/label order. The same
    input always gives the same positions.
    """
    if not isinstance(nodes, list):
        raise ValueError("nodes must be a list of node records")
    columns: dict[str, list[dict]] = {}
    for node in nodes:
        if not isinstance(node, dict) or not node.get("id"):
            raise ValueError("each node must be an object with an id")
        segment = node.get("segment") or segment_for_role(node.get("role"))
        if segment not in SEGMENT_ORDER:
            segment = "unknown"
        columns.setdefault(segment, []).append(node)

    positions: dict[str, dict] = {}
    column_index = 0
    for segment in SEGMENT_ORDER:
        members = columns.get(segment)
        if not members:
            continue
        x = 140 + column_index * 280
        headers = [n for n in members if n.get("kind") == "segment"]
        body = [n for n in members if n.get("kind") != "segment"]
        body.sort(
            key=lambda node: (
                _ROLE_ORDER.get(node.get("role", ""), 99),
                str(node.get("label", "")).lower(),
                str(node["id"]),
            )
        )
        for header in headers:
            positions[header["id"]] = {
                "x": x,
                "y": 50,
                "segment": segment,
                "column": column_index,
                "row": -1,
            }
        for row, node in enumerate(body):
            positions[node["id"]] = {
                "x": x,
                "y": 140 + row * 120,
                "segment": segment,
                "column": column_index,
                "row": row,
            }
        column_index += 1
    return positions
