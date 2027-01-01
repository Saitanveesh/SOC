"""Topology read-model tests: assets, config, observed events, layout."""

import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (sets up sys.path)
from soc.platform import Platform
from soc.storage import EventStore
from soc.topology import build_topology, layout_positions, segment_for_role


def asset(asset_id, role, name=None):
    return {
        "asset_id": asset_id,
        "instance_id": "PTI-01",
        "role": role,
        "name": name or f"fictional-{role}-host",
        "host": f"fictional-{role}-host",
        "operating_system": "unknown",
        "address": "",
        "status": "planned",
    }


def network(event_id, source="attacker", dest="victim", port=443,
            timestamp="2026-01-01T10:00:00+00:00", protocol="TCP"):
    return {
        "kind": "network_event",
        "event_id": event_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": timestamp,
        "source_role": source,
        "destination_role": dest,
        "protocol": protocol,
        "destination_port": port,
        "summary": "Synthetic network event",
        "severity": "high",
        "source": "suricata",
        "synthetic": True,
    }


def nodes_by_id(topology):
    return {node["id"]: node for node in topology["nodes"]}


def edge_between(topology, source, target):
    for edge in topology["edges"]:
        if edge["source"] == source and edge["target"] == target:
            return edge
    return None


class SegmentTests(unittest.TestCase):
    def test_segment_for_role(self):
        self.assertEqual(segment_for_role("attacker"), "exercise")
        self.assertEqual(segment_for_role("victim"), "exercise")
        self.assertEqual(segment_for_role("monitor"), "soc")
        self.assertEqual(segment_for_role("blue-team"), "soc")
        self.assertEqual(segment_for_role("admin"), "management")
        self.assertEqual(segment_for_role("something-new"), "unknown")
        self.assertEqual(segment_for_role(None), "unknown")


class BuildTopologyTests(unittest.TestCase):
    def test_honest_empty_state(self):
        topology = build_topology(None, None)
        self.assertEqual(topology["nodes"], [])
        self.assertEqual(topology["edges"], [])
        self.assertEqual(topology["segments"], [])
        self.assertTrue(topology["generated_at"])
        self.assertTrue(
            any("empty" in note for note in topology["source_notes"])
        )

    def test_assets_segments_and_configured_edges(self):
        assets = [
            asset("A-ATT", "attacker"),
            asset("A-VIC", "victim"),
            asset("A-MON", "monitor"),
            asset("A-BLU", "blue_team"),
        ]
        topology = build_topology(assets, None)
        nodes = nodes_by_id(topology)
        self.assertEqual(nodes["A-ATT"]["segment"], "exercise")
        self.assertEqual(nodes["A-VIC"]["segment"], "exercise")
        self.assertEqual(nodes["A-MON"]["segment"], "soc")
        self.assertEqual(nodes["A-BLU"]["segment"], "soc")
        self.assertEqual(nodes["A-ATT"]["kind"], "asset")
        self.assertIn("segment:exercise", nodes)
        self.assertIn("segment:soc", nodes)
        segment_ids = [s["id"] for s in topology["segments"]]
        self.assertEqual(segment_ids, ["exercise", "soc"])
        for source, target in (
            ("A-ATT", "A-VIC"),
            ("A-VIC", "A-MON"),
            ("A-BLU", "A-MON"),
        ):
            edge = edge_between(topology, source, target)
            self.assertIsNotNone(edge, (source, target))
            self.assertEqual(edge["kind"], "configured")
            self.assertTrue(edge["configured"])
            self.assertFalse(edge["observed"])
            self.assertEqual(edge["count"], 0)
        self.assertTrue(
            any("no observed edges" in n for n in topology["source_notes"])
        )

    def test_observed_edges_aggregate_and_merge(self):
        assets = [asset("A-ATT", "attacker"), asset("A-VIC", "victim")]
        events = [
            network("E1", port=443,
                    timestamp="2026-01-01T10:00:00+00:00"),
            network("E2", port=80,
                    timestamp="2026-01-01T10:05:00+00:00"),
            network("E3", port=443,
                    timestamp="2026-01-01T10:02:00+00:00",
                    protocol="UDP"),
        ]
        topology = build_topology(assets, events)
        edge = edge_between(topology, "A-ATT", "A-VIC")
        self.assertEqual(edge["kind"], "configured_and_observed")
        self.assertTrue(edge["configured"])
        self.assertTrue(edge["observed"])
        self.assertEqual(edge["count"], 3)
        self.assertEqual(edge["ports"], [80, 443])
        self.assertEqual(edge["protocols"], ["TCP", "UDP"])
        self.assertEqual(edge["first_seen"], "2026-01-01T10:00:00+00:00")
        self.assertEqual(edge["last_seen"], "2026-01-01T10:05:00+00:00")
        nodes = nodes_by_id(topology)
        self.assertTrue(nodes["A-ATT"]["observed"])

    def test_observed_only_creates_role_nodes(self):
        topology = build_topology(None, [network("E1")])
        nodes = nodes_by_id(topology)
        self.assertIn("role:attacker", nodes)
        self.assertIn("role:victim", nodes)
        self.assertEqual(nodes["role:attacker"]["source"], "observed_events")
        edge = edge_between(topology, "role:attacker", "role:victim")
        # The intended attacker->victim path is also a configured
        # path between the roles, so the edge carries both labels.
        self.assertTrue(edge["observed"])
        self.assertEqual(edge["count"], 1)

    def test_observed_unconfigured_path_is_observed_kind(self):
        topology = build_topology(
            None, [network("E1", source="victim", dest="attacker")]
        )
        edge = edge_between(topology, "role:victim", "role:attacker")
        self.assertEqual(edge["kind"], "observed")
        self.assertFalse(edge["configured"])

    def test_config_roles_firewall_and_via(self):
        config = helpers.fictional_config()
        topology = build_topology(None, None, config=config)
        nodes = nodes_by_id(topology)
        self.assertIn("role:attacker", nodes)
        self.assertEqual(nodes["role:attacker"]["source"], "config")
        self.assertEqual(nodes["role:attacker"]["address"], "192.0.2.10")
        self.assertIn("firewall", nodes)
        self.assertEqual(nodes["firewall"]["kind"], "firewall")
        self.assertFalse(nodes["firewall"]["observed"])
        edge = edge_between(topology, "role:victim", "role:monitor")
        self.assertEqual(edge["via"], "firewall")
        segments = {s["id"]: s for s in topology["segments"]}
        self.assertEqual(segments["exercise"]["subnet"], "192.0.2.0/24")

    def test_no_firewall_without_config_or_asset(self):
        topology = build_topology(
            [asset("A-ATT", "attacker"), asset("A-VIC", "victim")], None
        )
        self.assertNotIn("firewall", nodes_by_id(topology))

    def test_firewall_asset_is_used_not_duplicated(self):
        assets = [
            asset("A-ATT", "attacker"),
            asset("A-FW", "firewall"),
            asset("A-VIC", "victim"),
        ]
        topology = build_topology(assets, None)
        firewalls = [
            n for n in topology["nodes"] if n["kind"] == "firewall"
        ]
        self.assertEqual(len(firewalls), 1)
        self.assertEqual(firewalls[0]["id"], "A-FW")

    def test_admin_management_edges(self):
        assets = [
            asset("A-ADM", "admin"),
            asset("A-MON", "monitor"),
            asset("A-VIC", "victim"),
        ]
        topology = build_topology(assets, None)
        self.assertIsNotNone(edge_between(topology, "A-ADM", "A-MON"))
        self.assertIsNotNone(edge_between(topology, "A-ADM", "A-VIC"))
        self.assertEqual(
            nodes_by_id(topology)["A-ADM"]["segment"], "management"
        )

    def test_unknown_role_asset(self):
        topology = build_topology([asset("A-X", "printer")], None)
        node = nodes_by_id(topology)["A-X"]
        self.assertEqual(node["segment"], "unknown")
        self.assertEqual(topology["edges"], [])

    def test_multiple_assets_same_role_observed_uses_role_node(self):
        assets = [
            asset("A-ATT", "attacker"),
            asset("A-VIC-1", "victim"),
            asset("A-VIC-2", "victim"),
        ]
        topology = build_topology(assets, [network("E1")])
        nodes = nodes_by_id(topology)
        self.assertIn("role:victim", nodes)
        edge = edge_between(topology, "A-ATT", "role:victim")
        self.assertIsNotNone(edge)
        self.assertEqual(edge["count"], 1)

    def test_invalid_inputs_raise_value_error(self):
        with self.assertRaises(ValueError):
            build_topology(None, None, instance_id="")
        with self.assertRaises(ValueError):
            build_topology(object(), None)
        with self.assertRaises(ValueError):
            build_topology(None, object())
        with self.assertRaises(ValueError):
            build_topology(None, None, config="not-a-dict")

    def test_real_platform_and_store(self):
        config = helpers.fictional_config()
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "soc.db")
            platform = Platform(db)
            store = EventStore(db)
            try:
                empty = build_topology(platform, store)
                self.assertEqual(empty["nodes"], [])
                platform.assign_roles_from_config(config)
                outcome = store.insert_many([network("E1"), network("E2")])
                self.assertEqual(outcome["imported"], 2)
                topology = build_topology(
                    platform, store, config=config
                )
                edge = edge_between(
                    topology,
                    "ASSET-PTI-01-attacker",
                    "ASSET-PTI-01-victim",
                )
                self.assertEqual(edge["count"], 2)
                self.assertIn("firewall", nodes_by_id(topology))
            finally:
                store.close()
                platform.close()


class LayoutTests(unittest.TestCase):
    def test_layout_columns_and_determinism(self):
        assets = [
            asset("A-ATT", "attacker"),
            asset("A-VIC", "victim"),
            asset("A-MON", "monitor"),
            asset("A-BLU", "blue_team"),
        ]
        topology = build_topology(assets, None)
        first = layout_positions(topology["nodes"])
        second = layout_positions(list(reversed(topology["nodes"])))
        self.assertEqual(first, second)
        self.assertLess(first["A-ATT"]["x"], first["A-MON"]["x"])
        self.assertEqual(first["A-ATT"]["x"], first["A-VIC"]["x"])
        self.assertLess(first["A-ATT"]["y"], first["A-VIC"]["y"])
        self.assertEqual(
            first["segment:exercise"]["y"], 50
        )
        self.assertEqual(first["A-MON"]["segment"], "soc")

    def test_layout_empty_and_invalid(self):
        self.assertEqual(layout_positions([]), {})
        with self.assertRaises(ValueError):
            layout_positions("nope")
        with self.assertRaises(ValueError):
            layout_positions([{"label": "no id"}])


if __name__ == "__main__":
    unittest.main()
