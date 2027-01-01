"""Digital twin tests: provenance, stale/unknown, snapshots, updates."""

import copy
import tempfile
import unittest
from pathlib import Path

try:
    import helpers  # noqa: F401
except ModuleNotFoundError:
    from tests import helpers  # noqa: F401
from soc.platform import Platform
from soc.storage import EventStore
from soc.twin import TwinStore, build_twin, diff_states, state_hash, update_twin

NOW = "2026-01-01T10:10:00+00:00"


def asset(asset_id, role, **overrides):
    record = {
        "asset_id": asset_id, "instance_id": "PTI-01", "role": role,
        "name": f"fictional-{role}-host", "host": f"fictional-{role}-host",
        "operating_system": "unknown", "address": "", "status": "planned",
    }
    record.update(overrides)
    return record


def endpoint(event_id, role="victim", source="wazuh",
             timestamp="2026-01-01T10:05:00+00:00", **overrides):
    record = {
        "kind": "endpoint_event", "event_id": event_id,
        "exercise_id": "EX-TEST-001", "instance_id": "PTI-01",
        "timestamp": timestamp, "role": role,
        "event_type": "authentication_failure",
        "summary": "Synthetic failed login", "severity": "low",
        "source": source, "synthetic": True,
    }
    record.update(overrides)
    return record


def network(event_id, source="attacker", dest="victim", tool="suricata",
            timestamp="2026-01-01T10:06:00+00:00"):
    return {
        "kind": "network_event", "event_id": event_id,
        "exercise_id": "EX-TEST-001", "instance_id": "PTI-01",
        "timestamp": timestamp, "source_role": source,
        "destination_role": dest, "protocol": "TCP",
        "destination_port": 443, "summary": "Synthetic network event",
        "severity": "high", "source": tool, "synthetic": True,
    }


def nodes_by_id(state):
    return {n["id"]: n for n in state["nodes"]}


class BuildTwinTests(unittest.TestCase):
    def test_empty_twin_is_honest(self):
        state = build_twin(None, None, now=NOW)
        self.assertEqual(state["nodes"], [])
        self.assertEqual(state["edges"], [])
        self.assertEqual(state["summary"]["node_count"], 0)
        self.assertEqual(state["generated_at"], NOW)

    def test_configured_only_nodes_are_not_observed(self):
        state = build_twin(
            [asset("A-VIC", "victim"), asset("A-MON", "monitor")],
            None, now=NOW)
        nodes = nodes_by_id(state)
        self.assertEqual(nodes["A-VIC"]["provenance"], "configured")
        self.assertIsNone(nodes["A-VIC"]["last_seen"])
        self.assertIsNone(nodes["A-VIC"]["operating_system"])
        self.assertEqual(nodes["A-VIC"]["os_provenance"], "unknown")
        unknown = {u["field"] for u in nodes["A-VIC"]["unknown_fields"]}
        self.assertIn("operating_system", unknown)
        self.assertIn("last_seen", unknown)
        self.assertIn("controls", unknown)
        edge = next(e for e in state["edges"] if e["id"] == "A-VIC->A-MON")
        self.assertEqual(edge["provenance"], "configured")
        self.assertFalse(edge["confirmed"])

    def test_observed_stale_and_inferred(self):
        assets = [asset("A-ATT", "attacker"), asset("A-VIC", "victim"),
                  asset("A-MON", "monitor"), asset("A-BLU", "blue_team")]
        records = [
            endpoint("E1"), endpoint("E2"), endpoint("E3"),
            network("N1"),
            endpoint("E-OLD", role="blue_team", source="linux",
                     timestamp="2026-01-01T08:00:00+00:00"),
        ]
        state = build_twin(assets, records, now=NOW, stale_after_seconds=900)
        nodes = nodes_by_id(state)
        self.assertEqual(nodes["A-VIC"]["provenance"], "observed")
        self.assertEqual(nodes["A-VIC"]["last_seen"],
                         "2026-01-01T10:06:00+00:00")
        self.assertEqual(nodes["A-BLU"]["provenance"], "stale")
        self.assertIn("A-BLU", state["summary"]["stale_nodes"])
        # Health stays unknown: events are not a health check.
        self.assertEqual(nodes["A-VIC"]["health"]["status"], "unknown")
        agents = {c["name"]: c for c in nodes["A-VIC"]["agents"]}
        self.assertEqual(agents["wazuh endpoint agent"]["provenance"],
                         "observed")
        sensors = {c["name"]: c for c in nodes["A-MON"]["controls"]}
        self.assertIn("suricata network sensor", sensors)
        self.assertEqual(
            sensors["suricata network sensor"]["assignment_provenance"],
            "inferred")
        observed_edge = next(e for e in state["edges"]
                             if e["id"] == "A-ATT->A-VIC")
        self.assertEqual(observed_edge["provenance"], "observed")
        self.assertTrue(observed_edge["configured"])
        self.assertTrue(observed_edge["confirmed"])
        inferred = [e for e in state["edges"]
                    if e["provenance"] == "inferred"]
        self.assertTrue(inferred)
        monitor_edge = next(e for e in inferred
                            if e["source"] == "A-MON"
                            and e["target"] == "A-VIC")
        self.assertFalse(monitor_edge["confirmed"])
        self.assertIn("wazuh", monitor_edge["basis"])
        counts = state["summary"]["nodes_by_provenance"]
        self.assertEqual(counts["observed"], 2)  # attacker + victim
        self.assertEqual(counts["stale"], 1)

    def test_placeholder_role_node_is_unknown_identity(self):
        state = build_twin(None, [network("N1")], now=NOW)
        nodes = nodes_by_id(state)
        self.assertTrue(nodes["role:victim"]["placeholder"])
        self.assertEqual(nodes["role:victim"]["provenance"], "observed")
        unknown = {u["field"] for u in nodes["role:victim"]["unknown_fields"]}
        self.assertIn("asset_identity", unknown)
        self.assertIsNone(nodes["role:victim"]["asset_id"])

    def test_services_and_configured_controls(self):
        config = {
            "monitoring": {"tools": ["wazuh", "suricata"]},
            "roles": {"victim": {"host": "fictional-victim-host",
                                 "controls": ["endpoint protection"]}},
        }
        health = [
            {"name": "wazuh-manager", "status": "healthy",
             "detail": "ok", "last_checked": "2026-01-01T10:09:00+00:00"},
            {"name": "zeek", "status": "not_connected", "mock": True,
             "last_checked": "2026-01-01T10:09:00+00:00"},
        ]
        state = build_twin(
            [asset("A-VIC", "victim"), asset("A-MON", "monitor")],
            None, config=config, now=NOW, adapter_health=health)
        services = {s["name"]: s for s in state["services"]}
        self.assertEqual(services["wazuh-manager"]["provenance"], "observed")
        self.assertEqual(services["wazuh-manager"]["node_ids"], ["A-MON"])
        self.assertEqual(services["zeek"]["provenance"], "unknown")
        nodes = nodes_by_id(state)
        self.assertEqual(nodes["A-MON"]["health"]["status"], "healthy")
        self.assertEqual(nodes["A-MON"]["provenance"], "observed")
        victim_controls = {c["name"]: c for c in nodes["A-VIC"]["controls"]}
        self.assertEqual(
            victim_controls["endpoint protection"]["provenance"],
            "configured")
        monitor_controls = {c["name"]: c for c in nodes["A-MON"]["controls"]}
        self.assertEqual(monitor_controls["wazuh"]["provenance"], "configured")

    def test_real_platform_and_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "soc.db")
            platform, store = Platform(db), EventStore(db)
            try:
                platform.create_asset({
                    "asset_id": "A-VIC", "instance_id": "PTI-01",
                    "role": "victim", "name": "fictional-victim",
                    "operating_system": "Windows (fictional)",
                    "status": "active"})
                store.insert_many([endpoint("E1"), network("N1")])
                state = build_twin(platform, store, now=NOW)
                node = nodes_by_id(state)["A-VIC"]
                self.assertEqual(node["provenance"], "observed")
                self.assertEqual(node["operating_system"],
                                 "Windows (fictional)")
                self.assertEqual(node["os_provenance"], "configured")
                # Seeded external services are not connected, so their
                # provenance is unknown, never observed. The local
                # database entry is checked at seed time (after NOW in
                # this replay), so it is unknown here too.
                self.assertTrue(state["services"])
                self.assertTrue(all(
                    s["provenance"] == "unknown" for s in state["services"]))
            finally:
                store.close()
                platform.close()

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            build_twin(None, None, instance_id="")
        with self.assertRaises(ValueError):
            build_twin(None, None, stale_after_seconds=0)
        with self.assertRaises(ValueError):
            build_twin(object(), None)


class SnapshotTests(unittest.TestCase):
    def test_save_list_get_diff_and_hash(self):
        first = build_twin([asset("A-VIC", "victim")], None, now=NOW)
        second = update_twin(first, [endpoint("E1")], now=NOW)
        self.assertEqual(state_hash(first), state_hash(copy.deepcopy(first)))
        self.assertNotEqual(state_hash(first), state_hash(second))
        with tempfile.TemporaryDirectory() as tmp:
            with TwinStore(Path(tmp) / "soc.db") as twin_store:
                rec_a = twin_store.save_snapshot(first)
                rec_b = twin_store.save_snapshot(second)
                self.assertEqual(rec_a["state_hash"], state_hash(first))
                listed = twin_store.list_snapshots(instance_id="PTI-01")
                self.assertEqual(len(listed), 2)
                self.assertNotIn("state", listed[0])
                fetched = twin_store.get_snapshot(rec_b["snapshot_id"])
                self.assertEqual(fetched["state"]["instance_id"], "PTI-01")
                self.assertIsNone(twin_store.get_snapshot("TWIN-MISSING"))
                diff = twin_store.diff_snapshots(
                    rec_a["snapshot_id"], rec_b["snapshot_id"])
                changed = {c["id"]: c for c in diff["changed_nodes"]}
                self.assertIn("A-VIC", changed)
                self.assertEqual(
                    changed["A-VIC"]["changes"]["provenance"],
                    {"from": "configured", "to": "observed"})
                with self.assertRaises(ValueError):
                    twin_store.diff_snapshots(rec_a["snapshot_id"], "nope")

    def test_diff_added_removed(self):
        a = build_twin([asset("A-VIC", "victim")], None, now=NOW)
        b = build_twin([asset("A-MON", "monitor")], None, now=NOW)
        diff = diff_states(a, b)
        self.assertEqual(diff["added_nodes"], ["A-MON"])
        self.assertEqual(diff["removed_nodes"], ["A-VIC"])
        self.assertEqual(diff["summary"]["added_nodes"], 1)


class UpdateTwinTests(unittest.TestCase):
    def test_incremental_update_is_pure_and_stales_old_nodes(self):
        assets = [asset("A-VIC", "victim"), asset("A-MON", "monitor")]
        first = build_twin(assets, [endpoint("E1")], now=NOW)
        frozen = copy.deepcopy(first)
        later = "2026-01-01T11:00:00+00:00"
        second = update_twin(
            first,
            [endpoint("E2", role="monitor", source="linux",
                      timestamp="2026-01-01T10:59:00+00:00"),
             network("N1", dest="monitor",
                     timestamp="2026-01-01T10:59:30+00:00")],
            now=later)
        self.assertEqual(first, frozen)  # input untouched
        nodes = nodes_by_id(second)
        # Victim was last seen at 10:06 (network) and is stale by 11:00.
        self.assertEqual(nodes["A-VIC"]["provenance"], "stale")
        self.assertEqual(nodes["A-MON"]["provenance"], "observed")
        self.assertGreaterEqual(
            nodes["A-MON"]["event_counts"]["endpoint"], 1)
        edge = next(e for e in second["edges"]
                    if e["source"] == "role:attacker")
        self.assertEqual(edge["provenance"], "observed")
        self.assertTrue(edge["confirmed"])
        self.assertEqual(second["generated_at"], later)
        self.assertEqual(second["summary"]["record_count"],
                         first["summary"]["record_count"] + 2)

    def test_update_creates_placeholder_for_new_role(self):
        first = build_twin(None, None, now=NOW)
        second = update_twin(first, endpoint("E1"), now=NOW)
        node = nodes_by_id(second)["role:victim"]
        self.assertTrue(node["placeholder"])
        self.assertEqual(node["provenance"], "observed")
        self.assertEqual(node["agents"][0]["name"], "wazuh endpoint agent")


if __name__ == "__main__":
    unittest.main()
