"""Enterprise twin backend: entities, sync, graph, exposure, what-if.

Includes fault injection: incorrect, incomplete, contradictory,
delayed and unavailable telemetry. All data is fictional/synthetic.
"""

import copy
import tempfile
import unittest
from pathlib import Path

try:
    import helpers  # noqa: F401
except ModuleNotFoundError:
    from tests import helpers  # noqa: F401

from soc.exposure import analyze_exposure
from soc.knowledge_graph import KnowledgeGraph
from soc.twin_entities import (
    EntityStore, effective_provenance, entities_from_assets,
    entity_id_for, load_entities_from_assets, map_event_to_asset,
    parse_time,
)
from soc.twin_sync import SyncEngine
from soc.whatif import posture_like_score, simulate

T0 = "2026-01-01T10:00:00+00:00"
T1 = "2026-01-01T10:05:00+00:00"
T2 = "2026-01-01T10:20:00+00:00"


def asset(asset_id, role="victim", host=None, **overrides):
    record = {"asset_id": asset_id, "instance_id": "PTI-01",
              "role": role, "name": host or asset_id.lower(),
              "host": host or asset_id.lower(),
              "operating_system": "unknown", "address": "",
              "status": "active"}
    record.update(overrides)
    return record


def endpoint(store, host="vic-1", **attrs):
    return store.upsert_entity(
        "endpoint", {"hostname": host, "name": host, **attrs},
        source="registry", provenance="configured", timestamp=T0)


class EntityStoreTests(unittest.TestCase):
    def setUp(self):
        self.store = EntityStore()

    def tearDown(self):
        self.store.close()

    def test_stable_id_from_type_and_natural_key(self):
        self.assertEqual(entity_id_for("vm", "vmid=101"), "vm:vmid=101")
        self.assertEqual(entity_id_for("endpoint", "hostname=VIC-1"),
                         "endpoint:hostname=vic-1")
        self.assertEqual(entity_id_for("endpoint", "mac=AA-BB-CC-00-11-22"),
                         "endpoint:mac=aa:bb:cc:00:11:22")
        with self.assertRaises(ValueError):
            entity_id_for("spaceship", "name=x")

    def test_all_entity_types_accepted(self):
        for etype in ("host", "hypervisor", "vm", "endpoint", "service",
                      "agent", "identity", "segment", "switch",
                      "firewall", "control", "application"):
            result = self.store.upsert_entity(
                etype, {"name": f"{etype}-1"}, source="test",
                provenance="configured", timestamp=T0)
            self.assertTrue(result["created"], etype)
        self.assertEqual(self.store.counts()["entities"], 12)

    def test_natural_key_priority_and_version(self):
        result = self.store.upsert_entity(
            "vm", {"vmid": 7, "hostname": "vm-seven", "status": "running"},
            source="proxmox", provenance="observed", timestamp=T0)
        self.assertEqual(result["entity"]["id"], "vm:vmid=7")
        self.assertEqual(result["entity"]["version"], 1)
        again = self.store.upsert_entity(
            "vm", {"vmid": 7, "hostname": "vm-seven", "status": "running"},
            source="proxmox", provenance="observed", timestamp=T0)
        self.assertFalse(again["changed"])  # idempotent, no version bump
        self.assertEqual(again["entity"]["version"], 1)
        changed = self.store.upsert_entity(
            "vm", {"vmid": 7, "status": "stopped"}, source="proxmox",
            provenance="observed", timestamp=T2)
        self.assertEqual(changed["entity"]["version"], 2)

    def test_per_field_provenance_and_inferred_never_confirmed(self):
        self.store.upsert_entity(
            "endpoint", {"hostname": "vic-1", "os": "guessed-os"},
            source="heuristic", provenance="inferred", timestamp=T0)
        entity = self.store.get_entity("endpoint:hostname=vic-1", now=T0)
        self.assertEqual(entity["provenance"], "inferred")
        self.assertFalse(entity["confirmed"])
        # Repetition does not upgrade inferred.
        self.store.upsert_entity(
            "endpoint", {"hostname": "vic-1", "os": "guessed-os"},
            source="heuristic", provenance="inferred", timestamp=T1)
        entity = self.store.get_entity("endpoint:hostname=vic-1", now=T1)
        self.assertEqual(
            entity["field_provenance"]["os"]["provenance"], "inferred")
        self.assertFalse(entity["confirmed"])

    def test_weaker_claim_never_overwrites_stronger(self):
        endpoint(self.store, status="active")
        self.store.upsert_entity(
            "endpoint", {"hostname": "vic-1", "status": "compromised"},
            source="heuristic", provenance="inferred", timestamp=T2)
        entity = self.store.get_entity("endpoint:hostname=vic-1", now=T2)
        self.assertEqual(entity["attributes"]["status"], "active")

    def test_delayed_claim_never_overwrites_newer(self):
        # 10:00 at +05:30 is 04:30 UTC: older than T0 despite the
        # larger wall-clock text. Ordering uses parsed instants.
        self.assertLess(parse_time("2026-01-01T10:00:00+05:30"),
                        parse_time(T0))
        self.store.upsert_entity(
            "endpoint", {"hostname": "vic-1", "status": "new"},
            source="wazuh", provenance="observed", timestamp=T1)
        result = self.store.upsert_entity(
            "endpoint", {"hostname": "vic-1", "status": "old"},
            source="wazuh", provenance="observed",
            timestamp="2026-01-01T15:00:00+05:30")  # 09:30 UTC
        self.assertIn("status", result["rejected_fields"])
        entity = self.store.get_entity("endpoint:hostname=vic-1", now=T1)
        self.assertEqual(entity["attributes"]["status"], "new")

    def test_conflict_recorded_never_silent(self):
        self.store.upsert_entity(
            "endpoint", {"hostname": "vic-1", "os": "windows"},
            source="wazuh", provenance="observed", timestamp=T0)
        result = self.store.upsert_entity(
            "endpoint", {"hostname": "vic-1", "os": "linux"},
            source="scanner", provenance="observed", timestamp=T1)
        self.assertEqual(len(result["conflicts"]), 1)
        conflict = result["conflicts"][0]
        self.assertEqual(conflict["kept_value"], "windows")
        self.assertEqual(conflict["rejected_value"], "linux")
        self.assertEqual(conflict["provenance"], "unknown")
        entity = self.store.get_entity("endpoint:hostname=vic-1", now=T1)
        self.assertEqual(entity["attributes"]["os"], "windows")
        self.assertEqual(len(self.store.conflicts()), 1)
        # Same source, later outside the window: a real change.
        result = self.store.upsert_entity(
            "endpoint", {"hostname": "vic-1", "os": "linux"},
            source="wazuh", provenance="observed", timestamp=T2)
        self.assertEqual(result["entity"]["attributes"]["os"], "linux")

    def test_stale_is_derived_not_stored(self):
        self.store.upsert_entity(
            "agent", {"agent_id": "001", "status": "active"},
            source="wazuh", provenance="observed", timestamp=T0)
        fresh = self.store.get_entity("agent:agent_id=001", now=T1)
        self.assertEqual(fresh["provenance"], "observed")
        self.assertTrue(fresh["confirmed"])
        stale = self.store.get_entity("agent:agent_id=001", now=T2)
        self.assertEqual(stale["provenance"], "stale")
        self.assertFalse(stale["confirmed"])
        self.assertEqual(
            stale["field_provenance"]["status"]["provenance"], "observed")
        with self.assertRaises(ValueError):
            self.store.upsert_entity(
                "agent", {"agent_id": "002"}, provenance="stale")

    def test_tombstone_never_reappears(self):
        endpoint(self.store)
        self.store.upsert_relationship(
            "endpoint:hostname=vic-1", "member_of",
            "segment:name=exercise", provenance="configured")
        deleted = self.store.delete_entity(
            "endpoint:hostname=vic-1", timestamp=T1)
        self.assertTrue(deleted["deleted"])
        self.assertIsNone(self.store.get_entity("endpoint:hostname=vic-1"))
        self.assertEqual(self.store.list_entities(), [])
        self.assertEqual(self.store.list_relationships(), [])
        # Plain upsert does not resurrect; attribution ignores it.
        result = endpoint(self.store)
        self.assertTrue(result["tombstoned"])
        self.assertEqual(self.store.list_entities(), [])
        attribution = map_event_to_asset(
            {"hostname": "vic-1"}, self.store)
        self.assertEqual(attribution["status"], "unknown")
        # Explicit resurrection is the only way back.
        result = self.store.upsert_entity(
            "endpoint", {"hostname": "vic-1"}, provenance="configured",
            resurrect=True)
        self.assertFalse(result["entity"]["deleted"])
        # Deleting twice is idempotent.
        self.store.delete_entity("endpoint:hostname=vic-1")
        again = self.store.delete_entity("endpoint:hostname=vic-1")
        self.assertTrue(again["already_tombstoned"])

    def test_relationship_to_tombstone_refused(self):
        endpoint(self.store)
        self.store.delete_entity("endpoint:hostname=vic-1")
        result = self.store.upsert_relationship(
            "agent:agent_id=001", "monitors", "endpoint:hostname=vic-1",
            provenance="observed")
        self.assertTrue(result["tombstoned_endpoint"])
        self.assertEqual(self.store.list_relationships(), [])

    def test_persistence_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "twin.db"
            with EntityStore(path) as store:
                endpoint(store, status="active")
                store.delete_entity("endpoint:hostname=vic-1")
                endpoint(store, host="vic-2")
            with EntityStore(path) as reopened:
                self.assertIsNone(
                    reopened.get_entity("endpoint:hostname=vic-1"))
                self.assertIsNotNone(
                    reopened.get_entity("endpoint:hostname=vic-2"))
                self.assertEqual(reopened.counts()["tombstones"], 1)


class AttributionTests(unittest.TestCase):
    def test_no_role_fan_out_fifty_assets(self):
        store = EntityStore()
        assets = [asset(f"A-{i}", host=f"vic-{i}") for i in range(50)]
        load_entities_from_assets(store, assets)
        # Role-only event: unknown, attributed to none of the 50.
        result = map_event_to_asset(
            {"kind": "endpoint_event", "role": "victim"}, store)
        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["asset_id"])
        # Hostname event: exactly one asset.
        result = map_event_to_asset({"hostname": "vic-17"}, store)
        self.assertEqual(result["status"], "matched")
        self.assertEqual(result["asset_id"], "endpoint:hostname=vic-17")
        store.close()

    def test_agent_vmid_mac_matching_and_ambiguity(self):
        store = EntityStore()
        store.upsert_entity("agent", {"agent_id": "042",
                                      "hostname": "shared"},
                            provenance="observed", timestamp=T0)
        store.upsert_entity("vm", {"vmid": 9, "mac": "aa:bb:cc:00:11:22",
                                   "hostname": "shared"},
                            provenance="observed", timestamp=T0)
        self.assertEqual(map_event_to_asset(
            {"agent": {"id": "042"}}, store)["matched_by"], "agent_id")
        self.assertEqual(map_event_to_asset(
            {"vmid": 9}, store)["entity_id"], "vm:vmid=9")
        self.assertEqual(map_event_to_asset(
            {"mac": "AA-BB-CC-00-11-22"}, store)["entity_id"], "vm:vmid=9")
        ambiguous = map_event_to_asset({"hostname": "shared"}, store)
        self.assertEqual(ambiguous["status"], "unknown")
        self.assertEqual(len(ambiguous["candidates"]), 2)
        unknown = map_event_to_asset({"hostname": "nope"}, store)
        self.assertEqual(unknown["status"], "unknown")
        self.assertFalse(unknown["confirmed"])
        store.close()

    def test_migration_segment_level_only_no_cross_product(self):
        assets = [asset(f"V-{i}", host=f"vic-{i}") for i in range(20)]
        assets += [asset(f"M-{i}", role="monitor", host=f"mon-{i}")
                   for i in range(20)]
        specs = entities_from_assets(assets, {})
        rels = specs["relationships"]
        # 40 member_of + segment allowed_paths; never 20x20 asset edges.
        self.assertLessEqual(len(rels), 40 + 4)
        for rel in rels:
            if rel["rel_type"] == "allowed_path":
                self.assertTrue(rel["source_id"].startswith("segment:"))
                self.assertTrue(rel["target_id"].startswith("segment:"))
        self.assertTrue(all(
            e["provenance"] == "configured" for e in specs["entities"]))


class SyncTests(unittest.TestCase):
    def setUp(self):
        self.store = EntityStore()
        load_entities_from_assets(self.store, [
            asset("A-VIC", host="vic-1"),
            asset("A-MON", role="monitor", host="mon-1")])
        self.engine = SyncEngine(self.store)

    def tearDown(self):
        self.store.close()

    def telemetry(self, event_id, **overrides):
        event = {"event_id": event_id, "kind": "endpoint_event",
                 "hostname": "vic-1", "source": "wazuh",
                 "timestamp": T1}
        event.update(overrides)
        return event

    def test_idempotent_replay_identical_hash_and_counts(self):
        batch = [self.telemetry(f"e{i}") for i in range(10)]
        first = self.engine.apply_events(batch)
        second = self.engine.apply_events(batch)
        self.assertEqual(first["applied"], 10)
        self.assertEqual(second["applied"], 0)
        self.assertEqual(second["duplicates"], 10)
        self.assertEqual(first["state_hash"], second["state_hash"])
        entity = self.store.get_entity("endpoint:hostname=vic-1", now=T1)
        self.assertEqual(entity["attributes"]["event_count"], 10)

    def test_out_of_order_and_delayed_events(self):
        events = [
            {"event_id": "late", "op": "upsert_entity",
             "entity_type": "endpoint", "natural_key": "hostname=vic-1",
             "attributes": {"status": "newer"}, "source": "wazuh",
             "provenance": "observed", "timestamp": T2},
            {"event_id": "early", "op": "upsert_entity",
             "entity_type": "endpoint", "natural_key": "hostname=vic-1",
             "attributes": {"status": "older"}, "source": "wazuh",
             "provenance": "observed", "timestamp": T0},
        ]
        report = self.engine.apply_events(events)
        self.assertEqual(report["applied"], 2)
        entity = self.store.get_entity("endpoint:hostname=vic-1", now=T2)
        self.assertEqual(entity["attributes"]["status"], "newer")

    def test_fault_injection_incorrect_incomplete_contradictory(self):
        events = [
            "not-an-object",
            {"event_id": "bad-ts", "kind": "endpoint_event",
             "hostname": "vic-1", "timestamp": "not a time"},
            {"event_id": "bad-op", "op": "explode"},
            {"event_id": "no-identity", "kind": "endpoint_event",
             "role": "victim", "timestamp": T1},
            {"event_id": "ghost", "kind": "endpoint_event",
             "hostname": "ghost-1", "timestamp": T1},
            {"event_id": "contra-1", "op": "upsert_entity",
             "entity_type": "endpoint", "natural_key": "hostname=vic-1",
             "attributes": {"os": "windows"}, "source": "wazuh",
             "provenance": "observed", "timestamp": T1},
            {"event_id": "contra-2", "op": "upsert_entity",
             "entity_type": "endpoint", "natural_key": "hostname=vic-1",
             "attributes": {"os": "linux"}, "source": "scanner",
             "provenance": "observed", "timestamp": T1},
            self.telemetry("good"),
        ]
        report = self.engine.apply_events(events)
        self.assertEqual(report["rejected"], 3)
        self.assertEqual(report["unattributed"], 2)
        self.assertEqual(len(report["conflicts"]), 1)
        # No placeholder was invented for the ghost/role-only events.
        self.assertIsNone(self.store.get_entity(
            "endpoint:hostname=ghost-1"))
        entity = self.store.get_entity("endpoint:hostname=vic-1", now=T1)
        self.assertEqual(entity["attributes"]["event_count"], 1)
        self.assertEqual(entity["attributes"]["os"], "windows")

    def test_cursor_and_recovery_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "twin.db"
            store = EntityStore(path)
            load_entities_from_assets(store, [asset("A-VIC", host="vic-1")])
            engine = SyncEngine(store)
            engine.apply_events([self.telemetry("e1", seq=41),
                                 self.telemetry("e2", seq=42)])
            cursor = engine.cursor()
            self.assertEqual(cursor["seq"], 42)
            self.assertEqual(cursor["applied_count"], 2)
            store.close()
            # Reopen: applied set + cursor resume, replay is a no-op.
            store2 = EntityStore(path)
            engine2 = SyncEngine(store2)
            self.assertEqual(engine2.cursor()["seq"], 42)
            report = engine2.apply_events([self.telemetry("e1", seq=41)])
            self.assertEqual(report["duplicates"], 1)
            self.assertEqual(report["applied"], 0)
            store2.close()

    def test_disconnect_reconnect_transitions_and_reconcile(self):
        events = [
            {"event_id": "d1", "op": "upsert_entity",
             "entity_type": "agent", "natural_key": "agent_id=001",
             "attributes": {"agent_id": "001", "status": "active"},
             "source": "wazuh", "provenance": "observed",
             "timestamp": T0},
            {"event_id": "d2", "op": "upsert_entity",
             "entity_type": "agent", "natural_key": "agent_id=001",
             "attributes": {"agent_id": "001", "status": "disconnected"},
             "source": "wazuh", "provenance": "observed",
             "timestamp": T2},
        ]
        report = self.engine.apply_events(events)
        kinds = [t["kind"] for t in report["transitions"]]
        self.assertIn("disconnect", kinds)
        recon = self.engine.reconcile(
            now=T2, expected_ids=["agent:agent_id=001",
                                   "endpoint:hostname=missing"])
        self.assertIn("agent:agent_id=001", recon["disconnected"])
        self.assertIn("endpoint:hostname=missing", recon["missing"])
        reconnect = self.engine.apply_events([
            {"event_id": "d3", "op": "upsert_entity",
             "entity_type": "agent", "natural_key": "agent_id=001",
             "attributes": {"agent_id": "001", "status": "active"},
             "source": "wazuh", "provenance": "observed",
             "timestamp": "2026-01-01T10:30:00+00:00"}])
        self.assertIn("reconnect",
                      [t["kind"] for t in reconnect["transitions"]])

    def test_snapshot_parent_hash_retention(self):
        first = self.engine.snapshot(label="one", now=T0)
        self.engine.apply_events([self.telemetry("e1")])
        second = self.engine.snapshot(label="two", now=T1)
        self.assertIsNone(first["parent_id"])
        self.assertEqual(second["parent_id"], first["snapshot_id"])
        self.assertNotEqual(first["state_hash"], second["state_hash"])
        loaded = self.engine.get_snapshot(second["snapshot_id"])
        self.assertEqual(loaded["state_hash"], second["state_hash"])
        third = self.engine.snapshot(label="three", now=T2, retention=2)
        self.assertEqual(third["pruned"], 1)
        self.assertEqual(len(self.engine.list_snapshots()), 2)
        self.assertIsNone(self.engine.get_snapshot(first["snapshot_id"]))


class FakeProxmox:
    def nodes(self):
        return [{"node": "pve-1", "status": "online", "maxcpu": 8}]

    def list_vms(self, node=None):
        return [{"vmid": 101, "name": "vic-1", "status": "running",
                 "cpus": 2, "maxmem": 4096},
                {"vmid": 102, "name": "mon-1", "status": "stopped"}]

    def health(self):
        return {"name": "proxmox", "status": "healthy",
                "connected": True, "node": "pve-1"}


class BrokenClient:
    def nodes(self):
        raise ConnectionError("unreachable")

    def agents(self):
        raise ConnectionError("unreachable")


class FakeWazuh:
    def agents(self, limit=500):
        return [{"id": "001", "name": "vic-1", "status": "active",
                 "ip": "192.0.2.10", "os": {"name": "Windows"}},
                {"id": "002", "name": "unknown-host",
                 "status": "disconnected"}]


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.store = EntityStore()
        load_entities_from_assets(self.store, [asset("A-VIC", host="vic-1")])
        self.engine = SyncEngine(self.store)

    def tearDown(self):
        self.store.close()

    def test_collect_proxmox(self):
        result = self.engine.collect_proxmox(FakeProxmox(), now=T1)
        self.assertEqual(result["status"], "ok")
        vm = self.store.get_entity("vm:vmid=101", now=T1)
        self.assertEqual(vm["provenance"], "observed")
        self.assertEqual(vm["attributes"]["status"], "running")
        rels = [r for r in self.store.list_relationships()
                if r["type"] == "hosted_on"]
        self.assertEqual(len(rels), 2)
        self.assertTrue(all(r["confirmed"] for r in rels))

    def test_collect_wazuh_links_existing_only(self):
        result = self.engine.collect_wazuh(FakeWazuh(), now=T1)
        self.assertEqual(result["status"], "ok")
        agent = self.store.get_entity("agent:agent_id=001", now=T1)
        self.assertEqual(agent["attributes"]["status"], "active")
        monitors = [r for r in self.store.list_relationships()
                    if r["type"] == "monitors"]
        self.assertEqual(len(monitors), 1)  # vic-1 only, no placeholder
        self.assertIsNone(self.store.get_entity(
            "endpoint:hostname=unknown-host"))

    def test_unavailable_collectors_fail_closed(self):
        for collect in (self.engine.collect_proxmox,
                        self.engine.collect_wazuh):
            result = collect(None, now=T1)
            self.assertEqual(result["status"], "unavailable")
            self.assertEqual(result["provenance"], "unknown")
            self.assertEqual(result["entities"], [])
        result = self.engine.collect_proxmox(BrokenClient(), now=T1)
        self.assertEqual(result["status"], "unavailable")
        # No VM was invented; adapter is stamped unknown/disconnected.
        self.assertEqual(
            [e for e in self.store.list_entities(now=T1)
             if e["type"] == "vm"], [])
        adapter = self.store.get_entity("service:name=proxmox", now=T1)
        self.assertEqual(adapter["provenance"], "unknown")
        self.assertIn(adapter["attributes"]["status"],
                      ("disconnected", "unavailable"))
        recon = self.engine.reconcile(now=T1)
        self.assertIn("service:name=proxmox", recon["disconnected"])

    def test_adapter_health_mock_is_unknown(self):
        result = self.engine.collect_adapter_health(
            {"health": [
                {"name": "wazuh", "status": "not_connected",
                 "mock": True, "detail": "placeholder"},
                {"name": "suricata", "status": "healthy",
                 "last_checked": T1}]}, now=T1)
        self.assertEqual(len(result["stamped"]), 2)
        wazuh = self.store.get_entity("service:name=wazuh", now=T1)
        self.assertEqual(wazuh["provenance"], "unknown")
        self.assertFalse(wazuh["confirmed"])
        suricata = self.store.get_entity("service:name=suricata", now=T1)
        self.assertEqual(suricata["provenance"], "observed")


def sample_graph():
    entities = [
        {"id": "app:1", "type": "application", "attributes": {}},
        {"id": "svc:1", "type": "service", "attributes": {}},
        {"id": "vm:1", "type": "vm", "attributes": {}},
        {"id": "hv:1", "type": "hypervisor", "attributes": {}},
        {"id": "seg:1", "type": "segment", "attributes": {}},
        {"id": "other:1", "type": "endpoint", "attributes": {}},
    ]
    rels = [
        {"source_id": "app:1", "target_id": "svc:1", "type": "depends_on",
         "provenance": "observed"},
        {"source_id": "svc:1", "target_id": "vm:1", "type": "runs_on",
         "provenance": "observed"},
        {"source_id": "vm:1", "target_id": "hv:1", "type": "hosted_on",
         "provenance": "inferred"},
        {"source_id": "vm:1", "target_id": "seg:1", "type": "member_of",
         "provenance": "configured"},
        {"source_id": "vm:1", "target_id": "ghost:1",
         "type": "connected_to", "provenance": "observed"},
    ]
    return KnowledgeGraph(entities, rels)


class GraphTests(unittest.TestCase):
    def test_neighbours_pagination_and_bounds(self):
        graph = sample_graph()
        result = graph.neighbours("vm:1", depth=2, limit=2)
        self.assertEqual(result["total"], 4)
        self.assertEqual(len(result["nodes"]), 2)
        self.assertTrue(result["truncated"])
        page2 = graph.neighbours("vm:1", depth=2, limit=2, offset=2)
        self.assertFalse(set(result["node_ids"])
                         & set(page2["node_ids"]))
        with self.assertRaises(ValueError):
            graph.neighbours("vm:1", limit=0)
        with self.assertRaises(ValueError):
            graph.neighbours("vm:1", limit=100000)
        with self.assertRaises(ValueError):
            graph.neighbours("nope:1")
        guarded = graph.neighbours("vm:1", depth=8, max_nodes=2)
        self.assertLessEqual(guarded["total"], 2)

    def test_provenance_filter_excludes_inferred(self):
        graph = sample_graph()
        observed = graph.neighbours("vm:1", depth=1,
                                    provenance="observed")
        self.assertNotIn("hv:1", observed["node_ids"])
        everything = graph.neighbours("vm:1", depth=1)
        self.assertIn("hv:1", everything["node_ids"])

    def test_shortest_path_weakest_provenance(self):
        graph = sample_graph()
        path = graph.shortest_path("app:1", "hv:1")
        self.assertTrue(path["found"])
        self.assertEqual(path["path"], ["app:1", "svc:1", "vm:1", "hv:1"])
        self.assertEqual(path["provenance"], "inferred")
        self.assertFalse(path["confirmed"])  # inferred never confirmed
        missing = graph.shortest_path("app:1", "other:1")
        self.assertFalse(missing["found"])
        self.assertEqual(missing["provenance"], "unknown")

    def test_blast_radius_and_dependencies(self):
        graph = sample_graph()
        blast = graph.blast_radius("hv:1")
        self.assertEqual(set(blast["dependents"]),
                         {"vm:1", "svc:1", "app:1"})
        deps = graph.dependencies("app:1")
        self.assertEqual(set(deps["dependencies"]),
                         {"svc:1", "vm:1", "hv:1", "seg:1"})
        subgraph = graph.subgraph(["app:1"], depth=1)
        self.assertEqual(set(subgraph["node_ids"]), {"app:1", "svc:1"})


def exposure_state():
    store = EntityStore()
    load_entities_from_assets(store, [
        asset("A-VIC", host="vic-1"),
        asset("A-MON", role="monitor", host="mon-1")])
    store.upsert_entity(
        "identity", {"name": "svc-admin", "permissions": ["*"],
                     "mfa": False},
        source="directory", provenance="observed", timestamp=T1)
    store.upsert_entity(
        "endpoint", {"hostname": "vic-1", "services": ["ssh", "telnet"]},
        source="scanner", provenance="observed", timestamp=T1)
    # Observed cross-segment edge with no configured path soc->exercise
    # is configured (victim->monitor is exercise->soc; reverse is not).
    store.upsert_relationship(
        "endpoint:hostname=mon-1", "connected_to",
        "endpoint:hostname=vic-1", source="suricata",
        provenance="observed", timestamp=T1)
    state = store.state(now=T1)
    store.close()
    return state


class ExposureTests(unittest.TestCase):
    def test_findings_catalogue(self):
        state = exposure_state()
        baseline = copy.deepcopy(state)
        for entity in baseline["entities"]:
            if entity["id"] == "endpoint:hostname=vic-1":
                entity["attributes"]["status"] = "planned"
        result = analyze_exposure(
            state, coverage={"matrix": [
                {"technique": "T1059", "status": "blind"},
                {"technique": "T1071", "status": "validated"}]},
            baseline=baseline, service_baseline=["ssh"],
            vulnerabilities=[{"id": "CVE-0000-1", "hostname": "vic-1",
                              "cvss": 9.8},
                             {"id": "CVE-0000-2", "hostname": "ghost"}],
            now=T1)
        types = {f["type"] for f in result["findings"]}
        self.assertTrue({
            "unmonitored_asset", "missing_control",
            "unexpected_service", "config_drift",
            "excessive_permission", "segmentation_violation",
            "coverage_gap", "vulnerability"} <= types)
        for finding in result["findings"]:
            for key in ("source", "evidence", "confidence",
                        "remediation", "severity", "provenance"):
                self.assertIn(key, finding)
            if finding["provenance"] == "inferred":
                self.assertFalse(finding["confirmed"])
        vuln = [f for f in result["findings"]
                if f["type"] == "vulnerability"
                and f["entity_id"] == "endpoint:hostname=vic-1"]
        self.assertEqual(vuln[0]["severity"], "critical")
        ghost = [f for f in result["findings"]
                 if "CVE-0000-2" in f["title"]]
        self.assertIsNone(ghost[0]["entity_id"])
        self.assertEqual(ghost[0]["provenance"], "unknown")

    def test_stale_and_monitored_asset_not_flagged(self):
        store = EntityStore()
        load_entities_from_assets(store, [asset("A-VIC", host="vic-1")])
        store.upsert_entity("agent", {"agent_id": "001",
                                      "status": "active"},
                            source="wazuh", provenance="observed",
                            timestamp=T0)
        store.upsert_relationship(
            "agent:agent_id=001", "monitors", "endpoint:hostname=vic-1",
            source="wazuh", provenance="observed", timestamp=T0)
        state = store.state(now=T2)
        result = analyze_exposure(state, now=T2)
        types = {(f["type"], f["entity_id"]) for f in result["findings"]}
        self.assertNotIn(("unmonitored_asset",
                          "endpoint:hostname=vic-1"), types)
        self.assertIn(("stale_entity", "agent:agent_id=001"), types)
        store.close()


class WhatIfTests(unittest.TestCase):
    def setUp(self):
        self.state = exposure_state()
        self.coverage = {"matrix": [{"technique": "T1059",
                                     "status": "blind"}]}

    def test_input_never_mutated(self):
        original = copy.deepcopy(self.state)
        coverage = copy.deepcopy(self.coverage)
        simulate(self.state, [
            {"op": "isolate_vm", "entity_id": "endpoint:hostname=vic-1"},
            {"op": "add_rule", "technique": "T1059"},
            {"op": "firewall_policy", "source_segment": "soc",
             "target_segment": "exercise"},
        ], coverage=self.coverage, now=T1)
        self.assertEqual(self.state, original)
        self.assertEqual(self.coverage, coverage)

    def test_add_monitoring_and_rule_predicted_not_confirmed(self):
        result = simulate(self.state, [
            {"op": "add_monitoring",
             "entity_id": "endpoint:hostname=vic-1"},
            {"op": "add_rule", "technique": "T1059"},
        ], coverage=self.coverage, now=T1)
        self.assertTrue(result["predicted"])
        self.assertEqual(result["label"], "predicted")
        self.assertFalse(result["confirmed"])
        self.assertLess(result["exposure"]["delta"], 0)
        self.assertGreater(result["posture_like"]["delta"], 0)
        row = result["simulated_coverage"]["matrix"][0]
        self.assertEqual(row["status"], "configured")  # never validated
        agent_edges = [r for r in result["simulated_state"]
                       ["relationships"] if r["type"] == "monitors"]
        self.assertEqual(agent_edges[0]["provenance"], "configured")
        self.assertFalse(agent_edges[0]["confirmed"])
        self.assertTrue(result["risks"] and result["recovery"])

    def test_firewall_policy_removes_cross_segment_edge(self):
        result = simulate(self.state, [
            {"op": "firewall_policy", "source_segment": "soc",
             "target_segment": "exercise"}], now=T1)
        self.assertEqual(result["changes"][0]["removed"], 1)
        types_after = {f["type"] for f in
                       result["exposure"]["findings_after"]}
        self.assertNotIn("segmentation_violation", types_after)

    def test_remove_connection_disable_service_isolate(self):
        result = simulate(self.state, [
            {"op": "remove_connection",
             "source_id": "endpoint:hostname=mon-1",
             "target_id": "endpoint:hostname=vic-1"},
            {"op": "disable_service", "service": "telnet"},
        ], service_baseline=["ssh"], now=T1)
        self.assertEqual(result["changes"][0]["removed"], 1)
        unexpected = [f for f in result["exposure"]["findings_after"]
                      if f["type"] == "unexpected_service"]
        self.assertEqual(unexpected, [])
        isolated = simulate(self.state, [
            {"op": "isolate_vm",
             "entity_id": "endpoint:hostname=vic-1"}], now=T1)
        self.assertIn("endpoint:hostname=vic-1",
                      isolated["dependency_impact"]["isolated_after"])

    def test_restore_snapshot_and_unknown_op(self):
        snapshot = {"entities": [], "relationships": []}
        result = simulate(self.state, [
            {"op": "restore_snapshot", "state": snapshot}], now=T1)
        self.assertEqual(result["simulated_state"]["entities"], [])
        self.assertEqual(snapshot, {"entities": [], "relationships": []})
        with self.assertRaises(ValueError):
            simulate(self.state, [{"op": "launch_missiles"}])

    def test_posture_like_score_documented(self):
        self.assertEqual(posture_like_score([]), 100.0)
        self.assertEqual(posture_like_score(
            [{"severity": "critical"}, {"severity": "low"}]), 72.0)
        self.assertEqual(posture_like_score(
            [{"severity": "critical"}] * 10), 0.0)


if __name__ == "__main__":
    unittest.main()
