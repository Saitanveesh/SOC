"""Enterprise twin completion: representation, drift, control impact,
before/after, incident visualization, reconstruction/replay verify,
future-dated edges and silent-truncation fixes. Synthetic data only.
"""

import copy
import unittest

try:
    import helpers  # noqa: F401
except ModuleNotFoundError:
    from tests import helpers  # noqa: F401

from soc.exposure import configuration_drift, control_change_impact
from soc.knowledge_graph import KnowledgeGraph
from soc.reconstruction import (
    incident_visualization_data, reconstruct, verify_reconstruction,
)
from soc.replay import build_replay, state_at_time, verify_replay
from soc.twin import compare_before_after
from soc.twin_entities import (
    EntityStore, compare_states, entities_from_assets,
    provenance_display, representation_summary,
)
from soc.twin_sync import SyncEngine

NOW = "2026-01-01T12:00:00+00:00"
T0 = "2026-01-01T10:00:00+00:00"
FUTURE = "2026-01-02T10:00:00+00:00"


def store_with_vm():
    store = EntityStore()
    store.upsert_entity(
        "vm", {"vmid": 101, "hostname": "vic-1", "name": "vic-1",
               "status": "running", "operating_system": "Windows 11",
               "segment": "victim"},
        source="proxmox", provenance="observed", timestamp=T0, now=NOW)
    return store


class RepresentationTests(unittest.TestCase):
    def test_all_categories_and_unavailable(self):
        store = store_with_vm()
        store.upsert_entity("physical_host", {"hostname": "pve-1"},
                            provenance="observed", timestamp=T0, now=NOW)
        store.upsert_entity("identity", {"name": "analyst-1"},
                            provenance="configured", timestamp=T0, now=NOW)
        store.upsert_entity("incident", {"incident_id": "INC-1"},
                            provenance="observed", timestamp=T0, now=NOW)
        store.upsert_relationship(
            "vm:vmid=101", "hosted_on", "physical_host:hostname=pve-1",
            provenance="observed", timestamp=T0, now=NOW)
        summary = representation_summary(store, now=NOW)
        cats = summary["categories"]
        for name in ("physical", "virtual_machines", "network",
                     "services", "identities", "agents", "controls",
                     "incidents", "dependencies"):
            self.assertIn(name, cats)
        self.assertEqual(cats["physical"]["count"], 1)
        self.assertEqual(cats["dependencies"]["count"], 1)
        # OS is attribute-only here: visible, not an invented entity.
        self.assertEqual(cats["operating_systems"]["count"], 0)
        self.assertEqual(
            cats["operating_systems"]["attribute_only_count"], 1)
        self.assertIn("agents", summary["unavailable_categories"])
        self.assertEqual(cats["agents"]["status"], "unavailable")
        store.close()

    def test_assets_emit_os_agent_control_registered_only(self):
        specs = entities_from_assets([{
            "asset_id": "A1", "role": "victim", "host": "vic-1",
            "operating_system": "Windows 11", "agent_id": "007",
            "controls": ["endpoint_agent"], "status": "active",
        }], {})
        types = {e["entity_type"] for e in specs["entities"]}
        self.assertTrue({"operating_system", "agent", "control"} <= types)
        self.assertTrue(all(e["provenance"] == "configured"
                            for e in specs["entities"]))
        rel_types = {r["rel_type"] for r in specs["relationships"]}
        self.assertTrue({"runs_os", "monitors", "has_control"}
                        <= rel_types)

    def test_provenance_display_labels(self):
        self.assertEqual(provenance_display("configured"), "registered")
        self.assertEqual(provenance_display("inferred"),
                         "inferred-unconfirmed")
        self.assertEqual(provenance_display("stale"), "outdated")
        store = EntityStore()
        store.upsert_entity(
            "service", {"name": "wazuh", "status": "unavailable"},
            provenance="unknown", timestamp=T0, now=NOW)
        entity = store.get_entity("service:name=wazuh", now=NOW)
        self.assertEqual(entity["provenance_display"], "unavailable")
        store.close()


class FutureDatedTests(unittest.TestCase):
    def test_future_edge_not_confirmed(self):
        store = store_with_vm()
        result = store.upsert_relationship(
            "vm:vmid=101", "depends_on", "service:name=wazuh",
            provenance="observed", timestamp=FUTURE, now=NOW)
        self.assertTrue(result["clock_skew"])
        rel = result["relationship"]
        self.assertEqual(rel["provenance"], "unknown")
        self.assertFalse(rel["confirmed"])
        store.close()

    def test_future_entity_not_observed(self):
        store = EntityStore()
        result = store.upsert_entity(
            "endpoint", {"hostname": "vic-9", "status": "running"},
            provenance="observed", timestamp=FUTURE, now=NOW)
        self.assertTrue(result["clock_skew"])
        self.assertEqual(result["entity"]["provenance"], "unknown")
        self.assertFalse(result["entity"]["confirmed"])
        self.assertIsNone(result["entity"]["last_seen"])
        store.close()

    def test_future_claim_cannot_overwrite_observed(self):
        store = store_with_vm()
        store.upsert_entity(
            "vm", {"vmid": 101, "status": "stopped"},
            provenance="observed", timestamp=FUTURE, now=NOW)
        entity = store.get_entity("vm:vmid=101", now=NOW)
        self.assertEqual(entity["attributes"]["status"], "running")
        store.close()

    def test_graph_future_edge_downgraded(self):
        entities = [{"id": "a", "type": "vm", "attributes": {}},
                    {"id": "b", "type": "service", "attributes": {}}]
        rels = [{"source_id": "a", "target_id": "b",
                 "type": "depends_on", "provenance": "observed",
                 "timestamp": FUTURE}]
        graph = KnowledgeGraph(entities, rels, now=NOW)
        self.assertEqual(graph.edges[0]["provenance"], "unknown")
        self.assertFalse(graph.edges[0]["confirmed"])
        self.assertTrue(graph.edges[0]["clock_skew"])

    def test_sync_reports_clock_skew(self):
        store = store_with_vm()
        engine = SyncEngine(store)
        report = engine.apply_events([{
            "event_id": "e-future", "op": "upsert_relationship",
            "source_id": "vm:vmid=101", "rel_type": "depends_on",
            "target_id": "service:name=wazuh",
            "provenance": "observed", "timestamp": FUTURE,
        }], now=NOW)
        self.assertEqual(report["clock_skew"], 1)
        self.assertEqual(report["future_dated_event_ids"], ["e-future"])
        rels = store.list_relationships()
        self.assertFalse(rels[0]["confirmed"])
        engine.close()


class TruncationTests(unittest.TestCase):
    def test_list_page_reports_truncation(self):
        store = EntityStore()
        with store.batch():
            for i in range(5):
                store.upsert_entity(
                    "endpoint", {"hostname": f"h-{i}"},
                    provenance="configured", timestamp=T0, now=NOW)
        page = store.list_entities_page(limit=2, offset=0)
        self.assertEqual(page["total"], 5)
        self.assertEqual(page["returned"], 2)
        self.assertTrue(page["truncated"])
        page = store.list_entities_page(limit=2, offset=4)
        self.assertFalse(page["truncated"])
        state = store.state(now=NOW)
        self.assertEqual(state["entity_total"], 5)
        self.assertFalse(state["truncated"])
        store.close()

    def test_graph_guard_and_dropped_edges_reported(self):
        entities = [{"id": f"n{i}", "type": "vm", "attributes": {}}
                    for i in range(6)]
        rels = [{"source_id": f"n{i}", "target_id": f"n{i + 1}",
                 "type": "depends_on", "provenance": "observed"}
                for i in range(5)]
        rels.append({"source_id": "n0", "target_id": "ghost",
                     "type": "depends_on", "provenance": "observed"})
        graph = KnowledgeGraph(entities, rels, max_nodes=2, now=NOW)
        result = graph.neighbours("n0", depth=5)
        self.assertTrue(result["guard_truncated"])
        self.assertTrue(result["truncated"])
        summary = graph.summary()
        self.assertEqual(summary["dropped_edges"], 1)
        self.assertTrue(summary["truncated"])


class DriftTests(unittest.TestCase):
    def _registered(self):
        store = EntityStore()
        store.upsert_entity(
            "vm", {"vmid": 101, "hostname": "vic-1",
                   "status": "running", "segment": "victim"},
            source="registry", provenance="configured",
            timestamp=T0, now=NOW)
        store.upsert_relationship(
            "vm:vmid=101", "member_of", "segment:name=victim",
            provenance="configured", timestamp=T0, now=NOW)
        return store

    def test_confirmed_and_unconfirmed_drift_kinds(self):
        registered = self._registered()
        observed = EntityStore()
        observed.upsert_entity(
            "vm", {"vmid": 101, "hostname": "vic-1",
                   "status": "stopped", "segment": "victim",
                   "extra_service": "telnet"},
            source="proxmox", provenance="observed",
            timestamp="2026-01-01T11:55:00+00:00", now=NOW)
        observed.upsert_entity(
            "endpoint", {"hostname": "rogue-1"},
            source="wazuh", provenance="observed",
            timestamp="2026-01-01T11:55:00+00:00", now=NOW)
        result = configuration_drift(registered, observed, now=NOW)
        kinds = {(d["entity_id"], d["field"]): d
                 for d in result["drift"]}
        status = kinds[("vm:vmid=101", "status")]
        self.assertEqual(status["kind"], "value_mismatch")
        self.assertTrue(status["confirmed"])
        self.assertEqual(status["registered"]["value"], "running")
        self.assertEqual(status["registered"]["provenance_display"],
                         "registered")
        self.assertEqual(status["observed"]["source"], "proxmox")
        self.assertIn(("endpoint:hostname=rogue-1", None), kinds)
        rel_kinds = {d["kind"] for d in result["drift"]}
        self.assertIn("missing_observed_relationship", rel_kinds)
        self.assertGreaterEqual(result["summary"]["confirmed_drift"], 2)
        registered.close()
        observed.close()

    def test_missing_observed_is_unavailable_not_confirmed(self):
        registered = self._registered()
        result = configuration_drift(registered, EntityStore(), now=NOW)
        self.assertEqual(result["summary"]["confirmed_drift"], 0)
        missing = [d for d in result["drift"]
                   if d["kind"] == "missing_observed"]
        self.assertTrue(missing)
        self.assertEqual(
            missing[0]["observed"]["provenance_display"], "unavailable")
        registered.close()


class ControlImpactTests(unittest.TestCase):
    def test_add_control_prediction_does_not_modify_input(self):
        store = store_with_vm()
        state = store.state(now=NOW)
        original = copy.deepcopy(state)
        result = control_change_impact(state, {
            "op": "add_control", "entity_id": "vm:vmid=101",
            "control": "endpoint_agent"}, now=NOW)
        self.assertEqual(state, original)
        self.assertEqual(result["label"], "prediction")
        self.assertFalse(result["confirmed"])
        self.assertLess(result["weighted_score_delta"], 0)
        self.assertTrue(result["findings_resolved_predicted"])
        self.assertIn("vm:vmid=101", result["affected_entity_ids"])
        store.close()

    def test_remove_control_and_missing_entity(self):
        store = store_with_vm()
        store.upsert_entity(
            "vm", {"vmid": 101, "controls": ["endpoint_agent"],
                   "monitored": True},
            provenance="observed", timestamp=T0, now=NOW)
        result = control_change_impact(store.state(now=NOW), {
            "op": "remove_control",
            "entity_ids": ["vm:vmid=101", "vm:vmid=999"],
            "control": "endpoint_agent"}, now=NOW)
        self.assertEqual(result["missing_entities"], ["vm:vmid=999"])
        self.assertGreaterEqual(result["weighted_score_delta"], 0)
        store.close()


class CompareTests(unittest.TestCase):
    def test_before_after_entities(self):
        before = store_with_vm()
        after = store_with_vm()
        after.upsert_entity(
            "vm", {"vmid": 101, "status": "stopped"},
            provenance="observed",
            timestamp="2026-01-01T11:55:00+00:00", now=NOW)
        after.upsert_entity("agent", {"agent_id": "007"},
                            provenance="observed", timestamp=T0, now=NOW)
        result = compare_states(before, after, now=NOW)
        self.assertFalse(result["identical"])
        self.assertEqual(result["added_entities"], ["agent:agent_id=007"])
        changed = result["changed_entities"][0]
        self.assertEqual(
            changed["changed_fields"]["status"]["from"], "running")
        self.assertEqual(changed["changed_fields"]["status"]["to"],
                         "stopped")
        self.assertTrue(changed["confirmed"])
        via_twin = compare_before_after(before.state(now=NOW),
                                        after.state(now=NOW))
        self.assertEqual(via_twin["format"], "entities")
        before.close()
        after.close()

    def test_sync_snapshot_compare(self):
        store = store_with_vm()
        engine = SyncEngine(store)
        first = engine.snapshot(now=NOW)
        store.upsert_entity("agent", {"agent_id": "007"},
                            provenance="observed", timestamp=T0, now=NOW)
        second = engine.snapshot(now=NOW)
        result = engine.compare_snapshots(
            first["snapshot_id"], second["snapshot_id"])
        self.assertEqual(result["added_entities"], ["agent:agent_id=007"])
        engine.close()


class IncidentVisualizationTests(unittest.TestCase):
    def test_graph_incident_visualization(self):
        store = store_with_vm()
        store.upsert_entity("incident", {"incident_id": "INC-1",
                                         "status": "open"},
                            provenance="observed", timestamp=T0, now=NOW)
        store.upsert_relationship(
            "incident:incident_id=INC-1", "affects", "vm:vmid=101",
            provenance="observed", timestamp=T0, now=NOW)
        graph = KnowledgeGraph(store, now=NOW)
        result = graph.incident_visualization(
            {"incident_id": "INC-1",
             "entity_ids": ["vm:vmid=101", "vm:vmid=999"]})
        self.assertIn("vm:vmid=101", result["affected_node_ids"])
        self.assertTrue(result["edges"])
        self.assertEqual(result["edges"][0]["style"], "observed")
        self.assertEqual([m["id"] for m in result["missing"]],
                         ["vm:vmid=999"])
        self.assertIn("inferred-unconfirmed",
                      result["legend"]["edge_styles"])
        store.close()

    def test_reconstruction_visualization_and_verify(self):
        records = [
            {"event_id": "e1", "kind": "endpoint_event",
             "instance_id": "PTI-01", "role": "victim",
             "source": "wazuh", "timestamp": T0,
             "title": "powershell started"},
            {"event_id": "e2", "kind": "network_event",
             "instance_id": "PTI-01", "source_role": "attacker",
             "destination_role": "victim", "source": "suricata",
             "timestamp": "2026-01-01T10:01:00+00:00",
             "destination_port": 4444, "protocol": "tcp"},
        ]
        report = reconstruct(store=records, now=NOW)
        viz = incident_visualization_data(report)
        self.assertTrue(viz["nodes"])
        self.assertTrue(all(n["affected"] for n in viz["nodes"]))
        self.assertTrue(viz["edges"])
        verified = verify_reconstruction(report, now=NOW)
        self.assertTrue(verified["verified"], verified["checks"])
        tampered = copy.deepcopy(report)
        tampered["summary"]["timeline_count"] = 99
        self.assertFalse(
            verify_reconstruction(tampered, now=NOW)["verified"])


class ReplayVerifyTests(unittest.TestCase):
    RECORDS = [
        {"event_id": "e1", "kind": "network_event",
         "instance_id": "PTI-01", "source_role": "attacker",
         "destination_role": "victim", "source": "suricata",
         "timestamp": T0},
        {"event_id": "e2", "kind": "endpoint_event",
         "instance_id": "PTI-01", "role": "victim", "source": "wazuh",
         "timestamp": "2026-01-01T10:05:00+00:00"},
    ]

    def test_verify_and_rebuild(self):
        replay = build_replay(store=list(self.RECORDS), now=NOW)
        result = verify_replay(replay, store=list(self.RECORDS), now=NOW)
        self.assertTrue(result["verified"], result["checks"])
        tampered = copy.deepcopy(replay)
        tampered["frames"][0]["title"] = "changed"
        self.assertFalse(verify_replay(tampered, now=NOW)["verified"])

    def test_state_at_time_and_future_frame(self):
        records = list(self.RECORDS) + [{
            "event_id": "e3", "kind": "network_event",
            "instance_id": "PTI-01", "source_role": "victim",
            "destination_role": "monitor", "source": "suricata",
            "timestamp": FUTURE}]
        replay = build_replay(store=records, now=NOW)
        future = [f for f in replay["frames"]
                  if f.get("record_id") == "e3"][0]
        self.assertEqual(future["provenance"], "unknown")
        self.assertTrue(future["clock_skew"])
        edges = {(e["source_role"], e["target_role"])
                 for e in future["active_edges"]}
        self.assertNotIn(("victim", "monitor"), edges)
        at = state_at_time(replay, "2026-01-01T10:03:00+00:00")
        self.assertEqual(at["frame_index"], 0)
        before = state_at_time(replay, "2026-01-01T09:00:00+00:00")
        self.assertIsNone(before["frame_index"])


if __name__ == "__main__":
    unittest.main()
