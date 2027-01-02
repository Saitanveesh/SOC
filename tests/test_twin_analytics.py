"""Advanced twin analytics: pure functions, honest provenance.

Synthetic data only. Covers historical reconstruction, temporal
dependency graph, transitions, predicted propagation, drift,
missing telemetry, conflict reconciliation (weakest wins, never
upgrade), isolation impact, pre/post comparison, predicted vs
measured what-if separation, and reference-based accuracy.
"""

import copy
import unittest

try:
    import helpers  # noqa: F401
except ModuleNotFoundError:
    from tests import helpers  # noqa: F401

from soc.twin_analytics import (
    compare_pre_post_response, detect_configuration_drift,
    display_provenance, incident_impact_propagation, isolation_impact,
    missing_telemetry, reconcile_conflicting_state,
    reconstruct_state_at, security_state_transitions, state_accuracy,
    temporal_dependency_graph, weakest_provenance, what_if_analysis,
)

T0 = "2026-01-01T10:00:00+00:00"
T1 = "2026-01-01T11:00:00+00:00"
T2 = "2026-01-01T12:00:00+00:00"
T3 = "2026-01-01T13:00:00+00:00"


def entity(eid, provenance="observed", timestamp=T0, **attrs):
    return {"id": eid, "entity_id": eid, "type": "vm",
            "attributes": dict(attrs), "provenance": provenance,
            "last_seen": timestamp,
            "field_provenance": {
                field: {"source": "test", "provenance": provenance,
                        "timestamp": timestamp} for field in attrs}}


def rel(source, rel_type, target, provenance="observed", **extra):
    return {"id": f"{source}|{rel_type}|{target}",
            "source_id": source, "target_id": target,
            "type": rel_type, "provenance": provenance,
            "timestamp": T0, **extra}


def chain_state():
    # app depends on db, db depends on host; monitor monitors app.
    return {
        "entities": [
            entity("vm:app", status="running", monitored=True),
            entity("vm:db", status="running", monitored=True),
            entity("host:h1", status="running"),
            entity("agent:mon", status="running"),
        ],
        "relationships": [
            rel("vm:app", "depends_on", "vm:db"),
            rel("vm:db", "hosted_on", "host:h1"),
            rel("agent:mon", "monitors", "vm:app"),
        ],
    }


class ProvenanceLabelTests(unittest.TestCase):
    def test_display_labels(self):
        self.assertEqual(display_provenance("observed"), "observed")
        self.assertEqual(display_provenance("configured"), "registered")
        self.assertEqual(display_provenance("inferred"),
                         "inferred-unconfirmed")
        self.assertEqual(display_provenance("stale"), "outdated")
        self.assertEqual(display_provenance("unavailable"), "unavailable")
        self.assertEqual(
            display_provenance({"provenance": "unknown",
                                "attributes": {"status": "offline"}}),
            "unavailable")

    def test_observed_ages_to_outdated_and_future_is_unknown(self):
        old = entity("vm:a", status="running", timestamp=T0)
        self.assertEqual(display_provenance(old, at=T1), "outdated")
        self.assertEqual(display_provenance(old, at=T0), "observed")
        future = entity("vm:a", status="running", timestamp=T3)
        self.assertEqual(display_provenance(future, at=T1), "unknown")

    def test_weakest_wins(self):
        self.assertEqual(
            weakest_provenance(["observed", "inferred"]),
            "inferred-unconfirmed")
        self.assertEqual(weakest_provenance(["observed", "configured"]),
                         "registered")
        self.assertEqual(weakest_provenance([]), "unknown")


class ReconstructionTests(unittest.TestCase):
    def snapshots(self):
        return [
            {"created_at": T0, "state": {
                "entities": [entity("vm:app", status="running",
                                    segment="victim")],
                "relationships": []}},
            {"created_at": T2, "state": {
                "entities": [entity("vm:app", status="stopped",
                                    timestamp=T2)],
                "relationships": []}},
        ]

    def test_snapshot_plus_changes_at_time(self):
        changes = [
            {"timestamp": T1, "op": "set_field", "entity_id": "vm:app",
             "field": "status", "value": "isolated",
             "provenance": "observed", "source": "response"},
            {"timestamp": T3, "op": "set_field", "entity_id": "vm:app",
             "field": "status", "value": "running",
             "provenance": "observed"},
        ]
        result = reconstruct_state_at(self.snapshots(), changes, at=T1)
        self.assertEqual(result["snapshot_at"], T0)
        self.assertEqual(result["applied_changes"], 1)
        self.assertEqual(result["ignored_future_changes"], 1)
        app = result["state"]["entities"][0]
        self.assertEqual(app["attributes"]["status"], "isolated")
        self.assertEqual(app["attributes"]["segment"], "victim")
        self.assertEqual(app["provenance_display"], "observed")

    def test_later_snapshot_wins_over_earlier_changes(self):
        result = reconstruct_state_at(self.snapshots(), [], at=T3)
        self.assertEqual(result["snapshot_at"], T2)
        app = result["state"]["entities"][0]
        self.assertEqual(app["attributes"]["status"], "stopped")
        # Observed at T2, evaluated at T3: outdated, not observed.
        self.assertEqual(app["provenance_display"], "outdated")
        self.assertFalse(app["confirmed"])

    def test_before_any_record_is_unavailable_not_empty_healthy(self):
        result = reconstruct_state_at(
            self.snapshots(), [], at="2026-01-01T09:00:00+00:00")
        self.assertEqual(result["state"]["entities"], [])
        self.assertEqual(result["provenance_display"], "unavailable")
        self.assertFalse(result["confirmed"])

    def test_changes_only_and_delete_and_relationship_ops(self):
        changes = [
            {"timestamp": T0, "op": "upsert_entity",
             "entity_id": "vm:a", "attributes": {"status": "running"},
             "provenance": "configured"},
            {"timestamp": T0, "op": "upsert_entity",
             "entity_id": "vm:b", "attributes": {"status": "running"},
             "provenance": "configured"},
            {"timestamp": T1, "op": "add_relationship",
             "source_id": "vm:a", "type": "depends_on",
             "target_id": "vm:b", "provenance": "inferred"},
            {"timestamp": T1, "op": "delete_entity",
             "entity_id": "vm:b"},
        ]
        result = reconstruct_state_at([], changes, at=T1)
        ids = [e["id"] for e in result["state"]["entities"]]
        self.assertEqual(ids, ["vm:a"])
        self.assertEqual(
            result["state"]["entities"][0]["provenance_display"],
            "registered")
        edge = result["state"]["relationships"][0]
        self.assertEqual(edge["provenance_display"],
                         "inferred-unconfirmed")
        self.assertFalse(edge["confirmed"])
        self.assertIn("changes only", result["basis"])

    def test_inputs_not_mutated_and_bad_time_rejected(self):
        snapshots, changes = self.snapshots(), []
        original = copy.deepcopy(snapshots)
        reconstruct_state_at(snapshots, changes, at=T1)
        self.assertEqual(snapshots, original)
        with self.assertRaises(ValueError):
            reconstruct_state_at(snapshots, changes, at="not-a-time")


class TemporalGraphTests(unittest.TestCase):
    def test_edges_valid_at_time_only(self):
        state = chain_state()
        state["relationships"] += [
            rel("vm:app", "depends_on", "vm:future",
                valid_from=T2),
            rel("vm:app", "depends_on", "vm:gone",
                valid_from=T0, valid_to=T1),
            rel("vm:app", "connected_to", "vm:db"),
        ]
        graph = temporal_dependency_graph(state, at=T1)
        pairs = {(e["dependent_id"], e["dependency_id"])
                 for e in graph["edges"]}
        self.assertIn(("vm:app", "vm:db"), pairs)
        self.assertIn(("vm:db", "host:h1"), pairs)
        # monitors is reversed: app depends on its monitor.
        self.assertIn(("vm:app", "agent:mon"), pairs)
        self.assertNotIn(("vm:app", "vm:future"), pairs)
        self.assertNotIn(("vm:app", "vm:gone"), pairs)
        self.assertEqual(graph["dependents_of"]["vm:db"], ["vm:app"])
        self.assertEqual(graph["summary"]["excluded_edges"], 3)

    def test_inferred_edge_stays_unconfirmed(self):
        state = {"entities": [], "relationships": [
            rel("vm:a", "depends_on", "vm:b", provenance="inferred")]}
        graph = temporal_dependency_graph(state, at=T1)
        self.assertEqual(graph["edges"][0]["provenance_display"],
                         "inferred-unconfirmed")
        self.assertFalse(graph["edges"][0]["confirmed"])


class TransitionTests(unittest.TestCase):
    def test_security_transitions_between_snapshots(self):
        history = [
            {"created_at": T0, "state": {
                "entities": [entity("vm:app", status="running",
                                    monitored=True, mfa=False)],
                "relationships": []}},
            {"created_at": T1, "state": {
                "entities": [
                    entity("vm:app", status="isolated", timestamp=T1,
                           monitored=False, mfa=True),
                    entity("vm:new", status="running", timestamp=T1)],
                "relationships": [rel("vm:app", "depends_on", "vm:new",
                                      timestamp=T1)]}},
            {"state": {"entities": [], "relationships": []}},
        ]
        result = security_state_transitions(history)
        kinds = {(t["kind"], t["field"]) for t in result["transitions"]}
        self.assertIn(("field_changed", "status"), kinds)
        self.assertIn(("field_changed", "monitored"), kinds)
        self.assertIn(("field_changed", "mfa"), kinds)
        self.assertIn(("entity_added", None), kinds)
        self.assertIn(("relationship_added", "depends_on"), kinds)
        self.assertEqual(result["skipped_untimestamped"], 1)
        status = [t for t in result["transitions"]
                  if t["field"] == "status"][0]
        self.assertEqual((status["from"], status["to"]),
                         ("running", "isolated"))
        self.assertTrue(status["confirmed"])

    def test_inferred_transition_is_unconfirmed(self):
        history = [
            {"created_at": T0, "state": {"entities": [
                entity("vm:a", status="running")], "relationships": []}},
            {"created_at": T1, "state": {"entities": [
                entity("vm:a", provenance="inferred", timestamp=T1,
                       status="compromised")], "relationships": []}},
        ]
        result = security_state_transitions(history)
        status = [t for t in result["transitions"]
                  if t["field"] == "status"][0]
        self.assertFalse(status["confirmed"])
        self.assertEqual(status["provenance_display"],
                         "inferred-unconfirmed")


class PropagationTests(unittest.TestCase):
    def test_depth_decay_and_predicted_label(self):
        result = incident_impact_propagation(
            chain_state(), ["host:h1"], max_depth=3, decay=0.5)
        impacted = {i["entity_id"]: i for i in result["impacted"]}
        self.assertEqual(impacted["vm:db"]["depth"], 1)
        self.assertEqual(impacted["vm:db"]["impact_score"], 0.5)
        self.assertEqual(impacted["vm:app"]["depth"], 2)
        self.assertEqual(impacted["vm:app"]["impact_score"], 0.25)
        self.assertEqual(impacted["vm:app"]["path"],
                         ["host:h1", "vm:db", "vm:app"])
        for item in result["impacted"]:
            self.assertEqual(item["label"], "predicted")
            self.assertTrue(item["predicted"])
            self.assertFalse(item["confirmed"])
            self.assertEqual(item["provenance_display"],
                             "inferred-unconfirmed")
        self.assertEqual(result["seeds"][0]["label"], "reported")

    def test_max_depth_and_unknown_seed(self):
        result = incident_impact_propagation(
            chain_state(), ["host:h1", "vm:ghost"], max_depth=1)
        self.assertEqual([i["entity_id"] for i in result["impacted"]],
                         ["vm:db"])
        self.assertEqual(result["unknown_seeds"], ["vm:ghost"])

    def test_invalid_parameters(self):
        with self.assertRaises(ValueError):
            incident_impact_propagation(chain_state(), ["host:h1"],
                                        decay=0)
        with self.assertRaises(ValueError):
            incident_impact_propagation(chain_state(), [],
                                        max_depth=1)


class DriftTests(unittest.TestCase):
    def test_expected_vs_observed_mapping(self):
        expected = {"vm:app": {"status": "running", "segment": "victim"}}
        observed = {"entities": [
            entity("vm:app", status="stopped", segment="victim",
                   timestamp=T2)], "relationships": []}
        result = detect_configuration_drift(expected, observed, now=T2)
        mismatches = [d for d in result["drift"]
                      if d["kind"] == "value_mismatch"]
        self.assertEqual(len(mismatches), 1)
        self.assertEqual(mismatches[0]["field"], "status")
        self.assertTrue(mismatches[0]["confirmed"])
        self.assertEqual(mismatches[0]["registered"]
                         ["provenance_display"], "registered")
        self.assertEqual(result["label"], "measured")

    def test_inferred_difference_is_not_confirmed_drift(self):
        expected = {"vm:app": {"status": "running"}}
        observed = {"entities": [
            entity("vm:app", provenance="inferred", timestamp=T2,
                   status="compromised")], "relationships": []}
        result = detect_configuration_drift(expected, observed, now=T2)
        self.assertEqual(result["summary"]["confirmed_drift"], 0)
        self.assertEqual(result["label"], "unconfirmed")


class MissingTelemetryTests(unittest.TestCase):
    def test_silent_never_seen_and_reporting(self):
        result = missing_telemetry(
            ["wazuh", "sysmon", "suricata"],
            [{"source": "wazuh", "timestamp": T2},
             {"source": "sysmon", "timestamp": T0}],
            at=T2, threshold_seconds=900)
        missing = {m["source"]: m for m in result["missing"]}
        self.assertEqual(set(missing), {"sysmon", "suricata"})
        self.assertEqual(missing["sysmon"]["status"], "silent")
        self.assertEqual(missing["sysmon"]["silence_seconds"], 7200)
        self.assertEqual(missing["sysmon"]["provenance_display"],
                         "outdated")
        self.assertEqual(missing["suricata"]["status"], "never_seen")
        self.assertIsNone(missing["suricata"]["silence_seconds"])
        self.assertEqual(missing["suricata"]["provenance_display"],
                         "unavailable")

    def test_threshold_boundary_and_future_clock_skew(self):
        at_boundary = missing_telemetry(
            ["wazuh"], {"wazuh": "2026-01-01T11:45:00+00:00"},
            at=T2, threshold_seconds=900)
        self.assertEqual(at_boundary["missing"], [])
        skewed = missing_telemetry(
            ["wazuh"], [{"source": "wazuh", "timestamp": T3}],
            at=T2, threshold_seconds=900)
        self.assertEqual(skewed["missing"][0]["status"], "never_seen")
        self.assertTrue(skewed["missing"][0]["clock_skew"])

    def test_per_source_threshold(self):
        result = missing_telemetry(
            [{"source": "zeek", "threshold_seconds": 60}],
            {"zeek": "2026-01-01T11:58:00+00:00"},
            at=T2, threshold_seconds=900)
        self.assertEqual(result["summary"]["silent"], 1)


class ReconciliationTests(unittest.TestCase):
    def test_conflict_downgrades_to_weakest_and_unconfirmed(self):
        result = reconcile_conflicting_state([
            {"entity_id": "vm:app", "field": "status",
             "value": "running", "source": "proxmox",
             "provenance": "observed", "timestamp": T2},
            {"entity_id": "vm:app", "field": "status",
             "value": "stopped", "source": "registry",
             "provenance": "configured", "timestamp": T2},
        ])
        self.assertEqual(result["summary"]["conflicting_fields"], 1)
        conflict = result["conflicts"][0]
        self.assertEqual(conflict["status"], "unconfirmed")
        self.assertFalse(conflict["confirmed"])
        # Weakest claim wins: registered, never the observed claim.
        self.assertEqual(conflict["provenance_display"], "registered")
        app = result["entities"][0]
        self.assertIsNone(app["attributes"]["status"])
        self.assertEqual(app["unconfirmed_fields"], ["status"])
        self.assertFalse(app["confirmed"])

    def test_agreement_never_upgrades_by_repetition(self):
        result = reconcile_conflicting_state([
            {"entity_id": "vm:app", "attributes": {"status": "running"},
             "source": "guess", "provenance": "inferred"},
            {"entity_id": "vm:app", "attributes": {"status": "running"},
             "source": "proxmox", "provenance": "observed"},
            {"entity_id": "vm:app", "attributes": {"status": "running"},
             "source": "proxmox-2", "provenance": "observed"},
        ])
        app = result["entities"][0]
        self.assertEqual(app["attributes"]["status"], "running")
        self.assertEqual(app["field_provenance"]["status"]
                         ["provenance_display"], "inferred-unconfirmed")
        self.assertFalse(app["confirmed"])
        self.assertEqual(result["conflicts"], [])

    def test_single_observed_claim_passes_through(self):
        result = reconcile_conflicting_state([
            {"entity_id": "vm:app", "field": "status",
             "value": "running", "source": "proxmox",
             "provenance": "observed"}])
        self.assertTrue(result["entities"][0]["confirmed"])


class IsolationTests(unittest.TestCase):
    def test_dependents_dependencies_and_monitoring(self):
        result = isolation_impact(chain_state(), "vm:db")
        affected = {a["entity_id"]: a for a in result["affected_assets"]}
        self.assertEqual(affected["vm:app"]["depth"], 1)
        self.assertEqual(result["dependencies_lost"], ["host:h1"])
        self.assertTrue(result["predicted"])
        self.assertFalse(result["confirmed"])
        app_result = isolation_impact(chain_state(), "vm:app")
        self.assertEqual(app_result["monitoring_lost"], ["agent:mon"])
        self.assertIn("agent:mon",
                      app_result["neighbours_left_isolated"])

    def test_unknown_node_is_unavailable(self):
        result = isolation_impact(chain_state(), "vm:ghost")
        self.assertEqual(result["provenance_display"], "unavailable")
        self.assertEqual(result["affected_assets"], [])


class PrePostTests(unittest.TestCase):
    def test_measured_comparison(self):
        before = {"entities": [
            entity("vm:app", status="running", monitored=False)],
            "relationships": []}
        after = {"entities": [
            entity("vm:app", status="isolated", monitored=True,
                   timestamp=T2)], "relationships": []}
        result = compare_pre_post_response(
            before, after, response_at=T1, now=T2)
        self.assertEqual(result["label"], "measured")
        self.assertFalse(result["predicted"])
        self.assertEqual(result["status_transitions"], [{
            "entity_id": "vm:app", "from": "running",
            "to": "isolated", "confirmed": True}])
        self.assertLess(result["exposure"]["delta"], 0)
        self.assertTrue(result["exposure"]["findings_resolved"])


class WhatIfTests(unittest.TestCase):
    def test_predicted_is_not_measured(self):
        state = chain_state()
        original = copy.deepcopy(state)
        result = what_if_analysis(
            state, [{"op": "isolate_vm", "entity_id": "vm:app"}],
            now=T2)
        self.assertEqual(state, original)
        self.assertTrue(result["predicted"]["predicted"])
        self.assertFalse(result["predicted"]["confirmed"])
        self.assertIsNone(result["measured"])
        self.assertFalse(result["predicted_is_measured"])

    def test_measured_state_kept_separate_and_diffed(self):
        measured = chain_state()
        measured["entities"][0]["attributes"]["status"] = "running"
        result = what_if_analysis(
            chain_state(),
            [{"op": "isolate_vm", "entity_id": "vm:app"}],
            measured_state=measured, now=T2)
        self.assertEqual(result["measured"]["label"], "measured")
        self.assertFalse(result["measured"]["predicted"])
        # Prediction isolated the app; measurement says still running.
        changed = {c["id"]: c for c in
                   result["predicted_vs_measured"]["changed_entities"]}
        self.assertIn("vm:app", changed)
        status = changed["vm:app"]["changed_fields"]["status"]
        self.assertEqual((status["from"], status["to"]),
                         ("isolated", "running"))
        # The measured copy was not overwritten by the prediction.
        app = [e for e in result["measured"]["state"]["entities"]
               if e["id"] == "vm:app"][0]
        self.assertEqual(app["attributes"]["status"], "running")


class AccuracyTests(unittest.TestCase):
    def test_no_reference_is_unavailable(self):
        for reference in (None, [], {}):
            result = state_accuracy(chain_state(), reference)
            self.assertFalse(result["available"])
            self.assertIsNone(result["match_rate"])
            self.assertEqual(result["provenance_display"],
                             "unavailable")

    def test_field_level_match_rate(self):
        reference = {
            "vm:app": {"status": "running", "segment": "victim"},
            "vm:db": {"status": "running"},
            "vm:ghost": {"status": "running"},
        }
        result = state_accuracy(chain_state(), reference)
        self.assertTrue(result["available"])
        self.assertEqual(result["fields_compared"], 4)
        self.assertEqual(result["matches"], 2)
        self.assertEqual(result["match_rate"], 0.5)
        kinds = {(d["entity_id"], d["field"]): d["kind"]
                 for d in result["mismatch_detail"]}
        self.assertEqual(kinds[("vm:app", "segment")], "missing_in_twin")
        self.assertEqual(kinds[("vm:ghost", "status")],
                         "missing_in_twin")

    def test_reference_records_and_field_filter(self):
        reference = [entity("vm:app", status="stopped",
                            monitored=True)]
        result = state_accuracy(chain_state(), reference,
                                fields=["status"])
        self.assertEqual(result["fields_compared"], 1)
        self.assertEqual(result["match_rate"], 0.0)
        self.assertEqual(result["mismatch_detail"][0]["kind"],
                         "value_mismatch")


if __name__ == "__main__":
    unittest.main()
