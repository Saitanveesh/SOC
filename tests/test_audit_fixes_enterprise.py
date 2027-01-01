"""Regression tests for the enterprise audit defect fixes.

One class per audited defect: posture provenance, topology/twin
role attribution, twin update idempotency/tombstones, coverage
validation/latency/segments, research-eval leakage/labelling,
AI endpoint allowlist, SOAR snapshot/approver, adaptive
fingerprint scope, health over-claims, and replay state.
"""

import copy
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import helpers  # noqa: F401  (path setup)
from soc import ai_service
from soc.adaptive import AdaptiveService, recommend
from soc.coverage import analyze_coverage
from soc.detection import BUILTIN_RULES
from soc.ingestion_service import IngestionService
from soc.posture import assess_posture
from soc.reconstruction import reconstruct
from soc.replay import build_replay
from soc.research_eval import reconstruction_accuracy, run_evaluation
from soc.soar import SoarEngine
from soc.storage import EventStore
from soc.topology import build_topology
from soc.twin import build_twin, update_twin
from soc.wazuh import WazuhClient

NOW = "2026-01-01T10:10:00+00:00"


def asset(asset_id, role, **overrides):
    record = {
        "asset_id": asset_id, "instance_id": "PTI-01", "role": role,
        "name": f"fictional-{role}-{asset_id}", "host": "",
        "operating_system": "unknown", "address": "",
        "status": "planned",
    }
    record.update(overrides)
    return record


def endpoint(event_id, role="victim", source="wazuh",
             timestamp="2026-01-01T10:05:00+00:00", **overrides):
    record = {
        "kind": "endpoint_event", "event_id": event_id,
        "exercise_id": "EX-1", "instance_id": "PTI-01",
        "timestamp": timestamp, "role": role,
        "event_type": "authentication_failure",
        "summary": "Synthetic failed login", "severity": "low",
        "source": source, "synthetic": True,
    }
    record.update(overrides)
    return record


def network(event_id, source="attacker", dest="victim", tool="zeek",
            timestamp="2026-01-01T10:06:00+00:00", **overrides):
    record = {
        "kind": "network_event", "event_id": event_id,
        "exercise_id": "EX-1", "instance_id": "PTI-01",
        "timestamp": timestamp, "source_role": source,
        "destination_role": dest, "protocol": "TCP",
        "destination_port": 443, "summary": "Synthetic network event",
        "severity": "high", "source": tool, "synthetic": True,
    }
    record.update(overrides)
    return record


class PostureProvenanceTests(unittest.TestCase):
    def test_high_confidence_supplied_score_is_not_observed(self):
        twin = {"instance_id": "PTI-01", "nodes": [], "segments": []}
        result = assess_posture(
            twin, compliance={"score": 100, "confidence": 100},
            recovery=100, now=NOW)
        components = result["range"]["components"]
        self.assertEqual(components["compliance"]["confidence"], 100)
        self.assertEqual(components["compliance"]["provenance"],
                         "configured")
        self.assertEqual(components["recovery"]["provenance"],
                         "configured")

    def test_configured_nodes_do_not_become_observed(self):
        twin = build_twin([asset("A-VIC", "victim")], None, now=NOW)
        result = assess_posture(twin, now=NOW)
        monitoring = result["range"]["components"]["monitoring"]
        self.assertNotEqual(monitoring["provenance"], "observed")

    def test_future_last_seen_is_clock_skew_not_fresh(self):
        twin = {"instance_id": "PTI-01", "segments": [], "nodes": [{
            "id": "A-VIC", "kind": "asset", "role": "victim",
            "segment": "exercise", "provenance": "observed",
            "last_seen": "2026-01-01T12:00:00+00:00",
            "health": {"status": "unknown"}, "services": [],
            "controls": [],
        }]}
        result = assess_posture(twin, now=NOW)
        freshness = result["range"]["components"]["freshness"]
        self.assertIsNone(freshness["score"])
        self.assertEqual(freshness["provenance"], "unknown")
        self.assertTrue(any("clock skew" in e
                            for e in freshness["evidence"]))


class TopologyTwinAttributionTests(unittest.TestCase):
    def test_configured_edges_are_role_level_not_cross_product(self):
        assets = ([asset(f"A-ATT-{i}", "attacker") for i in range(5)]
                  + [asset(f"A-VIC-{i}", "victim") for i in range(5)]
                  + [asset("A-MON", "monitor")])
        topology = build_topology(assets, None)
        configured = [e for e in topology["edges"] if e["configured"]]
        # 7 configured paths max, never 5x5 attacker->victim edges.
        self.assertLessEqual(len(configured), 7)
        att_vic = [e for e in configured
                   if e["source_role"] == "attacker"
                   and e["target_role"] == "victim"]
        self.assertEqual(len(att_vic), 1)
        self.assertEqual(att_vic[0]["source"], "role:attacker")
        self.assertEqual(att_vic[0]["scope"], "role")

    def test_shared_role_assets_are_role_scoped_not_observed_high(self):
        assets = [asset("A-VIC-1", "victim"), asset("A-VIC-2", "victim"),
                  asset("A-MON", "monitor")]
        state = build_twin(assets, [endpoint("E1"), endpoint("E2")],
                           now=NOW)
        victims = [n for n in state["nodes"]
                   if n["id"].startswith("A-VIC")]
        for node in victims:
            self.assertTrue(node["role_scope"])
            self.assertEqual(node["provenance"], "inferred")
            self.assertNotEqual(node["confidence"], "high")
            self.assertEqual(node["event_counts_scope"], "role")
            self.assertIsNone(node["asset_event_counts"])
            self.assertEqual(node["role_event_counts"]["total"], 2)
            for agent in node["agents"]:
                self.assertEqual(agent["scope"], "role")
                self.assertEqual(agent["assignment_provenance"],
                                 "inferred")

    def test_future_event_is_not_observed(self):
        state = build_twin(
            [asset("A-VIC", "victim")],
            [endpoint("E1", timestamp="2026-01-01T12:00:00+00:00")],
            now=NOW)
        node = next(n for n in state["nodes"] if n["id"] == "A-VIC")
        self.assertNotEqual(node["provenance"], "observed")
        self.assertNotEqual(node["confidence"], "high")
        self.assertTrue(node["clock_skew"])
        self.assertIsNone(node["last_seen"])


class TwinUpdateTests(unittest.TestCase):
    def test_update_is_idempotent(self):
        first = build_twin([asset("A-VIC", "victim")], None, now=NOW)
        once = update_twin(first, [endpoint("E1")], now=NOW)
        twice = update_twin(once, [endpoint("E1")], now=NOW)
        self.assertEqual(once, twice)
        node = next(n for n in twice["nodes"] if n["id"] == "A-VIC")
        self.assertEqual(node["event_counts"]["total"], 1)
        self.assertEqual(twice["summary"]["record_count"], 1)

    def test_parsed_timestamp_ordering_with_offsets(self):
        first = build_twin([asset("A-VIC", "victim")], None, now=NOW)
        # 11:05+01:00 is 10:05Z; 10:06Z is later despite text order.
        state = update_twin(first, [
            endpoint("E2", timestamp="2026-01-01T10:06:00+00:00"),
            endpoint("E1", timestamp="2026-01-01T11:05:00+01:00"),
        ], now=NOW)
        node = next(n for n in state["nodes"] if n["id"] == "A-VIC")
        self.assertEqual(node["last_seen"], "2026-01-01T10:06:00+00:00")
        self.assertEqual(node["first_seen"],
                         "2026-01-01T11:05:00+01:00")

    def test_deleted_asset_tombstone_no_placeholder_reappearance(self):
        first = build_twin([asset("A-VIC", "victim")], None, now=NOW)
        deleted = update_twin(first, [{
            "kind": "asset_deleted", "event_id": "DEL-1",
            "asset_id": "A-VIC", "role": "victim",
            "timestamp": "2026-01-01T10:07:00+00:00",
        }], now=NOW)
        self.assertNotIn("A-VIC", [n["id"] for n in deleted["nodes"]])
        self.assertTrue(deleted["tombstones"])
        later = update_twin(deleted, [endpoint("E9")], now=NOW)
        self.assertNotIn("role:victim",
                         [n["id"] for n in later["nodes"]])

    def test_build_tombstones_deleted_asset(self):
        state = build_twin(
            [asset("A-VIC", "victim", status="deleted"),
             asset("A-MON", "monitor")], [endpoint("E1")], now=NOW)
        self.assertNotIn("A-VIC", [n["id"] for n in state["nodes"]])
        self.assertEqual(state["tombstones"][0]["asset_id"], "A-VIC")


class CoverageTests(unittest.TestCase):
    def row(self, analysis, technique):
        return next(r for r in analysis["matrix"]
                    if r["technique"] == technique)

    def test_unclean_validation_does_not_validate(self):
        run = {"per_rule": {"DET-AUTH-001": {
            "technique": "T1110", "tp": 3, "fp": 1, "fn": 0,
            "enabled": True}}}
        analysis = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES), validation_run=run)
        self.assertFalse(self.row(analysis, "T1110")["validated"])
        run["per_rule"]["DET-AUTH-001"]["fp"] = 0
        run["per_rule"]["DET-AUTH-001"]["fn"] = 2
        analysis = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES), validation_run=run)
        self.assertFalse(self.row(analysis, "T1110")["validated"])
        run["per_rule"]["DET-AUTH-001"]["fn"] = 0
        analysis = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES), validation_run=run)
        self.assertTrue(self.row(analysis, "T1110")["validated"])

    def test_latency_uses_alert_creation_minus_event_time(self):
        records = [
            endpoint("EVT-1", timestamp="2026-01-01T10:00:00+00:00"),
            {"kind": "security_alert", "alert_id": "ALERT-1",
             "exercise_id": "EX-1", "instance_id": "PTI-01",
             "timestamp": "2026-01-01T10:00:00+00:00",
             "created_at": "2026-01-01T10:02:30+00:00",
             "title": "failures (MITRE T1110)", "severity": "high",
             "evidence_event_ids": ["EVT-1"], "status": "open",
             "source": "synthetic", "synthetic": True},
        ]
        analysis = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES),
            twin={"records": records})
        latency = analysis["detection_latency"]
        self.assertEqual(latency["samples"], 1)
        self.assertEqual(latency["mean_seconds"], 150.0)
        # The synthetic alert still does not validate.
        self.assertFalse(self.row(analysis, "T1110")["validated"])

    def test_one_zeek_record_does_not_mark_all_segments(self):
        twin = {
            "segments": [
                {"id": "exercise", "name": "exercise",
                 "sensors": ["zeek"]},
                {"id": "soc", "name": "soc", "sensors": ["zeek"]},
                {"id": "management", "name": "management",
                 "sensors": ["zeek"]},
            ],
            "records": [network("N1", source="attacker", dest="victim")],
        }
        analysis = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES), twin=twin)
        by_segment = {r["segment"]: r
                      for r in analysis["network_coverage"]}
        self.assertEqual(by_segment["exercise"]["sensor_status"],
                         "observed")
        self.assertNotEqual(by_segment["soc"]["sensor_status"],
                            "observed")
        self.assertNotEqual(by_segment["management"]["sensor_status"],
                            "observed")


class ResearchEvalTests(unittest.TestCase):
    def test_ground_truth_not_passed_to_builders(self):
        seen = {}

        def twin_builder(**kwargs):
            seen.update(kwargs)
            return {"nodes": [{"role": "victim"}], "edges": []}

        run_evaluation(
            seed=7, scales=(10,), twin_builder=twin_builder,
            reconstruction_builder=lambda **kw: {"edges": []},
            coverage_builder=lambda **kw: {"summary": {}},
            posture_builder=lambda **kw: {"score": 1},
            adaptive_builder=lambda **kw: [],
            rule_validator=lambda **kw: {"totals": {}},
        )
        self.assertNotIn("ground_truth", seen)
        self.assertNotIn("seed", seen)
        self.assertNotIn("expected_recommendation_categories", seen)

    def test_observed_plus_confirmed_fails_labelling(self):
        truth = {"edges": [["attacker", "victim"]]}
        result = reconstruction_accuracy({"edges": [{
            "source_role": "attacker", "target_role": "victim",
            "provenance": "observed", "confirmed": True}]}, truth)
        self.assertFalse(result["labelling_ok"])
        self.assertEqual(result["confirmed_claims"], 1)
        unlabelled = reconstruction_accuracy({"edges": [{
            "source_role": "attacker", "target_role": "victim"}]},
            truth)
        self.assertFalse(unlabelled["labelling_ok"])


class AiServiceTests(unittest.TestCase):
    def test_allowlist_rejects_non_lab_addresses(self):
        for endpoint in (
                "http://0.0.0.0/analyse", "https://[::]/analyse",
                "https://169.254.1.1/analyse",
                "https://[fe80::1]/analyse",
                "https://192.0.2.1/analyse",
                "https://198.51.100.1/analyse",
                "https://203.0.113.1/analyse",
                "https://[2001:db8::1]/analyse",
                "https://100.64.0.1/analyse",
                "http://192.168.1.5/analyse"):  # plain HTTP off loopback
            with self.assertRaises(ValueError, msg=endpoint):
                ai_service.LocalHTTPModelClient(endpoint)
        ai_service.LocalHTTPModelClient("https://192.168.1.5/analyse")
        ai_service.LocalHTTPModelClient("http://127.0.0.1/analyse")
        ai_service.LocalHTTPModelClient("https://[fd00::1]/analyse")

    def test_timeout_capped(self):
        with self.assertRaises(ValueError):
            ai_service.LocalHTTPModelClient(
                "http://127.0.0.1/analyse", timeout=3600)

    def test_response_size_capped(self):
        client = ai_service.LocalHTTPModelClient(
            "http://127.0.0.1/analyse")

        class FakeResponse:
            status = 200

            def read(self, amount=-1):
                return b"x" * amount

        class FakeConnection:
            def __init__(self, *args, **kwargs):
                pass

            def request(self, *args, **kwargs):
                pass

            def getresponse(self):
                return FakeResponse()

            def close(self):
                pass

        with mock.patch.object(ai_service.http.client, "HTTPConnection",
                               FakeConnection):
            with self.assertRaises(RuntimeError):
                client.analyse({"events": []})


class SoarTests(unittest.TestCase):
    def playbook(self, steps):
        return {
            "playbook_id": "PB-TEST-001", "title": "Test playbook",
            "description": "test",
            "trigger": {"alert_types": ["auth"], "severities": ["high"]},
            "steps": steps,
        }

    def test_snapshot_and_approver_not_actor(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = SoarEngine(Path(tmp) / "soc.db",
                                seed_builtins=False)
            try:
                engine.add_playbook(self.playbook([
                    {"step_id": "check", "title": "Check",
                     "action": "manual_check"},
                    {"step_id": "snapshot", "title": "Snapshot",
                     "action": "request_snapshot",
                     "approval_required": True},
                ]))
                run = engine.start_run("PB-TEST-001",
                                       requester="requester-one")
                self.assertTrue(run["playbook_version"])
                # Mid-run replacement must not change this run.
                engine.add_playbook(self.playbook([
                    {"step_id": "other", "title": "Other",
                     "action": "notify"},
                ]), replace=True)
                run = engine.advance_step(
                    run["run_id"], actor="actor-one", note="checked")
                self.assertEqual(run["total_steps"], 2)
                self.assertEqual(run["current_step"]["step_id"],
                                 "snapshot")
                self.assertTrue(
                    run["current_step"]["approval_required"])
                # Approver == step actor is refused.
                with self.assertRaises(ValueError):
                    engine.advance_step(
                        run["run_id"], actor="actor-one", note="done",
                        approved_by="Actor-One",
                        approved_by_role="faculty")
                run = engine.advance_step(
                    run["run_id"], actor="actor-one", note="done",
                    approved_by="faculty-one",
                    approved_by_role="faculty")
                self.assertEqual(run["status"], "completed")
            finally:
                engine.close()


class AdaptiveTests(unittest.TestCase):
    def coverage(self, instance):
        return {"instance_id": instance, "matrix": [{
            "technique": "T1110", "name": "Brute Force",
            "status": "blind", "evidence_basis": "no rule"}]}

    def test_fingerprint_scoped_by_instance_and_evidence(self):
        one = recommend(coverage=self.coverage("PTI-01"))
        two = recommend(coverage=self.coverage("PTI-02"))
        self.assertNotEqual(one[0]["recommendation_id"],
                            two[0]["recommendation_id"])
        self.assertEqual(one[0]["instance_id"], "PTI-01")
        changed = self.coverage("PTI-01")
        changed["matrix"][0]["evidence_basis"] = "different evidence"
        three = recommend(coverage=changed)
        self.assertNotEqual(one[0]["recommendation_id"],
                            three[0]["recommendation_id"])

    def test_no_cross_instance_dedupe(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = AdaptiveService(Path(tmp) / "soc.db")
            try:
                first = service.create_from_recommendations(
                    recommend(coverage=self.coverage("PTI-01")),
                    "requester-one")
                second = service.create_from_recommendations(
                    recommend(coverage=self.coverage("PTI-02")),
                    "requester-one")
                self.assertEqual(len(first), 1)
                self.assertEqual(len(second), 1)
                # Same instance + evidence still dedupes while active.
                again = service.create_from_recommendations(
                    recommend(coverage=self.coverage("PTI-01")),
                    "requester-one")
                self.assertEqual(again, [])
            finally:
                service.close()


class HealthTests(unittest.TestCase):
    def wazuh(self, daemons, agents):
        def transport(method, url, headers, body):
            if "/agents" in url:
                payload = {"data": {"affected_items": agents}}
            else:
                payload = {"data": daemons}
            return 200, {}, json.dumps(payload).encode()

        return WazuhClient("https://192.168.50.30:55000",
                           token="test-token", transport=transport)

    def test_wazuh_healthy_requires_daemons_and_agents(self):
        active = [{"id": "001", "name": "victim", "status": "active"}]
        healthy = self.wazuh({"wazuh-managerd": "running"}, active)
        self.assertEqual(healthy.health()["status"], "healthy")
        no_agents = self.wazuh({"wazuh-managerd": "running"}, [])
        self.assertEqual(no_agents.health()["status"], "degraded")
        daemon_down = self.wazuh({"wazuh-managerd": "stopped"}, active)
        self.assertEqual(daemon_down.health()["status"], "degraded")
        disconnected = self.wazuh(
            {"wazuh-managerd": "running"},
            active + [{"id": "002", "name": "monitor",
                       "status": "disconnected"}])
        self.assertEqual(disconnected.health()["status"], "degraded")
        empty = self.wazuh({}, [])
        self.assertNotEqual(empty.health()["status"], "healthy")

    def test_ingestion_ok_requires_fresh_heartbeat(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = EventStore(root / "db.sqlite")
            log = root / "alerts.json"
            log.write_text("")
            old = time.time() - 100000
            os.utime(log, (old, old))
            service = IngestionService(
                root / "db.sqlite", store,
                [{"name": "wazuh-alerts", "format": "wazuh",
                  "path": str(log)}],
                default_instance_id="PTI-01",
                default_exercise_id="EX-1")
            try:
                result = service.poll_once()
                self.assertEqual(result["sources"][0]["state"],
                                 "stale")
                self.assertEqual(service.health()["status"],
                                 "degraded")
                # Fresh heartbeat restores ok/healthy.
                now = time.time()
                os.utime(log, (now, now))
                result = service.poll_once()
                self.assertEqual(result["sources"][0]["state"], "ok")
                self.assertEqual(service.health()["status"],
                                 "healthy")
            finally:
                service.close()
                store.close()

    def test_future_reconstruction_not_confirmed(self):
        report = reconstruct(
            [network("N1", timestamp="2999-01-01T10:00:00+00:00")],
            instance_id="PTI-01", exercise_id="EX-1", now=NOW)
        edge = report["edges"][0]
        self.assertFalse(edge["confirmed"])
        self.assertEqual(edge["provenance"], "unknown")
        self.assertTrue(edge["clock_skew"])


class ReplayTests(unittest.TestCase):
    def records(self):
        return [
            network("N1", timestamp="2026-01-01T09:00:00+00:00"),
            endpoint("E1", timestamp="2026-01-01T09:05:00+00:00"),
            endpoint("E2", timestamp="2026-01-01T10:30:00+00:00"),
            {"kind": "incident", "incident_id": "INC-1",
             "exercise_id": "EX-1", "instance_id": "PTI-01",
             "created_at": "2026-01-01T09:10:00+00:00",
             "updated_at": "2026-01-01T11:00:00+00:00",
             "status": "resolved", "summary": "Incident",
             "alert_id": "ALERT-1"},
        ]

    def test_before_state_at_window_start(self):
        replay = build_replay(
            self.records(), instance_id="PTI-01", exercise_id="EX-1",
            since="2026-01-01T10:00:00+00:00")
        before = replay["before"]
        self.assertEqual(before["events_so_far"], 2)
        self.assertIn("victim", before["affected_roles"])
        # Edge last seen 09:00, window 900s: expired by 10:00.
        self.assertEqual(before["active_edges"], [])
        # Incident opened pre-window, status unknown at that time.
        self.assertEqual(before["unknown_status_incidents"], 1)
        self.assertEqual(before["open_incidents"], 0)

    def test_active_edges_expire_and_incident_status_as_of(self):
        replay = build_replay(
            self.records(), instance_id="PTI-01", exercise_id="EX-1",
            active_edge_window_seconds=900)
        by_id = {f["record_id"]: f for f in replay["frames"]
                 if f["kind"] in ("event", "incident")}
        self.assertEqual(len(by_id["N1"]["active_edges"]), 1)
        # At 09:05 the 09:00 edge is still active; at 10:30 expired.
        self.assertEqual(len(by_id["E1"]["active_edges"]), 1)
        self.assertEqual(by_id["E2"]["active_edges"], [])
        opening = by_id["INC-1"]
        self.assertEqual(opening["status"], "unknown_at_time")
        self.assertEqual(opening["current_status"], "resolved")

    def test_incident_history_status_as_of(self):
        records = [{
            "kind": "incident", "incident_id": "INC-2",
            "exercise_id": "EX-1", "instance_id": "PTI-01",
            "created_at": "2026-01-01T09:00:00+00:00",
            "updated_at": "2026-01-01T10:00:00+00:00",
            "status": "resolved", "summary": "Incident",
            "history": [
                {"timestamp": "2026-01-01T09:00:00+00:00",
                 "status": "open"},
                {"timestamp": "2026-01-01T10:00:00+00:00",
                 "status": "resolved"},
            ],
        }]
        replay = build_replay(records, instance_id="PTI-01",
                              exercise_id="EX-1")
        statuses = [f["status"] for f in replay["frames"]]
        self.assertEqual(statuses, ["open", "resolved"])
        self.assertEqual(
            replay["frames"][0]["state_summary"]["open_incidents"], 1)


if __name__ == "__main__":
    unittest.main()
