"""Reconstruction tests: confirmed vs inferred, MITRE, missing data."""

import hashlib
import tempfile
import unittest
from pathlib import Path

try:
    import helpers  # noqa: F401
except ModuleNotFoundError:
    from tests import helpers  # noqa: F401
from soc.platform import Platform
from soc.reconstruction import reconstruct, reconstruction_markdown
from soc.storage import EventStore
from soc.twin import build_twin

CONTENT = b"synthetic evidence content for training\n"


def endpoint(event_id, timestamp, role="victim", source="wazuh",
             event_type="authentication_failure", user=None):
    record = {
        "kind": "endpoint_event", "event_id": event_id,
        "exercise_id": "EX-TEST-001", "instance_id": "PTI-01",
        "timestamp": timestamp, "role": role, "event_type": event_type,
        "summary": "Synthetic endpoint activity", "severity": "medium",
        "source": source, "synthetic": True,
    }
    if user:
        record["user"] = user
    return record


def network(event_id, timestamp, source="attacker", dest="victim",
            tool="suricata"):
    return {
        "kind": "network_event", "event_id": event_id,
        "exercise_id": "EX-TEST-001", "instance_id": "PTI-01",
        "timestamp": timestamp, "source_role": source,
        "destination_role": dest, "protocol": "TCP",
        "destination_port": 443, "summary": "Synthetic network event",
        "severity": "high", "source": tool, "synthetic": True,
    }


def alert(alert_id, timestamp, evidence, title=None):
    return {
        "kind": "security_alert", "alert_id": alert_id,
        "exercise_id": "EX-TEST-001", "instance_id": "PTI-01",
        "timestamp": timestamp,
        "title": title or "[RULE-1] Repeated failures "
                          "(MITRE T1110 Brute Force, Credential Access) "
                          "- 2 event(s)",
        "severity": "high", "evidence_event_ids": evidence,
        "status": "open", "source": "manual", "synthetic": True,
    }


class ReconstructionTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        db = str(Path(self.tmp.name) / "soc.db")
        self.store = EventStore(db)
        self.platform = Platform(db)

    def tearDown(self):
        self.platform.close()
        self.store.close()
        self.tmp.cleanup()


class ConfirmedVsInferredTests(ReconstructionTestCase):
    def seed(self):
        self.store.insert_many([
            endpoint("E1", "2026-01-01T10:00:00+00:00", user="fictional-user"),
            endpoint("E2", "2026-01-01T10:01:00+00:00"),
            # Same user on the monitor role five minutes later: this
            # only suggests a link, it does not confirm one.
            endpoint("E3", "2026-01-01T10:05:00+00:00", role="monitor",
                     source="linux", event_type="process_create",
                     user="fictional-user"),
            network("N1", "2026-01-01T10:02:00+00:00"),
            alert("ALERT-1", "2026-01-01T10:03:00+00:00", ["E1", "E2"]),
        ])
        self.store.create_incident(
            incident_id="INC-1", exercise_id="EX-TEST-001",
            instance_id="PTI-01", alert_id="ALERT-1",
            summary="Synthetic incident", synthetic=True)

    def test_confirmed_and_inferred_are_separate(self):
        self.seed()
        report = reconstruct(self.store, self.platform,
                             exercise_id="EX-TEST-001",
                             incident_id="INC-1")
        self.assertEqual(report["incident"]["incident_id"], "INC-1")
        confirmed = [e for e in report["edges"] if e["confirmed"]]
        network_edge = next(e for e in confirmed if e["kind"] == "network")
        self.assertEqual(network_edge["provenance"], "observed")
        self.assertEqual(network_edge["confidence"], "high")
        self.assertEqual(network_edge["event_ids"], ["N1"])
        alert_edges = [e for e in confirmed if e["kind"] == "alert_evidence"]
        self.assertTrue(alert_edges)
        inferred = [e for e in report["edges"]
                    if e["provenance"] == "inferred"]
        self.assertTrue(inferred)
        for edge in inferred:
            self.assertFalse(edge["confirmed"])
            self.assertIn(edge, report["uncertain_relationships"])
        victim_monitor = next(
            e for e in inferred
            if e["source_role"] == "victim" and e["target_role"] == "monitor")
        self.assertIn("same user", victim_monitor["basis"])
        self.assertEqual(victim_monitor["confidence"], "medium")
        # Timeline is sorted and includes the incident.
        stamps = [e["timestamp"] for e in report["timeline"]]
        self.assertEqual(stamps, sorted(stamps))
        self.assertIn("incident", {e["kind"] for e in report["timeline"]})
        self.assertIn("victim", report["summary"]["affected_roles"])
        self.assertEqual(report["affected_assets"], report["nodes"])

    def test_mitre_confirmed_from_alert_vs_inferred(self):
        self.seed()
        report = reconstruct(self.store, self.platform,
                             exercise_id="EX-TEST-001")
        by_id = {m["technique_id"]: m for m in report["mitre"]}
        self.assertIn("T1110", by_id)
        self.assertEqual(by_id["T1110"]["provenance"],
                         "confirmed-from-alert")
        self.assertTrue(by_id["T1110"]["confirmed"])
        self.assertEqual(by_id["T1110"]["name"], "Brute Force")

    def test_mitre_keyword_only_is_inferred(self):
        self.store.insert_many([
            endpoint("E1", "2026-01-01T10:00:00+00:00",
                     event_type="powershell_execution"),
        ])
        report = reconstruct(self.store, self.platform,
                             exercise_id="EX-TEST-001")
        by_id = {m["technique_id"]: m for m in report["mitre"]}
        # event_type text is "powershell_execution": keyword match.
        self.assertIn("T1059.001", by_id)
        self.assertEqual(by_id["T1059.001"]["provenance"], "inferred")
        self.assertFalse(by_id["T1059.001"]["confirmed"])


class MissingTelemetryTests(ReconstructionTestCase):
    def test_empty_window_reports_all_missing(self):
        report = reconstruct(self.store, self.platform,
                             exercise_id="EX-TEST-001")
        self.assertEqual(report["timeline"], [])
        missing = {m["expected"] for m in report["missing_telemetry"]}
        self.assertIn("victim endpoint telemetry", missing)
        self.assertIn("network sensor telemetry", missing)
        self.assertIn("monitor health telemetry", missing)
        for item in report["missing_telemetry"]:
            self.assertEqual(item["provenance"], "unknown")
        markdown = reconstruction_markdown(report)
        self.assertIn("Missing telemetry", markdown)
        self.assertIn("not proof of safety", markdown)

    def test_present_telemetry_is_not_missing(self):
        self.store.insert_many([
            endpoint("E1", "2026-01-01T10:00:00+00:00"),
            network("N1", "2026-01-01T10:01:00+00:00"),
        ])
        twin = build_twin(
            [{"asset_id": "A-MON", "instance_id": "PTI-01",
              "role": "monitor", "name": "fictional-monitor",
              "host": "fictional-monitor", "operating_system": "unknown",
              "address": "", "status": "active"}],
            None, now="2026-01-01T10:02:00+00:00",
            adapter_health=[{"name": "wazuh-manager", "status": "healthy",
                             "last_checked": "2026-01-01T10:01:30+00:00"}])
        report = reconstruct(self.store, self.platform,
                             exercise_id="EX-TEST-001", twin=twin)
        missing = {m["expected"] for m in report["missing_telemetry"]}
        self.assertNotIn("victim endpoint telemetry", missing)
        self.assertNotIn("network sensor telemetry", missing)
        self.assertNotIn("monitor health telemetry", missing)

    def test_window_filter_and_missing_evidence_link(self):
        self.store.insert_many([
            endpoint("E1", "2026-01-01T09:00:00+00:00"),
            alert("ALERT-1", "2026-01-01T10:00:00+00:00",
                  ["E1", "E-MISSING"], title="Synthetic alert"),
        ])
        report = reconstruct(
            self.store, self.platform, exercise_id="EX-TEST-001",
            since="2026-01-01T09:30:00+00:00",
            until="2026-01-01T10:30:00+00:00")
        self.assertEqual(report["summary"]["record_count"], 1)
        uncertain = report["uncertain_relationships"]
        self.assertTrue(any(e["provenance"] == "unknown"
                            for e in uncertain))
        self.assertFalse(any(e["confirmed"] for e in uncertain))


class EvidenceAndMarkdownTests(ReconstructionTestCase):
    def test_evidence_integrity_is_unknown_without_content(self):
        self.store.insert_many([
            endpoint("E1", "2026-01-01T10:00:00+00:00"),
            alert("ALERT-1", "2026-01-01T10:01:00+00:00", ["E1"]),
        ])
        self.store.create_incident(
            incident_id="INC-1", exercise_id="EX-TEST-001",
            instance_id="PTI-01", alert_id="ALERT-1",
            summary="Synthetic incident", synthetic=True)
        self.platform.register_evidence({
            "evidence_id": "EVD-1", "instance_id": "PTI-01",
            "exercise_id": "EX-TEST-001", "incident_id": "INC-1",
            "name": "synthetic-notes.txt",
            "sha256": hashlib.sha256(CONTENT).hexdigest(),
            "synthetic": True})
        self.platform.audit("analyst", "incident_review", "INC-1",
                            "success", "looked at the synthetic incident")
        report = reconstruct(self.store, self.platform,
                             incident_id="INC-1")
        self.assertEqual(len(report["evidence"]), 1)
        evidence = report["evidence"][0]
        # The hash is registered but content was not provided, and the
        # read-only path must not claim verification.
        self.assertEqual(evidence["integrity_status"], "unknown")
        self.assertTrue(evidence["custody_recorded"])
        self.assertGreaterEqual(report["summary"]["audit_count"], 1)
        markdown = reconstruction_markdown(report)
        self.assertIn("# Incident reconstruction", markdown)
        self.assertIn("Confirmed relationships (observed)", markdown)
        self.assertIn("Inferred relationships (not confirmed)", markdown)
        self.assertIn("T1110", markdown)
        self.assertIn("confirmed from alert", markdown)

    def test_invalid_window(self):
        with self.assertRaises(ValueError):
            reconstruct(self.store, since="not-a-time")
        with self.assertRaises(ValueError):
            reconstruct(self.store, since="2026-01-02T00:00:00+00:00",
                        until="2026-01-01T00:00:00+00:00")


if __name__ == "__main__":
    unittest.main()
