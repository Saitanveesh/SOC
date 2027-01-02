"""SIEM presentation/completeness regressions (Agent 5 audit).

Raw codes must be preserved next to human-readable labels, timeline
entries must carry severity/system/category/source/status/evidence/
time, and disconnected or partially-failed pipelines must say so
instead of reading as healthy/empty.
"""

import json
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401
from soc.correlation import correlate
from soc.coverage import analyze_coverage
from soc.detection import DetectionEngine
from soc.forensics import build_timeline, investigation_report, report_markdown
from soc.ingest import IngestContext, parse_log_text
from soc.ingestion_service import IngestionService
from soc.monitoring import record_presentation, validate_record
from soc.storage import EventStore
from soc.threat_intel import ThreatIntel, normalize_ioc_value, validate_ioc
from soc.wazuh import WazuhClient, WazuhError

CTX = IngestContext(
    instance_id="PTI-01", exercise_id="EX-1",
    role_map={"192.0.2.10": "attacker", "192.0.2.20": "victim",
              "victim-pc": "victim"},
    synthetic=True,
)
TS = "2026-01-01T10:00:00+00:00"


def endpoint(event_id="EVT-1", **over):
    record = {
        "kind": "endpoint_event", "event_id": event_id,
        "exercise_id": "EX-1", "instance_id": "PTI-01",
        "timestamp": TS, "role": "victim",
        "event_type": "authentication_failure",
        "category": "authentication_failure",
        "summary": "Failed login for student", "severity": "low",
        "source": "linux", "source_event_id": "sshd", "user": "student",
        "synthetic": True,
    }
    record.update(over)
    return record


class PresentationTests(unittest.TestCase):
    def test_labels_preserve_raw_codes(self):
        shown = record_presentation(endpoint())
        self.assertEqual(shown["category"], "authentication_failure")
        self.assertEqual(shown["category_label"], "Authentication failure")
        self.assertEqual(shown["source"], "linux")
        self.assertEqual(shown["source_label"], "Linux logs")
        self.assertEqual(shown["status"], "recorded")
        self.assertEqual(shown["status_label"], "Recorded")
        self.assertEqual(shown["system"], "victim")
        self.assertEqual(shown["system_label"], "Victim system")
        self.assertEqual(shown["evidence_event_ids"], ["EVT-1"])

    def test_ingest_category_and_raw_ids(self):
        wazuh = json.dumps({
            "id": "1700000000.123", "timestamp": "2026-01-01T10:00:00+00:00",
            "rule": {"level": 12, "id": "5710",
                     "description": "SSH brute force",
                     "groups": ["authentication_failed"]},
            "agent": {"name": "victim-pc"}, "data": {},
        })
        result = parse_log_text(wazuh, "wazuh", CTX)
        event = result.records[0]
        self.assertEqual(event["category"], "authentication_failed")
        self.assertEqual(event["raw_event_id"], "1700000000.123")
        self.assertEqual(event["source_event_id"], "5710")
        alert = result.records[1]
        self.assertEqual(alert["category"], "authentication_failed")
        self.assertEqual(alert["evidence_event_ids"], [event["event_id"]])
        self.assertEqual(validate_record(event), [])

        suricata = json.dumps({
            "timestamp": "2026-01-01T10:00:00+00:00",
            "event_type": "dns", "src_ip": "192.0.2.10",
            "dest_ip": "192.0.2.20", "dest_port": "53", "proto": "UDP",
            "flow_id": 42, "dns": {"rrname": "example.invalid"},
        })
        event = parse_log_text(suricata, "suricata", CTX).records[0]
        self.assertEqual(event["category"], "dns")
        self.assertEqual(event["raw_event_id"], "42")
        self.assertEqual(event["destination_port"], 53)

    def test_suricata_bool_severity_rejected(self):
        line = json.dumps({
            "timestamp": "2026-01-01T10:00:00+00:00",
            "event_type": "alert", "src_ip": "192.0.2.10",
            "dest_ip": "192.0.2.20",
            "alert": {"severity": True, "signature": "x"},
        })
        result = parse_log_text(line, "suricata", CTX)
        self.assertEqual(result.records, [])
        self.assertIn("alert.severity", result.rejected[0].reason)

    def test_producers_name_themselves_not_manual(self):
        failures = [endpoint(f"EVT-{i}") for i in range(3)]
        alerts = correlate(failures)
        self.assertTrue(alerts)
        self.assertEqual(alerts[0]["source"], "correlation")
        self.assertEqual(alerts[0]["category"], "auth-failures")
        self.assertTrue(alerts[0]["synthetic"])
        self.assertEqual(validate_record(alerts[0]), [])


class TimelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = EventStore(Path(self.tmp.name) / "events.db")
        alert = {
            "kind": "security_alert", "alert_id": "ALERT-1",
            "exercise_id": "EX-1", "instance_id": "PTI-01",
            "timestamp": TS, "title": "Repeated failures",
            "severity": "high", "evidence_event_ids": ["EVT-1"],
            "status": "open", "source": "correlation",
            "source_event_id": "correlation-auth-failures",
            "category": "auth-failures", "synthetic": True,
        }
        self.store.insert_many([endpoint(), alert])
        self.store.create_incident(
            incident_id="INC-1", exercise_id="EX-1",
            instance_id="PTI-01", alert_id="ALERT-1",
            summary="Investigate", synthetic=True)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_every_entry_complete_and_platform_disconnected_explicit(self):
        timeline = build_timeline(self.store, exercise_id="EX-1")
        self.assertFalse(timeline["completeness"]["platform_connected"])
        self.assertIn("NOT included",
                      timeline["completeness"]["detail"])
        for entry in timeline["entries"]:
            for field in ("timestamp", "severity", "system", "category",
                          "source", "status", "evidence_event_ids",
                          "severity_label", "system_label",
                          "category_label", "source_label",
                          "status_label"):
                self.assertIn(field, entry)
            self.assertTrue(entry["status_label"])
        incident = next(e for e in timeline["entries"]
                        if e["type"] == "incident")
        self.assertEqual(incident["severity"], "high")
        self.assertEqual(incident["category"], "auth-failures")
        self.assertEqual(incident["source"], "correlation")
        self.assertEqual(incident["source_label"], "Correlation")
        self.assertEqual(incident["evidence_event_ids"],
                         ["ALERT-1", "EVT-1"])
        event = next(e for e in timeline["entries"] if e["type"] == "event")
        self.assertEqual(event["status"], "recorded")
        self.assertEqual(event["system_label"], "Victim system")

    def test_report_markdown_has_complete_columns(self):
        report = investigation_report(self.store, exercise_id="EX-1")
        finding = report["findings"][0]
        self.assertEqual(finding["category_label"],
                         "Repeated authentication failures")
        self.assertEqual(finding["evidence_event_ids"], ["EVT-1"])
        markdown = report_markdown(report)
        self.assertIn("| Severity | Time | System | Category | Source |",
                      markdown)
        self.assertIn("platform not connected", markdown)


class SilentFailureTests(unittest.TestCase):
    def test_store_id_conflict_rejected_not_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "e.db")
            store.insert_many([endpoint()])
            outcome = store.insert_many(
                [endpoint(summary="Different content")])
            self.assertEqual(outcome["imported"], 0)
            self.assertEqual(outcome["duplicates"], 0)
            self.assertIn("different content", outcome["rejected"][0])
            with self.assertRaises(ValueError):
                store.query(source="banana")
            with self.assertRaises(ValueError):
                store.query(since="not-a-time")
            with self.assertRaises(ValueError):
                store.create_incident(
                    incident_id="INC-X", exercise_id="EX-OTHER",
                    instance_id="PTI-01", alert_id="EVT-1",
                    summary="wrong scope")
            store.close()

    def test_wazuh_malformed_and_truncated_agents(self):
        def transport(payload):
            def send(method, url, headers, body):
                if "authenticate" in url:
                    return 200, {}, b'{"data":{"token":"t"}}'
                return 200, {}, json.dumps(payload).encode()
            return send

        client = WazuhClient(
            "https://127.0.0.1:55000", username="u", password="p",
            transport=transport({"data": {"unexpected": True}}))
        with self.assertRaises(WazuhError):
            client.agents()

        agents = [{"id": "001", "name": "victim-pc", "status": "active",
                   "ip": "192.0.2.20", "os": {"name": "Windows"}}]
        client = WazuhClient(
            "https://127.0.0.1:55000", username="u", password="p",
            transport=transport({"data": {
                "affected_items": agents, "total_affected_items": 900,
                "failed_items": [{}]}}))
        health = client.agent_health()
        self.assertTrue(health["truncated"])
        self.assertEqual(health["failed_items"], 1)
        self.assertEqual(health["agents"][0]["status_label"], "Active")
        self.assertIn("only 1 were returned", health["detail"])

    def test_ingestion_deleted_file_and_correlation_failure_degrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "auth.log"
            log.write_text(
                "2026-01-01T10:00:00+00:00 victim-pc sshd[1]: "
                "Failed password for student from 192.0.2.10 port 22\n")
            store = EventStore(Path(tmp) / "e.db")
            service = IngestionService(
                Path(tmp) / "ingest.db", store,
                [{"name": "linux", "format": "linux", "path": str(log),
                  "instance_id": "PTI-01", "exercise_id": "EX-1"}],
                role_map_provider={"victim-pc": "victim"},
                correlation=lambda *a: (_ for _ in ()).throw(
                    RuntimeError("boom")),
            )
            result = service.poll_once()["sources"][0]
            self.assertEqual(result["state"], "degraded")
            self.assertEqual(result["correlation_error"], "boom")
            self.assertEqual(service.health()["status"], "degraded")
            log.unlink()
            status = service.status()[0]
            self.assertEqual(status["state"], "unavailable")
            self.assertFalse(status["connected"])
            self.assertEqual(status["source_label"], "Linux logs")
            service.close()
            store.close()

    def test_coverage_unreadable_store_is_unknown_not_missing(self):
        class BrokenStore:
            def records_after(self, *a, **k):
                raise RuntimeError("disk gone")

        analysis = analyze_coverage(
            rules=[{"rule_id": "R1", "mitre_technique": "T1110",
                    "enabled": True}],
            store=BrokenStore())
        self.assertFalse(analysis["data_quality"]["store_connected"])
        self.assertIn("disk gone", analysis["data_quality"]["store_error"])
        row = next(r for r in analysis["matrix"]
                   if r["technique"] == "T1110")
        self.assertEqual(row["status"], "configured")
        self.assertEqual(row["status_label"],
                         "Configured, not validated")
        self.assertEqual(row["telemetry_state"], "unknown")

    def test_detection_no_rules_explicit_and_watermark_held(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "e.db")
            store.insert_many([endpoint()])
            engine = DetectionEngine(Path(tmp) / "e.db")
            outcome = engine.evaluate_incremental(store)
            self.assertEqual(outcome["status"], "no_enabled_rules")
            self.assertEqual(outcome["watermark_after"], 0)
            engine.close()
            store.close()


class ThreatIntelTests(unittest.TestCase):
    def test_url_ipv6_userinfo_and_fragment(self):
        self.assertEqual(
            normalize_ioc_value("url", "http://[2001:db8::1]:8080/a#x"),
            "http://[2001:db8::1]:8080/a#x")
        with self.assertRaises(ValueError):
            normalize_ioc_value(
                "url", "https://user:secret@example.invalid/")
        self.assertTrue(validate_ioc({
            "type": "domain", "value": "example.invalid",
            "source": "sample", "status": "banana"}))
        self.assertTrue(validate_ioc({
            "type": "domain", "value": "example.invalid",
            "source": "sample",
            "first_seen": "2026-01-02T00:00:00+00:00",
            "last_seen": "2026-01-01T00:00:00+00:00"}))

    def test_refresh_reactivates_and_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            intel = ThreatIntel(Path(tmp) / "e.db")
            intel.add_ioc(type="domain", value="example.invalid",
                          source="sample",
                          expires_at="2020-01-01T00:00:00+00:00")
            refreshed = intel.add_ioc(
                type="domain", value="example.invalid", source="sample")
            self.assertTrue(refreshed["active"])
            self.assertEqual(refreshed["status_label"], "Active")
            self.assertEqual(refreshed["type_label"], "Domain")
            intel.close()


if __name__ == "__main__":
    unittest.main()
