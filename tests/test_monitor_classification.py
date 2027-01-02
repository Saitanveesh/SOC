"""Monitor classification, new parsers, search and blind spots.

Every log line below is a labelled synthetic sample written for
these tests (TEST-NET addresses, fictional host/user names). No
real lab telemetry is used or claimed.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.correlation import classify_alert
from soc.ingest import FORMATS, IngestContext, parse_log_text
from soc.ingestion_service import IngestionService
from soc.monitoring import (
    MONITORING_SOURCES,
    classify_finding,
    classify_incident,
    detect_blind_spots,
    infrastructure_health_summary,
    search_records,
    validate_record,
)

ROLE_MAP = {
    "192.0.2.10": "attacker",
    "192.0.2.20": "victim",
    "fictional-windows-victim": "victim",
    "monitor-node": "monitor",
    "victim-vm": "victim",
}
NOW = "2026-01-01T10:10:00+00:00"


def ctx(synthetic=True):
    return IngestContext(
        instance_id="PTI-01", exercise_id="EX-TEST-001",
        role_map=dict(ROLE_MAP), synthetic=synthetic,
    )


def endpoint(source="windows", event_id="EVT-1", synthetic=False,
             timestamp="2026-01-01T10:00:00+00:00", **overrides):
    record = {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": timestamp,
        "role": "victim",
        "event_type": "authentication_failure",
        "summary": "Synthetic sample event.",
        "severity": "low",
        "source": source,
        "source_event_id": "4625",
    }
    if synthetic:
        record["synthetic"] = True
    record.update(overrides)
    return record


class FirewallParserTests(unittest.TestCase):
    def test_iptables_kernel_drop_line(self):
        # Labelled synthetic sample line.
        line = (
            "2026-01-01T10:00:00Z monitor-host kernel: [123.4] "
            "SOC-FW DROP IN=eth0 OUT= SRC=192.0.2.10 DST=192.0.2.20 "
            "PROTO=TCP SPT=4444 DPT=22"
        )
        result = parse_log_text(line, "firewall", ctx())
        self.assertEqual(result.rejected, [])
        (record,) = result.records
        self.assertEqual(validate_record(record), [])
        self.assertEqual(record["kind"], "network_event")
        self.assertEqual(record["source"], "firewall")
        self.assertEqual(record["category"], "firewall_drop")
        self.assertEqual(record["source_role"], "attacker")
        self.assertEqual(record["destination_role"], "victim")
        self.assertEqual(record["destination_port"], 22)
        self.assertTrue(record["synthetic"])

    def test_generic_key_value_allow_and_reparse_dedupes(self):
        line = (
            "2026-01-01T10:01:00Z action=ALLOW src=192.0.2.10 "
            "dst=192.0.2.20 proto=udp dport=53"
        )
        first = parse_log_text(line, "firewall", ctx()).records[0]
        second = parse_log_text(line, "firewall", ctx()).records[0]
        self.assertEqual(first["category"], "firewall_allow")
        self.assertEqual(first["severity"], "info")
        # Same line -> same ID/fingerprint, so the store dedupes.
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual(first["fingerprint"], second["fingerprint"])

    def test_unmapped_address_and_missing_verdict_rejected(self):
        unmapped = (
            "2026-01-01T10:00:00Z action=DROP src=203.0.113.9 "
            "dst=192.0.2.20 proto=tcp dport=22"
        )
        result = parse_log_text(unmapped, "firewall", ctx())
        self.assertEqual(result.records, [])
        self.assertIn("role map", result.rejected[0].reason)
        no_verdict = (
            "2026-01-01T10:00:00Z src=192.0.2.10 dst=192.0.2.20 "
            "proto=tcp dport=22"
        )
        result = parse_log_text(no_verdict, "firewall", ctx())
        self.assertEqual(result.records, [])
        self.assertIn("verdict", result.rejected[0].reason)


class WindowsEventParserTests(unittest.TestCase):
    def test_security_4625_json(self):
        entry = {
            "@timestamp": "2026-01-01T10:02:00Z",
            "winlog": {
                "event_id": 4625, "channel": "Security",
                "computer_name": "fictional-windows-victim",
                "event_data": {
                    "TargetUserName": "fictional.employee",
                    "IpAddress": "192.0.2.10",
                },
            },
        }
        result = parse_log_text(json.dumps(entry), "windows", ctx())
        self.assertEqual(result.rejected, [])
        (record,) = result.records
        self.assertEqual(validate_record(record), [])
        self.assertEqual(record["source"], "windows")
        self.assertEqual(record["event_type"], "authentication_failure")
        self.assertEqual(record["user"], "fictional.employee")
        self.assertEqual(record["role"], "victim")

    def test_audit_log_cleared_raises_alert(self):
        entry = {
            "@timestamp": "2026-01-01T10:03:00Z", "EventID": 1102,
            "Channel": "Security",
            "Computer": "fictional-windows-victim",
        }
        result = parse_log_text(json.dumps(entry), "windows", ctx())
        self.assertEqual(
            [r["kind"] for r in result.records],
            ["endpoint_event", "security_alert"])
        self.assertEqual(
            result.records[1]["evidence_event_ids"],
            [result.records[0]["event_id"]])

    def test_security_xml_and_sysmon_channel_redirect(self):
        xml = (
            "<Event><System><Provider Name='Microsoft-Windows-"
            "Security-Auditing'/><EventID>4740</EventID>"
            "<TimeCreated SystemTime='2026-01-01T10:04:00Z'/>"
            "<EventRecordID>99</EventRecordID>"
            "<Channel>Security</Channel>"
            "<Computer>fictional-windows-victim</Computer></System>"
            "<EventData><Data Name='TargetUserName'>"
            "fictional.employee</Data></EventData></Event>"
        )
        result = parse_log_text(xml, "windows", ctx())
        self.assertEqual(result.rejected, [])
        self.assertEqual(result.records[0]["event_type"], "account_lockout")
        self.assertEqual(result.records[0]["raw_event_id"], "99")
        sysmon_xml = xml.replace("Security</Channel>",
                                 "Microsoft-Windows-Sysmon/Operational"
                                 "</Channel>")
        result = parse_log_text(sysmon_xml, "windows", ctx())
        self.assertEqual(result.records, [])
        self.assertIn("sysmon format", result.rejected[0].reason)

    def test_unmapped_computer_rejected(self):
        entry = {
            "@timestamp": "2026-01-01T10:02:00Z", "EventID": 4624,
            "Channel": "Security", "Computer": "unknown-host",
        }
        result = parse_log_text(json.dumps(entry), "windows", ctx())
        self.assertEqual(result.records, [])
        self.assertIn("role map", result.rejected[0].reason)


class ProxmoxParserTests(unittest.TestCase):
    def test_node_vm_and_failed_task(self):
        lines = "\n".join(json.dumps(entry) for entry in (
            {"timestamp": "2026-01-01T10:04:00Z", "node": "monitor-node",
             "type": "node", "status": "online", "cpu": 0.25,
             "mem": 50, "maxmem": 100},
            {"timestamp": "2026-01-01T10:05:00Z", "node": "monitor-node",
             "vmid": 101, "name": "victim-vm", "status": "running"},
            {"timestamp": "2026-01-01T10:06:00Z", "node": "monitor-node",
             "upid": "UPID:monitor-node:0001", "type": "qmstart",
             "status": "stopped", "exitstatus": "command failed"},
        ))
        result = parse_log_text(lines, "proxmox", ctx())
        self.assertEqual(result.rejected, [])
        for record in result.records:
            self.assertEqual(validate_record(record), [])
            self.assertEqual(record["source"], "proxmox")
        kinds = [r["event_type"] for r in result.records
                 if r["kind"] == "endpoint_event"]
        self.assertEqual(kinds, ["proxmox_node_status",
                                 "proxmox_vm_status", "proxmox_task"])
        # Failed task also raises an alert companion.
        self.assertEqual(result.records[-1]["kind"], "security_alert")
        self.assertIn("cpu=25.0%", result.records[0]["summary"])

    def test_api_data_wrapper_and_unmapped_node(self):
        wrapped = json.dumps({"data": [
            {"timestamp": "2026-01-01T10:05:00Z", "node": "monitor-node",
             "vmid": 101, "name": "victim-vm", "status": "stopped"}]})
        result = parse_log_text(wrapped, "proxmox", ctx())
        self.assertEqual(len(result.records), 1)
        self.assertEqual(result.records[0]["severity"], "low")
        unmapped = json.dumps(
            {"timestamp": "2026-01-01T10:05:00Z", "node": "other-node",
             "type": "node", "status": "online"})
        result = parse_log_text(unmapped, "proxmox", ctx())
        self.assertEqual(result.records, [])
        self.assertIn("role map", result.rejected[0].reason)

    def test_new_formats_registered(self):
        for fmt in ("firewall", "windows", "proxmox"):
            self.assertIn(fmt, FORMATS)
            self.assertIn(fmt, MONITORING_SOURCES)


class ClassificationTests(unittest.TestCase):
    def test_observed_single_direct_source_not_corroborated(self):
        result = classify_finding([endpoint()])
        self.assertEqual(result["classification"], "observed")
        self.assertFalse(result["corroborated"])
        self.assertEqual(
            result["criteria"]["direct_telemetry_sources"], ["windows"])
        self.assertEqual(result["evidence_event_ids"], ["EVT-1"])

    def test_observed_corroborated_by_second_source(self):
        result = classify_incident(
            [endpoint(), endpoint(source="firewall", event_id="EVT-2")])
        self.assertEqual(result["classification"], "observed")
        self.assertTrue(result["corroborated"])

    def test_suspected_when_only_inference(self):
        alert = {
            "kind": "security_alert", "alert_id": "ALERT-CORR-1",
            "exercise_id": "EX-TEST-001", "instance_id": "PTI-01",
            "timestamp": "2026-01-01T10:00:00+00:00",
            "title": "Correlated sample", "severity": "high",
            "evidence_event_ids": ["EVT-1"], "status": "open",
            "source": "correlation",
            "source_event_id": "correlation-auth-failures",
        }
        result = classify_finding([alert], human_verified=True)
        self.assertEqual(result["classification"], "suspected")
        self.assertFalse(result["criteria"]["has_direct_telemetry"])

    def test_unverified_empty_synthetic_and_invalid(self):
        self.assertEqual(
            classify_finding([])["classification"], "unverified")
        synthetic = classify_finding([endpoint(synthetic=True)])
        self.assertEqual(synthetic["classification"], "unverified")
        self.assertEqual(
            synthetic["criteria"]["synthetic_evidence_count"], 1)
        invalid = classify_finding([endpoint(severity="scary")])
        self.assertEqual(invalid["classification"], "unverified")
        self.assertEqual(
            invalid["criteria"]["invalid_evidence_count"], 1)

    def test_classify_alert_uses_linked_evidence_only(self):
        alert = {"alert_id": "ALERT-CORR-1",
                 "evidence_event_ids": ["EVT-1", "EVT-MISSING"]}
        result = classify_alert(alert, [endpoint()])
        self.assertEqual(result["classification"], "observed")
        self.assertEqual(
            result["missing_evidence_event_ids"], ["EVT-MISSING"])
        missing = classify_alert(alert, [])
        self.assertEqual(missing["classification"], "unverified")


class SearchAndBlindSpotTests(unittest.TestCase):
    def records(self):
        return [
            endpoint(event_id="EVT-1"),
            endpoint(source="firewall", event_id="EVT-2",
                     timestamp="2026-01-01T10:05:00+00:00",
                     severity="medium", event_type="firewall_drop",
                     summary="Firewall DROP sample"),
            endpoint(source="proxmox", event_id="EVT-3",
                     timestamp="2026-01-01T09:00:00+00:00",
                     severity="info", event_type="proxmox_node_status",
                     summary="Proxmox node sample"),
        ]

    def test_search_query_filters_and_paging(self):
        found = search_records(self.records(), "firewall drop")
        self.assertEqual(found["total"], 1)
        self.assertEqual(found["records"][0]["event_id"], "EVT-2")
        found = search_records(
            self.records(), min_severity="low",
            since="2026-01-01T09:30:00+00:00", limit=1)
        self.assertEqual(found["total"], 2)
        self.assertEqual(found["returned"], 1)
        with self.assertRaises(ValueError):
            search_records(self.records(), source="carrier-pigeon")
        with self.assertRaises(ValueError):
            search_records(self.records(), limit=0)

    def test_blind_spots_never_seen_stale_future_reporting(self):
        records = self.records() + [
            endpoint(source="zeek", event_id="EVT-4",
                     timestamp="2026-01-01T11:00:00+00:00")]
        result = detect_blind_spots(
            records,
            expected_sources=("windows", "proxmox", "zeek", "wazuh"),
            now=NOW, max_age_seconds=900)
        by_source = {s["source"]: s for s in result["sources"]}
        self.assertEqual(by_source["windows"]["status"], "reporting")
        self.assertEqual(by_source["proxmox"]["status"], "stale")
        self.assertEqual(by_source["zeek"]["status"], "future_timestamp")
        self.assertEqual(by_source["wazuh"]["status"], "never_seen")
        self.assertEqual(result["blind_spot_count"], 3)
        self.assertEqual(result["reporting_count"], 1)

    def test_infrastructure_health_status_rules(self):
        empty = infrastructure_health_summary([], now=NOW)
        self.assertEqual(empty["status"], "unknown")
        self.assertEqual(
            empty["blind_spot_count"], len(MONITORING_SOURCES))
        degraded = infrastructure_health_summary(
            self.records(), expected_sources=("windows", "wazuh"),
            now=NOW)
        self.assertEqual(degraded["status"], "degraded")
        healthy = infrastructure_health_summary(
            self.records(), expected_sources=("windows", "firewall"),
            now=NOW)
        self.assertEqual(healthy["status"], "healthy")
        down = infrastructure_health_summary(
            self.records(), expected_sources=("proxmox",), now=NOW)
        self.assertEqual(down["status"], "down")


class FakeStore:
    """insert_many double with fingerprint dedupe, like EventStore."""

    def __init__(self):
        self.records = []
        self._seen = set()

    def insert_many(self, records):
        imported = duplicates = 0
        for record in records:
            key = record.get("fingerprint") or record.get("event_id")
            if key in self._seen:
                duplicates += 1
            else:
                self._seen.add(key)
                self.records.append(record)
                imported += 1
        return {"imported": imported, "duplicates": duplicates,
                "rejected": []}


class IngestionNewFormatsTests(unittest.TestCase):
    def test_firewall_tail_rotation_and_blind_spots(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "firewall.log"
            line = (
                "2026-01-01T10:00:00Z action=DROP src=192.0.2.10 "
                "dst=192.0.2.20 proto=tcp dport=22\n")
            path.write_text(line, encoding="utf-8")
            store = FakeStore()
            service = IngestionService(
                Path(tmp) / "ingest.db", store,
                [{"name": "fw", "format": "firewall", "path": str(path),
                  "instance_id": "PTI-01", "exercise_id": "EX-TEST-001"}],
                role_map_provider=dict(ROLE_MAP), correlation=False)
            try:
                before = service.blind_spots()
                self.assertEqual(
                    before["sources"][0]["status"], "never_seen")
                first = service.poll_once()
                self.assertEqual(first["imported"], 1)
                self.assertEqual(service.poll_once()["imported"], 0)
                self.assertEqual(
                    service.blind_spots()["blind_spot_count"], 0)
                self.assertEqual(
                    service.infrastructure_health()["status"], "healthy")
                # Rotation: replace the file; same line dedupes,
                # a new line imports.
                replacement = Path(tmp) / "firewall.log.new"
                replacement.write_text(
                    line + line.replace("10:00:00", "10:01:00"),
                    encoding="utf-8")
                os.replace(replacement, path)
                rotated = service.poll_once()
                self.assertEqual(rotated["imported"], 1)
                self.assertEqual(rotated["duplicates"], 1)
                self.assertEqual(len(store.records), 2)
            finally:
                service.close()

    def test_windows_xml_reparse_dedupes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "security.xml"
            event = (
                "<Event><System><EventID>4625</EventID>"
                "<TimeCreated SystemTime='2026-01-01T10:02:00Z'/>"
                "<Channel>Security</Channel>"
                "<Computer>fictional-windows-victim</Computer>"
                "</System><EventData><Data Name='TargetUserName'>"
                "fictional.employee</Data></EventData></Event>")
            path.write_text(event, encoding="utf-8")
            store = FakeStore()
            service = IngestionService(
                Path(tmp) / "ingest.db", store,
                [{"name": "win", "format": "windows", "path": str(path),
                  "instance_id": "PTI-01", "exercise_id": "EX-TEST-001"}],
                role_map_provider=dict(ROLE_MAP), correlation=False)
            try:
                self.assertEqual(service.poll_once()["imported"], 1)
                # Changed whole document re-parses; store dedupes.
                path.write_text(event + event.replace(
                    "10:02:00", "10:03:00"), encoding="utf-8")
                second = service.poll_once()
                self.assertEqual(second["imported"], 1)
                self.assertEqual(second["duplicates"], 1)
            finally:
                service.close()


if __name__ == "__main__":
    unittest.main()
