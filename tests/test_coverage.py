"""Coverage tests: configured vs validated, telemetry, latency, compare."""

import copy
import tempfile
import unittest
from pathlib import Path

try:
    import helpers  # noqa: F401  (sets up sys.path)
except ModuleNotFoundError:  # run as tests.test_* from the repo root
    from tests import helpers  # noqa: F401
from soc.coverage import TECHNIQUE_TELEMETRY, analyze_coverage, compare_coverage
from soc.detection import BUILTIN_RULES, MITRE_TECHNIQUES
from soc.platform import Platform
from soc.rule_validation import validate_rules
from soc.storage import EventStore


def endpoint(event_id, role="victim", timestamp="2026-01-01T10:00:00+00:00",
             source="wazuh"):
    return {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": timestamp,
        "role": role,
        "event_type": "authentication_failure",
        "summary": "Synthetic failed login for fictional account",
        "severity": "medium",
        "source": source,
        "user": "fictional.employee",
        "synthetic": True,
    }


def network(event_id, timestamp="2026-01-01T10:05:00+00:00", source="zeek"):
    return {
        "kind": "network_event",
        "event_id": event_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": timestamp,
        "source_role": "attacker",
        "destination_role": "victim",
        "protocol": "dns",
        "summary": "DNS query training.example.invalid",
        "severity": "low",
        "source": source,
        "destination_port": 53,
        "synthetic": True,
    }


def row(analysis, technique):
    return next(r for r in analysis["matrix"] if r["technique"] == technique)


class CoverageTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "soc.db"
        self.store = EventStore(self.db_path)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()


class TelemetryTableTests(unittest.TestCase):
    def test_every_technique_has_telemetry(self):
        self.assertEqual(set(TECHNIQUE_TELEMETRY), set(MITRE_TECHNIQUES))
        for technique, sources in TECHNIQUE_TELEMETRY.items():
            self.assertTrue(sources, technique)
            self.assertTrue(
                set(sources) <= {"wazuh", "sysmon", "linux",
                                 "suricata", "zeek"},
                technique,
            )


class StatusTests(CoverageTestCase):
    def test_configured_is_not_validated_without_evidence(self):
        analysis = analyze_coverage(rules=copy.deepcopy(BUILTIN_RULES))
        auth = row(analysis, "T1110")
        self.assertEqual(auth["status"], "configured")
        self.assertTrue(auth["configured"])
        self.assertFalse(auth["validated"])
        self.assertIsNone(auth["validated_by"])
        # No records supplied: telemetry unknown, not missing.
        self.assertEqual(auth["telemetry_state"], "unknown")
        self.assertFalse(auth["telemetry_missing"])
        self.assertEqual(row(analysis, "T1486")["status"], "configured")
        # T1497 alone stays blind, with its gap reason stated.
        blind = row(analysis, "T1497")
        self.assertEqual(blind["status"], "blind")
        self.assertIn("no normalized telemetry", blind["gap_reason"])
        self.assertIsNone(auth["gap_reason"])
        self.assertEqual(analysis["summary"]["configured"], 20)
        self.assertEqual(analysis["summary"]["validated"], 0)
        self.assertEqual(analysis["summary"]["blind"], 1)
        self.assertEqual(analysis["summary"]["configured_percent"], 95.2)
        self.assertEqual(analysis["false_positive"]["status"], "unknown")
        self.assertIsNone(analysis["false_positive"]["false_positives"])

    def test_validation_run_marks_validated_and_measures_fp_fn(self):
        run = validate_rules(copy.deepcopy(BUILTIN_RULES))
        analysis = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES), validation_run=run
        )
        auth = row(analysis, "T1110")
        self.assertEqual(auth["status"], "validated")
        self.assertEqual(auth["validated_by"], "validation")
        self.assertIn("synthetic", auth["evidence_basis"])
        self.assertEqual(analysis["summary"]["validated"], 20)
        self.assertEqual(analysis["summary"]["validated_percent"], 95.2)
        self.assertEqual(analysis["summary"]["blind"], 1)
        self.assertEqual(
            analysis["false_positive"]["status"],
            "measured_on_synthetic_dataset",
        )
        self.assertEqual(analysis["false_positive"]["false_positives"], 0)
        self.assertEqual(analysis["false_negative"]["false_negatives"], 0)

    def test_telemetry_missing_when_source_never_observed(self):
        # Only wazuh endpoint records: DNS rule needs zeek/suricata.
        self.store.insert_many([endpoint("EVT-1")])
        analysis = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES), store=self.store
        )
        dns = row(analysis, "T1071.004")
        self.assertEqual(dns["status"], "telemetry_missing")
        self.assertTrue(dns["configured"])
        self.assertTrue(dns["telemetry_missing"])
        self.assertEqual(dns["missing_telemetry"], ["zeek", "suricata"])
        self.assertEqual(dns["available_telemetry"], [])
        auth = row(analysis, "T1110")
        self.assertEqual(auth["status"], "configured")
        self.assertEqual(auth["available_telemetry"], ["wazuh"])
        self.assertEqual(auth["missing_telemetry"], [])
        self.assertEqual(analysis["observed_telemetry"], ["wazuh"])
        self.assertGreaterEqual(
            analysis["summary"]["telemetry_missing"], 1
        )

    def test_observed_alert_does_not_validate_and_latency_unknown(self):
        self.store.insert_many([
            endpoint("EVT-1", timestamp="2026-01-01T10:00:00+00:00"),
            {
                "kind": "security_alert",
                "alert_id": "ALERT-1",
                "exercise_id": "EX-TEST-001",
                "instance_id": "PTI-01",
                "timestamp": "2026-01-01T10:01:00+00:00",
                "title": "[DET-AUTH-001] Repeated authentication "
                         "failures (MITRE T1110 Brute Force, "
                         "Credential Access) - 1 event(s)",
                "severity": "high",
                "evidence_event_ids": ["EVT-1"],
                "status": "open",
                "source": "synthetic",
                "source_event_id": "DET-AUTH-001",
                "synthetic": True,
            },
        ])
        analysis = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES), store=self.store
        )
        auth = row(analysis, "T1110")
        # Audit fix: an alert (here synthetic) is evidence, not a
        # clean validation run, so it never validates.
        self.assertNotEqual(auth["status"], "validated")
        self.assertFalse(auth["validated"])
        self.assertIsNone(auth["validated_by"])
        self.assertEqual(auth["observed_alerts"], 1)
        self.assertIn("synthetic", auth["evidence_basis"])
        # No alert creation time separate from event time: latency
        # is unknown, not the tautological alert-minus-evidence gap.
        latency = analysis["detection_latency"]
        self.assertEqual(latency["samples"], 0)
        self.assertIsNone(latency["mean_seconds"])

    def test_latency_unknown_without_alerts(self):
        analysis = analyze_coverage(rules=copy.deepcopy(BUILTIN_RULES))
        self.assertEqual(analysis["detection_latency"]["samples"], 0)
        self.assertIsNone(analysis["detection_latency"]["mean_seconds"])
        self.assertIn("unknown", analysis["detection_latency"]["note"])

    def test_disabled_rule_is_not_configured(self):
        rules = copy.deepcopy(BUILTIN_RULES)
        for rule in rules:
            if rule["rule_id"] == "DET-AUTH-001":
                rule["enabled"] = False
        analysis = analyze_coverage(rules=rules)
        auth = row(analysis, "T1110")
        self.assertEqual(auth["status"], "blind")
        self.assertEqual(auth["configured_rules"], [])
        self.assertEqual(auth["disabled_rules"], ["DET-AUTH-001"])

    def test_no_rules_states_blind_honestly(self):
        analysis = analyze_coverage()
        self.assertEqual(analysis["summary"]["blind"], 21)
        self.assertTrue(
            any("no rules were supplied" in note
                for note in analysis["source_notes"])
        )

    def test_inferred_twin_telemetry_not_confirmed(self):
        twin = {
            "observed_telemetry": ["zeek"],
            "telemetry_provenance": "inferred from the plan",
            "records": [endpoint("EVT-1")],
        }
        analysis = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES), twin=twin
        )
        self.assertNotIn("zeek", analysis["observed_telemetry"])
        self.assertEqual(
            row(analysis, "T1071.004")["status"], "telemetry_missing"
        )


class EndpointNetworkTests(CoverageTestCase):
    def test_endpoint_observed_stale_configured_unknown(self):
        platform = Platform(self.db_path)
        try:
            for role, status in (
                ("victim", "active"), ("monitor", "active"),
                ("blue_team", "planned"), ("attacker", "unknown"),
            ):
                platform.create_asset({
                    "asset_id": f"ASSET-{role}",
                    "instance_id": "PTI-01",
                    "role": role,
                    "name": f"{role}-host",
                    "operating_system": "unknown",
                    "status": status,
                })
            self.store.insert_many([
                endpoint("EVT-OLD", role="victim",
                         timestamp="2026-01-01T10:00:00+00:00"),
                endpoint("EVT-NEW", role="monitor",
                         timestamp="2026-01-03T10:00:00+00:00"),
            ])
            analysis = analyze_coverage(
                rules=copy.deepcopy(BUILTIN_RULES),
                store=self.store,
                platform=platform,
            )
        finally:
            platform.close()
        by_role = {r["role"]: r for r in analysis["endpoint_coverage"]}
        self.assertEqual(by_role["monitor"]["agent_status"], "observed")
        self.assertEqual(by_role["victim"]["agent_status"], "stale")
        self.assertEqual(by_role["blue_team"]["agent_status"], "configured")
        self.assertEqual(by_role["attacker"]["agent_status"], "unknown")
        self.assertEqual(
            by_role["monitor"]["last_seen"], "2026-01-03T10:00:00+00:00"
        )
        self.assertIn("observed", by_role["monitor"]["provenance"])
        self.assertIn("not observed", by_role["blue_team"]["provenance"])

    def test_network_observed_from_records(self):
        self.store.insert_many([network("EVT-NET-1")])
        analysis = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES), store=self.store
        )
        self.assertEqual(len(analysis["network_coverage"]), 1)
        segment = analysis["network_coverage"][0]
        self.assertEqual(segment["sensor_status"], "observed")
        self.assertEqual(segment["observed_sources"], ["zeek"])
        self.assertEqual(segment["last_seen"], "2026-01-01T10:05:00+00:00")

    def test_network_configured_not_observed_from_registry(self):
        platform = Platform(self.db_path)
        try:
            platform.update_service("zeek", "healthy", "running", False)
            analysis = analyze_coverage(
                rules=copy.deepcopy(BUILTIN_RULES), platform=platform
            )
        finally:
            platform.close()
        segment = analysis["network_coverage"][0]
        self.assertEqual(segment["sensor_status"], "configured")
        self.assertIn("not observed", segment["provenance"])
        # Configured service alone does not create observed telemetry.
        self.assertEqual(analysis["observed_telemetry"], [])
        self.assertIn("zeek", analysis["configured_telemetry"])

    def test_twin_segment_inferred_claim_not_observed(self):
        twin = {
            "segments": [{
                "name": "exercise-network",
                "sensors": ["zeek"],
                "sensor_status": "observed",
                "provenance": "inferred from configuration",
            }],
            "records": [endpoint("EVT-1")],
        }
        analysis = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES), twin=twin
        )
        segment = analysis["network_coverage"][0]
        self.assertEqual(segment["sensor_status"], "configured")
        self.assertIn("inferred", segment["provenance"])


class CompareCoverageTests(unittest.TestCase):
    def test_gained_lost_changed(self):
        before = analyze_coverage(rules=copy.deepcopy(BUILTIN_RULES))
        run = validate_rules(copy.deepcopy(BUILTIN_RULES))
        after = analyze_coverage(
            rules=copy.deepcopy(BUILTIN_RULES), validation_run=run
        )
        comparison = compare_coverage(before, after)
        self.assertEqual(comparison["summary"]["gained"], 20)
        self.assertEqual(comparison["summary"]["lost"], 0)
        self.assertEqual(comparison["summary"]["validated_delta"], 20)
        gained = {item["technique"] for item in comparison["gained"]}
        self.assertIn("T1110", gained)
        self.assertNotIn("T1497", gained)
        reverse = compare_coverage(after, before)
        self.assertEqual(reverse["summary"]["lost"], 20)
        self.assertEqual(reverse["summary"]["gained"], 0)

    def test_compare_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            compare_coverage({}, analyze_coverage())


if __name__ == "__main__":
    unittest.main()
