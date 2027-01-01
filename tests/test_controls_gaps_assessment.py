"""Controls, gaps and assessment: honest pass/fail/unknown."""

import unittest
from types import SimpleNamespace

try:
    import helpers  # noqa: F401  (sets up sys.path)
except ModuleNotFoundError:  # run as tests.test_* from repo root
    from tests import helpers  # noqa: F401
from soc.assessment import assessment_markdown, build_assessment
from soc.controls import control_catalogue, evaluate_controls
from soc.gaps import analyze_gaps
from soc.mode import LabConfig

NOW = "2026-01-01T12:00:00+00:00"


def coverage(**overrides):
    base = {
        "matrix": [
            {"technique": "T1110", "name": "Brute Force",
             "status": "blind", "configured": False,
             "validated": False, "telemetry_missing": False,
             "evidence_basis": "no enabled rule",
             "gap_reason": "no rule written yet"},
            {"technique": "T1046", "name": "Network Service "
             "Discovery", "status": "telemetry_missing",
             "configured": True, "validated": False,
             "telemetry_missing": True,
             "missing_telemetry": ["zeek", "suricata"],
             "configured_telemetry": ["zeek"],
             "evidence_basis": "rule exists, no telemetry"},
            {"technique": "T1059", "name": "Command Interpreter",
             "status": "validated", "configured": True,
             "validated": True, "telemetry_missing": False,
             "evidence_basis": "synthetic validation tp=2"},
        ],
        "summary": {"total": 3, "validated": 1, "configured": 0,
                    "blind": 1, "telemetry_missing": 1},
        "endpoint_coverage": [
            {"asset_id": "asset-victim", "role": "victim",
             "agent_status": "observed",
             "last_seen": "2026-01-01T11:59:00+00:00",
             "provenance": "endpoint records observed"},
            {"asset_id": "asset-monitor", "role": "monitor",
             "agent_status": "stale",
             "last_seen": "2025-12-30T11:59:00+00:00",
             "provenance": "newest record is old"},
            {"asset_id": "asset-attacker", "role": "attacker",
             "agent_status": "configured", "last_seen": None,
             "provenance": "registered, no records"},
            {"asset_id": "asset-blue", "role": "blue_team",
             "agent_status": "unknown", "last_seen": None,
             "provenance": "no information"},
        ],
        "network_coverage": [
            {"segment": "exercise", "sensor_status": "observed",
             "last_seen": "2026-01-01T11:59:00+00:00",
             "provenance": "network records observed"},
            {"segment": "soc", "sensor_status": "configured",
             "last_seen": None,
             "provenance": "sensor listed, no records"},
        ],
        "observed_telemetry": ["wazuh", "zeek"],
        "configured_telemetry": ["wazuh", "zeek"],
    }
    base.update(overrides)
    return base


def lab_config_dict(**overrides):
    config = {
        "mode": "laboratory",
        "security": {
            "mfa_required_roles": ["admin", "blue_team"],
            "session_idle_minutes": 30,
            "session_absolute_hours": 12,
        },
        "ingestion": {"sources": [
            {"name": "wazuh-file", "format": "json",
             "path": "logs/wazuh.json"}]},
        "isolation": {
            "verified_by": "lab lead",
            "verified_at": "2026-01-01",
            "checks": {"no_internet": True},
            "complete": True,
        },
    }
    config.update(overrides)
    return config


class StubPlatform:
    def __init__(self, demo=()):
        self._demo = list(demo)

    def has_demo_credentials(self):
        return list(self._demo)

    def list_assets(self, instance_id=None):
        return [{"asset_id": "asset-victim", "role": "victim"}]


def by_id(result):
    return {c["check_id"]: c for c in result["checks"]}


class ControlsTest(unittest.TestCase):
    def test_no_inputs_are_unknown_not_pass(self):
        result = evaluate_controls(now=NOW)
        checks = by_id(result)
        self.assertEqual(
            checks["endpoint_monitoring:unknown"]["status"],
            "unknown")
        self.assertEqual(
            checks["network_monitoring:unknown"]["status"],
            "unknown")
        self.assertEqual(
            checks["authentication:mfa_required_roles"]["status"],
            "unknown")
        self.assertEqual(
            checks["authentication:demo_users_absent"]["status"],
            "unknown")
        self.assertEqual(
            checks["firewall:allowed_paths"]["status"], "unknown")
        self.assertEqual(
            checks["logging:ingestion_heartbeat"]["status"],
            "unknown")
        self.assertEqual(
            checks["logging:telemetry_sources_observed"]
            ["status"], "unknown")
        # Code-behaviour checks still pass with cited evidence.
        self.assertEqual(
            checks["authentication:login_throttling"]["status"],
            "pass")
        self.assertIn("10 failed logins",
                      checks["authentication:login_throttling"]
                      ["observed"])
        self.assertEqual(
            checks["logging:retention_policy"]["status"], "pass")
        for check in result["checks"]:
            self.assertIn(check["status"],
                          ("pass", "fail", "unknown"))
            self.assertTrue(check["expected"])
            self.assertTrue(check["observed"])
            self.assertTrue(check["evidence"])
        summary = result["summary"]
        self.assertEqual(
            summary["pass"] + summary["fail"]
            + summary["unknown"], summary["total"])
        self.assertEqual(result["mode"], "development")

    def test_monitoring_statuses(self):
        result = evaluate_controls(coverage=coverage(), now=NOW)
        checks = by_id(result)
        self.assertEqual(
            checks["endpoint_monitoring:victim"]["status"],
            "pass")
        self.assertEqual(
            checks["endpoint_monitoring:monitor"]["status"],
            "fail")
        configured = checks["endpoint_monitoring:attacker"]
        self.assertEqual(configured["status"], "unknown")
        self.assertIn("configured not observed",
                      configured["evidence"])
        self.assertEqual(
            checks["endpoint_monitoring:blue_team"]["status"],
            "unknown")
        self.assertEqual(
            checks["network_monitoring:exercise"]["status"],
            "pass")
        self.assertEqual(
            checks["network_monitoring:soc"]["status"], "unknown")
        self.assertEqual(
            checks["logging:telemetry_sources_observed"]
            ["status"], "pass")

    def test_telemetry_one_side_only_fails(self):
        result = evaluate_controls(
            coverage=coverage(observed_telemetry=["wazuh"]),
            now=NOW)
        check = by_id(result)[
            "logging:telemetry_sources_observed"]
        self.assertEqual(check["status"], "fail")
        self.assertIn("network", check["observed"])

    def test_laboratory_rules_fail_closed(self):
        config = lab_config_dict(
            security={"mfa_required_roles": [],
                      "session_idle_minutes": 30,
                      "session_absolute_hours": 12},
            ingestion={"sources": []},
            isolation={"verified_by": None,
                       "verified_at": None, "checks": {},
                       "complete": False})
        result = evaluate_controls(
            config=config, platform=StubPlatform(demo=["admin"]),
            mode="laboratory", now=NOW)
        checks = by_id(result)
        self.assertEqual(result["mode"], "laboratory")
        self.assertEqual(
            checks["authentication:mfa_required_roles"]["status"],
            "fail")
        self.assertEqual(
            checks["authentication:demo_users_absent"]["status"],
            "fail")
        self.assertEqual(
            checks["logging:ingestion_sources_configured"]
            ["status"], "fail")
        self.assertEqual(
            checks["firewall:isolation_attestation"]["status"],
            "fail")
        self.assertEqual(
            checks["authentication:session_timeouts"]["status"],
            "pass")

    def test_development_demo_and_mfa_are_unknown(self):
        config = lab_config_dict(
            mode="development",
            security={"mfa_required_roles": [],
                      "session_idle_minutes": 9999,
                      "session_absolute_hours": 12},
            ingestion={"sources": []},
            isolation={"complete": False})
        result = evaluate_controls(
            config=config, platform=StubPlatform(demo=["admin"]),
            mode="development", now=NOW)
        checks = by_id(result)
        self.assertEqual(
            checks["authentication:mfa_required_roles"]["status"],
            "unknown")
        demo = checks["authentication:demo_users_absent"]
        self.assertEqual(demo["status"], "unknown")
        self.assertIn("demo", demo["observed"])
        self.assertEqual(
            checks["authentication:session_timeouts"]["status"],
            "unknown")
        self.assertEqual(
            checks["logging:ingestion_sources_configured"]
            ["status"], "unknown")
        self.assertEqual(
            checks["firewall:isolation_attestation"]["status"],
            "unknown")

    def test_lab_config_object_and_demo_absent_pass(self):
        config = LabConfig.from_dict({
            "mode": "laboratory",
            "security": {"mfa_required_roles": ["admin"]},
            "ingestion": {"sources": [
                {"name": "zeek-file", "format": "zeek",
                 "path": "logs/conn.log"}]},
        })
        result = evaluate_controls(
            config=config, platform=StubPlatform(),
            mode="development", now=NOW)
        checks = by_id(result)
        # Laboratory config is never judged by development rules.
        self.assertEqual(result["mode"], "laboratory")
        self.assertEqual(
            checks["authentication:mfa_required_roles"]["status"],
            "pass")
        self.assertEqual(
            checks["authentication:demo_users_absent"]["status"],
            "pass")
        self.assertEqual(
            checks["logging:ingestion_sources_configured"]
            ["status"], "pass")
        # Isolation was not attested in the object config.
        self.assertEqual(
            checks["firewall:isolation_attestation"]["status"],
            "fail")

    def test_firewall_violation_and_clean_paths(self):
        twin = {"edges": [
            {"source_role": "attacker", "target_role": "victim",
             "kind": "configured_and_observed",
             "configured": True, "observed": True},
            {"source_role": "victim", "target_role": "monitor",
             "kind": "configured", "configured": True,
             "observed": False},
            {"source_role": "attacker", "target_role": "monitor",
             "kind": "observed", "configured": False,
             "observed": True},
            {"source_role": "monitor", "target_role": "victim",
             "kind": "inferred", "configured": False,
             "observed": False, "inferred": True},
        ]}
        result = evaluate_controls(twin=twin, now=NOW)
        check = by_id(result)["firewall:allowed_paths"]
        self.assertEqual(check["status"], "fail")
        self.assertIn("attacker -> monitor", check["observed"])

        twin["edges"] = twin["edges"][:2] + [
            {"source_role": "victim", "target_role": "monitor",
             "kind": "configured_and_observed",
             "configured": True, "observed": True}]
        result = evaluate_controls(twin=twin, now=NOW)
        self.assertEqual(
            by_id(result)["firewall:allowed_paths"]["status"],
            "pass")

        # Configured only, no observed traffic: unknown.
        twin["edges"] = [
            {"source_role": "attacker", "target_role": "victim",
             "kind": "configured", "configured": True,
             "observed": False}]
        result = evaluate_controls(twin=twin, now=NOW)
        self.assertEqual(
            by_id(result)["firewall:allowed_paths"]["status"],
            "unknown")

    def test_ingestion_heartbeat_fresh_stale_and_down(self):
        fresh = [{"name": "wazuh-file", "state": "ok",
                  "last_poll": "2026-01-01T11:59:30+00:00"}]
        result = evaluate_controls(
            ingestion_status=fresh, now=NOW)
        self.assertEqual(
            by_id(result)["logging:ingestion_heartbeat"]
            ["status"], "pass")

        stale = [{"name": "wazuh-file", "state": "ok",
                  "last_poll": "2026-01-01T10:00:00+00:00"}]
        result = evaluate_controls(
            ingestion_status=stale, now=NOW)
        self.assertEqual(
            by_id(result)["logging:ingestion_heartbeat"]
            ["status"], "fail")

        health = {"status": "down", "sources": [
            {"name": "zeek-file", "state": "unavailable",
             "last_poll": None}]}
        result = evaluate_controls(
            ingestion_status=health, now=NOW)
        self.assertEqual(
            by_id(result)["logging:ingestion_heartbeat"]
            ["status"], "fail")

        no_time = [{"name": "wazuh-file", "state": "ok",
                    "last_poll": None}]
        result = evaluate_controls(
            ingestion_status=no_time, now=NOW)
        self.assertEqual(
            by_id(result)["logging:ingestion_heartbeat"]
            ["status"], "unknown")

    def test_catalogue_and_effectiveness(self):
        catalogue = control_catalogue()
        categories = {row["category"] for row in catalogue}
        self.assertEqual(categories, {
            "endpoint_monitoring", "network_monitoring",
            "authentication", "firewall", "logging"})
        result = evaluate_controls(
            coverage=coverage(), config=lab_config_dict(),
            platform=StubPlatform(), mode="laboratory", now=NOW)
        summary = result["summary"]
        decided = summary["pass"] + summary["fail"]
        self.assertAlmostEqual(
            summary["effectiveness_percent"],
            round(100.0 * summary["pass"] / decided, 1))


class GapsTest(unittest.TestCase):
    def test_categories_and_priority(self):
        controls = evaluate_controls(
            coverage=coverage(), config=lab_config_dict(
                security={"mfa_required_roles": [],
                          "session_idle_minutes": 30,
                          "session_absolute_hours": 12}),
            platform=StubPlatform(), mode="laboratory", now=NOW)
        records = [
            {"kind": "security_alert", "alert_id": "alert-1",
             "evidence_event_ids": []},
            {"kind": "security_alert", "alert_id": "alert-2",
             "evidence_event_ids": ["event-1"]},
            {"incident_id": "incident-1", "alert_id": None},
            {"incident_id": "incident-2", "alert_id": "alert-2"},
        ]
        validation = {"per_rule": {
            "rule-a": {"fn": 2, "tp": 3, "technique": "T1059"},
            "rule-b": {"fn": 0, "tp": 5, "technique": "T1110"},
        }}
        bas = [
            {"name": "sim-one", "technique": "T1046",
             "expected": True, "generated": False},
            {"name": "sim-two", "status": "detected"},
        ]
        result = analyze_gaps(
            coverage=coverage(), controls=controls,
            records=records, validation_run=validation,
            bas_results=bas)
        categories = {g["category"] for g in result["gaps"]}
        self.assertEqual(categories, {
            "missing_rule", "telemetry_missing",
            "unavailable_agent", "insufficient_evidence",
            "missed_alert", "control_failure"})
        severities = [g["severity"] for g in result["gaps"]]
        rank = {"high": 0, "medium": 1, "low": 2}
        self.assertEqual(
            severities,
            sorted(severities, key=lambda s: rank[s]))
        self.assertEqual(result["summary"]["total"],
                         len(result["gaps"]))
        self.assertEqual(
            sum(result["summary"]["by_category"].values()),
            len(result["gaps"]))
        blind = next(g for g in result["gaps"]
                     if g["category"] == "missing_rule")
        self.assertEqual(blind["technique"], "T1110")
        self.assertIn("no rule written yet", blind["detail"])
        self.assertIn("detection_coverage",
                      blind["recommendation"])
        missed = [g for g in result["gaps"]
                  if g["category"] == "missed_alert"]
        self.assertEqual(len(missed), 2)
        evidence_gaps = [g for g in result["gaps"]
                         if g["category"]
                         == "insufficient_evidence"]
        self.assertEqual(len(evidence_gaps), 2)
        for gap in result["gaps"]:
            self.assertTrue(gap["evidence"])
            self.assertTrue(gap["recommendation"])

    def test_no_inputs_no_gaps_but_notes_say_unknown(self):
        result = analyze_gaps()
        self.assertEqual(result["gaps"], [])
        self.assertEqual(result["summary"]["total"], 0)
        self.assertTrue(any("not supplied" in note
                            for note in result["notes"]))

    def test_bas_result_shape_from_soc_bas(self):
        # soc.bas results: missed is a rule list, status fail.
        bas = [{
            "simulation_id": "BAS-T1046", "technique": "T1046",
            "expected_alerts": ["rule-scan"],
            "generated_alerts": [], "missed": ["rule-scan"],
            "status": "fail", "synthetic": True,
        }, {
            "simulation_id": "BAS-T1110", "technique": "T1110",
            "expected_alerts": ["rule-brute"],
            "generated_alerts": ["rule-brute"], "missed": [],
            "status": "pass", "synthetic": True,
        }]
        result = analyze_gaps(bas_results=bas)
        self.assertEqual(len(result["gaps"]), 1)
        gap = result["gaps"][0]
        self.assertEqual(gap["category"], "missed_alert")
        self.assertEqual(gap["technique"], "T1046")
        self.assertIn("rule-scan", gap["evidence"][0])

    def test_twin_stale_node_gap_without_coverage(self):
        twin = {"nodes": [
            {"id": "node-victim", "role": "victim",
             "provenance": "stale",
             "last_seen": "2025-12-31T00:00:00+00:00"},
            {"id": "node-monitor", "role": "monitor",
             "provenance": "observed"},
        ]}
        result = analyze_gaps(twin=twin)
        self.assertEqual(len(result["gaps"]), 1)
        self.assertEqual(result["gaps"][0]["category"],
                         "unavailable_agent")
        self.assertEqual(result["gaps"][0]["severity"], "high")


class AssessmentTest(unittest.TestCase):
    def inputs(self):
        controls = evaluate_controls(
            coverage=coverage(), config=lab_config_dict(),
            platform=StubPlatform(), mode="laboratory", now=NOW)
        gaps = analyze_gaps(coverage=coverage(),
                            controls=controls)
        posture = {
            "range": {"score": 62.5,
                      "confidence_percent": 55.0,
                      "score_range": [40.0, 80.0],
                      "components": {}},
            "assets": [
                {"asset_id": "asset-victim", "role": "victim",
                 "score": 80.0, "confidence_percent": 70.0,
                 "score_range": [65.0, 90.0], "components": {}},
            ],
        }
        history = [
            {"generated_at": "2026-01-01T10:00:00+00:00",
             "totals": {"tp": 5, "fp": 1, "fn": 2, "tn": 9}},
            {"generated_at": "2026-01-01T11:00:00+00:00",
             "totals": {"tp": 7, "fp": 1, "fn": 1, "tn": 9}},
        ]
        evidence = [
            {"evidence_id": "ev-1", "name": "capture.pcap"},
            {"evidence_id": "ev-2", "name": "notes.txt",
             "integrity_status": "verified"},
            {"evidence_id": "ev-3", "name": "image.dd",
             "status": "registered"},
        ]
        return controls, gaps, posture, history, evidence

    def test_range_assessment_and_markdown(self):
        controls, gaps, posture, history, evidence = \
            self.inputs()
        report = build_assessment(
            "range", coverage=coverage(), controls=controls,
            posture=posture, gaps=gaps,
            validation_history=history, evidence=evidence,
            mode="laboratory")
        self.assertEqual(report["scope"], "range")
        self.assertEqual(report["posture"]["score"], 62.5)
        self.assertEqual(
            report["posture"]["confidence_percent"], 55.0)
        self.assertEqual(report["validation"]["runs"], 2)
        self.assertEqual(
            report["validation"]["latest_totals"]["tp"], 7)
        self.assertIn("T1110",
                      report["coverage"]["blind_techniques"])
        items = {i["evidence_id"]: i
                 for i in report["evidence"]["items"]}
        self.assertEqual(
            items["ev-1"]["integrity_status"],
            "unknown — not verified in this report")
        self.assertEqual(items["ev-2"]["integrity_status"],
                         "verified")
        # A registration status is not an integrity status.
        self.assertEqual(
            items["ev-3"]["integrity_status"],
            "unknown — not verified in this report")
        text = assessment_markdown(report)
        self.assertIn("# Security assessment (range)", text)
        self.assertIn("## Limitations", text)
        self.assertIn("Synthetic validation is not "
                      "real-world proof", text)
        self.assertIn("Configured is not validated", text)
        self.assertIn("not verified in this report", text)
        self.assertIn("| Score | 62.5 |", text)

    def test_asset_scope_filters_and_uses_asset_posture(self):
        controls, gaps, posture, history, evidence = \
            self.inputs()
        report = build_assessment(
            "asset", asset_id="asset-victim",
            coverage=coverage(), controls=controls,
            posture=posture, gaps=gaps, evidence=evidence)
        self.assertEqual(report["asset_role"], "victim")
        self.assertEqual(report["posture"]["score"], 80.0)
        rows = report["coverage"]["endpoint_coverage"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["role"], "victim")
        text = assessment_markdown(report)
        self.assertIn("asset-victim", text)

    def test_asset_scope_without_asset_rows_says_range_level(
            self):
        report = build_assessment(
            "asset", asset_id="asset-missing",
            coverage=coverage())
        self.assertTrue(any(
            "range-level" in note
            for note in report["scope_notes"]))
        self.assertEqual(report["posture"]["score"], None)
        self.assertEqual(report["controls"]["status"],
                         "unknown")
        self.assertEqual(report["gaps"]["status"], "unknown")
        self.assertEqual(report["evidence"]["status"],
                         "unknown")

    def test_exercise_scope_and_validation_of_scope(self):
        report = build_assessment(
            "exercise", exercise_id="EX-001",
            coverage=coverage())
        self.assertEqual(report["exercise_id"], "EX-001")
        self.assertIn("EX-001",
                      assessment_markdown(report))
        with self.assertRaises(ValueError):
            build_assessment("asset")
        with self.assertRaises(ValueError):
            build_assessment("exercise")
        with self.assertRaises(ValueError):
            build_assessment("planet")

    def test_object_style_inputs(self):
        # Controls/gaps may arrive as objects, not only dicts.
        controls = SimpleNamespace(
            checks=[{"check_id": "x", "status": "fail",
                     "title": "Example", "expected": "a",
                     "observed": "b", "evidence": ["e"]}],
            summary={"pass": 0, "fail": 1, "unknown": 0,
                     "total": 1, "effectiveness_percent": 0.0},
            mode="development")
        report = build_assessment("range", controls=controls)
        self.assertEqual(
            len(report["controls"]["failed_checks"]), 1)


if __name__ == "__main__":
    unittest.main()
