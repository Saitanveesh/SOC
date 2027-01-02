"""Incident analysis tests: correlation, conflicts, gate honesty."""

import unittest

try:
    import helpers  # noqa: F401
except ModuleNotFoundError:
    from tests import helpers  # noqa: F401
from soc.evidence_model import sha256_text
from soc.incident_analysis import (
    affected_assets, alternative_explanations, analyze_incident,
    chronology, classify_findings, consolidate_duplicate_alerts,
    correlate, evidence_confidence, find_conflicting_evidence,
    impact_assessment, reconstruction_claim, root_cause_hypotheses,
)

ORIGINAL = "Failed password for fictional-user from 192.0.2.10"


def event(event_id, timestamp, **fields):
    base = {"kind": "endpoint_event", "event_id": event_id,
            "exercise_id": "EX-TEST-001", "timestamp": timestamp,
            "role": "victim", "source": "wazuh",
            "event_type": "authentication_failure",
            "summary": "Synthetic authentication failure",
            "severity": "medium", "user": "fictional-user"}
    base.update(fields)
    return base


def alert(alert_id, timestamp, **fields):
    base = {"kind": "security_alert", "alert_id": alert_id,
            "exercise_id": "EX-TEST-001", "timestamp": timestamp,
            "role": "victim", "source": "detection",
            "title": "[RULE-1] Brute force (MITRE T1110)",
            "severity": "high", "evidence_event_ids": []}
    base.update(fields)
    return base


def sample_records():
    return [
        event("E1", "2026-01-01T10:00:00+00:00"),
        event("E2", "2026-01-01T10:01:00+00:00"),
        {"kind": "network_event", "event_id": "N1",
         "exercise_id": "EX-TEST-001",
         "timestamp": "2026-01-01T10:02:00+00:00",
         "source_role": "attacker", "destination_role": "victim",
         "source": "suricata", "severity": "high",
         "summary": "Synthetic network event"},
        alert("A1", "2026-01-01T10:03:00+00:00",
              evidence_event_ids=["E1", "E2"]),
        event("E3", "2026-01-01T10:04:00+00:00", role="monitor",
              source="linux", event_type="process_create"),
    ]


class ChronologyAndCorrelationTests(unittest.TestCase):
    def test_chronology_multisource_sorted_gaps(self):
        records = sample_records()[::-1] + [
            {"kind": "endpoint_event", "event_id": "E9",
             "source": "wazuh", "summary": "no timestamp"}]
        result = chronology(records)
        stamps = [e["timestamp"] for e in result["entries"]
                  if e["timestamp"]]
        self.assertEqual(stamps, sorted(stamps))
        self.assertEqual(result["entries"][-1]["record_id"], "E9")
        self.assertTrue(result["entries"][-1]["timestamp_missing"])
        self.assertEqual(result["untimestamped_count"], 1)
        self.assertIn("suricata", result["sources"])
        self.assertEqual(result["duration_seconds"], 240)

    def test_correlate_cross_system_with_basis(self):
        result = correlate(sample_records(), window_seconds=600)
        self.assertEqual(result["group_count"], 1)
        group = result["groups"][0]
        self.assertTrue(group["cross_system"])
        self.assertIn("victim", group["assets"])
        self.assertIn("T1110", group["techniques"])
        bases = " ".join(link["basis"] for link in group["links"])
        self.assertIn("cites E1 as evidence", bases)
        confirmed = [l for l in group["links"]
                     if l["classification"] == "confirmed"]
        inferred = [l for l in group["links"]
                    if l["classification"] == "inferred"]
        self.assertTrue(confirmed)
        self.assertTrue(inferred)
        with self.assertRaises(ValueError):
            correlate([], window_seconds=-1)


class DuplicateAlertTests(unittest.TestCase):
    def test_same_asset_technique_window_consolidated(self):
        alerts = [
            alert("A1", "2026-01-01T10:00:00+00:00"),
            alert("A2", "2026-01-01T10:05:00+00:00",
                  severity="critical"),
            alert("A3", "2026-01-01T12:00:00+00:00"),
            alert("A4", "2026-01-01T10:06:00+00:00", role="monitor"),
        ]
        result = consolidate_duplicate_alerts(alerts,
                                              window_seconds=900)
        merged = next(c for c in result["consolidated"]
                      if c["count"] == 2)
        self.assertEqual(merged["alert_ids"], ["A1", "A2"])
        self.assertEqual(merged["max_severity"], "critical")
        self.assertEqual(result["duplicates_merged"], 1)
        # A3 is outside the window; A4 is a different asset.
        self.assertEqual(result["consolidated_count"], 3)

    def test_ungroupable_alerts_not_merged(self):
        alerts = [
            alert("A1", "2026-01-01T10:00:00+00:00", role=None,
                  title="no technique here"),
            alert("A2", "2026-01-01T10:01:00+00:00", role=None,
                  title="no technique here"),
        ]
        result = consolidate_duplicate_alerts(alerts)
        self.assertEqual(result["consolidated_count"], 0)
        self.assertEqual(len(result["ungroupable"]), 2)
        self.assertIn("missing", result["ungroupable"][0]["reason"])


class ConflictAssetImpactTests(unittest.TestCase):
    def test_conflicting_fields_and_hash(self):
        records = [
            event("E1", "2026-01-01T10:00:00+00:00",
                  severity="high", sha256=sha256_text(ORIGINAL)),
            event("E1", "2026-01-01T10:00:00+00:00",
                  severity="low", source="linux",
                  sha256=sha256_text("different original")),
            event("E2", "2026-01-01T10:01:00+00:00"),
        ]
        result = find_conflicting_evidence(records)
        fields = {c["field"] for c in result["conflicts"]}
        self.assertIn("severity", fields)
        self.assertIn("sha256", fields)
        hash_conflict = next(c for c in result["conflicts"]
                             if c["field"] == "sha256")
        self.assertEqual(hash_conflict["severity"], "critical")
        self.assertEqual(
            find_conflicting_evidence(sample_records())
            ["conflict_count"], 0)

    def test_affected_assets_and_impact_explained(self):
        records = sample_records()
        assets = affected_assets(records)
        victim = next(a for a in assets["assets"]
                      if a["asset"] == "victim")
        self.assertGreaterEqual(victim["record_count"], 3)
        self.assertIn("T1110", victim["techniques"])
        impact = impact_assessment(records)
        self.assertIn(impact["level"],
                      ("low", "medium", "high", "critical"))
        self.assertTrue(impact["factors"])
        self.assertEqual(impact_assessment([])["level"], "unknown")


class ConfidenceAndClassificationTests(unittest.TestCase):
    def test_confidence_factors_explained(self):
        record = event("E1", "2026-01-01T10:00:00+00:00",
                       original_text=ORIGINAL,
                       original_sha256=sha256_text(ORIGINAL))
        result = evidence_confidence(record, sample_records())
        self.assertGreaterEqual(result["score"], 0.7)
        self.assertEqual(result["level"], "high")
        factors = {f["factor"] for f in result["factors"]}
        self.assertIn("verified_original", factors)
        self.assertIn("direct_telemetry", factors)

    def test_hash_mismatch_and_synthetic_penalised(self):
        record = event("E1", "2026-01-01T10:00:00+00:00",
                       original_text=ORIGINAL,
                       original_sha256=sha256_text("other"),
                       synthetic=True)
        result = evidence_confidence(record)
        factors = {f["factor"]: f["delta"] for f in result["factors"]}
        self.assertLess(factors["hash_mismatch"], 0)
        self.assertLess(factors["synthetic"], 0)

    def test_classification_confirmed_inferred_unknown(self):
        records = sample_records() + [
            {"kind": "endpoint_event", "event_id": "EX",
             "summary": "mystery record"}]
        result = classify_findings(records)
        self.assertGreaterEqual(result["counts"]["confirmed"], 3)
        # The detection alert is inferred, never confirmed.
        inferred_ids = {e["record_id"] for e in result["inferred"]}
        self.assertIn("A1", inferred_ids)
        self.assertEqual(result["counts"]["unknown"], 1)


class HypothesisTests(unittest.TestCase):
    def test_generated_hypotheses_ranked_with_evidence(self):
        records = sample_records() + [
            event("E4", "2026-01-01T10:05:00+00:00",
                  event_type="authentication_success",
                  summary="Successful login after failures")]
        result = root_cause_hypotheses(records)
        self.assertTrue(result["generated_from_patterns"])
        top = result["hypotheses"][0]
        self.assertEqual(top["rank"], 1)
        self.assertIn("E1", top["supporting_evidence_ids"])
        statements = " ".join(h["statement"]
                              for h in result["hypotheses"])
        self.assertIn("Credential guessing", statements)

    def test_supplied_hypotheses_scored_and_contradictions(self):
        records = sample_records()
        result = root_cause_hypotheses(records, [
            {"id": "h-weak", "statement": "Weak explanation",
             "supporting_evidence_ids": ["A1"],
             "contradicting_evidence_ids": ["E1", "E2"]},
            {"id": "h-strong", "statement": "Strong explanation",
             "supporting_evidence_ids": ["E1", "E2", "N1"],
             "contradicting_evidence_ids": ["ghost-id"]},
        ])
        self.assertFalse(result["generated_from_patterns"])
        strong, weak = result["hypotheses"]
        self.assertEqual(strong["id"], "h-strong")
        self.assertEqual(strong["classification"], "confirmed")
        self.assertEqual(strong["unknown_evidence_ids"], ["ghost-id"])
        self.assertLess(weak["score"], strong["score"])
        self.assertEqual(weak["contradicting_evidence_ids"],
                         ["E1", "E2"])
        with self.assertRaises(ValueError):
            root_cause_hypotheses(records, [{"supporting": []}])

    def test_alternative_explanations_present(self):
        result = alternative_explanations(sample_records())
        ids = {a["id"] for a in result["alternatives"]}
        self.assertIn("alternative-authorized-activity", ids)
        self.assertIn("alternative-sensor-or-clock-error", ids)
        for alternative in result["alternatives"]:
            self.assertTrue(alternative["check"])


def complete_records():
    return sample_records() + [
        {"kind": "incident", "incident_id": "INC-1",
         "exercise_id": "EX-TEST-001",
         "timestamp": "2026-01-01T10:10:00+00:00",
         "summary": "Synthetic incident"},
        {"kind": "evidence", "evidence_id": "EV-1",
         "timestamp": "2026-01-01T10:11:00+00:00",
         "original_text": ORIGINAL,
         "original_sha256": sha256_text(ORIGINAL)},
        {"kind": "analyst_decision", "id": "D1",
         "timestamp": "2026-01-01T10:12:00+00:00",
         "decision": "contain the victim role"},
        {"kind": "response", "id": "R1",
         "timestamp": "2026-01-01T10:13:00+00:00",
         "response_action": "isolated by the lab operator"},
        {"kind": "recovery", "id": "REC1",
         "timestamp": "2026-01-01T11:00:00+00:00",
         "recovery_status": "recovered"},
        {"kind": "retest", "id": "RT1",
         "timestamp": "2026-01-01T11:30:00+00:00",
         "retest_result": "passed"},
    ]


class ReconstructionGateTests(unittest.TestCase):
    def test_incomplete_never_claims_fully_reconstructed(self):
        result = reconstruction_claim(sample_records())
        self.assertEqual(result["status"], "incomplete")
        self.assertNotIn("fully reconstructed", result["claim"])
        missing = {m["key"]
                   for m in result["missing_essential_evidence"]}
        self.assertIn("hashed_evidence", missing)
        self.assertIn("retest", missing)
        self.assertIn("incident_record", missing)
        self.assertLess(result["completeness_ratio"], 1.0)
        empty = reconstruction_claim([])
        self.assertEqual(empty["status"], "incomplete")
        self.assertEqual(empty["completeness_ratio"], 0.0)

    def test_complete_only_when_all_essential_present(self):
        result = reconstruction_claim(complete_records())
        self.assertEqual(result["status"], "fully_reconstructed")
        self.assertIn("fully reconstructed", result["claim"])
        self.assertEqual(result["missing_essential_evidence"], [])
        self.assertEqual(result["completeness_ratio"], 1.0)
        # Removing the retest alone closes the gate again.
        without = [r for r in complete_records()
                   if r.get("kind") != "retest"]
        gated = reconstruction_claim(without)
        self.assertEqual(gated["status"], "incomplete")
        self.assertEqual(
            [m["key"] for m in gated["missing_essential_evidence"]],
            ["retest"])

    def test_gate_accepts_graph_dict_and_custom_essential(self):
        graph = {"nodes": [
            {"id": "exp1", "type": "experiment",
             "attributes": {"exercise_id": "EX-1"}},
            {"id": "rt1", "type": "retest"}],
            "relationships": []}
        result = reconstruction_claim(
            graph, essential=["experiment_context", "retest"])
        self.assertEqual(result["status"], "fully_reconstructed")
        with self.assertRaises(ValueError):
            reconstruction_claim([], essential=["everything"])

    def test_analyze_incident_bundle(self):
        result = analyze_incident(complete_records())
        for key in ("chronology", "correlation", "duplicate_alerts",
                    "conflicting_evidence", "affected_assets",
                    "impact", "classification", "confidence",
                    "root_cause", "alternative_explanations",
                    "reconstruction"):
            self.assertIn(key, result)
        self.assertEqual(result["reconstruction"]["status"],
                         "fully_reconstructed")


if __name__ == "__main__":
    unittest.main()
