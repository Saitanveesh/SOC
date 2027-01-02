"""Independent integration QA for the research cycle (Agent 10).

Written from black-box probes of the real in-process HTTP API plus
hand-checked module behaviour, not from other agents' reports.
Tests named ``test_defect_dN_*`` are regression tests for defects
recorded in docs/qa-research-report.md; they FAIL against the
unfixed tree and should pass once the integration lead fixes the
source. The remaining tests pin behaviour verified correct during
QA (statistics hand-check, fairness, ground truth, telemetry hash,
evidence completeness, adaptive no-execution, twin labelling).
"""

import copy
import json
import math
import sqlite3
import statistics
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401
from soc.adaptive_intelligence import recommend_alternatives
from soc.comparative import check_fairness, get_configuration
from soc.demo import seed_demo
from soc.evidence_model import TRACE_STAGES, EvidenceGraph
from soc.research_export import redact_obj
from soc.server import SOCApplication
from soc.statistics_engine import paired_t_test
from soc.telemetry_resilience import dataset_hash, run_experiment
from soc.twin_analytics import what_if_analysis


class ResearchQaApiBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = str(Path(cls.tmp.name) / "soc.db")
        seed_demo(cls.db)
        cls.app = SOCApplication(cls.db)
        cls.cookies = {}
        for username in ("admin", "analyst", "viewer"):
            status, headers, _ = cls.raw(
                None, "POST", "/api/login",
                {"username": username,
                 "password": f"demo-{username}-change-me"})
            assert status == 200, username
            cls.cookies[username] = headers["Set-Cookie"].split(";")[0]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def raw(cls, username, method, path, body=None):
        headers = {"Content-Type": "application/json"}
        if username:
            headers["Cookie"] = cls.cookies[username]
        data = json.dumps(body).encode() if body is not None else b""
        return cls.app.handle(method, path, headers, data)

    @classmethod
    def call(cls, username, method, path, body=None):
        status, _headers, payload = cls.raw(
            username, method, path, body)
        return status, json.loads(payload) if payload else {}


class DefectRegressionTests(ResearchQaApiBase):
    """D1/D3/D4/D5 from docs/qa-research-report.md (fail pre-fix)."""

    def test_defect_d1_export_redacts_version_keyed_fields(self):
        # Planted via the real experiment API, read back through the
        # real export endpoint as the lowest role.
        secret = "QA-PLANTED-SECRET-4815"
        ip = "10.77.66.55"
        status, _ = self.call(
            "analyst", "POST", "/api/research/experiments", {
                "objective": "redaction probe",
                "hypothesis": "export is redacted",
                "configuration": "B",
                "baseline_configuration": "A",
                "scenario": "authentication_security",
                "os_version": f"Win password={secret} {ip}",
                "tool_versions": {
                    "wazuh": f"4.0 password={secret} {ip}"},
                "rule_versions": [
                    {"rule_id": "r1",
                     "version": f"1 password={secret}"}],
            })
        self.assertEqual(status, 201)
        status, _headers, payload = self.raw(
            "viewer", "GET", "/api/research/export?format=json")
        self.assertEqual(status, 200)
        text = payload.decode()
        self.assertNotIn(secret, text)
        self.assertNotIn(ip, text)

    def test_defect_d1_redact_obj_exempt_keys_do_not_leak(self):
        # Any key merely containing an exempt substring must not
        # exempt its whole subtree from redaction.
        for key in ("tool_versions", "os_version", "password_version",
                    "latest_test_result", "metric_note",
                    "status_detail"):
            out, _counts = redact_obj(
                {key: {"nested": "password=QA-SECRET-99 10.9.8.7"}
                 if key == "tool_versions"
                 else "password=QA-SECRET-99 10.9.8.7"})
            self.assertNotIn("QA-SECRET-99", json.dumps(out), key)
            self.assertNotIn("10.9.8.7", json.dumps(out), key)

    def test_defect_d3_unknown_or_inverted_configuration_refused(self):
        # Configuration A is the conventional baseline and B the
        # framework (plus named ablations); anything else, or an
        # inverted baseline, must not silently become a draft.
        for configuration, baseline in (("Z", "A"), ("B", "Z"),
                                        ("A", "B")):
            status, body = self.call(
                "analyst", "POST", "/api/research/experiments", {
                    "objective": "config probe",
                    "hypothesis": "only known configurations",
                    "configuration": configuration,
                    "baseline_configuration": baseline,
                    "scenario": "authentication_security",
                })
            self.assertEqual(
                status, 400,
                f"{configuration}/{baseline} accepted: {body}")

    def test_defect_d4_tampered_experiment_not_served_as_valid(self):
        status, body = self.call(
            "analyst", "POST", "/api/research/experiments", {
                "objective": "integrity probe",
                "hypothesis": "tampering is surfaced",
                "configuration": "B",
                "baseline_configuration": "A",
                "scenario": "authentication_security",
            })
        self.assertEqual(status, 201)
        experiment_id = body["experiment_id"]
        # Simulate a database-write attacker: drop the immutability
        # triggers and rewrite the stored version content.
        connection = sqlite3.connect(self.db)
        for (name,) in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='trigger'").fetchall():
            connection.execute(f"DROP TRIGGER {name}")
        row = connection.execute(
            "SELECT content_json FROM experiment_versions "
            "WHERE experiment_id=?", (experiment_id,)).fetchone()
        content = json.loads(row[0])
        content["objective"] = "TAMPERED OBJECTIVE"
        content["status"] = "completed"
        connection.execute(
            "UPDATE experiment_versions SET content_json=? "
            "WHERE experiment_id=?",
            (json.dumps(content), experiment_id))
        connection.commit()
        connection.close()
        # verify() does catch it...
        verdict = self.app.domain.experiments.verify(experiment_id)
        self.assertFalse(verdict["valid"])
        # ...so the workspace/export must not present it as a normal
        # completed experiment with no integrity flag.
        status, _headers, payload = self.raw(
            "viewer", "GET", "/api/research/workspace")
        self.assertEqual(status, 200)
        workspace = json.loads(payload)
        served = [e for e in workspace["experiments"]
                  if e["experiment_id"] == experiment_id]
        if served:
            entry = served[0]
            flagged = (
                entry.get("integrity_valid") is False
                or entry.get("valid") is False
                or bool(entry.get("integrity_failures"))
                or bool(entry.get("verification_failures")))
            self.assertTrue(
                flagged,
                "tampered experiment served without integrity flag")
        status, _headers, payload = self.raw(
            "viewer", "GET", "/api/research/export?format=json")
        self.assertNotIn(b"TAMPERED OBJECTIVE", payload)

    def test_defect_d5_viewer_workspace_has_no_raw_secrets(self):
        secret = "QA-WORKSPACE-SECRET-2718"
        status, _ = self.call(
            "analyst", "POST", "/api/research/experiments", {
                "objective": "workspace probe",
                "hypothesis": "lowest role sees no raw secrets",
                "configuration": "B",
                "baseline_configuration": "A",
                "scenario": "authentication_security",
                "hardware_config": {"password": secret,
                                    "ip_address": "10.77.66.56"},
            })
        self.assertEqual(status, 201)
        status, _headers, payload = self.raw(
            "viewer", "GET", "/api/research/workspace")
        self.assertEqual(status, 200)
        self.assertNotIn(secret.encode(), payload)
        self.assertNotIn(b"10.77.66.56", payload)


class VerifiedBehaviourTests(ResearchQaApiBase):
    """Behaviour independently verified correct during QA."""

    def test_ground_truth_role_source_and_compare_math(self):
        for username in ("analyst", "viewer"):
            for method, path, body in (
                    ("GET", "/api/research/ground-truth", None),
                    ("POST", "/api/research/ground-truth",
                     {"source": "instructor",
                      "payload": {"items": ["e1"]}}),
                    ("POST", "/api/research/ground-truth/compare",
                     {"gt_id": "x", "observed": []})):
                status, _ = self.call(username, method, path, body)
                self.assertEqual(status, 403, (username, method))
        for source in ("detection_engine", "Detection_Engine",
                       " detection_engine ", "siem", "wazuh_alerts"):
            status, _ = self.call(
                "admin", "POST", "/api/research/ground-truth", {
                    "source": source, "payload": {"items": ["e1"]}})
            self.assertEqual(status, 400, source)
        status, body = self.call(
            "admin", "POST", "/api/research/ground-truth", {
                "source": "instructor",
                "payload": {"items": ["e1", "e1", "e2"]}})
        self.assertEqual(status, 201, body)
        status, comparison = self.call(
            "admin", "POST", "/api/research/ground-truth/compare", {
                "gt_id": body["gt_id"],
                "observed": ["e1", "e1", "e3", "e3"]})
        self.assertEqual(status, 200, comparison)
        self.assertEqual(
            (comparison["tp"], comparison["fp"], comparison["fn"]),
            (1, 1, 1))
        self.assertEqual(comparison["precision"]["value"], 0.5)
        self.assertEqual(comparison["recall"]["value"], 0.5)

    def test_plots_are_svg_and_unknown_plot_404(self):
        for name in ("latency", "accuracy", "resources",
                     "comparative"):
            status, headers, payload = self.raw(
                "analyst", "GET", f"/api/research/plots/{name}.svg")
            self.assertEqual(status, 200, name)
            self.assertIn("image/svg+xml", headers["Content-Type"])
            self.assertIn(b"<svg", payload)
        status, _headers, _payload = self.raw(
            "analyst", "GET", "/api/research/plots/unknown.svg")
        self.assertEqual(status, 404)

    def test_statistics_hand_checked_paired_case(self):
        baseline = [10, 12, 11, 13, 12, 14, 11, 13]
        treatment = [12, 14, 14, 15, 15, 16, 13, 16]
        diffs = [t - b for b, t in zip(baseline, treatment)]
        mean = statistics.mean(diffs)              # 2.375
        sd = statistics.stdev(diffs)               # 0.517549...
        result = paired_t_test(baseline, treatment)
        self.assertAlmostEqual(result["mean_difference"], mean)
        self.assertAlmostEqual(result["sd_difference"], sd)
        self.assertAlmostEqual(
            result["t_statistic"], mean / (sd / math.sqrt(8)))
        self.assertAlmostEqual(
            result["cohen_dz"]["value"], mean / sd)
        # t critical, df=7, 95% two-sided, from standard tables.
        margin = 2.3646242516 * sd / math.sqrt(8)
        ci = result["mean_difference_ci"]
        self.assertAlmostEqual(ci["low"], mean - margin, places=6)
        self.assertAlmostEqual(ci["high"], mean + margin, places=6)
        # All 8 differences positive: exact two-sided p = 2/256.
        self.assertAlmostEqual(result["p_value"], 3.7492733507e-06,
                               delta=1e-12)

    def test_fairness_flags_weakened_baseline(self):
        def trial(configuration_id, **overrides):
            record = {
                "trial_id": f"t-{configuration_id}",
                "configuration_id": configuration_id,
                "scenario_id": "SC-1", "repetition": 1,
                "analyst_id": "AN-1",
                "dataset_hash": "a" * 64, "rules_hash": "b" * 64,
                "infrastructure_id": "PTI-01",
                "telemetry_ids": ["suricata", "wazuh"],
                "data_kind": "synthetic",
            }
            record.update(overrides)
            return record

        weakened = [c for c in get_configuration("A")["component_ids"]
                    if c != "correlation"]
        result = check_fairness([
            trial("A", component_ids=weakened),
            trial("B", component_ids=
                  get_configuration("B")["component_ids"])])
        self.assertFalse(result["fair"])
        failed = {c["check"] for c in result["checks"]
                  if not c["passed"]}
        self.assertIn("baseline_not_weakened", failed)
        fair = check_fairness([trial("A"), trial("B")])
        self.assertTrue(fair["fair"], fair["checks"])

    def test_telemetry_resilience_preserves_original(self):
        records = [{
            "id": f"r{i}",
            "timestamp": f"2027-01-01T00:{i:02d}:00Z",
            "source": "endpoint" if i % 2 else "network",
            "label": "malicious" if i % 3 == 0 else "benign",
        } for i in range(20)]
        original = copy.deepcopy(records)
        digest = dataset_hash(records)
        for config in (
                {"type": "missing_endpoint_records",
                 "fraction": 0.5, "seed": 7},
                {"type": "duplicates", "fraction": 0.5, "seed": 7},
                {"type": "out_of_order", "seed": 7}):
            result = run_experiment(records, config)
            self.assertTrue(result["original_preserved"], config)
            self.assertEqual(result["original_hash_before"], digest)
            self.assertEqual(result["original_hash_after"], digest)
            self.assertEqual(records, original)

    def test_evidence_completeness_gate(self):
        graph = EvidenceGraph()
        ids = []
        for index, stage in enumerate(TRACE_STAGES):
            node_id = f"n{index}"
            ids.append(node_id)
            graph.add_node(id=node_id, type=stage, title=stage)
        self.assertFalse(graph.completeness_report("n0")["complete"])
        for index in range(len(ids) - 1):
            graph.add_relationship(
                source_id=ids[index], target_id=ids[index + 1],
                type="leads_to", source="record", basis="linked",
                timestamp="2027-01-01T00:00:00Z")
        self.assertTrue(graph.completeness_report("n0")["complete"])
        # A direct experiment -> retest shortcut is not complete.
        shortcut = EvidenceGraph()
        shortcut.add_node(id="e", type="experiment", title="e")
        shortcut.add_node(id="r", type="retest", title="r")
        shortcut.add_relationship(
            source_id="e", target_id="r", type="leads_to",
            source="record", basis="x",
            timestamp="2027-01-01T00:00:00Z")
        self.assertFalse(shortcut.trace_chain("e")["complete"])

    def test_adaptive_recommendation_never_executes(self):
        context = {"severity": "critical", "category": "ransomware",
                   "confidence": 0.9, "evidence_strength": 0.9}
        before = copy.deepcopy(context)
        result = recommend_alternatives(context)
        self.assertFalse(result["executable"])
        self.assertIn("no execution", result["execution"])
        self.assertEqual(context, before)
        self.assertEqual(result, recommend_alternatives(context))
        privileged = [a for a in result["alternatives"]
                      if a["kind"] != "monitor_only"]
        self.assertTrue(all(a["authorization_required"]
                            for a in privileged))

    def test_twin_predicted_is_not_measured(self):
        state = {
            "entities": [
                {"id": "vm:app", "type": "vm", "status": "online"},
                {"id": "vm:db", "type": "vm", "status": "online"}],
            "relationships": [
                {"source_id": "vm:app", "target_id": "vm:db",
                 "type": "depends_on"}],
        }
        before = copy.deepcopy(state)
        result = what_if_analysis(
            state, [{"op": "isolate_vm", "entity_id": "vm:app"}],
            measured_state=state)
        self.assertFalse(result["predicted_is_measured"])
        self.assertEqual(result["measured"]["label"], "measured")
        self.assertFalse(result["measured"]["predicted"])
        self.assertIn("predicted_vs_measured", result)
        self.assertEqual(state, before)
        without = what_if_analysis(
            state, [{"op": "isolate_vm", "entity_id": "vm:app"}])
        self.assertIsNone(without["measured"])


if __name__ == "__main__":
    unittest.main()
