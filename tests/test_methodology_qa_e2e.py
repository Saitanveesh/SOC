"""Independent QA for the methodology-strengthening cycle.

Written from black-box probes of the new modules and the real
in-process HTTP API, not from other agents' reports. Tests named
``test_defect_dN_*`` are regression tests for defects recorded in
docs/qa-methodology-report.md; they FAIL against the tree as QA'd
and should pass once the integration lead fixes the source. The
remaining tests pin behaviour verified correct during QA
(collector immutability and hash-chain tamper detection, the
evaluation-only reference gate, cumulative component configs,
fairness hash mismatches, hand-checked benign/availability/kappa
metrics, protocol freeze/blinding/consent gates, negative-result
retention, pilot/final separation, reproducible export with the
standalone analysis script, and honest unavailable methodology
state in the workspace API).
"""

import ast
import copy
import dataclasses
import itertools
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.comparative import (
    ablation_matrix,
    baseline_weakening_check,
    check_component_config_comparison,
    check_fairness,
    component_config_hash,
    component_configurations,
    get_component_configuration,
    validate_component_config,
)
from soc.demo import seed_demo
from soc.evidence_collector import (
    AccessRefusedError,
    EvidenceCollector,
    EvidenceCollectorError,
)
from soc.methodology_metrics import (
    analyst_decision_consistency,
    availability_impact,
    false_alert_metrics,
)
from soc.research_export import (
    comparative_bar_svg,
    export_bundle,
    redact_obj,
    reproducible_export_bundle,
    verify_bundle,
    write_bundle,
)
from soc.research_protocol import (
    BlindingError,
    ProtocolGateError,
    ResearchProtocol,
    check_statistics_inputs,
    content_hash,
)
from soc.server import SOCApplication

ROOT = Path(__file__).resolve().parents[1]
HASH_CTX = {field: "a" * 64 for field in
            ("dataset_hash", "rules_hash", "telemetry_hash")}


def trial(config_id, trial_id, **overrides):
    row = {
        "trial_id": trial_id,
        "configuration_id": config_id,
        "scenario_id": "scenario-1",
        "repetition": 1,
        "dataset_hash": "a" * 64,
        "rules_hash": "b" * 64,
        "telemetry_hash": "c" * 64,
        "infrastructure_id": "lab-role-1",
        "telemetry_ids": ["monitor"],
        "data_kind": "synthetic",
    }
    row.update(overrides)
    return row


def paired_trials(**right_overrides):
    return [
        trial("conventional_siem", "t-left"),
        trial("complete_framework", "t-right", **right_overrides),
    ]


def fairness(trials):
    return check_fairness(
        trials, left_configuration="conventional_siem",
        right_configuration="complete_framework")


def make_protocol():
    protocol = ResearchProtocol(
        "proto-qa", "QA protocol", {"objective": "measure"},
        created_by="lead")
    protocol.record_analyst_experience(
        "analyst-1", years_experience=2, role="analyst")
    protocol.create_analyst_task(
        "task-1", analyst_id="analyst-1", description="investigate",
        participant_id="participant-1")
    return protocol


def export_dataset():
    rows = []
    for origin in ("pilot", "final"):
        for index, (base, treat) in enumerate(
                [(10, 12), (11, 14), (9, 11), (12, 15)]):
            rows.append({
                "record_id": f"{origin}-b{index}",
                "data_origin": origin, "metric": "detection_time",
                "condition": "baseline", "pair_id": f"p{index}",
                "value": base, "status": "ok",
                "note": "password=QA-SECRET-99 from 10.77.66.55",
            })
            rows.append({
                "record_id": f"{origin}-t{index}",
                "data_origin": origin, "metric": "detection_time",
                "condition": "treatment", "pair_id": f"p{index}",
                "value": treat,
                "status": "negative" if index == 0 else "ok",
            })
    rows.append({
        "record_id": "failed-1", "data_origin": "final",
        "metric": "detection_time", "condition": "baseline",
        "pair_id": "px", "value": 999, "status": "failed",
    })
    return rows


class WorkspaceApiBase(unittest.TestCase):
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
        status, _headers, payload = cls.raw(username, method, path, body)
        return status, json.loads(payload) if payload else {}


class DefectRegressionTests(WorkspaceApiBase):
    """D1-D12 from docs/qa-methodology-report.md (fail pre-fix)."""

    def test_defect_d1_blinded_mapping_recoverable_before_lock(self):
        # The public evaluation record must not let a reader recover
        # the sealed mapping: neither via a recorded seed nor by
        # brute-forcing an unsalted hash over the known config ids.
        protocol = ResearchProtocol("p-d1", "T", {}, created_by="lead")
        configs = ["conventional_siem", "complete_framework"]
        public = protocol.create_blinded_evaluation(
            "eval-1", configs, created_by="lead", seed=42)
        self.assertNotIn("seed", {k for k in public
                                  if public[k] is not None},
                         "seed is exposed in the public record")
        recovered = None
        for perm in itertools.permutations(configs):
            mapping = dict(zip(public["blinded_labels"], perm))
            if content_hash(mapping) == public["sealed_mapping_hash"]:
                recovered = mapping
        self.assertIsNone(
            recovered,
            f"sealed mapping brute-forced from its hash: {recovered}")

    def test_defect_d2_replace_into_bypasses_write_once_triggers(self):
        # Direct SQL UPDATE/DELETE are refused, but REPLACE INTO
        # rewrites a record in place without firing either trigger,
        # contradicting the write-once claim. (The hash chain does
        # detect it afterwards; the write itself must be refused.)
        with tempfile.TemporaryDirectory() as tmp:
            collector = EvidenceCollector(tmp)
            record = collector.append(
                b"original", source="monitor", record_id="r1")
            collector.append(b"second", source="monitor",
                             record_id="r2")
            conn = sqlite3.connect(str(collector.evidence_db_path))
            with self.assertRaises(sqlite3.Error):
                conn.execute(
                    "REPLACE INTO ec_records VALUES "
                    "(?,?,?,?,?,?,?,?,?,?,?)",
                    (1, "r1", "monitor", record.collector_id,
                     record.received_at, b"TAMPERED", "bytes", 8,
                     record.content_hash, record.prev_hash,
                     record.entry_hash))
                conn.commit()
            conn.close()
            self.assertEqual(collector.get(1).raw, b"original")
            collector.close()

    def test_defect_d3_mislabelled_component_config_comparable(self):
        # A config labelled conventional_siem whose toggles were
        # edited (hash recomputed to match the edited toggles) is
        # not the conventional baseline; the comparison check must
        # flag it incomparable, as check_fairness already does.
        fake = get_component_configuration("conventional_siem")
        fake["modules"]["digital_twin"] = True
        fake["config_hash"] = component_config_hash(
            "conventional_siem", fake["modules"])
        self.assertFalse(validate_component_config(fake)["valid"])
        result = check_component_config_comparison(
            fake, "complete_framework",
            left_context=HASH_CTX, right_context=HASH_CTX)
        self.assertTrue(result["incomparable"], result["label"])

    def test_defect_d4_comparable_without_both_sides_or_one_kind(self):
        # "comparable" must not be True when there is nothing to
        # compare (one side only) or when lab and synthetic trials
        # are mixed.
        single = fairness([trial("conventional_siem", "only")])
        self.assertFalse(single["comparable"], single)
        mixed = fairness(paired_trials(data_kind="lab"))
        self.assertFalse(mixed["comparable"], mixed)

    def test_defect_d5_expired_approval_and_consent_overwrite(self):
        # An approval whose valid_until is in the past must block
        # final marking, and a recorded consent refusal must not be
        # silently overwritten by a later record.
        protocol = make_protocol()
        protocol.freeze(approver="approver")
        protocol.record_institutional_approval(
            "appr-1", institution="College", approved_by="dean",
            scope="analyst tasks",
            valid_until="2020-01-01T00:00:00+00:00")
        protocol.attach_institutional_approval("task-1", "appr-1")
        protocol.record_participant_consent(
            "participant-1", consent_given=True, method="form")
        with self.assertRaises(ProtocolGateError):
            protocol.mark_task_final("task-1", actor="lead")

        protocol2 = make_protocol()
        protocol2.record_participant_consent(
            "participant-1", consent_given=False, method="form")
        with self.assertRaises((ProtocolGateError, ValueError)):
            protocol2.record_participant_consent(
                "participant-1", consent_given=True, method="form")

    def test_defect_d6_metrics_ignore_record_data_kind(self):
        # Records labelled lab must not be computed and stamped as
        # synthetic (and vice versa); mixed kinds must not pool.
        records = [{"activity_id": "a1", "false_alert_count": 1,
                    "duration_seconds": 3600, "data_kind": "lab"}]
        with self.assertRaises(ValueError):
            false_alert_metrics(records, data_kind="synthetic")

    def test_defect_d7_export_redaction_leaks(self):
        # Planted secrets must not survive in any exported file,
        # including framework versions, and an IP nested under an
        # exempt key (status/version) must still be redacted.
        bundle = export_bundle(
            data_kind="synthetic",
            versions={"tool": "password=QA-SECRET-99 10.77.66.55"})
        joined = "\n".join(bundle["files"].values())
        self.assertNotIn("QA-SECRET-99", joined)
        self.assertNotIn("10.77.66.55", joined)
        redacted, _ = redact_obj({"status": {"nested": "10.77.66.55"}})
        self.assertNotIn("10.77.66.55", json.dumps(redacted))
        redacted, _ = redact_obj({"note": "Bearer QA-SECRET-99"})
        self.assertNotIn("QA-SECRET-99", json.dumps(redacted))

    def test_defect_d8_manifest_tamper_deleting_file_and_entry(self):
        # Removing a file together with its manifest entry (or
        # editing manifest metadata) must not verify as ok: a
        # reproducible bundle has a known required file set.
        bundle = reproducible_export_bundle(
            data_kind="synthetic", dataset=export_dataset())
        tampered = copy.deepcopy(bundle)
        del tampered["files"]["dataset.csv"]
        manifest = json.loads(tampered["files"]["manifest.json"])
        del manifest["files"]["dataset.csv"]
        manifest["record_count"] = 0
        manifest["data_kind"] = "lab"
        tampered["files"]["manifest.json"] = json.dumps(manifest)
        self.assertFalse(verify_bundle(tampered)["ok"])

    def test_defect_d9_methodology_not_wired_into_product(self):
        # The five component configurations shown in the workspace
        # must be usable for an experiment, and the dataset export
        # must be the reproducible bundle (dataset + analysis.py),
        # not only the older measurements bundle.
        status, body = self.call(
            "analyst", "POST", "/api/research/experiments", {
                "objective": "component comparison",
                "hypothesis": "modules differ",
                "configuration": "complete_framework",
                "baseline_configuration": "conventional_siem",
                "scenario": "authentication_security",
            })
        self.assertEqual(status, 201, body)
        status, body = self.call(
            "viewer", "GET", "/api/research/export?format=json")
        self.assertEqual(status, 200)
        self.assertIn("analysis.py", body["files"])
        self.assertIn("dataset.csv", body["files"])

    def test_defect_d10_methodology_status_cells_clip_in_ui(self):
        # Screenshot QA (1366/1920/2560): long methodology prose in
        # the table's "status" column renders as a single-line chip
        # and is clipped at the right edge at every width. The
        # methodology rows must not put prose in the status column.
        app_js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn(
            "status: researchVal(methodology.evidence_collector)",
            app_js)

    def test_defect_d11_svg_attribute_quote_injection(self):
        # A metric name containing a quote must not break out of
        # the SVG aria-label attribute in an exported plot.
        metric = 'm" onload="alert(1)'
        svg = comparative_bar_svg(
            {"comparisons": {"v": {metric: {
                "baseline": {"mean": 1}, "treatment": {"mean": 2}}}}},
            metric=metric, data_kind="synthetic")
        self.assertNotIn('onload="alert(1)', svg.splitlines()[0])

    def test_defect_d12_reinstate_erases_exclusion_history(self):
        # Reinstating an excluded negative result must retain the
        # exclusion reason/sensitivity note in the record history,
        # not blank them.
        protocol = ResearchProtocol("p-d12", "T", {}, created_by="lead")
        protocol.record_outcome(
            "neg-1", "negative_result", experiment_ref="exp-1",
            description="no effect", data_origin="final",
            recorded_by="lead")
        protocol.exclude_outcome(
            "neg-1", reason="instrument fault",
            sensitivity_note="could bias the mean",
            excluded_by="lead", scope="both")
        protocol.reinstate_outcome(
            "neg-1", reason="instrument fixed", reinstated_by="lead")
        record = protocol.outcome_records()[0]
        history = json.dumps(record)
        self.assertIn("instrument fault", history)
        self.assertIn("could bias the mean", history)


class EvidenceCollectorVerifiedTests(unittest.TestCase):
    def test_immutability_and_hash_chain_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = EvidenceCollector(tmp, collector_id="qa-1")
            first = collector.append(
                b"\x00\xff original\r\n", source="monitor",
                record_id="r1")
            collector.append("second", source="monitor",
                             record_id="r2")
            collector.append(b"third", source="monitor",
                             record_id="r3")
            self.assertEqual(collector.get("r1").raw,
                             b"\x00\xff original\r\n")
            with self.assertRaises(dataclasses.FrozenInstanceError):
                first.raw = b"changed"
            copied = first.to_dict()
            copied["raw"] = b"changed"
            self.assertEqual(collector.get(1).raw,
                             b"\x00\xff original\r\n")
            self.assertTrue(collector.verify_chain()["valid"])
            self.assertTrue(collector.evidence_db_path.is_file())
            self.assertTrue(collector.reference_db_path.is_file())
            self.assertNotEqual(collector.evidence_db_path,
                                collector.reference_db_path)
            # Direct SQL update/delete refused by triggers.
            conn = sqlite3.connect(str(collector.evidence_db_path))
            for sql in ("UPDATE ec_records SET raw=x'00' "
                        "WHERE sequence=1",
                        "DELETE FROM ec_records WHERE sequence=1"):
                with self.assertRaises(sqlite3.Error):
                    conn.execute(sql)
            # Tamper past the triggers: chain verification catches
            # raw, metadata and a removed middle record.
            conn.execute("DROP TRIGGER ec_records_no_update")
            conn.execute("DROP TRIGGER ec_records_no_delete")
            conn.execute("UPDATE ec_records SET raw=x'666f72676564' "
                         "WHERE sequence=2")
            conn.commit()
            result = collector.verify_chain()
            self.assertFalse(result["valid"])
            self.assertEqual(result["first_bad_sequence"], 2)
            conn.execute("DELETE FROM ec_records WHERE sequence=2")
            conn.commit()
            conn.close()
            result = collector.verify_chain()
            self.assertFalse(result["valid"])
            collector.close()

    def test_reference_evaluation_only_gate_and_log(self):
        collector = EvidenceCollector()
        meta = collector.append_reference(
            b"ground truth", source="instructor", record_id="ref-1")
        self.assertNotIn("raw", meta)
        self.assertTrue(meta["evaluation_only"])
        self.assertFalse(meta["usable_for_detection"])
        for purpose in ("detection", "analysis", "", None):
            with self.assertRaises(AccessRefusedError):
                collector.get_reference("ref-1", purpose=purpose,
                                        actor="analyst")
            with self.assertRaises(AccessRefusedError):
                collector.list_reference(purpose=purpose)
        record = collector.get_reference(
            "ref-1", purpose="evaluation", actor="evaluator")
        self.assertEqual(record.raw, b"ground truth")
        # Reference data is invisible through evidence reads.
        self.assertEqual(collector.count(), 0)
        with self.assertRaises(EvidenceCollectorError):
            collector.get("ref-1")
        log = collector.reference_access_log(purpose="evaluation")
        refused = [e for e in log if not e["allowed"]]
        self.assertGreaterEqual(len(refused), 8)
        collector.close()

    def test_analytical_modules_do_not_import_collector(self):
        analytical = (
            "detection.py", "correlation.py", "adaptive.py",
            "adaptive_intelligence.py", "soar.py", "twin.py",
            "twin_analytics.py", "validation_engine.py",
            "measurement_engine.py", "incident_analysis.py",
        )
        forbidden_names = {
            "ReferenceObservation", "append_reference",
            "get_reference", "list_reference",
            "verify_reference_chain", "reference_access_log",
        }
        for name in analytical:
            path = ROOT / "src" / "soc" / name
            if not path.is_file():
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            imported, names, strings = [], set(), set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.extend(a.name for a in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imported.append(node.module or "")
                    imported.extend(a.name for a in node.names)
                elif isinstance(node, ast.Name):
                    names.add(node.id)
                elif isinstance(node, ast.Attribute):
                    names.add(node.attr)
                elif isinstance(node, ast.Constant) \
                        and isinstance(node.value, str):
                    strings.add(node.value)
            with self.subTest(module=name):
                self.assertFalse(
                    any("evidence_collector" in item
                        for item in imported), imported)
                self.assertFalse(forbidden_names & names)
                self.assertFalse(
                    any("evidence_collector" in s
                        or "reference_observations" in s
                        for s in strings))


class ComponentConfigVerifiedTests(unittest.TestCase):
    def test_five_cumulative_configurations(self):
        catalogue = component_configurations()
        self.assertEqual(
            catalogue["configuration_ids"],
            ["conventional_siem", "unified_evidence", "digital_twin",
             "adaptive_defense", "complete_framework"])
        previous = set()
        for config_id in catalogue["configuration_ids"]:
            config = get_component_configuration(config_id)
            enabled = set(config["enabled_module_ids"])
            self.assertTrue(previous < enabled, config_id)
            self.assertEqual(
                config["config_hash"],
                component_config_hash(config_id, config["modules"]))
            self.assertTrue(validate_component_config(config)["valid"])
            previous = enabled
        matrix = ablation_matrix(mode="both")
        self.assertEqual(matrix["row_count"], 14)

    def test_fairness_hash_mismatch_incomparable(self):
        self.assertTrue(fairness(paired_trials())["fair"])
        for field in ("dataset_hash", "rules_hash", "telemetry_hash"):
            result = fairness(paired_trials(**{field: "d" * 64}))
            with self.subTest(field=field):
                self.assertTrue(result["incomparable"])
                self.assertFalse(result["fair"])
        for field in ("dataset_hash", "rules_hash", "telemetry_hash"):
            bad_ctx = dict(HASH_CTX, **{field: "b" * 64})
            result = check_component_config_comparison(
                "conventional_siem", "complete_framework",
                left_context=HASH_CTX, right_context=bad_ctx)
            with self.subTest(context_field=field):
                self.assertTrue(result["incomparable"])

    def test_baseline_weakening_flagged(self):
        weak = get_component_configuration("conventional_siem")
        weak["modules"]["correlation"] = False
        weak["config_hash"] = component_config_hash(
            "conventional_siem", weak["modules"])
        self.assertTrue(baseline_weakening_check(weak)["weakened"])
        result = check_component_config_comparison(
            weak, "complete_framework",
            left_context=HASH_CTX, right_context=HASH_CTX)
        self.assertTrue(result["incomparable"])
        trials = paired_trials()
        trials[0]["configuration"] = weak
        self.assertTrue(fairness(trials)["incomparable"])


class MethodologyMetricsVerifiedTests(unittest.TestCase):
    def test_benign_false_alert_hand_check(self):
        # 4 windows, alerts 0+1+2+0 over 4 x 1800 s = 2 benign
        # hours: 0.75/window, 1.5/hour, half the windows alerted.
        records = [
            {"activity_id": f"a{i}", "false_alert_count": count,
             "duration_seconds": 1800}
            for i, count in enumerate([0, 1, 2, 0])]
        result = false_alert_metrics(records, data_kind="synthetic")
        self.assertEqual(result["value"], 0.75)
        self.assertEqual(
            result["false_alerts_per_benign_hour"]["value"], 1.5)
        self.assertEqual(
            result["windows_with_false_alert_share"]["value"], 0.5)
        unmeasured = false_alert_metrics(
            [{"activity_id": "x"}], data_kind="synthetic")
        self.assertIsNone(unmeasured["value"])
        self.assertFalse(unmeasured["available"])

    def test_availability_hand_check(self):
        # before 4/4, during 2/4, after 4/4, probes every 10 s:
        # degradation -0.5, recovery 0, downtime 2 gaps x 10 s.
        probes, tick = [], 0
        for phase, oks in (("before", [1, 1, 1, 1]),
                           ("during", [1, 0, 0, 1]),
                           ("after", [1, 1, 1, 1])):
            for ok in oks:
                probes.append({"phase": phase, "available": bool(ok),
                               "timestamp": tick, "latency_ms": 10})
                tick += 10
        result = availability_impact(probes, data_kind="synthetic")
        self.assertEqual(result["value"], -0.5)
        self.assertEqual(result["recovery_difference"], 0.0)
        self.assertEqual(result["downtime_seconds"], 20.0)
        self.assertEqual(
            result["phases"]["during"]["availability"], 0.5)

    def test_kappa_hand_check(self):
        # Confusion 4/1/1/4: agreement 0.8, chance 0.5,
        # kappa = (0.8-0.5)/(1-0.5) = 0.6.
        pairs = ([("escalate", "escalate")] * 4
                 + [("escalate", "dismiss"), ("dismiss", "escalate")]
                 + [("dismiss", "dismiss")] * 4)
        result = analyst_decision_consistency(
            [{"decision_a": a, "decision_b": b} for a, b in pairs],
            data_kind="synthetic")
        self.assertEqual(result["value"], 0.8)
        self.assertEqual(result["chance_agreement"], 0.5)
        self.assertEqual(result["cohen_kappa"], 0.6)


class ProtocolVerifiedTests(unittest.TestCase):
    def test_freeze_blocks_final_and_amend_needs_reapproval(self):
        protocol = make_protocol()
        with self.assertRaises(ProtocolGateError) as caught:
            protocol.mark_task_final("task-1", actor="lead")
        self.assertIn("protocol is not frozen",
                      caught.exception.blockers)
        protocol.freeze(approver="approver")
        protocol.record_institutional_approval(
            "appr-1", institution="College", approved_by="dean",
            scope="analyst tasks")
        protocol.attach_institutional_approval("task-1", "appr-1")
        protocol.record_participant_consent(
            "participant-1", consent_given=True, method="form")
        protocol.amend({"objective": "changed"}, changed_by="lead",
                       reason="clarify")
        self.assertEqual(protocol.status, "pending_reapproval")
        with self.assertRaises(ProtocolGateError):
            protocol.mark_task_final("task-1", actor="lead")
        protocol.approve(approver="approver")
        final = protocol.mark_task_final("task-1", actor="lead")
        self.assertEqual(final["status"], "final")

    def test_consent_and_approval_gate(self):
        protocol = make_protocol()
        protocol.freeze(approver="approver")
        with self.assertRaises(ProtocolGateError) as caught:
            protocol.mark_task_final("task-1", actor="lead")
        blockers = " ".join(caught.exception.blockers)
        self.assertIn("institutional approval", blockers)
        self.assertIn("consent", blockers)
        protocol.record_institutional_approval(
            "appr-1", institution="College", approved_by="dean",
            scope="analyst tasks")
        protocol.attach_institutional_approval("task-1", "appr-1")
        protocol.record_participant_consent(
            "participant-1", consent_given=False, method="form")
        with self.assertRaises(ProtocolGateError):
            protocol.mark_task_final("task-1", actor="lead")

    def test_unblind_before_lock_refused_and_logged(self):
        protocol = ResearchProtocol("p-blind", "T", {},
                                    created_by="lead")
        protocol.create_blinded_evaluation(
            "eval-1", ["conventional_siem", "complete_framework"],
            created_by="lead")
        with self.assertRaises(BlindingError):
            protocol.unblind("eval-1", requested_by="lead")
        public = protocol.get_blinded_evaluation("eval-1")
        self.assertNotIn("mapping", public)
        self.assertEqual(
            public["unblind_attempts"][0]["outcome"],
            "refused_scores_not_locked")
        protocol.record_score("eval-1", "Condition A",
                              analyst_id="analyst-1", score=1)
        protocol.record_score("eval-1", "Condition B",
                              analyst_id="analyst-1", score=2)
        protocol.lock_scores("eval-1", locked_by="lead")
        revealed = protocol.unblind("eval-1", requested_by="lead")
        self.assertEqual(set(revealed["mapping"].values()),
                         {"conventional_siem", "complete_framework"})

    def test_negative_retention_and_pilot_final_separation(self):
        protocol = ResearchProtocol("p-neg", "T", {}, created_by="lead")
        protocol.record_outcome(
            "neg-1", "negative_result", experiment_ref="exp-1",
            description="no effect", data_origin="final",
            recorded_by="lead")
        with self.assertRaises((ProtocolGateError, ValueError)):
            protocol.exclude_outcome(
                "neg-1", reason="", sensitivity_note="",
                excluded_by="lead")
        protocol.exclude_outcome(
            "neg-1", reason="instrument fault",
            sensitivity_note="could bias the mean",
            excluded_by="lead", scope="both")
        self.assertEqual(len(protocol.outcome_records()), 1)
        exported = protocol.export_outcome_records()
        self.assertEqual(exported["retained_count"], 1)
        self.assertEqual(exported["excluded"][0]["id"], "neg-1")

        mixed = [{"id": "1", "data_origin": "final"},
                 {"id": "2", "data_origin": "pilot"}]
        with self.assertRaises(ProtocolGateError):
            check_statistics_inputs(mixed, purpose="final")
        with self.assertRaises(ProtocolGateError):
            check_statistics_inputs(
                [{"id": "2", "data_origin": "pilot"}], purpose="final")
        labelled = check_statistics_inputs(
            mixed, purpose="final", sensitivity_label="robustness")
        self.assertTrue(labelled["sensitivity_analysis"])
        self.assertFalse(labelled["is_final"])


class ExportVerifiedTests(unittest.TestCase):
    def test_reproducible_bundle_analysis_script_matches(self):
        bundle = reproducible_export_bundle(
            data_kind="synthetic", dataset=export_dataset(),
            experiment={"note": "password=QA-SECRET-99 10.77.66.55"},
            config={"api_key": "QA-SECRET-99"},
            evidence=[{"ref": "ev-1",
                       "content": "password=QA-SECRET-99"}],
            definitions={"detection_time": {
                "label": "Detection time", "formula": "t",
                "boundary": "b", "unit": "seconds"}})
        joined = "\n".join(bundle["files"].values())
        self.assertNotIn("QA-SECRET-99", joined)
        self.assertNotIn("10.77.66.55", joined)
        for name in ("dataset.csv", "dataset.json", "analysis.py",
                     "headline_statistics.json", "manifest.json",
                     "evidence_manifest.json", "limitations.txt",
                     "dataset_by_origin/pilot.csv",
                     "dataset_by_origin/final.csv"):
            self.assertIn(name, bundle["files"])
        # Pilot and final are grouped, never pooled; the failed
        # record is retained and counted as excluded.
        groups = {(g["data_origin"], g["condition"]): g
                  for g in bundle["headline_statistics"]["groups"]}
        self.assertEqual(groups[("final", "baseline")]["n"], 4)
        self.assertEqual(
            groups[("final", "baseline")]["failed_count"], 1)
        self.assertEqual(groups[("pilot", "baseline")]["mean"], 10.5)
        paired = {p["data_origin"]: p
                  for p in bundle["headline_statistics"]["paired"]}
        self.assertEqual(paired["final"]["n_pairs"], 4)
        self.assertEqual(paired["final"]["mean_difference"], 2.5)
        self.assertTrue(verify_bundle(bundle)["ok"])
        with tempfile.TemporaryDirectory() as tmp:
            write_bundle(bundle, tmp)
            self.assertTrue(verify_bundle(tmp)["ok"])
            for dataset_file in ("dataset.csv", "dataset.json"):
                run = subprocess.run(
                    [sys.executable, str(Path(tmp) / "analysis.py"),
                     str(Path(tmp) / dataset_file)],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(
                    json.loads(run.stdout),
                    bundle["headline_statistics"], dataset_file)

    def test_manifest_file_tamper_detected(self):
        bundle = reproducible_export_bundle(
            data_kind="synthetic", dataset=export_dataset())
        tampered = copy.deepcopy(bundle)
        tampered["files"]["dataset.csv"] = tampered["files"][
            "dataset.csv"].replace("10.0", "999.0", 1)
        result = verify_bundle(tampered)
        self.assertFalse(result["ok"])
        self.assertEqual(result["mismatches"][0]["file"],
                         "dataset.csv")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                write_bundle({"files": {"../evil.txt": "x"}}, tmp)


class WorkspaceMethodologyVerifiedTests(WorkspaceApiBase):
    def test_methodology_honest_unavailable_all_roles(self):
        for username in ("admin", "analyst", "viewer"):
            status, body = self.call(
                username, "GET", "/api/research/workspace")
            self.assertEqual(status, 200, username)
            methodology = body["methodology"]
            self.assertIn("not to prove superiority",
                          methodology["objective"])
            self.assertEqual(
                methodology["evidence_collector"]["status"],
                "not_connected")
            self.assertIsNone(
                methodology["evidence_collector"]["records"]["value"])
            self.assertEqual(
                methodology["protocol"]["freeze_status"], "not_frozen")
            self.assertIsNone(methodology["blinded_evaluation"]["value"])
            self.assertIsNone(methodology["legitimate_activity"]["value"])
            self.assertIsNone(methodology["sample_size"]["value"])
            self.assertEqual(
                methodology["negative_results"]["records"], [])
            self.assertEqual(
                methodology["component_configurations"]
                ["configuration_ids"],
                ["conventional_siem", "unified_evidence",
                 "digital_twin", "adaptive_defense",
                 "complete_framework"])
            self.assertEqual(methodology["ablation_rows"], 14)
            self.assertEqual(len(methodology["methodology_metrics"]), 8)


if __name__ == "__main__":
    unittest.main()
