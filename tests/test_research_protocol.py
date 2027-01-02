import hashlib
import hmac
import itertools
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from soc.research_protocol import (
    OUTCOME_RECORD_TYPES,
    PROTOCOL_DATA_ORIGINS,
    VERSION_KINDS,
    BlindingError,
    ProtocolGateError,
    ResearchProtocol,
    check_statistics_inputs,
    config_version_record,
    content_hash,
    counterbalanced_task_order,
    evidence_manifest_record,
    generate_task_order,
    measurement_definition_record,
    randomized_task_order,
    software_release_record,
    verify_version_record,
    version_record,
)

AT = "2027-01-02T10:00:00+00:00"
LATER = "2027-01-02T11:00:00+00:00"


def make_protocol(**kwargs):
    return ResearchProtocol(
        "protocol-1", "Analyst evaluation protocol",
        {"objective": "Compare configurations under blinded scoring"},
        created_by="researcher", at=AT, **kwargs,
    )


def frozen_protocol():
    protocol = make_protocol()
    protocol.freeze(approver="instructor", at=AT)
    return protocol


def ready_task(protocol, task_id="task-1"):
    """A task with experience, approval and consent all on record."""
    protocol.record_analyst_experience(
        "analyst-1", years_experience=3, role="soc-analyst",
        prior_systems=["monitor"], training="range induction", at=AT,
    )
    protocol.record_institutional_approval(
        "approval-1", institution="Example Institute",
        approved_by="ethics board", scope="analyst evaluation", at=AT,
    )
    protocol.record_participant_consent(
        "participant-1", consent_given=True,
        method="signed form", at=AT, approval_id="approval-1",
    )
    return protocol.create_analyst_task(
        task_id, analyst_id="analyst-1",
        description="Score blinded conditions",
        participant_id="participant-1",
        institutional_approval_id="approval-1", at=AT,
    )


class BlindedEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.protocol = frozen_protocol()
        self.evaluation = self.protocol.create_blinded_evaluation(
            "eval-1", ["config-baseline", "config-candidate"],
            created_by="researcher", seed=42, at=AT,
        )

    def test_scoring_records_hide_config_identity(self):
        self.assertEqual(self.evaluation["blinded_labels"],
                         ["Condition A", "Condition B"])
        self.assertNotIn("mapping", self.evaluation)
        self.protocol.record_score(
            "eval-1", "Condition A", analyst_id="analyst-1",
            score=7, at=AT)
        public = json.dumps(self.protocol.to_dict())
        self.assertNotIn("config-baseline", public)
        self.assertNotIn("config-candidate", public)
        records = self.protocol.scoring_records("eval-1")
        self.assertEqual(records[0]["blinded_label"], "Condition A")
        self.assertNotIn("config", json.dumps(records).replace(
            "Condition", ""))

    def test_unblind_before_lock_refused_and_logged(self):
        with self.assertRaises(BlindingError):
            self.protocol.unblind("eval-1", requested_by="analyst-1",
                                  at=AT)
        evaluation = self.protocol.get_blinded_evaluation("eval-1")
        self.assertFalse(evaluation["unblinded"])
        self.assertEqual(len(evaluation["unblind_attempts"]), 1)
        self.assertEqual(evaluation["unblind_attempts"][0]["outcome"],
                         "refused_scores_not_locked")
        events = [e["event"] for e in self.protocol.audit_log()]
        self.assertIn("unblind_refused", events)

    def test_lock_requires_every_label_scored(self):
        self.protocol.record_score(
            "eval-1", "Condition A", analyst_id="analyst-1",
            score=7, at=AT)
        with self.assertRaises(ProtocolGateError) as ctx:
            self.protocol.lock_scores("eval-1", locked_by="researcher",
                                      at=AT)
        self.assertIn("Condition B", str(ctx.exception))

    def test_unblind_after_lock_reveals_sealed_mapping(self):
        for label, score in (("Condition A", 7), ("Condition B", 9)):
            self.protocol.record_score(
                "eval-1", label, analyst_id="analyst-1",
                score=score, at=AT)
        lock = self.protocol.lock_scores(
            "eval-1", locked_by="researcher", at=LATER)
        self.assertEqual(lock["score_count"], 2)
        with self.assertRaises(ProtocolGateError):
            self.protocol.record_score(
                "eval-1", "Condition A", analyst_id="analyst-1",
                score=1, at=LATER)
        result = self.protocol.unblind(
            "eval-1", requested_by="researcher", at=LATER)
        self.assertEqual(sorted(result["mapping"].values()),
                         ["config-baseline", "config-candidate"])
        # The published commitment is salted: it is not the plain
        # content hash, and verifies only with the salt revealed
        # at unblinding.
        self.assertNotEqual(content_hash(result["mapping"]),
                            self.evaluation["sealed_mapping_hash"])
        canonical = json.dumps(result["mapping"], sort_keys=True,
                               separators=(",", ":"),
                               ensure_ascii=False)
        self.assertEqual(
            hmac.new(bytes.fromhex(result["sealed_salt"]),
                     canonical.encode("utf-8"),
                     hashlib.sha256).hexdigest(),
            self.evaluation["sealed_mapping_hash"])
        self.assertEqual(result["seed"], 42)
        self.assertIn("config-baseline",
                      json.dumps(self.protocol.to_dict()))

    def test_public_record_cannot_recover_sealed_mapping(self):
        # Neither the seed nor the salt is in the public record,
        # and the commitment does not brute-force over the known
        # config ids (QA defect D1).
        self.assertNotIn("seed", self.evaluation)
        self.assertNotIn("sealed_salt", self.evaluation)
        public = json.dumps(self.protocol.to_dict())
        self.assertNotIn("sealed_salt", public)
        configs = ["config-baseline", "config-candidate"]
        for perm in itertools.permutations(configs):
            mapping = dict(zip(self.evaluation["blinded_labels"],
                               perm))
            self.assertNotEqual(
                content_hash(mapping),
                self.evaluation["sealed_mapping_hash"])

    def test_seeded_assignment_is_reproducible(self):
        # Same seed, same mapping -- but each seal uses a fresh
        # private salt, so the published commitments differ and
        # neither can be brute-forced before unblinding.
        other = make_protocol()
        again = other.create_blinded_evaluation(
            "eval-1", ["config-baseline", "config-candidate"],
            created_by="researcher", seed=42, at=AT)
        self.assertNotEqual(again["sealed_mapping_hash"],
                            self.evaluation["sealed_mapping_hash"])
        mappings = []
        for protocol in (self.protocol, other):
            for label in ("Condition A", "Condition B"):
                protocol.record_score(
                    "eval-1", label, analyst_id="analyst-1",
                    score=1, at=AT)
            protocol.lock_scores("eval-1", locked_by="researcher",
                                 at=LATER)
            mappings.append(protocol.unblind(
                "eval-1", requested_by="researcher",
                at=LATER)["mapping"])
        self.assertEqual(mappings[0], mappings[1])

    def test_unknown_label_and_duplicate_configs_refused(self):
        with self.assertRaises(ValueError):
            self.protocol.record_score(
                "eval-1", "Condition Z", analyst_id="analyst-1",
                score=1, at=AT)
        with self.assertRaises(ValueError):
            self.protocol.create_blinded_evaluation(
                "eval-2", ["config-x", "config-x"],
                created_by="researcher", at=AT)


class AnalystGateTests(unittest.TestCase):
    def test_final_requires_approval_consent_and_experience(self):
        protocol = frozen_protocol()
        protocol.create_analyst_task(
            "task-1", analyst_id="analyst-1",
            description="Score conditions",
            participant_id="participant-1", at=AT)
        blockers = protocol.task_final_blockers("task-1")
        self.assertTrue(any("experience" in b for b in blockers))
        self.assertTrue(any("approval" in b for b in blockers))
        self.assertTrue(any("consent" in b for b in blockers))
        with self.assertRaises(ProtocolGateError) as ctx:
            protocol.mark_task_final("task-1", actor="researcher", at=AT)
        self.assertEqual(len(ctx.exception.blockers), 3)
        events = [e["event"] for e in protocol.audit_log()]
        self.assertIn("task_final_refused", events)

    def test_consent_refused_blocks_final(self):
        protocol = frozen_protocol()
        ready_task(protocol)
        protocol.record_participant_consent(
            "participant-1", consent_given=False,
            method="declined", at=LATER)
        with self.assertRaises(ProtocolGateError) as ctx:
            protocol.mark_task_final("task-1", actor="researcher",
                                     at=LATER)
        self.assertTrue(any("did not give consent" in b
                            for b in ctx.exception.blockers))

    def test_expired_approval_blocks_final(self):
        protocol = frozen_protocol()
        protocol.record_analyst_experience(
            "analyst-1", years_experience=3, role="soc-analyst", at=AT)
        protocol.record_institutional_approval(
            "approval-old", institution="Example Institute",
            approved_by="ethics board", scope="analyst evaluation",
            at=AT, valid_until="2020-01-01T00:00:00+00:00")
        protocol.record_participant_consent(
            "participant-1", consent_given=True,
            method="signed form", at=AT, approval_id="approval-old")
        protocol.create_analyst_task(
            "task-1", analyst_id="analyst-1",
            description="Score blinded conditions",
            participant_id="participant-1",
            institutional_approval_id="approval-old", at=AT)
        blockers = protocol.task_final_blockers("task-1", at=LATER)
        self.assertTrue(any("expired" in b for b in blockers),
                        blockers)
        with self.assertRaises(ProtocolGateError):
            protocol.mark_task_final("task-1", actor="researcher",
                                     at=LATER)

    def test_consent_approval_mismatch_blocks_final(self):
        protocol = frozen_protocol()
        ready_task(protocol)
        protocol.record_institutional_approval(
            "approval-2", institution="Example Institute",
            approved_by="ethics board", scope="other study", at=AT)
        protocol.attach_institutional_approval("task-1", "approval-2")
        with self.assertRaises(ProtocolGateError) as ctx:
            protocol.mark_task_final("task-1", actor="researcher",
                                     at=LATER)
        self.assertTrue(any("not the task approval" in b
                            for b in ctx.exception.blockers),
                        ctx.exception.blockers)

    def test_consent_refusal_cannot_be_overwritten(self):
        protocol = make_protocol()
        protocol.record_participant_consent(
            "participant-1", consent_given=False,
            method="declined", at=AT)
        with self.assertRaises(ProtocolGateError):
            protocol.record_participant_consent(
                "participant-1", consent_given=True,
                method="signed form", at=LATER)
        consent = protocol.to_dict()["consents"][0]
        self.assertFalse(consent["consent_given"])
        self.assertEqual(len(consent["history"]), 1)
        events = [e["event"] for e in protocol.audit_log()]
        self.assertIn("participant_consent_overwrite_refused", events)

    def test_consent_withdrawal_retains_history(self):
        protocol = frozen_protocol()
        ready_task(protocol)
        record = protocol.record_participant_consent(
            "participant-1", consent_given=False,
            method="withdrawn", at=LATER)
        self.assertFalse(record["consent_given"])
        self.assertEqual(
            [h["consent_given"] for h in record["history"]],
            [True, False])

    def test_unknown_approval_id_refused_at_attach(self):
        protocol = frozen_protocol()
        protocol.create_analyst_task(
            "task-1", analyst_id="analyst-1", description="Score",
            participant_id="participant-1", at=AT)
        with self.assertRaises(ValueError):
            protocol.attach_institutional_approval("task-1", "nope-1")

    def test_complete_task_marks_final(self):
        protocol = frozen_protocol()
        ready_task(protocol)
        self.assertEqual(protocol.task_final_blockers("task-1"), [])
        task = protocol.mark_task_final(
            "task-1", actor="researcher", at=LATER)
        self.assertEqual(task["status"], "final")
        self.assertEqual(task["finalised_by"], "researcher")
        with self.assertRaises(ProtocolGateError):
            protocol.mark_task_final("task-1", actor="researcher",
                                     at=LATER)

    def test_experience_record_validation(self):
        protocol = make_protocol()
        with self.assertRaises(ValueError):
            protocol.record_analyst_experience(
                "analyst-1", years_experience=-1, role="analyst")
        record = protocol.record_analyst_experience(
            "analyst-1", years_experience=2.5, role="analyst",
            prior_systems="monitor", at=AT)
        self.assertEqual(record["prior_systems"], ["monitor"])


class OutcomeRecordTests(unittest.TestCase):
    def setUp(self):
        self.protocol = frozen_protocol()

    def _record(self, record_id="outcome-1",
                record_type="negative_result", **kwargs):
        kwargs.setdefault("experiment_ref", "experiment-1")
        kwargs.setdefault("description", "No improvement observed")
        kwargs.setdefault("data_origin", "final")
        kwargs.setdefault("recorded_by", "researcher")
        kwargs.setdefault("at", AT)
        return self.protocol.record_outcome(
            record_id, record_type, **kwargs)

    def test_all_record_types_accepted_and_retained(self):
        for index, record_type in enumerate(OUTCOME_RECORD_TYPES):
            self._record(f"outcome-{index}", record_type)
        self.assertEqual(len(self.protocol.outcome_records()), 4)
        self.assertEqual(
            len(self.protocol.outcome_records("failed_experiment")), 1)
        with self.assertRaises(ValueError):
            self._record("outcome-x", "success_story")

    def test_exclusion_requires_reason_and_sensitivity_note(self):
        self._record()
        with self.assertRaises(ValueError):
            self.protocol.exclude_outcome(
                "outcome-1", reason="", sensitivity_note="note",
                excluded_by="researcher")
        with self.assertRaises(ValueError):
            self.protocol.exclude_outcome(
                "outcome-1", reason="instrument failure",
                sensitivity_note="", excluded_by="researcher")
        record = self.protocol.exclude_outcome(
            "outcome-1", reason="instrument failure",
            sensitivity_note="including it widens the interval",
            excluded_by="researcher", at=LATER)
        self.assertFalse(record["include_in_statistics"])
        self.assertTrue(record["include_in_export"])
        self.assertTrue(record["retained"])
        # Retained and visible, just not in statistics.
        self.assertEqual(len(self.protocol.outcome_records()), 1)
        self.assertEqual(self.protocol.statistics_outcome_records(), [])
        export = self.protocol.export_outcome_records()
        self.assertEqual(export["retained_count"], 1)
        self.assertEqual(len(export["records"]), 1)
        self.assertEqual(export["excluded"][0]["exclusion_reason"],
                         "instrument failure")
        self.assertTrue(export["excluded"][0]["sensitivity_note"])

    def test_excluded_at_creation_requires_reason_and_note(self):
        with self.assertRaises(ProtocolGateError):
            self._record(include_in_statistics=False)
        record = self._record(
            include_in_statistics=False, include_in_export=False,
            exclusion_reason="pilot instrument fault",
            sensitivity_note="result direction unchanged without it")
        self.assertFalse(record["include_in_export"])
        export = self.protocol.export_outcome_records()
        self.assertEqual(export["records"], [])
        self.assertEqual(len(export["excluded"]), 1)

    def test_reinstate_restores_inclusion(self):
        self._record()
        self.protocol.exclude_outcome(
            "outcome-1", reason="suspect reading",
            sensitivity_note="checked both ways",
            excluded_by="researcher", at=AT)
        record = self.protocol.reinstate_outcome(
            "outcome-1", reason="reading verified against raw log",
            reinstated_by="researcher", at=LATER)
        self.assertTrue(record["include_in_statistics"])
        self.assertEqual(len(self.protocol.statistics_outcome_records()),
                         1)
        # Exclusion history is retained on the record (QA D12):
        # reason and sensitivity note survive reinstatement.
        history = record["exclusion_history"]
        self.assertEqual([h["action"] for h in history],
                         ["excluded", "reinstated"])
        self.assertEqual(history[0]["reason"], "suspect reading")
        self.assertEqual(history[0]["sensitivity_note"],
                         "checked both ways")
        self.assertEqual(history[0]["excluded_by"], "researcher")
        self.assertEqual(history[1]["reason"],
                         "reading verified against raw log")
        self.assertIn("suspect reading",
                      json.dumps(self.protocol.outcome_records()))

    def test_data_origin_has_no_default(self):
        with self.assertRaises(ValueError):
            self._record(data_origin="lab")
        with self.assertRaises(ValueError):
            self._record(data_origin=None)


class VersionRecordTests(unittest.TestCase):
    def test_each_kind_records_version_and_hash(self):
        makers = {
            "config": config_version_record,
            "software_release": software_release_record,
            "measurement_definition": measurement_definition_record,
            "evidence_manifest": evidence_manifest_record,
        }
        self.assertEqual(sorted(makers), sorted(VERSION_KINDS))
        for kind, maker in makers.items():
            record = maker("artefact-1", "1.2.0",
                           content={"setting": kind},
                           recorded_by="researcher", at=AT)
            self.assertEqual(record["kind"], kind)
            self.assertEqual(record["version"], "1.2.0")
            self.assertEqual(record["content_hash"],
                             content_hash({"setting": kind}))
            self.assertTrue(verify_version_record(
                record, content={"setting": kind})["valid"])
            self.assertFalse(verify_version_record(
                record, content={"setting": "swapped"})["valid"])

    def test_version_without_hash_refused(self):
        with self.assertRaises(ValueError):
            version_record("config", "cfg-1", "1",
                           recorded_by="researcher")
        with self.assertRaises(ValueError):
            version_record("config", "cfg-1", "1", content={},
                           content_digest="0" * 64,
                           recorded_by="researcher")
        with self.assertRaises(ValueError):
            version_record("config", "cfg-1", "1",
                           content_digest="not-a-hash",
                           recorded_by="researcher")

    def test_register_conflict_same_version_different_hash(self):
        protocol = make_protocol()
        first = protocol.register_version(
            "software_release", "range-software", "2.0.0",
            content={"build": 1}, recorded_by="researcher", at=AT)
        again = protocol.register_version(
            "software_release", "range-software", "2.0.0",
            content={"build": 1}, recorded_by="researcher", at=LATER)
        self.assertEqual(again["record_hash"], first["record_hash"])
        with self.assertRaises(ProtocolGateError):
            protocol.register_version(
                "software_release", "range-software", "2.0.0",
                content={"build": 2}, recorded_by="researcher", at=LATER)
        self.assertEqual(
            len(protocol.version_records("software_release")), 1)


class ProtocolFreezeTests(unittest.TestCase):
    def test_freeze_record_pins_hash_timestamp_approver(self):
        protocol = make_protocol()
        record = protocol.freeze(approver="instructor", at=AT)
        self.assertEqual(record["protocol_version"], 1)
        self.assertEqual(record["frozen_at"], AT)
        self.assertEqual(record["approver"], "instructor")
        self.assertEqual(record["content_hash"], protocol.content_hash())
        self.assertEqual(protocol.status, "frozen")
        self.assertEqual(protocol.final_blockers(), [])
        with self.assertRaises(ProtocolGateError):
            protocol.freeze(approver="instructor", at=LATER)

    def test_draft_amendment_stays_draft_version_one(self):
        protocol = make_protocol()
        change = protocol.amend(
            {"objective": "Revised"}, changed_by="researcher",
            reason="clarify", at=AT)
        self.assertFalse(change["post_freeze"])
        self.assertEqual(protocol.version, 1)
        self.assertEqual(protocol.status, "draft")
        self.assertEqual(protocol.final_blockers(),
                         ["protocol is not frozen"])

    def test_post_freeze_change_new_version_blocks_final(self):
        protocol = frozen_protocol()
        ready_task(protocol)
        change = protocol.amend(
            {"objective": "Changed after freeze"},
            changed_by="researcher", reason="scope correction",
            at=LATER)
        self.assertTrue(change["post_freeze"])
        self.assertEqual((change["from_version"], change["to_version"]),
                         (1, 2))
        self.assertEqual(protocol.status, "pending_reapproval")
        self.assertIsNone(protocol.to_dict()["freeze_record"])
        self.assertEqual(len(protocol.to_dict()["freeze_history"]), 1)
        with self.assertRaises(ProtocolGateError) as ctx:
            protocol.mark_task_final("task-1", actor="researcher",
                                     at=LATER)
        self.assertTrue(any("re-approved" in b
                            for b in ctx.exception.blockers))
        approval = protocol.approve(approver="instructor", at=LATER)
        self.assertEqual(approval["protocol_version"], 2)
        self.assertEqual(protocol.status, "approved")
        task = protocol.mark_task_final(
            "task-1", actor="researcher", at=LATER)
        self.assertEqual(task["status"], "final")
        self.assertEqual(task["protocol_version"], 2)

    def test_approve_without_pending_change_refused(self):
        protocol = frozen_protocol()
        with self.assertRaises(ProtocolGateError):
            protocol.approve(approver="instructor", at=AT)


class StatisticsSeparationTests(unittest.TestCase):
    def _records(self, *origins):
        return [{"id": f"record-{i}", "data_origin": origin}
                for i, origin in enumerate(origins)]

    def test_final_only_input_allowed_as_final(self):
        result = check_statistics_inputs(self._records("final", "final"))
        self.assertTrue(result["is_final"])
        self.assertFalse(result["sensitivity_analysis"])
        self.assertEqual(result["counts_by_origin"], {"final": 2})

    def test_final_refuses_pilot_and_development_mixing(self):
        for origins in (("final", "pilot"), ("final", "development"),
                        ("pilot",), ("development", "pilot")):
            with self.assertRaises(ProtocolGateError):
                check_statistics_inputs(self._records(*origins))

    def test_sensitivity_label_allows_but_never_as_final(self):
        result = check_statistics_inputs(
            self._records("final", "pilot"),
            sensitivity_label="pilot-included sensitivity check")
        self.assertTrue(result["sensitivity_analysis"])
        self.assertFalse(result["is_final"])
        self.assertEqual(result["sensitivity_label"],
                         "pilot-included sensitivity check")
        self.assertTrue(result["warnings"])

    def test_mixed_origins_refused_for_any_purpose_unlabelled(self):
        with self.assertRaises(ProtocolGateError):
            check_statistics_inputs(self._records("pilot", "development"),
                                    purpose="pilot")
        result = check_statistics_inputs(self._records("pilot", "pilot"),
                                         purpose="pilot")
        self.assertFalse(result["is_final"])

    def test_missing_origin_and_excluded_partition(self):
        with self.assertRaises(ValueError):
            check_statistics_inputs([{"id": "record-1"}])
        records = self._records("final") + [
            {"id": "record-x", "data_origin": "pilot",
             "include_in_statistics": False}]
        result = check_statistics_inputs(records)
        self.assertTrue(result["is_final"])
        self.assertEqual(result["excluded_ids"], ["record-x"])

    def test_protocol_outcome_statistics_gate(self):
        protocol = frozen_protocol()
        protocol.record_outcome(
            "outcome-1", "missing_measurement",
            experiment_ref="experiment-1", description="gap",
            data_origin="pilot", recorded_by="researcher", at=AT)
        with self.assertRaises(ProtocolGateError):
            protocol.check_outcome_statistics()
        result = protocol.check_outcome_statistics(
            sensitivity_label="pilot sensitivity")
        self.assertFalse(result["is_final"])
        self.assertEqual(PROTOCOL_DATA_ORIGINS,
                         ("development", "pilot", "final"))


class TaskOrderTests(unittest.TestCase):
    TASKS = ["task-a", "task-b", "task-c", "task-d"]

    def test_randomized_order_reproducible_from_recorded_seed(self):
        first = randomized_task_order(self.TASKS, seed=7)
        second = randomized_task_order(self.TASKS, seed=7)
        self.assertEqual(first, second)
        self.assertEqual(first["seed"], 7)
        self.assertEqual(sorted(first["order"]), sorted(self.TASKS))
        with self.assertRaises(ValueError):
            randomized_task_order(self.TASKS, seed=None)

    def test_counterbalanced_positions_balanced(self):
        result = counterbalanced_task_order(
            self.TASKS, seed="cohort-1", participants=8)
        self.assertEqual(result["seed"], "cohort-1")
        self.assertEqual(result["warnings"], [])
        for position in range(len(self.TASKS)):
            seen = [a["order"][position] for a in result["assignments"]]
            for task in self.TASKS:
                self.assertEqual(seen.count(task), 2)
        again = counterbalanced_task_order(
            self.TASKS, seed="cohort-1", participants=8)
        self.assertEqual(result["assignments"], again["assignments"])

    def test_counterbalanced_partial_cycle_warns(self):
        result = counterbalanced_task_order(
            self.TASKS, seed=3, participants=6)
        self.assertTrue(result["warnings"])
        with self.assertRaises(ValueError):
            counterbalanced_task_order(["only"], seed=3, participants=2)

    def test_generate_dispatch_and_validation(self):
        result = generate_task_order(self.TASKS, seed=1,
                                     method="counterbalanced",
                                     participants=4)
        self.assertEqual(len(result["assignments"]), 4)
        with self.assertRaises(ValueError):
            generate_task_order(self.TASKS, seed=1, method="fixed")
        with self.assertRaises(ValueError):
            randomized_task_order(["task-a", "task-a"], seed=1)


if __name__ == "__main__":
    unittest.main()
