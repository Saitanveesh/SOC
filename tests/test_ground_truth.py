"""Ground-truth store tests: independence, leakage gate, scoring.

All records are fictional. The properties under test are the ones
that keep evaluation honest: the detection path cannot write ground
truth, nobody can read it without declaring an evaluation purpose
(refusals are logged), only an instructor can verify a record, and
comparison counts are exact with undefined rates reported as None.
"""

import sqlite3
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.ground_truth import (
    ALLOWED_SOURCES,
    AccessRefusedError,
    GroundTruthError,
    GroundTruthStore,
)

PAYLOAD = {"items": ["evt-1", "evt-2", "evt-3", "evt-4"]}


def verified_store():
    store = GroundTruthStore()
    meta = store.add_instructor_verified(
        verifier="fictional.instructor", payload=dict(PAYLOAD),
        exercise_id="EX-1", instance_id="PTI-01",
        recorded_by="fictional.instructor")
    return store, meta["gt_id"]


class SourceIndependenceTests(unittest.TestCase):
    def setUp(self):
        self.store = GroundTruthStore()

    def tearDown(self):
        self.store.close()

    def test_detection_sources_rejected_in_all_spellings(self):
        for source in (
            "detection_engine", "detection-engine", "Detection Engine",
            "detector", "correlation", "correlation_engine",
            "classifier", "alert_engine", "rule_engine", "siem",
            "digital_twin", "twin", "model_prediction", "ai_model",
            "soc_platform", "", None, 42,
        ):
            with self.subTest(source=source):
                with self.assertRaises(GroundTruthError):
                    self.store.add_record(
                        kind="independent_observation", source=source,
                        payload=dict(PAYLOAD))

    def test_every_allowed_source_accepted(self):
        for source in ALLOWED_SOURCES:
            with self.subTest(source=source):
                meta = self.store.add_record(
                    kind="independent_observation", source=source,
                    payload=dict(PAYLOAD))
                self.assertEqual(meta["source"], source)

    def test_nested_detection_source_in_payload_rejected(self):
        for payload in (
            {"source": "detection_engine", "items": ["evt-1"]},
            {"items": [{"id": "evt-1", "source": "correlation"}]},
            {"items": [{"id": "evt-1", "source": "digital-twin"}]},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(GroundTruthError):
                    self.store.add_independent_observation(
                        payload=payload)

    def test_rejected_write_stores_nothing(self):
        with self.assertRaises(GroundTruthError):
            self.store.add_record(
                kind="independent_observation",
                source="detection_engine", payload=dict(PAYLOAD))
        summary = self.store.summary(purpose="evaluation")
        self.assertEqual(summary["record_count"], 0)

    def test_kind_and_payload_validated(self):
        with self.assertRaises(GroundTruthError):
            self.store.add_record(kind="alert", source="instructor",
                                  payload=dict(PAYLOAD))
        with self.assertRaises(GroundTruthError):
            self.store.add_record(kind="reference_snapshot",
                                  source="instructor",
                                  payload=["not", "an", "object"])
        with self.assertRaises(GroundTruthError):
            self.store.add_record(kind="reference_snapshot",
                                  source="instructor",
                                  payload={"items": [object()]})
        with self.assertRaises(GroundTruthError):
            self.store.add_record(kind="reference_snapshot",
                                  source="instructor",
                                  payload=dict(PAYLOAD),
                                  data_kind="production")


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.store = GroundTruthStore()

    def tearDown(self):
        self.store.close()

    def test_verified_requires_named_instructor(self):
        base = dict(kind="instructor_verified", source="instructor",
                    payload=dict(PAYLOAD),
                    verification_status="verified")
        for kwargs in (
            {},  # no verifier at all
            {"verifier": "someone"},  # no role
            {"verifier": "someone", "verifier_role": "analyst"},
            {"verifier": "someone", "verifier_role": "student"},
            {"verifier": "someone", "verifier_role": "admin"},
            {"verifier": "  ", "verifier_role": "instructor"},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(GroundTruthError):
                    self.store.add_record(**base, **kwargs)

    def test_instructor_and_faculty_roles_can_verify(self):
        for role in ("instructor", "faculty"):
            meta = self.store.add_record(
                kind="instructor_verified", source="instructor",
                payload=dict(PAYLOAD), verification_status="verified",
                verifier="fictional.verifier", verifier_role=role)
            self.assertEqual(meta["verification_status"], "verified")
            self.assertEqual(meta["verifier"], "fictional.verifier")
            self.assertEqual(meta["verifier_role"], role)

    def test_verify_record_transition_rules(self):
        meta = self.store.add_reference_snapshot(payload=dict(PAYLOAD))
        self.assertEqual(meta["verification_status"], "unverified")
        self.assertIsNone(meta["verifier"])
        with self.assertRaises(GroundTruthError):
            self.store.verify_record(
                meta["gt_id"], verifier="fictional.analyst",
                verifier_role="analyst")
        updated = self.store.verify_record(
            meta["gt_id"], verifier="fictional.instructor",
            verifier_role="faculty")
        self.assertEqual(updated["verification_status"], "verified")
        self.assertEqual(updated["verifier"], "fictional.instructor")
        with self.assertRaises(GroundTruthError):
            self.store.verify_record(
                "gt-missing", verifier="fictional.instructor",
                verifier_role="instructor")
        with self.assertRaises(GroundTruthError):
            self.store.verify_record(
                meta["gt_id"], verifier="fictional.instructor",
                verifier_role="instructor", status="trusted")

    def test_records_flagged_evaluation_only(self):
        store, gt_id = verified_store()
        try:
            meta = store.list_records(purpose="evaluation")[0]
            full = store.get_record(gt_id, purpose="evaluation")
            for record in (meta, full):
                self.assertIs(record["evaluation_only"], True)
                self.assertIs(record["usable_for_detection"], False)
            self.assertNotIn("payload", meta)
            self.assertEqual(full["payload"], PAYLOAD)
        finally:
            store.close()


class PurposeGateTests(unittest.TestCase):
    def setUp(self):
        self.store, self.gt_id = verified_store()

    def tearDown(self):
        self.store.close()

    def test_non_evaluation_reads_refused_and_logged(self):
        attempts = (
            lambda purpose: self.store.get_record(
                self.gt_id, purpose=purpose, actor="fictional.student"),
            lambda purpose: self.store.list_records(
                purpose=purpose, actor="fictional.student"),
            lambda purpose: self.store.summary(
                purpose=purpose, actor="fictional.student"),
            lambda purpose: self.store.access_log(
                purpose=purpose, actor="fictional.student"),
            lambda purpose: self.store.compare_to_ground_truth(
                ["evt-1"], self.gt_id, purpose=purpose,
                actor="fictional.student"),
        )
        for purpose in ("detection", "training", "tuning", "", None,
                        "evaluation2", 42):
            for attempt in attempts:
                with self.subTest(purpose=purpose):
                    with self.assertRaises(AccessRefusedError):
                        attempt(purpose)
        log = self.store.access_log(purpose="evaluation",
                                    actor="fictional.instructor",
                                    limit=1000)
        refused = [e for e in log if not e["allowed"]]
        self.assertEqual(len(refused), 7 * len(attempts))
        self.assertTrue(all(
            e["actor"] == "fictional.student" for e in refused))
        self.assertTrue(all(
            "not 'evaluation'" in e["detail"] for e in refused))

    def test_evaluation_reads_allowed_and_logged(self):
        self.store.get_record(self.gt_id, purpose="evaluation",
                              actor="fictional.instructor")
        self.store.list_records(purpose=" Evaluation ",
                                actor="fictional.instructor")
        self.store.compare_to_ground_truth(
            ["evt-1"], self.gt_id, actor="fictional.instructor")
        log = self.store.access_log(purpose="evaluation", limit=1000)
        allowed_reads = [
            e for e in log if e["allowed"] and e["action"] in (
                "get_record", "list_records", "compare_to_ground_truth")]
        self.assertEqual(len(allowed_reads), 3)
        self.assertTrue(all(e["at"] for e in log))

    def test_missing_record_read_refused_and_logged(self):
        with self.assertRaises(GroundTruthError):
            self.store.get_record("gt-missing", purpose="evaluation",
                                  actor="fictional.instructor")
        log = self.store.access_log(purpose="evaluation")
        self.assertTrue(any(
            e["action"] == "get_record" and not e["allowed"]
            and e["gt_id"] == "gt-missing" for e in log))


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.store, self.gt_id = verified_store()

    def tearDown(self):
        self.store.close()

    def test_counts_and_rates_exact(self):
        result = self.store.compare_to_ground_truth(
            ["evt-1", "evt-2", "evt-9"], self.gt_id,
            include_item_detail=True)
        self.assertEqual(
            (result["tp"], result["fp"], result["fn"]), (2, 1, 2))
        self.assertEqual(result["ground_truth_count"], 4)
        self.assertEqual(result["observed_count"], 3)
        self.assertEqual(result["precision"]["value"], round(2 / 3, 4))
        self.assertEqual(result["recall"]["value"], 0.5)
        self.assertAlmostEqual(result["f1"]["value"], 0.5714, places=4)
        self.assertEqual(result["matched_items"], ["evt-1", "evt-2"])
        self.assertEqual(result["missed_items"], ["evt-3", "evt-4"])
        self.assertEqual(result["unexpected_items"], ["evt-9"])
        self.assertEqual(result["verification_status"], "verified")

    def test_item_detail_withheld_by_default(self):
        result = self.store.compare_to_ground_truth(
            ["evt-1"], self.gt_id)
        for field in ("matched_items", "missed_items",
                      "unexpected_items"):
            self.assertNotIn(field, result)

    def test_tn_only_with_universe(self):
        without = self.store.compare_to_ground_truth(
            ["evt-1"], self.gt_id)
        self.assertIsNone(without["tn"])
        self.assertIn("universe", without["tn_undefined_reason"])
        universe = [f"evt-{n}" for n in range(1, 11)]
        with_universe = self.store.compare_to_ground_truth(
            ["evt-1", "evt-9"], self.gt_id, universe=universe)
        # Universe 10, truth 4, observed {evt-1 in truth, evt-9 not}:
        # TN = 10 - |{evt-1, evt-9} u truth| = 10 - 5 = 5.
        self.assertEqual(with_universe["tn"], 5)
        self.assertIsNone(with_universe["tn_undefined_reason"])

    def test_undefined_rates_are_none_with_reason(self):
        empty_observed = self.store.compare_to_ground_truth(
            [], self.gt_id)
        self.assertEqual(
            (empty_observed["tp"], empty_observed["fp"],
             empty_observed["fn"]), (0, 0, 4))
        self.assertIsNone(empty_observed["precision"]["value"])
        self.assertTrue(
            empty_observed["precision"]["undefined_reason"])
        self.assertEqual(empty_observed["recall"]["value"], 0.0)
        self.assertIsNone(empty_observed["f1"]["value"])

        meta = self.store.add_independent_observation(
            payload={"items": []})
        empty_truth = self.store.compare_to_ground_truth(
            ["evt-1"], meta["gt_id"])
        self.assertIsNone(empty_truth["recall"]["value"])
        self.assertEqual(empty_truth["precision"]["value"], 0.0)

    def test_observed_object_items_and_duplicates(self):
        result = self.store.compare_to_ground_truth(
            [{"event_id": "evt-1"}, {"alert_id": "evt-2"},
             "evt-2", {"id": "evt-9"}],
            self.gt_id)
        self.assertEqual((result["tp"], result["fp"]), (2, 1))
        self.assertEqual(result["duplicate_observed"], 1)
        single = self.store.compare_to_ground_truth("evt-1", self.gt_id)
        self.assertEqual(single["tp"], 1)

    def test_require_verified_refuses_unverified_and_logs(self):
        meta = self.store.add_reference_snapshot(payload=dict(PAYLOAD))
        with self.assertRaises(AccessRefusedError):
            self.store.compare_to_ground_truth(
                ["evt-1"], meta["gt_id"], require_verified=True,
                actor="fictional.instructor")
        # Without the requirement the same comparison is allowed but
        # honestly labelled with its verification status.
        result = self.store.compare_to_ground_truth(
            ["evt-1"], meta["gt_id"])
        self.assertEqual(result["verification_status"], "unverified")
        log = self.store.access_log(purpose="evaluation", limit=1000)
        self.assertTrue(any(
            e["action"] == "compare_to_ground_truth"
            and not e["allowed"] and e["gt_id"] == meta["gt_id"]
            for e in log))


class StoreBehaviourTests(unittest.TestCase):
    def test_duplicate_id_refused_not_overwritten(self):
        store = GroundTruthStore()
        try:
            store.add_reference_snapshot(payload=dict(PAYLOAD),
                                         gt_id="gt-fixed-1")
            with self.assertRaises(GroundTruthError):
                store.add_reference_snapshot(
                    payload={"items": ["evt-other"]}, gt_id="gt-fixed-1")
            record = store.get_record("gt-fixed-1",
                                      purpose="evaluation")
            self.assertEqual(record["payload"], PAYLOAD)
            with self.assertRaises(GroundTruthError):
                store.add_reference_snapshot(payload=dict(PAYLOAD),
                                             gt_id="../escape")
        finally:
            store.close()

    def test_list_filters_and_summary(self):
        store = GroundTruthStore()
        try:
            store.add_instructor_verified(
                verifier="fictional.instructor", payload=dict(PAYLOAD),
                exercise_id="EX-1")
            store.add_reference_snapshot(payload=dict(PAYLOAD),
                                         exercise_id="EX-1")
            store.add_independent_observation(payload=dict(PAYLOAD),
                                              exercise_id="EX-2")
            self.assertEqual(len(store.list_records(
                purpose="evaluation", exercise_id="EX-1")), 2)
            self.assertEqual(len(store.list_records(
                purpose="evaluation", kind="reference_snapshot")), 1)
            self.assertEqual(len(store.list_records(
                purpose="evaluation",
                verification_status="verified")), 1)
            summary = store.summary(purpose="evaluation")
            self.assertEqual(summary["record_count"], 3)
            self.assertEqual(summary["by_kind"]["reference_snapshot"], 1)
            self.assertEqual(
                summary["by_verification_status"]["unverified"], 2)
        finally:
            store.close()

    def test_file_backed_store_persists_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ground-truth.db"
            with GroundTruthStore(path) as store:
                meta = store.add_instructor_verified(
                    verifier="fictional.instructor",
                    payload=dict(PAYLOAD))
            with GroundTruthStore(path) as store:
                record = store.get_record(meta["gt_id"],
                                          purpose="evaluation")
                self.assertEqual(record["payload"], PAYLOAD)
                self.assertEqual(len(record["payload_hash"]), 64)
            # Tamper with the stored payload behind the store's back.
            conn = sqlite3.connect(path)
            conn.execute(
                "UPDATE gt_records SET payload_json = ?",
                ('{"items": ["evt-forged"]}',))
            conn.commit()
            conn.close()
            with GroundTruthStore(path) as store:
                with self.assertRaises(GroundTruthError):
                    store.get_record(meta["gt_id"],
                                     purpose="evaluation")


if __name__ == "__main__":
    unittest.main()
