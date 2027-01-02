"""Training tracks, evidence, evaluation and student report tests.

All students, groups and scores are fictional.
"""

import hashlib
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.faculty import (
    DIFFICULTY_LEVELS,
    FacultyService,
    can_review_evidence,
    can_submit_evidence,
    get_learning_track,
    list_learning_tracks,
)

EXPECTED_TRACKS = {
    "soc-analyst", "red-team-assessor", "blue-team-defender",
    "forensics", "network-security", "incident-response",
    "researcher",
}


class TrackCatalogueTests(unittest.TestCase):
    def test_seven_tracks_complete_shape(self):
        tracks = list_learning_tracks()
        self.assertEqual({t["track_id"] for t in tracks}, EXPECTED_TRACKS)
        for track in tracks:
            self.assertTrue(track["objectives"], track["track_id"])
            self.assertEqual(track["difficulty_levels"],
                             list(DIFFICULTY_LEVELS))
            levels = [m["level"] for m in track["modules"]]
            self.assertEqual(levels, list(DIFFICULTY_LEVELS),
                             track["track_id"])
            for module in track["modules"]:
                self.assertTrue(module["objectives"])
                self.assertTrue(module["tasks"])
                for task in module["tasks"]:
                    notes = task["teaching_notes"]
                    for key in ("why", "how", "response"):
                        self.assertTrue(notes[key].strip(),
                                        (track["track_id"], key))
                    self.assertTrue(notes["evidence"])
                    self.assertEqual(task["expected_evidence"],
                                     notes["evidence"])

    def test_catalogue_copies_and_lookup(self):
        track = get_learning_track("forensics")
        track["modules"].clear()
        self.assertTrue(get_learning_track("forensics")["modules"])
        self.assertIsNone(get_learning_track("nope"))
        self.assertIsNone(get_learning_track(None))

    def test_rbac_helpers(self):
        self.assertTrue(can_submit_evidence(
            "student", "student.one", "student.one"))
        self.assertFalse(can_submit_evidence(
            "student", "student.one", "student.two"))
        self.assertTrue(can_submit_evidence(
            "faculty", "prof", "student.two"))
        self.assertFalse(can_submit_evidence(
            "viewer", "v", "student.one"))
        self.assertTrue(can_review_evidence("faculty"))
        self.assertTrue(can_review_evidence("admin"))
        self.assertFalse(can_review_evidence("student"))


class TrainingTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.faculty = FacultyService(
            Path(self.tmp.name) / "faculty.db")
        for name in ("one", "two", "three"):
            self.faculty.create_student(
                f"student.{name}", f"Student {name.title()}",
                "Class A" if name != "three" else "Class B")

    def tearDown(self):
        self.faculty.close()
        self.tmp.cleanup()

    def group_assignment(self):
        return self.faculty.create_training_assignment(
            "Failed logons investigation", "win-failed-logon",
            track_id="soc-analyst", module_id="soc-foundation",
            mode="group", class_group="Class A",
            assignment_id="TRN-1",
            groups=[{"group_id": "g1", "name": "Group 1",
                     "members": ["student.one", "student.two"]}],
            exercise_id="EX-1",
            replay_ref={"replay_id": "RPL-1", "exercise_id": "EX-1",
                        "instance_id": "lab-1"},
            created_by="faculty.one")


class TrainingAssignmentTests(TrainingTestCase):
    def test_group_assignment_defaults_and_replay(self):
        record = self.group_assignment()
        self.assertEqual(record["difficulty"], "foundation")
        self.assertEqual(record["mode"], "group")
        self.assertTrue(record["exercise_objectives"])
        self.assertEqual(record["groups"][0]["members"],
                         ["student.one", "student.two"])
        self.assertEqual(record["replay_ref"]["replay_id"], "RPL-1")
        replay = self.faculty.replay_reference("TRN-1")
        self.assertEqual(replay["exercise_id"], "EX-1")
        self.assertIsNone(replay["undefined_reason"])
        # Rubric machinery still applies to a training assignment.
        result = self.faculty.record_result(
            "TRN-1", "student.one", {"detection": 20})
        self.assertEqual(result["total"], 20)

    def test_individual_assignment_and_student_isolation(self):
        self.group_assignment()
        self.faculty.create_training_assignment(
            "DNS homework", "net-dns-internal",
            track_id="network-security", module_id="net-intermediate",
            student_usernames=["student.three"],
            exercise_objectives=["Explain the anomaly"],
            assignment_id="TRN-2")
        own = self.faculty.list_training_assignments(
            student_username="student.one")
        self.assertEqual([a["assignment_id"] for a in own], ["TRN-1"])
        other = self.faculty.list_training_assignments(
            student_username="student.three")
        self.assertEqual([a["assignment_id"] for a in other], ["TRN-2"])
        self.assertEqual(other[0]["difficulty"], "intermediate")
        self.assertEqual(other[0]["exercise_objectives"],
                         ["Explain the anomaly"])
        replay = self.faculty.replay_reference("TRN-2")
        self.assertIsNone(replay["replay_ref"])
        self.assertIn("no replay reference", replay["undefined_reason"])
        by_track = self.faculty.list_training_assignments(
            track_id="network-security")
        self.assertEqual(len(by_track), 1)
        with self.assertRaises(ValueError):
            self.faculty.list_training_assignments(track_id="nope")

    def test_assignment_validation_rolls_back(self):
        base = dict(track_id="soc-analyst",
                    module_id="soc-foundation", class_group="Class A")
        with self.assertRaises(ValueError):  # module not in track
            self.faculty.create_training_assignment(
                "X", "win-failed-logon", track_id="forensics",
                module_id="soc-foundation", class_group="Class A")
        with self.assertRaises(ValueError):  # unknown track
            self.faculty.create_training_assignment(
                "X", "win-failed-logon", track_id="nope",
                module_id="soc-foundation", class_group="Class A")
        with self.assertRaises(ValueError):  # bad mode
            self.faculty.create_training_assignment(
                "X", "win-failed-logon", mode="pairs", **base)
        with self.assertRaises(ValueError):  # group member unassigned
            self.faculty.create_training_assignment(
                "X", "win-failed-logon", mode="group",
                groups=[{"group_id": "g1",
                         "members": ["student.three"]}], **base)
        with self.assertRaises(ValueError):  # student in two groups
            self.faculty.create_training_assignment(
                "X", "win-failed-logon", mode="group",
                groups=[{"group_id": "g1",
                         "members": ["student.one"]},
                        {"group_id": "g2",
                         "members": ["student.one"]}], **base)
        with self.assertRaises(ValueError):  # groups in individual mode
            self.faculty.create_training_assignment(
                "X", "win-failed-logon",
                groups=[{"group_id": "g1",
                         "members": ["student.one"]}], **base)
        # No half-created plain assignments left behind.
        self.assertEqual(self.faculty.list_assignments(), [])


class EvidenceTests(TrainingTestCase):
    def setUp(self):
        super().setUp()
        self.group_assignment()

    def test_submit_review_flow(self):
        digest = hashlib.sha256(b"fictional").hexdigest()
        item = self.faculty.submit_evidence(
            "TRN-1", "student.one", title="Failure counts",
            evidence_type="log_excerpt", reference="alerts 1-5",
            summary="Grouped by account", sha256=digest)
        self.assertEqual(item["group_id"], "g1")  # own group inferred
        self.assertEqual(item["review_state"], "submitted")
        item = self.faculty.review_evidence(
            item["submission_id"], "under_review",
            reviewer="faculty.one")
        self.assertEqual(item["review_state"], "under_review")
        item = self.faculty.review_evidence(
            item["submission_id"], "accepted",
            reviewer="faculty.one", notes="Clear counts.")
        self.assertEqual(item["review_state"], "accepted")
        self.assertIsNotNone(item["reviewed_at"])
        with self.assertRaises(ValueError):  # terminal
            self.faculty.review_evidence(
                item["submission_id"], "rejected")
        accepted = self.faculty.list_evidence(
            assignment_id="TRN-1", review_state="accepted")
        self.assertEqual(len(accepted), 1)

    def test_needs_revision_then_new_submission(self):
        item = self.faculty.submit_evidence(
            "TRN-1", "student.two", title="Draft timeline")
        self.faculty.review_evidence(
            item["submission_id"], "needs_revision",
            notes="Add timestamps.")
        again = self.faculty.submit_evidence(
            "TRN-1", "student.two", title="Timeline v2")
        self.assertNotEqual(again["submission_id"],
                            item["submission_id"])
        self.assertEqual(
            len(self.faculty.list_evidence(
                student_username="student.two")), 2)

    def test_evidence_isolation_and_validation(self):
        self.faculty.submit_evidence(
            "TRN-1", "student.one", title="Mine")
        own = self.faculty.list_evidence(
            student_username="student.two")
        self.assertEqual(own, [])  # group-mate's record not leaked
        with self.assertRaises(ValueError):  # not assigned
            self.faculty.submit_evidence(
                "TRN-1", "student.three", title="Nope")
        with self.assertRaises(ValueError):  # someone else's group
            self.faculty.submit_evidence(
                "TRN-1", "student.one", title="Nope", group_id="g9")
        with self.assertRaises(ValueError):  # bad type / hash
            self.faculty.submit_evidence(
                "TRN-1", "student.one", title="Nope",
                evidence_type="video")
        with self.assertRaises(ValueError):
            self.faculty.submit_evidence(
                "TRN-1", "student.one", title="Nope", sha256="xyz")
        with self.assertRaises(ValueError):  # bad review state
            self.faculty.review_evidence("EVD-x", "passed")


class EvaluationAndReportTests(TrainingTestCase):
    def setUp(self):
        super().setUp()
        self.group_assignment()

    def test_detection_and_response_evaluation(self):
        record = self.faculty.record_performance_evaluation(
            "TRN-1", "student.one", true_detections=8,
            missed_detections=2, false_alarms=2,
            response_time_seconds=240, target_response_seconds=300,
            evaluator="faculty.one", exercise_id="EX-1")
        detection = record["detection"]
        self.assertEqual(detection["precision"]["value"], 0.8)
        self.assertEqual(detection["recall"]["value"], 0.8)
        self.assertEqual(detection["f1"]["value"], 0.8)
        self.assertEqual(record["response"]["band"], "within_target")
        self.assertTrue(record["response"]["within_target"])
        # Replay reference inherited from the assignment.
        self.assertEqual(record["replay_ref"]["replay_id"], "RPL-1")
        slow = self.faculty.record_performance_evaluation(
            "TRN-1", "student.two", true_detections=0,
            missed_detections=0, false_alarms=0,
            response_time_seconds=900, target_response_seconds=300)
        # Nothing claimed and nothing to detect: undefined, not 0.0.
        self.assertIsNone(slow["detection"]["precision"]["value"])
        self.assertIn("undefined",
                      slow["detection"]["precision"]
                      ["undefined_reason"])
        self.assertIsNone(slow["detection"]["f1"]["value"])
        self.assertEqual(slow["response"]["band"], "over_2x_target")

    def test_unassessed_response_and_validation(self):
        record = self.faculty.record_performance_evaluation(
            "TRN-1", "student.one", true_detections=1,
            response_time_seconds=60)
        self.assertFalse(record["response"]["assessed"])
        self.assertIn("no target", record["response"]
                      ["undefined_reason"])
        with self.assertRaises(ValueError):
            self.faculty.record_performance_evaluation(
                "TRN-1", "student.one", true_detections=-1)
        with self.assertRaises(ValueError):
            self.faculty.record_performance_evaluation(
                "TRN-1", "student.one", target_response_seconds=0)
        with self.assertRaises(ValueError):  # not assigned
            self.faculty.record_performance_evaluation(
                "TRN-1", "student.three", true_detections=1)

    def test_student_performance_report_isolated(self):
        self.faculty.record_result(
            "TRN-1", "student.one", {"detection": 20, "report": 15})
        item = self.faculty.submit_evidence(
            "TRN-1", "student.one", title="Counts")
        self.faculty.review_evidence(item["submission_id"], "accepted")
        self.faculty.record_performance_evaluation(
            "TRN-1", "student.one", true_detections=8,
            missed_detections=2, false_alarms=2,
            response_time_seconds=240, target_response_seconds=300)
        self.faculty.record_performance_evaluation(
            "TRN-1", "student.two", true_detections=1,
            missed_detections=9, false_alarms=9,
            response_time_seconds=999, target_response_seconds=300)
        report = self.faculty.student_performance_report("student.one")
        self.assertEqual(report["tracks"], ["soc-analyst"])
        self.assertEqual(
            report["performance"]["mean_detection_f1"]["value"], 0.8)
        self.assertEqual(
            report["performance"]["within_target_rate"]["value"], 1.0)
        self.assertEqual(
            report["evidence"]["by_review_state"]["accepted"], 1)
        self.assertEqual(
            report["training_assignments"][0]["groups"][0]["group_id"],
            "g1")
        self.assertNotIn("student.two", str(report))
        markdown = self.faculty.student_performance_report_markdown(
            "student.one")
        self.assertIn("Student One", markdown)
        self.assertIn("RPL-1", markdown)
        # A student with nothing yet: explicit undefined aggregates.
        empty = self.faculty.student_performance_report("student.three")
        self.assertIsNone(
            empty["performance"]["mean_detection_f1"]["value"])
        self.assertTrue(
            empty["performance"]["mean_detection_f1"]
            ["undefined_reason"])
        self.assertIn("not measurable",
                      self.faculty.student_performance_report_markdown(
                          "student.three"))

    def test_delete_cascades_new_records(self):
        self.faculty.submit_evidence(
            "TRN-1", "student.one", title="Counts")
        self.faculty.record_performance_evaluation(
            "TRN-1", "student.one", true_detections=1)
        self.assertTrue(self.faculty.delete_assignment("TRN-1"))
        self.assertEqual(self.faculty.list_evidence(), [])
        self.assertEqual(self.faculty.list_performance_evaluations(), [])
        self.assertIsNone(self.faculty.get_training_assignment("TRN-1"))


if __name__ == "__main__":
    unittest.main()
