"""Faculty tests: students, import, assignments, rubric, reports.

All students, classes and scores here are fictional.
"""

import csv
import io
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.faculty import (
    DEFAULT_RUBRIC,
    FacultyService,
    can_manage,
    can_view_class,
    can_view_student,
)
from soc.platform import Platform

CSV_TEXT = """username,display_name,class_group
student.one,Student One,Class A
student.two,Student Two,Class A
student.three,Student Three,Class B
student.one,Duplicate Row,Class A
bad name!,Bad Row,Class A
,No Username,Class A
"""


class FacultyTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "faculty.db"
        self.platform = Platform(self.db_path)
        self.faculty = FacultyService(self.db_path, platform=self.platform)

    def tearDown(self):
        self.faculty.close()
        self.platform.close()
        self.tmp.cleanup()

    def seed_class(self):
        self.faculty.create_student("student.one", "Student One", "Class A")
        self.faculty.create_student("student.two", "Student Two", "Class A")
        self.faculty.create_student("student.three", "Student Three", "Class B")


class AuthorizationHelperTests(unittest.TestCase):
    def test_can_manage(self):
        self.assertTrue(can_manage("faculty"))
        self.assertTrue(can_manage("admin"))
        for role in ("analyst", "viewer", "student", None, ""):
            self.assertFalse(can_manage(role), role)
        self.assertTrue(can_view_class("faculty"))
        self.assertFalse(can_view_class("student"))

    def test_can_view_student(self):
        self.assertTrue(can_view_student("faculty", "prof", "student.one"))
        self.assertTrue(can_view_student("admin", "root", "student.one"))
        self.assertTrue(
            can_view_student("student", "student.one", "student.one")
        )
        self.assertFalse(
            can_view_student("student", "student.one", "student.two")
        )
        self.assertFalse(can_view_student("viewer", "v", "student.one"))
        self.assertFalse(can_view_student("analyst", "a", "student.one"))
        self.assertFalse(can_view_student("student", "", ""))


class StudentTests(FacultyTestCase):
    def test_create_with_platform_login(self):
        record = self.faculty.create_student(
            "student.one", "Student One", "Class A",
            password="password-123",
        )
        self.assertTrue(record["platform_user_created"])
        self.assertTrue(record["platform_user_linked"])
        token = self.platform.authenticate("student.one", "password-123")
        self.assertEqual(
            self.platform.user_for_token(token)["role"], "student"
        )
        with self.assertRaises(ValueError):
            self.faculty.create_student("student.one", "Again", "Class A")

    def test_create_record_only_and_link_existing(self):
        record = self.faculty.create_student(
            "student.two", "Student Two", "Class A"
        )
        self.assertFalse(record["platform_user_created"])
        self.assertFalse(record["platform_user_linked"])
        self.platform.create_user("student.three", "password-123", "student")
        linked = self.faculty.create_student(
            "student.three", "Student Three", "Class B"
        )
        self.assertFalse(linked["platform_user_created"])
        self.assertTrue(linked["platform_user_linked"])
        # A platform account with another role cannot be linked.
        self.platform.create_user("analyst.one", "password-123", "analyst")
        with self.assertRaises(ValueError):
            self.faculty.create_student("analyst.one", "Not A Student")

    def test_list_get_update_delete(self):
        self.seed_class()
        self.assertEqual(len(self.faculty.list_students()), 3)
        self.assertEqual(len(self.faculty.list_students("Class A")), 2)
        self.assertEqual(
            self.faculty.get_student("student.one")["display_name"],
            "Student One",
        )
        self.assertIsNone(self.faculty.get_student("student.missing"))
        updated = self.faculty.update_student(
            "student.three", {"class_group": "Class A"}
        )
        self.assertEqual(updated["class_group"], "Class A")
        self.assertTrue(self.faculty.delete_student("student.three"))
        self.assertFalse(self.faculty.delete_student("student.three"))
        with self.assertRaises(ValueError):
            self.faculty.update_student("student.three", {"class_group": "X"})

    def test_bulk_csv_import_report(self):
        report = self.faculty.import_students_csv(CSV_TEXT)
        self.assertEqual(report["created_count"], 3)
        self.assertEqual(report["skipped_count"], 1)  # duplicate in file
        self.assertEqual(report["error_count"], 2)  # bad + missing username
        self.assertEqual(report["platform_users_created"], 0)
        self.assertEqual(len(self.faculty.list_students("Class A")), 2)
        # Importing again skips everyone who now exists.
        again = self.faculty.import_students_csv(CSV_TEXT)
        self.assertEqual(again["created_count"], 0)
        self.assertEqual(again["skipped_count"], 4)
        with self.assertRaises(ValueError):
            self.faculty.import_students_csv("name,group\nx,y\n")
        with self.assertRaises(ValueError):
            self.faculty.import_students_csv("")


class AssignmentTests(FacultyTestCase):
    def setUp(self):
        super().setUp()
        self.seed_class()

    def test_create_assignment_default_rubric(self):
        assignment = self.faculty.create_assignment(
            "Failed logons exercise",
            "win-failed-logon",
            assignment_id="ASG-1",
            class_group="Class A",
            due_at="2027-02-01",
            created_by="faculty.one",
        )
        self.assertEqual(assignment["rubric"], list(DEFAULT_RUBRIC))
        self.assertEqual(assignment["max_total"], 100)
        self.assertTrue(assignment["due_at"].startswith("2027-02-01"))
        assigned = self.faculty.assigned_students("ASG-1")
        self.assertEqual(
            [item["username"] for item in assigned],
            ["student.one", "student.two"],
        )
        self.assertEqual(
            len(self.faculty.list_assignments(class_group="Class A")), 1
        )
        self.assertEqual(
            len(self.faculty.list_assignments(
                student_username="student.one")), 1
        )
        self.assertEqual(
            self.faculty.list_assignments(student_username="student.three"),
            [],
        )

    def test_assignment_validation(self):
        with self.assertRaises(ValueError):  # unknown pack id
            self.faculty.create_assignment(
                "Nope", "not-a-real-pack", class_group="Class A"
            )
        with self.assertRaises(ValueError):  # no target
            self.faculty.create_assignment("Nope", "win-failed-logon")
        with self.assertRaises(ValueError):  # unknown student
            self.faculty.create_assignment(
                "Nope", "win-failed-logon",
                student_usernames=["student.missing"],
            )
        with self.assertRaises(ValueError):  # bad rubric
            self.faculty.create_assignment(
                "Nope", "win-failed-logon", class_group="Class A",
                rubric=[{"criterion": "detection", "max_points": 0}],
            )
        with self.assertRaises(ValueError):  # repeated criterion
            self.faculty.create_assignment(
                "Nope", "win-failed-logon", class_group="Class A",
                rubric=[
                    {"criterion": "detection", "max_points": 10},
                    {"criterion": "detection", "max_points": 5},
                ],
            )
        with self.assertRaises(ValueError):  # bad due date
            self.faculty.create_assignment(
                "Nope", "win-failed-logon", class_group="Class A",
                due_at="next Friday",
            )
        self.assertIn("win-failed-logon", self.faculty.known_exercise_packs())

    def test_assignment_crud_and_custom_rubric(self):
        assignment = self.faculty.create_assignment(
            "DNS exercise",
            "net-dns-internal",
            student_usernames=["student.three"],
            rubric=[
                {"criterion": "detection", "max_points": 10},
                {"criterion": "report", "max_points": 5},
            ],
        )
        self.assertEqual(assignment["max_total"], 15)
        updated = self.faculty.update_assignment(
            assignment["assignment_id"],
            {"title": "DNS exercise (revised)", "class_group": "Class B"},
        )
        self.assertEqual(updated["title"], "DNS exercise (revised)")
        self.assertEqual(
            [item["username"] for item in
             self.faculty.assigned_students(assignment["assignment_id"])],
            ["student.three"],
        )
        self.assertTrue(
            self.faculty.delete_assignment(assignment["assignment_id"])
        )
        self.assertIsNone(
            self.faculty.get_assignment(assignment["assignment_id"])
        )


class ResultAndReportTests(FacultyTestCase):
    def setUp(self):
        super().setUp()
        self.seed_class()
        self.faculty.create_assignment(
            "Failed logons exercise", "win-failed-logon",
            assignment_id="ASG-1", class_group="Class A",
        )

    def record_both(self):
        self.faculty.record_result(
            "ASG-1", "student.one",
            {"detection": 20, "investigation": 25, "remediation": 16,
             "report": 18, "time": 8},
            assessor="faculty.one", notes="Good work.",
            exercise_id="EX-100",
        )
        self.faculty.record_result(
            "ASG-1", "student.two",
            {"detection": 10, "investigation": 15, "remediation": 10,
             "report": 12, "time": 5},
            assessor="faculty.one", exercise_id="EX-101",
        )

    def test_record_result_validation_and_upsert(self):
        result = self.faculty.record_result(
            "ASG-1", "student.one", {"detection": 20},
            assessor="faculty.one",
        )
        self.assertEqual(result["total"], 20)  # missing criteria are 0
        self.assertEqual(result["percentage"], 20.0)
        replaced = self.faculty.record_result(
            "ASG-1", "student.one", {"detection": 25, "report": 20}
        )
        self.assertEqual(replaced["total"], 45)
        self.assertEqual(len(self.faculty.list_results("ASG-1")), 1)
        with self.assertRaises(ValueError):  # above maximum
            self.faculty.record_result(
                "ASG-1", "student.one", {"detection": 26}
            )
        with self.assertRaises(ValueError):  # unknown criterion
            self.faculty.record_result(
                "ASG-1", "student.one", {"speed": 5}
            )
        with self.assertRaises(ValueError):  # not assigned
            self.faculty.record_result(
                "ASG-1", "student.three", {"detection": 5}
            )
        with self.assertRaises(ValueError):  # negative
            self.faculty.record_result(
                "ASG-1", "student.one", {"detection": -1}
            )

    def test_student_results_own_data_only(self):
        self.record_both()
        own = self.faculty.student_results("student.one")
        self.assertEqual(own["student"]["username"], "student.one")
        self.assertEqual(len(own["results"]), 1)
        self.assertEqual(own["results"][0]["total"], 87)
        self.assertEqual(own["results"][0]["title"],
                         "Failed logons exercise")
        self.assertEqual(own["summary"]["assignments_assigned"], 1)
        self.assertEqual(own["summary"]["average_percentage"], 87.0)
        self.assertNotIn("student.two", str(own))
        with self.assertRaises(ValueError):
            self.faculty.student_results("student.missing")

    def test_class_report_averages_completion_ranking(self):
        self.record_both()
        report = self.faculty.class_report(assignment_id="ASG-1")
        self.assertEqual(report["students"], 2)
        self.assertEqual(report["expected_submissions"], 2)
        self.assertEqual(report["submitted"], 2)
        self.assertEqual(report["completion_rate"], 1.0)
        self.assertEqual(report["average_percentage"], 69.5)
        detection = report["per_criterion"]["detection"]
        self.assertEqual(detection["average"], 15)
        self.assertEqual(detection["max_points"], 25)
        self.assertEqual(detection["average_percentage"], 60.0)
        self.assertNotIn("ranking", report)
        ranked = self.faculty.class_report(
            class_group="Class A", include_ranking=True
        )
        self.assertEqual(ranked["ranking"][0]["username"], "student.one")
        self.assertEqual(ranked["ranking"][1]["rank"], 2)
        with self.assertRaises(ValueError):
            self.faculty.class_report()

    def test_partial_completion(self):
        self.faculty.record_result(
            "ASG-1", "student.one", {"detection": 25}
        )
        report = self.faculty.class_report(class_group="Class A")
        self.assertEqual(report["submitted"], 1)
        self.assertEqual(report["completion_rate"], 0.5)
        per_student = {item["username"]: item
                       for item in report["per_student"]}
        self.assertIsNone(per_student["student.two"]["average_percentage"])

    def test_markdown_and_csv_exports(self):
        self.record_both()
        markdown = self.faculty.performance_report_markdown(
            assignment_id="ASG-1", include_ranking=True
        )
        self.assertIn("# Performance report", markdown)
        self.assertIn("Failed logons exercise", markdown)
        self.assertIn("| detection | 15", markdown)
        self.assertIn("Student One", markdown)
        self.assertIn("## Ranking", markdown)

        csv_text = self.faculty.performance_report_csv(
            class_group="Class A"
        )
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["username"], "student.one")
        self.assertEqual(rows[0]["total"], "87")
        self.assertEqual(rows[0]["detection"], "20")
        self.assertEqual(rows[0]["exercise_id"], "EX-100")
        self.assertEqual(
            self.faculty.export_csv(assignment_id="ASG-1"),
            self.faculty.performance_report_csv(assignment_id="ASG-1"),
        )


if __name__ == "__main__":
    unittest.main()
