"""Exercise tests: catalogue, lifecycle gates, separation, reports."""

import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401
from soc.exercises import ExerciseManager
from soc.storage import EventStore


def event(event_id, *, instance="PTI-01", exercise="EX-1",
          timestamp="2026-01-01T10:01:00+00:00", severity="low"):
    return {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": exercise,
        "instance_id": instance,
        "timestamp": timestamp,
        "role": "victim",
        "event_type": "authentication_failure",
        "summary": "Synthetic failed login",
        "severity": severity,
        "user": "fictional.employee",
        "synthetic": True,
        "source": "synthetic",
    }


def alert(alert_id, *, instance="PTI-01", exercise="EX-1",
          timestamp="2026-01-01T10:01:40+00:00", severity="high"):
    return {
        "kind": "security_alert",
        "alert_id": alert_id,
        "exercise_id": exercise,
        "instance_id": instance,
        "timestamp": timestamp,
        "title": "Synthetic repeated authentication failures",
        "severity": severity,
        "evidence_event_ids": ["EVT-1"],
        "status": "open",
        "synthetic": True,
        "source": "synthetic",
    }


class ExerciseTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "platform.db"
        self.store = EventStore(self.db_path)
        self.exercises = ExerciseManager(self.db_path, self.store)

    def tearDown(self):
        self.exercises.close()
        self.store.close()
        self.tmp.cleanup()

    def create(self, **overrides):
        data = {
            "exercise_id": "EX-1",
            "instance_id": "PTI-01",
            "scenario_id": "WIN-001",
            "title": "Windows authentication exercise",
            "synthetic": True,
        }
        data.update(overrides)
        return self.exercises.create_exercise(data)


class CatalogueTests(ExerciseTestCase):
    def test_catalogue_scenarios_and_sim_links(self):
        catalogue = self.exercises.catalogue()
        ids = [entry["scenario_id"] for entry in catalogue]
        for expected in ("WIN-001", "LIN-001", "NET-001",
                         "SIM-001", "SIM-002", "SIM-003"):
            self.assertIn(expected, ids)
        win = next(e for e in catalogue if e["scenario_id"] == "WIN-001")
        self.assertEqual(win["catalogue_ids"], ["SIM-001"])
        linux = next(e for e in catalogue if e["scenario_id"] == "LIN-001")
        self.assertEqual(linux["status"], "planned")


class LifecycleTests(ExerciseTestCase):
    def test_create_defaults_and_roles(self):
        exercise = self.create()
        self.assertEqual(exercise["status"], "planned")
        self.assertEqual(
            exercise["roles"],
            {"attacker": "attacker", "victim": "victim",
             "monitor": "monitor", "blue_team": "blue_team"},
        )
        self.assertTrue(exercise["synthetic"])
        with self.assertRaises(ValueError):
            self.create()
        with self.assertRaises(ValueError):
            self.exercises.create_exercise(
                {"exercise_id": "EX-2", "roles": {"principal": "x"}}
            )

    def test_start_gate_and_lifecycle(self):
        self.create()
        with self.assertRaises(ValueError):
            self.exercises.start_exercise("EX-1", False, "analyst")
        with self.assertRaises(ValueError):
            self.exercises.stop_exercise("EX-1", "analyst")
        with self.assertRaises(ValueError):
            self.exercises.complete_exercise("EX-1", "analyst")
        started = self.exercises.start_exercise("EX-1", True, "analyst")
        self.assertEqual(started["status"], "running")
        self.assertTrue(started["snapshot_confirmed"])
        self.assertTrue(started["started_at"])
        with self.assertRaises(ValueError):
            self.exercises.start_exercise("EX-1", True, "analyst")
        stopped = self.exercises.stop_exercise("EX-1", "analyst")
        self.assertEqual(stopped["status"], "stopped")
        completed = self.exercises.complete_exercise("EX-1", "analyst")
        self.assertEqual(completed["status"], "completed")
        self.assertTrue(completed["ended_at"])

    def test_list_and_get(self):
        self.create()
        self.create(exercise_id="EX-2", instance_id="PTI-02")
        self.assertEqual(len(self.exercises.list_exercises()), 2)
        self.assertEqual(len(self.exercises.list_exercises("PTI-01")), 1)
        self.assertIsNone(self.exercises.get_exercise("EX-MISSING"))
        with self.assertRaises(ValueError):
            self.exercises.status("EX-MISSING")

    def test_retest_links_original(self):
        self.create()
        retest = self.exercises.create_retest("EX-1", "analyst")
        self.assertEqual(retest["retest_of"], "EX-1")
        self.assertEqual(retest["status"], "planned")
        self.assertEqual(retest["scenario_id"], "WIN-001")
        self.assertNotEqual(retest["exercise_id"], "EX-1")
        second = self.exercises.create_retest("EX-1", "analyst")
        self.assertNotEqual(second["exercise_id"], retest["exercise_id"])


class StatusAndReportTests(ExerciseTestCase):
    def seed(self):
        self.create()
        self.store.insert_many([
            event("EVT-1"),
            event("EVT-2", timestamp="2026-01-01T10:01:20+00:00"),
            alert("ALERT-1"),
            # Same exercise ID, different instance: must not count.
            event("EVT-OTHER-INSTANCE", instance="PTI-02"),
            alert("ALERT-OTHER-INSTANCE", instance="PTI-02"),
            # Same instance, different exercise: must not count.
            event("EVT-OTHER-EXERCISE", exercise="EX-OTHER"),
            alert("ALERT-OTHER-EXERCISE", exercise="EX-OTHER"),
        ])
        self.store.create_incident(
            incident_id="INC-1", exercise_id="EX-1", instance_id="PTI-01",
            alert_id="ALERT-1", summary="Investigate synthetic failures",
            synthetic=True,
        )
        self.store.create_incident(
            incident_id="INC-OTHER", exercise_id="EX-1",
            instance_id="PTI-02", alert_id="ALERT-OTHER-INSTANCE",
            summary="Other instance incident", synthetic=True,
        )

    def test_status_strict_separation_and_detection_time(self):
        self.seed()
        status = self.exercises.status("EX-1")
        self.assertEqual(status["events"], 2)
        self.assertEqual(status["alerts"], 1)
        self.assertEqual(status["incidents"], 1)
        self.assertEqual(status["by_severity"]["low"], 2)
        self.assertEqual(status["by_severity"]["high"], 1)
        self.assertEqual(status["first_event_at"],
                         "2026-01-01T10:01:00+00:00")
        self.assertEqual(status["first_alert_at"],
                         "2026-01-01T10:01:40+00:00")
        self.assertEqual(status["detection_seconds"], 40.0)

    def test_status_empty_exercise(self):
        self.create()
        status = self.exercises.status("EX-1")
        self.assertEqual(status["events"], 0)
        self.assertIsNone(status["detection_seconds"])
        self.assertIsNone(status["first_event_at"])

    def test_responses_and_report(self):
        self.seed()
        response = self.exercises.add_response("EX-1", {
            "author": "analyst",
            "summary": "Confirmed failures came from the attacker role",
        })
        self.assertTrue(response["response_id"])
        self.assertEqual(len(self.exercises.list_responses("EX-1")), 1)
        with self.assertRaises(ValueError):
            self.exercises.add_response("EX-1", {"author": "analyst"})
        with self.assertRaises(ValueError):
            self.exercises.add_response("EX-MISSING", {"summary": "x"})

        report = self.exercises.report("EX-1")
        self.assertEqual(report["counts"],
                         {"events": 2, "alerts": 1, "incidents": 1,
                          "total": 3})
        self.assertEqual(report["event_count"], 2)
        self.assertEqual(report["detection_seconds"], 40.0)
        self.assertTrue(report["synthetic"])
        self.assertEqual(len(report["alerts"]), 1)
        self.assertEqual(len(report["responses"]), 1)

        markdown = self.exercises.report_markdown("EX-1")
        self.assertIn("# Exercise report:", markdown)
        self.assertIn("synthetic", markdown)
        self.assertIn("40.0 seconds", markdown)
        self.assertIn("Confirmed failures", markdown)
        self.assertNotIn("OTHER-INSTANCE", markdown)


if __name__ == "__main__":
    unittest.main()
