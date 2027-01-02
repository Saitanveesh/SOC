import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from soc.exercise_run import STAGES, ExerciseRunService


class ExerciseRunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "soc.db")
        self.svc = ExerciseRunService(self.db)

    def tearDown(self):
        self.svc.close()
        self.tmp.cleanup()

    def _run(self):
        return self.svc.create_run({
            "exercise_id": "ex-1", "title": "Failed login exercise",
            "requested_by": "instructor-a", "victim_ref": "Windows Workstation",
            "campaign_ref": "campaign-1", "simulated": True,
        })

    def test_full_workflow_in_order(self):
        run = self._run()
        self.assertEqual(run["stage"], "draft")
        run = self.svc.authorize(run["run_id"], "instructor-b")
        for stage in STAGES[1:]:
            run = self.svc.advance(
                run["run_id"], stage, "operator",
                evidence_refs=[f"evidence-{stage}"])
        self.assertTrue(run["complete"])
        self.assertEqual(len(run["stages"]), len(STAGES))
        report = self.svc.report(run["run_id"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["data_label"], "Simulated training run")
        self.assertEqual(len(report["integrity_sha256"]), 64)
        self.assertEqual(len(report["evidence_refs"]), len(STAGES) - 1)

    def test_authorizer_must_differ(self):
        run = self._run()
        with self.assertRaises(ValueError):
            self.svc.authorize(run["run_id"], "instructor-a")

    def test_out_of_order_stage_rejected(self):
        run = self._run()
        self.svc.authorize(run["run_id"], "instructor-b")
        with self.assertRaises(ValueError):
            self.svc.advance(run["run_id"], "alerts_raised", "operator")

    def test_emergency_stop(self):
        run = self._run()
        self.svc.authorize(run["run_id"], "instructor-b")
        run = self.svc.stop(run["run_id"], "instructor-b", "lab issue")
        self.assertEqual(run["stage"], "stopped")
        with self.assertRaises(ValueError):
            self.svc.advance(run["run_id"], "victim_prepared", "operator")

    def test_lab_mode_refuses_simulated(self):
        lab = ExerciseRunService(self.db, mode="laboratory")
        try:
            with self.assertRaises(ValueError):
                lab.create_run({
                    "exercise_id": "ex-2", "title": "x",
                    "requested_by": "a", "victim_ref": "v",
                    "simulated": True,
                })
        finally:
            lab.close()

    def test_summary_counts(self):
        self._run()
        summary = self.svc.summary()
        self.assertEqual(summary["total"], 1)
        self.assertEqual(summary["in_progress"], 1)


if __name__ == "__main__":
    unittest.main()
