"""Research framework API tests: workspace, experiments, export,
plots, and ground-truth role protection."""

import json
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401
from soc.demo import seed_demo
from soc.research_readiness import get_workflow, list_workflows
from soc.server import SOCApplication


class ResearchApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = str(Path(cls.tmp.name) / "soc.db")
        seed_demo(cls.db)
        cls.app = SOCApplication(cls.db)
        cls.cookies = {}
        for username, password in (
                ("admin", "demo-admin-change-me"),
                ("analyst", "demo-analyst-change-me")):
            status, headers, body = cls.raw(
                None, "POST", "/api/login",
                {"username": username, "password": password})
            assert status == 200, (username, body)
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
        status, headers, payload = cls.raw(username, method, path, body)
        parsed = json.loads(payload) if payload else {}
        return status, headers, parsed

    def test_workspace_honest_empty_state(self):
        status, _, body = self.call(
            "analyst", "GET", "/api/research/workspace")
        self.assertEqual(status, 200, body)
        self.assertEqual(body["data_origin"], "development_fixture")
        self.assertEqual(body["comparisons"], [])
        self.assertIn("never assumed", body["comparisons_note"])
        self.assertEqual(len(body["definitions"]), 19)
        self.assertEqual(len(body["readiness_workflows"]), 10)
        self.assertIsNone(body["measurements"]["precision"]["value"])
        methodology = body["methodology"]
        self.assertIn("not to prove superiority",
                      methodology["objective"])
        self.assertEqual(
            methodology["evidence_collector"]["status"],
            "no_records_yet")
        self.assertEqual(
            methodology["evidence_collector"]["records"], 0)
        self.assertEqual(
            methodology["component_configurations"]
            ["configuration_ids"],
            ["conventional_siem", "unified_evidence",
             "digital_twin", "adaptive_defense",
             "complete_framework"])
        self.assertEqual(methodology["ablation_rows"], 14)
        self.assertEqual(
            methodology["protocol"]["freeze_status"], "none_recorded")
        self.assertEqual(
            methodology["protocol"]["data_origins"],
            ["development", "pilot", "final"])
        self.assertIsNone(
            methodology["blinded_evaluation"]["value"])
        self.assertEqual(methodology["negative_results"]["records"],
                         [])
        self.assertEqual(
            len(methodology["methodology_metrics"]), 8)

    def test_create_experiment_draft_fixture_labelled(self):
        status, _, body = self.call(
            "analyst", "POST", "/api/research/experiments", {
                "objective": "Compare detection consistency",
                "hypothesis": "Unified framework is more traceable",
                "configuration": "B",
                "baseline_configuration": "A",
                "scenario": "authentication_security",
            })
        self.assertEqual(status, 201, body)
        self.assertEqual(body["status"], "draft")
        self.assertEqual(body["data_origin"], "development_fixture")
        self.assertFalse(body["is_lab"])

    def test_export_json_and_csv_redacted_bundle(self):
        status, _, body = self.call(
            "analyst", "GET", "/api/research/export?format=json")
        self.assertEqual(status, 200, body)
        self.assertIn("manifest", body)
        self.assertTrue(any(name.endswith(".csv")
                            for name in body["files"]))
        status, headers, payload = self.raw(
            "analyst", "GET", "/api/research/export?format=csv")
        self.assertEqual(status, 200)
        self.assertIn("text/csv", headers["Content-Type"])
        self.assertIn(b"metric", payload.lower())

    def test_plots_are_svg(self):
        for name in ("latency", "accuracy", "resources",
                     "comparative"):
            status, headers, payload = self.raw(
                "analyst", "GET", f"/api/research/plots/{name}.svg")
            self.assertEqual(status, 200, name)
            self.assertIn("image/svg+xml", headers["Content-Type"])
            self.assertIn(b"<svg", payload)

    def test_ground_truth_faculty_admin_only(self):
        # Analyst shares faculty rank; allowed= must still refuse.
        status, _, _ = self.call(
            "analyst", "GET", "/api/research/ground-truth")
        self.assertEqual(status, 403)
        status, _, body = self.call(
            "admin", "POST", "/api/research/ground-truth", {
                "kind": "independent_observation",
                "source": "instructor",
                "payload": {"items": ["event-1", "event-2"]},
                "title": "Observed logins",
            })
        self.assertEqual(status, 201, body)
        gt_id = body.get("gt_id") or body.get("id")
        status, _, comparison = self.call(
            "admin", "POST", "/api/research/ground-truth/compare", {
                "gt_id": gt_id, "observed": ["event-1", "event-3"]})
        self.assertEqual(status, 200, comparison)
        self.assertEqual(comparison["tp"], 1)
        self.assertEqual(comparison["fp"], 1)
        self.assertEqual(comparison["fn"], 1)

    def test_ground_truth_rejects_detection_source(self):
        status, _, _ = self.call(
            "admin", "POST", "/api/research/ground-truth", {
                "kind": "independent_observation",
                "source": "detection_engine",
                "payload": {"items": ["event-1"]},
            })
        self.assertEqual(status, 400)

    def test_readiness_workflows(self):
        workflows = list_workflows()
        self.assertEqual(len(workflows), 10)
        for workflow in workflows:
            self.assertIn("instructor approval recorded",
                          workflow["gates"])
            self.assertEqual(workflow["configurations"], ["A", "B"])
        self.assertIsNotNone(get_workflow("file_integrity"))
        self.assertIsNone(get_workflow("nope"))


if __name__ == "__main__":
    unittest.main()
