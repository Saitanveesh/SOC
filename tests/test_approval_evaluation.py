"""Approval workflow and evaluation metric tests (synthetic data)."""

import unittest

import helpers
from soc.ai import (
    ApprovalError,
    ApprovalWorkflow,
    RuleBasedAnalyser,
    evaluate_predictions,
    load_catalogue,
)


class ApprovalWorkflowTests(unittest.TestCase):
    def setUp(self):
        catalogue = load_catalogue(helpers.ROOT / "ai/catalogue.example.json")
        self.workflow = ApprovalWorkflow(catalogue)

    def make_request(self):
        return self.workflow.request(
            catalogue_id="SIM-001",
            description="Replay the labelled authentication failure events.",
            requester="student-a",
        )

    def test_second_person_can_approve(self):
        request = self.make_request()
        self.assertFalse(self.workflow.is_approved(request.request_id))
        self.workflow.approve(request.request_id, approver="instructor")
        self.assertTrue(self.workflow.is_approved(request.request_id))

    def test_requester_cannot_approve_own_request(self):
        request = self.make_request()
        with self.assertRaises(ApprovalError):
            self.workflow.approve(request.request_id, approver="student-a")
        self.assertFalse(self.workflow.is_approved(request.request_id))

    def test_requester_cannot_reject_own_request_either(self):
        request = self.make_request()
        with self.assertRaises(ApprovalError):
            self.workflow.reject(request.request_id, approver="student-a")

    def test_unknown_catalogue_id_cannot_be_requested(self):
        with self.assertRaises(ApprovalError):
            self.workflow.request(
                catalogue_id="SIM-999",
                description="Not in the catalogue.",
                requester="student-a",
            )

    def test_decisions_are_final(self):
        request = self.make_request()
        self.workflow.reject(request.request_id, approver="instructor")
        with self.assertRaises(ApprovalError):
            self.workflow.approve(request.request_id, approver="instructor")

    def test_unknown_request_id(self):
        with self.assertRaises(ApprovalError):
            self.workflow.approve("REQ-9999", approver="instructor")
        self.assertFalse(self.workflow.is_approved("REQ-9999"))

    def test_audit_log_records_every_step(self):
        request = self.make_request()
        self.workflow.approve(
            request.request_id, approver="instructor", note="Synthetic only."
        )
        log = self.workflow.audit_log()
        self.assertEqual([entry["action"] for entry in log], ["requested", "approved"])
        self.assertEqual(log[0]["actor"], "student-a")
        self.assertEqual(log[1]["actor"], "instructor")
        self.assertTrue(all(entry["timestamp"] for entry in log))


class EvaluationTests(unittest.TestCase):
    def test_metrics_counts_precision_recall(self):
        cases = [
            {"case_id": "1", "label": "alert", "prediction": "alert"},
            {"case_id": "2", "label": "alert", "prediction": "no_alert"},
            {"case_id": "3", "label": "no_alert", "prediction": "alert"},
            {"case_id": "4", "label": "no_alert", "prediction": "no_alert"},
        ]
        result = evaluate_predictions(cases)
        self.assertEqual(result["true_positives"], 1)
        self.assertEqual(result["false_alerts"], 1)
        self.assertEqual(result["missed_alerts"], 1)
        self.assertEqual(result["precision"], 0.5)
        self.assertEqual(result["recall"], 0.5)

    def test_undefined_metrics_are_none_not_fake_numbers(self):
        result = evaluate_predictions(
            [{"case_id": "1", "label": "no_alert", "prediction": "no_alert"}]
        )
        self.assertIsNone(result["precision"])
        self.assertIsNone(result["recall"])

    def test_bad_labels_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_predictions(
                [{"case_id": "1", "label": "maybe", "prediction": "alert"}]
            )

    def test_rule_based_baseline_on_labelled_synthetic_cases(self):
        data = helpers.load_json("ai/labelled-synthetic-cases.json")
        analyser = RuleBasedAnalyser()
        scored = []
        for case in data["cases"]:
            events = [
                {
                    "kind": "endpoint_event",
                    "event_id": f"{case['case_id']}-EVT-{index}",
                    "event_type": event_type,
                    "severity": "medium",
                }
                for index, event_type in enumerate(case["event_types"])
            ]
            output = analyser.analyse(events)
            prediction = (
                "alert" if output["catalogue_id"] is not None else "no_alert"
            )
            scored.append(
                {
                    "case_id": case["case_id"],
                    "label": case["label"],
                    "prediction": prediction,
                }
            )
        result = evaluate_predictions(scored)
        self.assertEqual(result["cases"], len(data["cases"]))
        self.assertEqual(result["false_alerts"], 0)
        self.assertEqual(result["missed_alerts"], 0)
        self.assertEqual(result["precision"], 1.0)
        self.assertEqual(result["recall"], 1.0)


if __name__ == "__main__":
    unittest.main()
