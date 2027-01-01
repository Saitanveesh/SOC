"""AI evaluation tests: dataset, metrics, hallucination, comparison."""

import unittest

import helpers  # noqa: F401  (sets up sys.path)
from soc.ai.analysis import RuleBasedAnalyser
from soc.ai_eval import (
    builtin_dataset,
    report_markdown,
    rule_analyser,
    run_evaluation,
    validate_dataset,
)


class DatasetTests(unittest.TestCase):
    def test_builtin_dataset_is_labelled_and_synthetic(self):
        dataset = builtin_dataset()
        self.assertGreaterEqual(len(dataset), 12)
        self.assertEqual(validate_dataset(dataset), [])
        for case in dataset:
            self.assertTrue(case["synthetic"])
            for event in case["events"]:
                self.assertTrue(event["synthetic"])
        labels = {case["expected_classification"] for case in dataset}
        self.assertEqual(
            labels,
            {
                "authentication_failure",
                "file_integrity_change",
                "network_alert",
                "no_alert",
            },
        )

    def test_dataset_copies_are_independent(self):
        first = builtin_dataset()
        first[0]["events"].clear()
        self.assertTrue(builtin_dataset()[0]["events"])

    def test_validate_dataset_errors(self):
        self.assertTrue(validate_dataset([]))
        self.assertTrue(validate_dataset("nope"))
        bad = builtin_dataset()[:1]
        bad[0]["expected_classification"] = "maybe"
        self.assertTrue(validate_dataset(bad))
        bad = builtin_dataset()[:1]
        bad[0]["expected_evidence_ids"] = ["NOT-AN-EVENT"]
        self.assertTrue(validate_dataset(bad))
        with self.assertRaises(ValueError):
            run_evaluation(dataset=bad)


class RuleEvaluationTests(unittest.TestCase):
    def test_rule_fallback_metrics(self):
        result = run_evaluation()
        self.assertEqual(result["name"], "rule_fallback")
        self.assertEqual(result["cases"], len(builtin_dataset()))
        self.assertEqual(result["accuracy"], 1.0)
        self.assertEqual(result["hallucination_rate"], 0.0)
        self.assertEqual(result["invented_evidence_ids"], 0)
        quality = result["evidence_quality"]
        self.assertEqual(quality["cited_exist_rate"], 1.0)
        self.assertEqual(quality["expected_coverage"], 1.0)
        # The rule cites ordinary events in no-alert cases, so
        # relevance is honestly below 1.
        self.assertLess(quality["relevance_rate"], 1.0)
        for label in (
            "authentication_failure",
            "file_integrity_change",
            "network_alert",
            "no_alert",
        ):
            metrics = result["per_classification"][label]
            self.assertEqual(metrics["precision"], 1.0)
            self.assertEqual(metrics["recall"], 1.0)
            self.assertGreater(metrics["support"], 0)
        latency = result["latency_ms"]
        self.assertLessEqual(latency["p50"], latency["p95"])
        self.assertLessEqual(latency["p95"], latency["max"])
        self.assertGreaterEqual(
            result["resources"]["tracemalloc_peak_bytes"], 0
        )
        self.assertEqual(len(result["results"]), result["cases"])
        self.assertIn("synthetic", result["report_markdown"].lower())

    def test_rule_analyser_adapter_and_object_analyser(self):
        dataset = builtin_dataset()
        output = rule_analyser(dataset[0]["events"])
        self.assertEqual(
            output["classification"], "authentication_failure"
        )
        # An object with analyse(events) in the RuleBasedAnalyser
        # shape is mapped through its catalogue ID.
        result = run_evaluation(analyser=RuleBasedAnalyser())
        self.assertEqual(result["accuracy"], 1.0)

    def test_deterministic_classification_metrics(self):
        first = run_evaluation()
        second = run_evaluation()
        for key in (
            "accuracy",
            "per_classification",
            "hallucination_rate",
            "evidence_quality",
        ):
            self.assertEqual(first[key], second[key])


class HallucinationTests(unittest.TestCase):
    def test_invented_and_unsupported_evidence(self):
        def hallucinating(events):
            return {
                "classification": "network_alert",
                "evidence_event_ids": ["INVENTED-1", "INVENTED-2"],
                "summary": "Made-up claim.",
            }

        result = run_evaluation(analyser=hallucinating)
        # Network cases are guessed right, but every claim is
        # still hallucinated evidence.
        self.assertLess(result["accuracy"], 0.5)
        self.assertEqual(result["hallucination_rate"], 1.0)
        self.assertEqual(
            result["invented_evidence_ids"], 2 * result["cases"]
        )
        self.assertEqual(result["unsupported_cases"], result["cases"])
        self.assertEqual(
            result["evidence_quality"]["cited_exist_rate"], 0.0
        )

    def test_precision_recall_with_mixed_predictions(self):
        def always_auth(events):
            ids = [e["event_id"] for e in events if e.get("event_id")]
            return {
                "classification": "authentication_failure",
                "evidence_event_ids": ids[:1],
                "summary": "Always auth.",
            }

        result = run_evaluation(analyser=always_auth)
        auth = result["per_classification"]["authentication_failure"]
        self.assertEqual(auth["recall"], 1.0)
        self.assertLess(auth["precision"], 1.0)
        network = result["per_classification"]["network_alert"]
        self.assertEqual(network["recall"], 0.0)
        self.assertIsNone(network["precision"])

    def test_failing_analyser_scores_zero_not_crash(self):
        def broken(events):
            raise RuntimeError("model exploded")

        result = run_evaluation(analyser=broken)
        self.assertEqual(result["accuracy"], 0.0)
        self.assertTrue(all(r["error"] for r in result["results"]))
        self.assertEqual(
            result["results"][0]["predicted_classification"], "error"
        )


class FakeModelClient:
    """Local-model-shaped fake: analyse(request dict) -> dict."""

    def __init__(self):
        self.requests = []

    def analyse(self, request):
        self.requests.append(request)
        events = request["events"]
        # Delegate to the rules but drop one evidence ID, so the
        # model is close to but not identical to the fallback.
        output = rule_analyser(events)
        output["evidence_event_ids"] = output["evidence_event_ids"][:1]
        return output


class ComparisonTests(unittest.TestCase):
    def test_model_comparison_with_fake_client(self):
        client = FakeModelClient()
        result = run_evaluation(model_client=client)
        self.assertIsNotNone(result["comparison"])
        self.assertIsNotNone(result["model"])
        self.assertEqual(result["model"]["accuracy"], 1.0)
        self.assertEqual(
            result["comparison"]["accuracy_delta_model_minus_rule"], 0.0
        )
        self.assertLess(
            result["model"]["evidence_quality"]["expected_coverage"],
            result["rule_fallback"]["evidence_quality"][
                "expected_coverage"
            ],
        )
        # The client received the ai_service request shape.
        self.assertIn("events", client.requests[0])
        self.assertIn("catalogue_ids", client.requests[0])
        self.assertIn("Rule fallback vs model", result["report_markdown"])

    def test_callable_model_client(self):
        result = run_evaluation(
            model_client=lambda events: {
                "classification": "no_alert",
                "evidence_event_ids": [],
                "summary": "Nothing.",
            }
        )
        self.assertLess(result["model"]["accuracy"], 1.0)
        self.assertLess(
            result["comparison"]["accuracy_delta_model_minus_rule"], 0
        )

    def test_report_markdown_standalone(self):
        markdown = report_markdown(run_evaluation())
        self.assertIn("# Analyser evaluation", markdown)
        self.assertIn("authentication_failure", markdown)
        self.assertIn("not a real-world detection", markdown)


if __name__ == "__main__":
    unittest.main()
