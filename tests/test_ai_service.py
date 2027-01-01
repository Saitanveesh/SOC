"""AI service tests: endpoint refusal, fallback, evidence checks."""

import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc import ai_service
from soc.storage import EventStore


def synthetic_events():
    events = []
    for index in range(3):
        events.append({
            "kind": "endpoint_event",
            "event_id": f"EVT-AI-{index + 1}",
            "exercise_id": "EX-AI-001",
            "instance_id": "PTI-01",
            "timestamp": f"2026-01-01T10:00:{index * 10:02d}+00:00",
            "role": "victim",
            "event_type": "authentication_failure",
            "summary": "Synthetic failed login",
            "severity": "low",
            "synthetic": True,
            "source": "synthetic",
        })
    return events


class FakeModel:
    def __init__(self, output=None, error=None):
        self.output = output
        self.error = error
        self.requests = []

    def analyse(self, request):
        self.requests.append(request)
        if self.error:
            raise self.error
        return self.output


def valid_output(evidence):
    return {
        "summary": "Model summary of synthetic failures.",
        "severity": "high",
        "confidence": 0.8,
        "evidence_event_ids": evidence,
        "catalogue_id": "SIM-001",
        "recommended_next_steps": ["Ask a human to approve any response."],
        "uncertainty": "",
    }


class EndpointRefusalTests(unittest.TestCase):
    def test_public_and_hostname_endpoints_refused(self):
        for endpoint in (
            "http://8.8.8.8/analyse",
            "http://1.1.1.1:11434/analyse",
            "http://example.com/analyse",
            "http://models.example.invalid/analyse",
            "ftp://127.0.0.1/analyse",
            # Audit fix: plain HTTP off loopback, and addresses
            # is_private wrongly admits, are refused.
            "http://10.0.0.5:8080/analyse",
            "http://0.0.0.0/analyse",
            "https://169.254.1.1/analyse",
            "https://192.0.2.1/analyse",
            "https://[2001:db8::1]/analyse",
            "not a url",
            "",
        ):
            with self.assertRaises(ValueError, msg=endpoint):
                ai_service.LocalHTTPModelClient(endpoint)

    def test_local_and_private_endpoints_accepted(self):
        client = ai_service.LocalHTTPModelClient(
            "http://127.0.0.1:11434/analyse", timeout=2
        )
        self.assertEqual((client.host, client.port, client.path),
                         ("127.0.0.1", 11434, "/analyse"))
        self.assertEqual(
            ai_service.LocalHTTPModelClient("http://localhost/analyse").host,
            "127.0.0.1",
        )
        ai_service.LocalHTTPModelClient("https://10.0.0.5:8080/analyse")
        ai_service.LocalHTTPModelClient("https://127.0.0.1/analyse")
        ai_service.LocalHTTPModelClient("http://[::1]:11434/analyse")


class AnalyseEventsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = EventStore(str(Path(self.tmp.name) / "events.db"))
        self.store.insert_many(synthetic_events())

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def analyse(self, **kwargs):
        return ai_service.analyse_events(
            self.store, instance_id="PTI-01", exercise_id="EX-AI-001",
            **kwargs,
        )

    def test_rule_based_without_model(self):
        result = self.analyse()
        self.assertEqual(result["source"], "rule_based")
        self.assertEqual(result["analysis"]["catalogue_id"], "SIM-001")
        self.assertEqual(result["event_count"], 3)

    def test_ai_disabled_is_rule_only_and_says_so(self):
        model = FakeModel(output=valid_output(["EVT-AI-1"]))
        result = self.analyse(model_client=model, ai_enabled=False)
        self.assertEqual(result["source"], "rule_based")
        self.assertFalse(result["ai_enabled"])
        self.assertEqual(model.requests, [])
        self.assertTrue(any("disabled" in note for note in result["notes"]))

    def test_valid_model_output_used(self):
        model = FakeModel(output=valid_output(["EVT-AI-1", "EVT-AI-2"]))
        result = self.analyse(model_client=model)
        self.assertEqual(result["source"], "model")
        self.assertEqual(result["model_errors"], [])

    def test_model_error_falls_back_with_note(self):
        model = FakeModel(error=RuntimeError("connection refused"))
        result = self.analyse(model_client=model)
        self.assertEqual(result["source"], "rule_based")
        self.assertTrue(result["model_errors"])
        self.assertTrue(any("fell back" in note for note in result["notes"]))

    def test_invented_evidence_falls_back(self):
        model = FakeModel(output=valid_output(["EVT-INVENTED-999"]))
        result = self.analyse(model_client=model)
        self.assertEqual(result["source"], "rule_based")
        self.assertTrue(
            any("EVT-INVENTED-999" in error
                for error in result["model_errors"])
        )
        cited = result["analysis"]["evidence_event_ids"]
        for event_id in cited:
            self.assertIsNotNone(self.store.get_event(event_id))

    def test_command_field_in_model_output_rejected(self):
        output = valid_output(["EVT-AI-1"])
        output["command"] = "do something bad"
        result = self.analyse(model_client=FakeModel(output=output))
        self.assertEqual(result["source"], "rule_based")
        self.assertTrue(result["model_errors"])


class ClassifyEvaluateSimulationsTests(unittest.TestCase):
    def test_classify_and_recommend(self):
        result = ai_service.classify_and_recommend({
            "alert_id": "ALERT-1",
            "title": "Repeated authentication failures",
            "severity": "high",
        })
        self.assertEqual(result["alert_id"], "ALERT-1")
        self.assertIn("classification", result)
        self.assertTrue(result["recommendations"])
        self.assertTrue(
            any("human" in step.lower() for step in result["recommendations"])
            or result["source"] == "automation"
        )

    def test_evaluate_metrics_shape(self):
        metrics = ai_service.evaluate()
        for key in ("cases", "true_positives", "false_alerts",
                    "missed_alerts", "true_negatives", "precision",
                    "recall"):
            self.assertIn(key, metrics)
        self.assertGreater(metrics["cases"], 0)
        self.assertIn("Synthetic", metrics["note"])

    def test_simulation_suggestions_are_approved_only(self):
        suggestions = ai_service.simulation_suggestions()
        self.assertTrue(suggestions)
        for entry in suggestions:
            self.assertFalse(entry["live_allowed"])
            self.assertEqual(entry["kind"], "synthetic_event_replay")


if __name__ == "__main__":
    unittest.main()
