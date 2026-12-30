"""AI foundation tests: catalogue, output validation, fallback.

All data is synthetic. No model, network or lab is involved.
"""

import copy
import unittest

import helpers
from soc.ai import (
    RuleBasedAnalyser,
    analyse_with_fallback,
    load_catalogue,
    validate_ai_output,
    validate_catalogue,
)
from soc.ai.catalogue import Catalogue, CatalogueError
from soc.monitoring import load_synthetic_samples

CATALOGUE_PATH = helpers.ROOT / "ai/catalogue.example.json"


def auth_failures(count):
    return [
        {
            "kind": "endpoint_event",
            "event_id": f"EVT-TEST-{index:03d}",
            "event_type": "authentication_failure",
            "severity": "medium",
        }
        for index in range(count)
    ]


def valid_output(**overrides):
    output = {
        "summary": "Synthetic summary.",
        "severity": "high",
        "confidence": 0.9,
        "evidence_event_ids": ["EVT-TEST-000"],
        "catalogue_id": "SIM-001",
        "recommended_next_steps": ["Ask a human to review."],
        "uncertainty": "",
    }
    output.update(overrides)
    return output


class CatalogueTests(unittest.TestCase):
    def setUp(self):
        self.catalogue = load_catalogue(CATALOGUE_PATH)

    def test_committed_catalogue_is_valid(self):
        self.assertEqual(self.catalogue.ids(), ["SIM-001", "SIM-002", "SIM-003"])
        self.assertIn("SIM-001", self.catalogue)
        self.assertNotIn("SIM-999", self.catalogue)

    def test_live_entry_rejected(self):
        data = helpers.load_json("ai/catalogue.example.json")
        data["entries"][0]["live_allowed"] = True
        self.assertTrue(
            any("live_allowed" in e for e in validate_catalogue(data))
        )

    def test_command_field_in_entry_rejected(self):
        data = helpers.load_json("ai/catalogue.example.json")
        data["entries"][0]["command"] = "do something"
        errors = validate_catalogue(data)
        self.assertTrue(any("command" in e for e in errors))

    def test_duplicate_ids_rejected(self):
        data = helpers.load_json("ai/catalogue.example.json")
        data["entries"][1]["id"] = "SIM-001"
        self.assertTrue(any("duplicate" in e for e in validate_catalogue(data)))

    def test_missing_catalogue_file(self):
        with self.assertRaises(CatalogueError):
            load_catalogue(helpers.ROOT / "ai/nope.json")

    def test_invalid_catalogue_object_raises(self):
        with self.assertRaises(CatalogueError):
            Catalogue({"mode": "live", "entries": []})


class RuleBasedAnalyserTests(unittest.TestCase):
    def setUp(self):
        self.analyser = RuleBasedAnalyser()
        self.catalogue = load_catalogue(CATALOGUE_PATH)

    def assert_valid(self, output, events):
        errors = validate_ai_output(
            output,
            catalogue=self.catalogue,
            known_event_ids={e["event_id"] for e in events},
        )
        self.assertEqual(errors, [])

    def test_repeated_auth_failures(self):
        events = auth_failures(3)
        output = self.analyser.analyse(events)
        self.assertEqual(output["catalogue_id"], "SIM-001")
        self.assertEqual(output["severity"], "high")
        self.assert_valid(output, events)

    def test_single_auth_failure_is_not_an_alert_pattern(self):
        output = self.analyser.analyse(auth_failures(1))
        self.assertIsNone(output["catalogue_id"])

    def test_empty_events_report_uncertainty(self):
        output = self.analyser.analyse([])
        self.assertEqual(output["confidence"], 0.0)
        self.assertTrue(output["uncertainty"])
        self.assert_valid(output, [])

    def test_synthetic_samples_end_to_end(self):
        records = load_synthetic_samples(
            helpers.ROOT / "monitoring/samples.synthetic.json"
        )
        events = [r for r in records if "event_id" in r]
        output = self.analyser.analyse(events)
        self.assertEqual(output["catalogue_id"], "SIM-001")
        self.assert_valid(output, events)


class OutputValidationTests(unittest.TestCase):
    def setUp(self):
        self.catalogue = load_catalogue(CATALOGUE_PATH)
        self.known = {"EVT-TEST-000"}

    def errors_for(self, output):
        return validate_ai_output(
            output, catalogue=self.catalogue, known_event_ids=self.known
        )

    def test_valid_output(self):
        self.assertEqual(self.errors_for(valid_output()), [])

    def test_unknown_field_rejected(self):
        errors = self.errors_for(valid_output(extra="field"))
        self.assertTrue(any("unknown field" in e for e in errors))

    def test_command_like_fields_rejected(self):
        for field in ("command", "shell", "target", "payload", "script"):
            errors = self.errors_for(valid_output(**{field: "x"}))
            self.assertTrue(
                any("forbidden" in e for e in errors), f"{field}: {errors}"
            )

    def test_unknown_catalogue_id_rejected(self):
        errors = self.errors_for(valid_output(catalogue_id="SIM-999"))
        self.assertTrue(any("catalogue_id" in e for e in errors))

    def test_invented_evidence_rejected(self):
        errors = self.errors_for(
            valid_output(evidence_event_ids=["EVT-INVENTED"])
        )
        self.assertTrue(any("not a known event" in e for e in errors))

    def test_bad_confidence_and_severity(self):
        errors = self.errors_for(valid_output(confidence=7, severity="scary"))
        self.assertEqual(len(errors), 2)

    def test_missing_fields_reported(self):
        output = valid_output()
        del output["summary"], output["uncertainty"]
        errors = self.errors_for(output)
        self.assertTrue(any("summary" in e for e in errors))
        self.assertTrue(any("uncertainty" in e for e in errors))


class FakeModel:
    def __init__(self, output=None, error=None):
        self.output = output
        self.error = error

    def analyse(self, request):
        if self.error is not None:
            raise self.error
        return copy.deepcopy(self.output)


class FallbackTests(unittest.TestCase):
    def setUp(self):
        self.catalogue = load_catalogue(CATALOGUE_PATH)
        self.events = auth_failures(3)

    def test_no_model_uses_rule_based(self):
        result = analyse_with_fallback(self.events, catalogue=self.catalogue)
        self.assertEqual(result["source"], "rule_based")
        self.assertEqual(result["analysis"]["catalogue_id"], "SIM-001")

    def test_valid_model_output_is_used(self):
        model = FakeModel(valid_output(summary="Model summary."))
        result = analyse_with_fallback(
            self.events, catalogue=self.catalogue, model_client=model
        )
        self.assertEqual(result["source"], "model")
        self.assertEqual(result["analysis"]["summary"], "Model summary.")

    def test_invalid_model_output_falls_back(self):
        model = FakeModel(valid_output(command="run this"))
        result = analyse_with_fallback(
            self.events, catalogue=self.catalogue, model_client=model
        )
        self.assertEqual(result["source"], "rule_based")
        self.assertTrue(result["model_errors"])

    def test_model_crash_falls_back(self):
        model = FakeModel(error=RuntimeError("model unavailable"))
        result = analyse_with_fallback(
            self.events, catalogue=self.catalogue, model_client=model
        )
        self.assertEqual(result["source"], "rule_based")
        self.assertIn("model unavailable", result["model_errors"][0])


if __name__ == "__main__":
    unittest.main()
