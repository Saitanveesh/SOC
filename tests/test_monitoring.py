"""Monitoring record format and mock adapter tests (synthetic data)."""

import unittest

import helpers
from soc.monitoring import (
    InMemoryMonitorAdapter,
    load_synthetic_samples,
    validate_record,
)

SAMPLES = helpers.ROOT / "monitoring/samples.synthetic.json"


def endpoint_event(**overrides):
    event = {
        "kind": "endpoint_event",
        "event_id": "EVT-TEST-001",
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": "2026-01-01T10:00:00+00:00",
        "role": "victim",
        "event_type": "authentication_failure",
        "summary": "Synthetic test event.",
        "severity": "medium",
        "synthetic": True,
    }
    event.update(overrides)
    return event


class SampleDataTests(unittest.TestCase):
    def test_committed_samples_are_valid_and_synthetic(self):
        records = load_synthetic_samples(SAMPLES)
        self.assertGreaterEqual(len(records), 7)
        kinds = {record["kind"] for record in records}
        self.assertEqual(
            kinds,
            {
                "endpoint_event",
                "network_event",
                "security_alert",
                "asset",
                "monitoring_health",
                "exercise",
                "incident",
            },
        )
        self.assertTrue(all(r["synthetic"] is True for r in records))

    def test_missing_sample_file_is_a_clear_error(self):
        with self.assertRaises(ValueError) as caught:
            load_synthetic_samples(helpers.ROOT / "monitoring/nope.json")
        self.assertIn("not found", str(caught.exception))


class RecordValidationTests(unittest.TestCase):
    def test_valid_endpoint_event(self):
        self.assertEqual(validate_record(endpoint_event()), [])

    def test_unknown_kind(self):
        errors = validate_record(endpoint_event(kind="mystery"))
        self.assertTrue(any("kind" in e for e in errors))

    def test_missing_and_empty_fields(self):
        event = endpoint_event(summary="")
        del event["severity"]
        errors = validate_record(event)
        self.assertTrue(any("summary" in e for e in errors))
        self.assertTrue(any("severity" in e for e in errors))

    def test_unknown_field_rejected(self):
        errors = validate_record(endpoint_event(raw_packet="..."))
        self.assertTrue(any("unknown field" in e for e in errors))

    def test_bad_timestamp_severity_and_role(self):
        errors = validate_record(
            endpoint_event(
                timestamp="yesterday", severity="scary", role="principal"
            )
        )
        self.assertEqual(len(errors), 3)

    def test_alert_evidence_must_be_id_list(self):
        alert = {
            "kind": "security_alert",
            "alert_id": "ALERT-1",
            "exercise_id": "EX-1",
            "instance_id": "PTI-01",
            "timestamp": "2026-01-01T10:00:00+00:00",
            "title": "Synthetic alert",
            "severity": "high",
            "evidence_event_ids": "EVT-1",
            "status": "open",
        }
        errors = validate_record(alert)
        self.assertTrue(any("evidence_event_ids" in e for e in errors))

    def test_wrong_field_types(self):
        event = endpoint_event(event_id=123, summary=["wrong"], synthetic="true")
        errors = validate_record(event)
        for field in ("event_id", "summary", "synthetic"):
            self.assertTrue(any(e.startswith(field + ":") for e in errors))

    def test_timestamp_requires_time_zone(self):
        self.assertTrue(validate_record(endpoint_event(timestamp="2026-01-01T10:00:00")))

    def test_non_text_field_name(self):
        event = endpoint_event()
        event[4] = "wrong"
        self.assertTrue(validate_record(event))

    def test_non_object_record(self):
        self.assertTrue(validate_record("not a record"))


class MockAdapterTests(unittest.TestCase):
    def test_submit_filter_and_health(self):
        adapter = InMemoryMonitorAdapter()
        for record in load_synthetic_samples(SAMPLES):
            adapter.submit(record)
        endpoint_events = adapter.records(kind="endpoint_event")
        self.assertEqual(len(endpoint_events), 3)
        exercise_records = adapter.records(exercise_id="EX-SYN-001")
        self.assertGreaterEqual(len(exercise_records), 5)
        health = adapter.health()
        self.assertEqual(
            health["wazuh-agent (synthetic)"]["status"], "healthy"
        )

    def test_invalid_record_is_rejected_not_stored(self):
        adapter = InMemoryMonitorAdapter()
        with self.assertRaises(ValueError):
            adapter.submit(endpoint_event(severity="scary"))
        self.assertEqual(adapter.records(), [])

    def test_nested_evidence_is_not_mutable_through_copies(self):
        adapter = InMemoryMonitorAdapter()
        alert = next(
            record for record in load_synthetic_samples(SAMPLES)
            if record["kind"] == "security_alert"
        )
        original = list(alert["evidence_event_ids"])
        adapter.submit(alert)
        alert["evidence_event_ids"].clear()
        adapter.records()[0]["evidence_event_ids"].append("fake")
        self.assertEqual(adapter.records()[0]["evidence_event_ids"], original)

    def test_returned_records_are_copies(self):
        adapter = InMemoryMonitorAdapter()
        adapter.submit(endpoint_event())
        adapter.records()[0]["summary"] = "tampered"
        self.assertNotEqual(adapter.records()[0]["summary"], "tampered")


class ProvenanceAndLimitTests(unittest.TestCase):
    """Review fixes: import provenance fields and text size caps."""

    def test_provenance_fields_accepted(self):
        event = endpoint_event(
            source="sysmon",
            source_event_id="1",
            fingerprint="a" * 64,
        )
        self.assertEqual(validate_record(event), [])

    def test_bad_source_and_fingerprint_rejected(self):
        errors = validate_record(
            endpoint_event(source="carrier-pigeon", fingerprint="xyz")
        )
        self.assertTrue(any(e.startswith("source:") for e in errors))
        self.assertTrue(any(e.startswith("fingerprint:") for e in errors))

    def test_oversized_text_rejected(self):
        errors = validate_record(endpoint_event(summary="x" * 5000))
        self.assertTrue(any("too long" in e for e in errors))

    def test_duplicate_evidence_ids_rejected(self):
        alert = {
            "kind": "security_alert",
            "alert_id": "ALERT-1",
            "exercise_id": "EX-1",
            "instance_id": "PTI-01",
            "timestamp": "2026-01-01T10:00:00+00:00",
            "title": "Synthetic alert",
            "severity": "high",
            "evidence_event_ids": ["EVT-1", "EVT-1"],
            "status": "open",
        }
        errors = validate_record(alert)
        self.assertTrue(any("duplicate" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
