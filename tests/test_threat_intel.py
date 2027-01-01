"""Threat-intel tests: validation, import, expiry, matching dedupe."""

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

try:
    import helpers  # noqa: F401  (sets up sys.path)
except ModuleNotFoundError:  # run as tests.test_* from the repo root
    from tests import helpers  # noqa: F401
from soc.storage import EventStore
from soc.threat_intel import (
    ThreatIntel,
    extract_indicators,
    normalize_ioc_value,
    validate_ioc,
)

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)
SHA256_EXAMPLE = (
    "3b796b8588a3ea37d947edd0bf3426fba419e6636d6ef9262f79faca9ba88e2d"
)


def ioc(**overrides):
    record = {
        "type": "ip",
        "value": "192.0.2.10",
        "source": "synthetic-training-feed",
        "confidence": 80,
        "first_seen": "2026-01-01T09:00:00+00:00",
        "last_seen": "2026-01-01T10:00:00+00:00",
        "expires_at": "2027-12-31T00:00:00+00:00",
        "tags": ["synthetic", "training"],
    }
    record.update(overrides)
    return record


def event(event_id, summary, **overrides):
    record = {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": "2026-01-01T10:00:00+00:00",
        "role": "victim",
        "event_type": "network_connection",
        "summary": summary,
        "severity": "medium",
        "source": "sysmon",
        "synthetic": True,
    }
    record.update(overrides)
    return record


class ThreatIntelTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "soc.db"
        self.store = EventStore(self.db_path)
        self.intel = ThreatIntel(self.db_path)

    def tearDown(self):
        self.intel.close()
        self.store.close()
        self.tmp.cleanup()


class ValidationTests(unittest.TestCase):
    def test_normalizes_each_type(self):
        self.assertEqual(normalize_ioc_value("ip", "192.0.2.10"), "192.0.2.10")
        self.assertEqual(
            normalize_ioc_value("ip", "2001:0DB8:0000::0001"), "2001:db8::1"
        )
        self.assertEqual(
            normalize_ioc_value("domain", "Training.Example.Invalid."),
            "training.example.invalid",
        )
        self.assertEqual(
            normalize_ioc_value("url", "HTTPS://Training.Example.Invalid/Login"),
            "https://training.example.invalid/Login",
        )
        self.assertEqual(
            normalize_ioc_value("sha256", SHA256_EXAMPLE.upper()), SHA256_EXAMPLE
        )
        self.assertEqual(
            normalize_ioc_value("md5", "C4084820DDE0D37B10A6E8C5E59C6316"),
            "c4084820dde0d37b10a6e8c5e59c6316",
        )
        self.assertEqual(
            normalize_ioc_value("email", "Fictional.Sender@Example.Invalid"),
            "fictional.sender@example.invalid",
        )

    def test_validation_failures(self):
        bad_values = [
            ("ip", "999.0.2.10"),
            ("ip", "training.example.invalid"),
            ("domain", "not a domain"),
            ("domain", "192.0.2.10"),
            ("domain", "-bad.example.invalid"),
            ("domain", "under_score.example.invalid"),
            ("url", "ftp://training.example.invalid/file"),
            ("url", "https://"),
            ("url", "https://training.example.invalid/a b"),
            ("sha256", "abc123"),
            ("sha256", "z" * 64),
            ("md5", SHA256_EXAMPLE),
            ("email", "not-an-email"),
            ("email", "a@b"),
            ("hostname", "training.example.invalid"),
        ]
        for ioc_type, value in bad_values:
            with self.assertRaises(ValueError, msg=(ioc_type, value)):
                normalize_ioc_value(ioc_type, value)

    def test_record_validation_requires_provenance(self):
        self.assertEqual(validate_ioc(ioc()), [])
        for candidate, fragment in [
            (ioc(source=""), "provenance"),
            (ioc(confidence=101), "confidence"),
            (ioc(confidence="high"), "confidence"),
            (ioc(expires_at="next week"), "expires_at"),
            (ioc(tags=[1]), "tags"),
            (ioc(unknown=1), "unknown field"),
            ("nope", "JSON object"),
        ]:
            errors = validate_ioc(candidate)
            self.assertTrue(any(fragment in e for e in errors), (candidate, errors))


class StorageTests(ThreatIntelTestCase):
    def test_add_refresh_list_delete(self):
        created = self.intel.add_ioc(ioc())
        self.assertTrue(created["ioc_id"].startswith("IOC-"))
        self.assertTrue(created["active"])
        self.assertFalse(created["expired"])
        refreshed = self.intel.add_ioc(
            ioc(confidence=90, tags=["reviewed"],
                last_seen="2026-02-01T10:00:00+00:00")
        )
        self.assertEqual(refreshed["ioc_id"], created["ioc_id"])
        self.assertEqual(refreshed["confidence"], 90)
        self.assertIn("reviewed", refreshed["tags"])
        self.assertEqual(len(self.intel.list_iocs()), 1)
        self.assertEqual(len(self.intel.list_iocs(ioc_type="ip")), 1)
        self.assertEqual(self.intel.list_iocs(type="domain"), [])
        with self.assertRaises(ValueError):
            self.intel.list_iocs(ioc_type="hostname")
        with self.assertRaises(ValueError):
            self.intel.add_ioc(ioc(source=""))
        self.assertTrue(self.intel.delete_ioc(created["ioc_id"]))
        self.assertFalse(self.intel.delete_ioc(created["ioc_id"]))

    def test_expiry_flag_active_filter_and_sweep(self):
        self.intel.add_ioc(ioc(expires_at="2026-03-01T00:00:00+00:00"))
        self.intel.add_ioc(ioc(value="198.51.100.23"))
        listed = self.intel.list_iocs(now=NOW)
        expired = [r for r in listed if r["expired"]]
        self.assertEqual(len(expired), 1)
        self.assertFalse(expired[0]["active"])
        self.assertEqual(len(self.intel.list_iocs(active_only=True, now=NOW)), 1)

        outcome = self.intel.expire_iocs(now=NOW)
        self.assertEqual(outcome["expired"], 1)
        self.assertEqual(self.intel.expire_sweep(now=NOW)["expired"], 0)
        self.assertEqual(
            self.intel.get_ioc(expired[0]["ioc_id"], now=NOW)["status"], "expired"
        )

    def test_import_sample_csv_and_json(self):
        csv_outcome = self.intel.import_csv(
            ROOT / "monitoring" / "samples" / "ioc.synthetic.csv"
        )
        self.assertEqual(csv_outcome["imported"], 7)
        self.assertEqual(csv_outcome["rejected"], [])
        types = {r["type"] for r in self.intel.list_iocs()}
        self.assertEqual(
            types, {"ip", "domain", "url", "sha256", "md5", "email"}
        )
        # Same fictional set in JSON refreshes instead of duplicating.
        json_outcome = self.intel.import_json(
            ROOT / "monitoring" / "samples" / "ioc.synthetic.json"
        )
        self.assertEqual(json_outcome["imported"], 0)
        self.assertEqual(json_outcome["updated"], 7)
        self.assertEqual(len(self.intel.list_iocs()), 7)

    def test_import_rejects_bad_rows_and_files(self):
        outcome = self.intel.import_json(
            {"iocs": [ioc(), ioc(value="999.1.1.1"), ioc(source="")]}
        )
        self.assertEqual(outcome["imported"], 1)
        self.assertEqual(len(outcome["rejected"]), 2)
        with self.assertRaises(ValueError):
            self.intel.import_json("{not json")
        with self.assertRaises(ValueError):
            self.intel.import_csv(Path(self.tmp.name) / "missing.csv")
        bad_csv = Path(self.tmp.name) / "bad.csv"
        bad_csv.write_text("value,source\n192.0.2.10,feed\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.intel.import_csv(bad_csv)


class ExtractionTests(unittest.TestCase):
    def test_extracts_all_types_without_hash_double_count(self):
        text = (
            "Contact fictional.sender@example.invalid about "
            "https://training.example.invalid/login from 192.0.2.10, "
            f"file {SHA256_EXAMPLE} and c4084820dde0d37b10a6e8c5e59c6316, "
            "host sub.training.example.invalid, bad ip 999.1.1.1"
        )
        found = extract_indicators(text)
        self.assertEqual(found["ip"], {"192.0.2.10"})
        self.assertIn("training.example.invalid", found["domain"])
        self.assertIn("sub.training.example.invalid", found["domain"])
        self.assertEqual(
            found["url"], {"https://training.example.invalid/login"}
        )
        self.assertEqual(found["sha256"], {SHA256_EXAMPLE})
        self.assertEqual(found["md5"], {"c4084820dde0d37b10a6e8c5e59c6316"})
        self.assertEqual(
            found["email"], {"fictional.sender@example.invalid"}
        )


class MatchTests(ThreatIntelTestCase):
    def test_match_creates_alert_and_rerun_dedupes(self):
        self.intel.import_csv(ROOT / "monitoring" / "samples" / "ioc.synthetic.csv")
        self.store.insert_many(
            [
                event(
                    "EVT-1",
                    "Synthetic connection to 192.0.2.10 from victim role",
                ),
                event(
                    "EVT-2",
                    "Synthetic DNS query sub.training.example.invalid",
                ),
                event("EVT-3", "Synthetic ordinary activity, nothing listed"),
            ]
        )
        outcome = self.intel.match_events(self.store, now=NOW)
        self.assertEqual(outcome["rejected"], [])
        matched_events = {m["event_id"] for m in outcome["matches"]}
        self.assertEqual(matched_events, {"EVT-1", "EVT-2"})
        # EVT-2 matches the domain IOC via its subdomain.
        domain_match = [m for m in outcome["matches"] if m["type"] == "domain"]
        self.assertEqual(len(domain_match), 1)
        self.assertEqual(
            domain_match[0]["matched_value"], "sub.training.example.invalid"
        )
        self.assertEqual(domain_match[0]["source"], "synthetic-training-feed")
        for alert in outcome["alerts"]:
            self.assertIn("synthetic-training-feed", alert["title"])
            self.assertTrue(alert["source_event_id"].startswith("IOC-"))
            self.assertNotIn("ioc_id", alert)

        rerun = self.intel.match_events(self.store, now=NOW)
        self.assertEqual(rerun["alerts_created"], 0)
        self.assertEqual(rerun["duplicates"], len(outcome["alerts"]))
        # Our own alerts name the IOC but must not match themselves.
        self.assertEqual(
            {m["event_id"] for m in rerun["matches"]}, {"EVT-1", "EVT-2"}
        )

    def test_expired_ioc_does_not_match(self):
        self.intel.add_ioc(ioc(expires_at="2026-03-01T00:00:00+00:00"))
        self.store.insert_many(
            [event("EVT-1", "Synthetic connection to 192.0.2.10")]
        )
        outcome = self.intel.match_events(self.store, now=NOW)
        self.assertEqual(outcome["matches"], [])
        self.assertEqual(outcome["alerts_created"], 0)

    def test_hash_and_email_match_with_confidence_severity(self):
        self.intel.add_ioc(
            ioc(type="sha256", value=SHA256_EXAMPLE, confidence=95)
        )
        self.intel.add_ioc(
            ioc(
                type="email",
                value="fictional.sender@example.invalid",
                confidence=20,
            )
        )
        self.store.insert_many(
            [
                event("EVT-1", f"Synthetic file hash {SHA256_EXAMPLE} seen"),
                event(
                    "EVT-2",
                    "Synthetic mail from fictional.sender@example.invalid",
                ),
            ]
        )
        outcome = self.intel.match_events(self.store, now=NOW)
        severities = {
            alert["evidence_event_ids"][0]: alert["severity"]
            for alert in outcome["alerts"]
        }
        self.assertEqual(severities, {"EVT-1": "high", "EVT-2": "low"})


if __name__ == "__main__":
    unittest.main()
