"""Persistent event store tests: dedupe, filters, incidents."""

import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (sets up sys.path)
from soc.storage import EventStore


def event(event_id, **overrides):
    record = {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": "2026-01-01T10:00:00+00:00",
        "role": "victim",
        "event_type": "authentication_failure",
        "summary": "Synthetic failed login",
        "severity": "medium",
        "source": "wazuh",
        "synthetic": True,
    }
    record.update(overrides)
    return record


def alert(alert_id="ALERT-TEST-001", **overrides):
    record = {
        "kind": "security_alert",
        "alert_id": alert_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": "2026-01-01T10:05:00+00:00",
        "title": "Synthetic repeated failures",
        "severity": "high",
        "evidence_event_ids": ["EVT-TEST-001"],
        "status": "open",
        "source": "wazuh",
        "synthetic": True,
    }
    record.update(overrides)
    return record


class StoreTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "events.db"
        self.store = EventStore(self.db_path)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()


class InsertTests(StoreTestCase):
    def test_insert_and_reopen_persistence(self):
        outcome = self.store.insert_many([event("EVT-TEST-001"), alert()])
        self.assertEqual(outcome["imported"], 2)
        self.store.close()
        self.store = EventStore(self.db_path)
        self.assertEqual(self.store.stats()["total_events"], 2)
        self.assertIsNotNone(self.store.get_event("ALERT-TEST-001"))

    def test_duplicate_fingerprint_and_id_counted_not_stored(self):
        self.store.insert_many([event("EVT-TEST-001")])
        outcome = self.store.insert_many(
            [event("EVT-TEST-001"), event("EVT-TEST-001")]
        )
        self.assertEqual(outcome["imported"], 0)
        self.assertEqual(outcome["duplicates"], 2)
        self.assertEqual(self.store.stats()["total_events"], 1)

    def test_same_fingerprint_different_id_is_duplicate(self):
        fingerprint = "a" * 64
        self.store.insert_many([event("EVT-1", fingerprint=fingerprint)])
        outcome = self.store.insert_many(
            [event("EVT-2", fingerprint=fingerprint)]
        )
        self.assertEqual(outcome["duplicates"], 1)

    def test_invalid_and_wrong_kind_rejected(self):
        outcome = self.store.insert_many(
            [
                event("EVT-BAD", severity="scary"),
                {"kind": "asset", "asset_id": "A-1"},
                "not a record",
            ]
        )
        self.assertEqual(outcome["imported"], 0)
        self.assertEqual(len(outcome["rejected"]), 3)

    def test_sql_shaped_text_stored_as_inert_text(self):
        nasty = "x'); DROP TABLE events; --"
        self.store.insert_many([event("EVT-TEST-001", summary=nasty)])
        found = self.store.query(text="DROP TABLE")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["summary"], nasty)
        self.assertEqual(self.store.stats()["total_events"], 1)


class QueryTests(StoreTestCase):
    def setUp(self):
        super().setUp()
        self.store.insert_many(
            [
                event("EVT-1", timestamp="2026-01-01T10:00:00+00:00",
                      severity="low", summary="Alpha login"),
                event("EVT-2", timestamp="2026-01-01T10:01:00+00:00",
                      severity="high", summary="Beta login",
                      source="sysmon"),
                {
                    "kind": "network_event",
                    "event_id": "EVT-3",
                    "exercise_id": "EX-TEST-002",
                    "instance_id": "PTI-01",
                    "timestamp": "2026-01-01T10:02:00+00:00",
                    "source_role": "attacker",
                    "destination_role": "victim",
                    "protocol": "tcp",
                    "summary": "Gamma traffic",
                    "severity": "critical",
                    "source": "suricata",
                    "synthetic": True,
                },
                alert(),
            ]
        )

    def ids(self, **filters):
        return [
            r.get("event_id") or r.get("alert_id")
            for r in self.store.query(**filters)
        ]

    def test_order_is_deterministic(self):
        self.assertEqual(
            self.ids(), ["EVT-1", "EVT-2", "EVT-3", "ALERT-TEST-001"]
        )

    def test_filters(self):
        self.assertEqual(self.ids(kind="security_alert"), ["ALERT-TEST-001"])
        self.assertEqual(
            self.ids(min_severity="high"),
            ["EVT-2", "EVT-3", "ALERT-TEST-001"],
        )
        self.assertEqual(self.ids(exercise_id="EX-TEST-002"), ["EVT-3"])
        self.assertEqual(self.ids(instance_id="PTI-99"), [])
        self.assertEqual(self.ids(source="sysmon"), ["EVT-2"])
        self.assertEqual(
            self.ids(since="2026-01-01T10:01:00+00:00"),
            ["EVT-2", "EVT-3", "ALERT-TEST-001"],
        )
        self.assertEqual(
            self.ids(until="2026-01-01T10:01:00+00:00"), ["EVT-1", "EVT-2"]
        )
        self.assertEqual(self.ids(text="login"), ["EVT-1", "EVT-2"])
        self.assertEqual(self.ids(text="100%_"), [])

    def test_pagination(self):
        self.assertEqual(self.ids(limit=2), ["EVT-1", "EVT-2"])
        self.assertEqual(self.ids(limit=2, offset=2), ["EVT-3", "ALERT-TEST-001"])
        self.assertEqual(self.ids(limit=2, offset=99), [])

    def test_bad_filter_values_raise(self):
        for filters in (
            {"kind": "asset"},
            {"min_severity": "scary"},
            {"limit": 0},
            {"limit": 100000},
            {"offset": -1},
        ):
            with self.assertRaises(ValueError, msg=str(filters)):
                self.store.query(**filters)

    def test_stats(self):
        stats = self.store.stats()
        self.assertEqual(stats["total_events"], 4)
        self.assertEqual(stats["by_kind"]["endpoint_event"], 2)
        self.assertEqual(stats["by_severity"]["critical"], 1)
        self.assertEqual(stats["by_source"]["suricata"], 1)


class IncidentTests(StoreTestCase):
    def setUp(self):
        super().setUp()
        self.store.insert_many([event("EVT-TEST-001"), alert()])

    def create(self, **overrides):
        values = {
            "incident_id": "INC-TEST-001",
            "exercise_id": "EX-TEST-001",
            "instance_id": "PTI-01",
            "alert_id": "ALERT-TEST-001",
            "summary": "Investigate synthetic repeated failures",
            "synthetic": True,
        }
        values.update(overrides)
        return self.store.create_incident(**values)

    def test_lifecycle(self):
        incident = self.create(assigned_to="fictional.analyst")
        self.assertEqual(incident["status"], "open")
        incident = self.store.update_incident(
            "INC-TEST-001", status="investigating"
        )
        self.assertEqual(incident["status"], "investigating")
        incident = self.store.update_incident(
            "INC-TEST-001",
            status="resolved",
            resolution="Synthetic account locked in the exercise",
        )
        self.assertEqual(incident["status"], "resolved")
        incident = self.store.update_incident("INC-TEST-001", status="closed")
        self.assertEqual(incident["status"], "closed")
        with self.assertRaises(ValueError):
            self.store.update_incident("INC-TEST-001", status="open")

    def test_resolution_required(self):
        self.create()
        with self.assertRaises(ValueError):
            self.store.update_incident("INC-TEST-001", status="resolved")

    def test_unknown_alert_and_duplicate_incident(self):
        with self.assertRaises(ValueError):
            self.create(alert_id="ALERT-MISSING")
        self.create()
        with self.assertRaises(ValueError):
            self.create()

    def test_update_missing_and_bad_status(self):
        with self.assertRaises(ValueError):
            self.store.update_incident("INC-MISSING", status="closed")
        self.create()
        with self.assertRaises(ValueError):
            self.store.update_incident("INC-TEST-001", status="banana")

    def test_list_and_filter_and_persistence(self):
        self.create()
        self.store.insert_many([alert(
            "ALERT-TEST-002", exercise_id="EX-TEST-002")])
        self.create(incident_id="INC-TEST-002", exercise_id="EX-TEST-002",
                    alert_id="ALERT-TEST-002")
        self.assertEqual(len(self.store.list_incidents()), 2)
        self.assertEqual(
            len(self.store.list_incidents(exercise_id="EX-TEST-002")), 1
        )
        self.assertEqual(len(self.store.list_incidents(status="open")), 2)
        self.store.close()
        self.store = EventStore(self.db_path)
        self.assertEqual(len(self.store.list_incidents()), 2)
        self.assertEqual(
            self.store.stats()["incidents_by_status"], {"open": 2}
        )


if __name__ == "__main__":
    unittest.main()
