"""Indexed correlation equivalence, companion dedupe, incremental runs.

The reference implementation below is a copy of the pre-rewrite
pairwise correlation (5895f42), kept here so the indexed rewrite
must prove it produces byte-identical alerts -- same fingerprints,
titles, evidence selection and ordering -- on crafted and seeded
random record sets. The one intentional difference is the
alert-companion dedupe, tested separately: random sets avoid
companion pairs, so equivalence there is exact.
"""

import hashlib
import json
import random
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import helpers  # noqa: F401  (sets up sys.path)
from soc.correlation import (
    correlate,
    run_correlation,
    run_correlation_incremental,
)
from soc.detection import DetectionEngine
from soc.monitoring import validate_record
from soc.storage import EventStore

# ------------------------------------------------------------------
# Reference implementation: copied from the original correlation.py
# (pairwise scans, per-pair timestamp parsing, no companion dedupe).
# ------------------------------------------------------------------

_REF_MARKERS = (
    "authentication_failed",
    "authentication_failure",
    "auth_failure",
    "failed login",
    "failed logon",
    "failed password",
    "logon failure",
    "login failure",
)
_REF_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _ref_parse(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _ref_id(record):
    return str(record.get("event_id") or record.get("alert_id") or "")


def _ref_is_corr(record):
    return (
        str(record.get("alert_id") or "").startswith("ALERT-CORR-")
        or str(record.get("source_event_id") or "").startswith("correlation-")
    )


def _ref_is_auth(record):
    if record.get("kind") != "endpoint_event":
        return False
    text = " ".join(
        str(record.get(key) or "")
        for key in ("event_type", "summary", "title")
    ).lower()
    return any(marker in text for marker in _REF_MARKERS)


def _ref_is_network(record):
    if _REF_RANK.get(str(record.get("severity")), 0) < 2:
        return False
    if record.get("kind") == "network_event":
        return True
    return record.get("kind") == "security_alert" and record.get(
        "source"
    ) in ("suricata", "zeek")


def _ref_make_alert(rule, title, severity, evidence):
    evidence_ids = [_ref_id(record) for record in evidence]
    first = evidence[0]
    fingerprint = hashlib.sha256(
        json.dumps(
            {
                "rule": rule,
                "instance_id": first.get("instance_id"),
                "exercise_id": first.get("exercise_id"),
                "evidence_event_ids": evidence_ids,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    synthetic = all(record.get("synthetic") is True for record in evidence)
    alert = {
        "kind": "security_alert",
        "alert_id": f"ALERT-CORR-{fingerprint[:16]}",
        "exercise_id": first["exercise_id"],
        "instance_id": first["instance_id"],
        "timestamp": max(record["timestamp"] for record in evidence),
        "title": title,
        "severity": severity,
        "evidence_event_ids": evidence_ids,
        "status": "open",
        "source": "correlation",
        "source_event_id": f"correlation-{rule}",
        "category": rule,
        "fingerprint": fingerprint,
    }
    if synthetic:
        alert["synthetic"] = True
    return alert


def reference_correlate(records):
    usable = [
        record
        for record in records
        if isinstance(record, dict)
        and _ref_id(record)
        and record.get("instance_id")
        and record.get("exercise_id")
        and _ref_parse(record.get("timestamp")) is not None
        and not _ref_is_corr(record)
    ]
    alerts = []
    # Rule 1: auth failures.
    groups = {}
    for record in usable:
        if not _ref_is_auth(record):
            continue
        user = str(record.get("user") or "").strip() or (
            f"role:{record.get('role') or 'unknown'}"
        )
        key = (record.get("instance_id"), record.get("exercise_id"), user)
        groups.setdefault(key, []).append(record)
    for (instance_id, exercise_id, user), failures in sorted(
        groups.items(), key=lambda item: str(item[0])
    ):
        ordered = sorted(failures, key=lambda r: (r["timestamp"], _ref_id(r)))
        index = 0
        while index < len(ordered):
            start = _ref_parse(ordered[index]["timestamp"])
            window = [
                record
                for record in ordered[index:]
                if start is not None
                and _ref_parse(record["timestamp"]) is not None
                and _ref_parse(record["timestamp"]) - start
                <= timedelta(minutes=10)
            ]
            if len(window) >= 3:
                display_user = (
                    user if not user.startswith("role:")
                    else "an unnamed account"
                )
                alerts.append(_ref_make_alert(
                    "auth-failures",
                    "Repeated authentication failures for "
                    f"{display_user} (3 or more within 10 minutes)",
                    "high",
                    window[:3],
                ))
                index += len(window)
            else:
                index += 1
    # Rule 2: network alert + endpoint event.
    endpoints = [r for r in usable if r.get("kind") == "endpoint_event"]
    network_alerts = sorted(
        (r for r in usable if _ref_is_network(r)),
        key=lambda r: (r["timestamp"], _ref_id(r)),
    )
    for network in network_alerts:
        network_time = _ref_parse(network["timestamp"])
        if network_time is None:
            continue
        matches = []
        for endpoint in endpoints:
            if (
                endpoint.get("instance_id") != network.get("instance_id")
                or endpoint.get("exercise_id") != network.get("exercise_id")
            ):
                continue
            endpoint_time = _ref_parse(endpoint["timestamp"])
            if endpoint_time is None:
                continue
            if abs(endpoint_time - network_time) <= timedelta(minutes=5):
                matches.append(endpoint)
        if not matches:
            continue
        matches.sort(key=lambda r: (r["timestamp"], _ref_id(r)))
        severity = (
            network["severity"]
            if _REF_RANK.get(network["severity"], 0) >= 3
            else "medium"
        )
        alerts.append(_ref_make_alert(
            "network-endpoint",
            "Network alert correlated with endpoint activity "
            "in the same exercise (within 5 minutes)",
            severity,
            [network, matches[0]],
        ))
    # Rule 3: escalation.
    groups = {}
    for record in usable:
        if _REF_RANK.get(str(record.get("severity")), 0) >= 3:
            key = (record.get("instance_id"), record.get("exercise_id"))
            groups.setdefault(key, []).append(record)
    for key, serious in sorted(groups.items(), key=lambda item: str(item[0])):
        if len(serious) < 5:
            continue
        ordered = sorted(serious, key=lambda r: (r["timestamp"], _ref_id(r)))
        alerts.append(_ref_make_alert(
            "escalation",
            "Escalation: 5 or more high or critical records "
            "in this exercise",
            "critical",
            ordered[:5],
        ))
    valid = [alert for alert in alerts if not validate_record(alert)]
    valid.sort(key=lambda a: (a["timestamp"], a["alert_id"]))
    return valid


# ------------------------------------------------------------------
# Record builders
# ------------------------------------------------------------------

BASE = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)


def at(minutes=0, seconds=0):
    return (BASE + timedelta(minutes=minutes, seconds=seconds)).isoformat()


def endpoint(event_id, minute, *, user="fictional.employee", auth=True,
             severity="low", exercise="EX-1", instance="PTI-01",
             timestamp=None, synthetic=True):
    record = {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": exercise,
        "instance_id": instance,
        "timestamp": timestamp or at(minute),
        "role": "victim",
        "event_type": "authentication_failure" if auth else "process_start",
        "summary": "Synthetic failed login" if auth else "Synthetic event",
        "severity": severity,
        "source": "wazuh",
    }
    if user is not None:
        record["user"] = user
    if synthetic:
        record["synthetic"] = True
    return record


def network(event_id, minute, *, severity="high", exercise="EX-1",
            instance="PTI-01", source="suricata", timestamp=None,
            source_event_id=None):
    record = {
        "kind": "network_event",
        "event_id": event_id,
        "exercise_id": exercise,
        "instance_id": instance,
        "timestamp": timestamp or at(minute),
        "source_role": "attacker",
        "destination_role": "victim",
        "protocol": "tcp",
        "summary": "Synthetic network event",
        "severity": severity,
        "source": source,
        "synthetic": True,
    }
    if source_event_id is not None:
        record["source_event_id"] = source_event_id
    return record


def security_alert(alert_id, minute, *, severity="high", source="suricata",
                   evidence=("NOPE-1",), source_event_id="sig-1",
                   exercise="EX-1", instance="PTI-01", timestamp=None):
    return {
        "kind": "security_alert",
        "alert_id": alert_id,
        "exercise_id": exercise,
        "instance_id": instance,
        "timestamp": timestamp or at(minute),
        "title": "Synthetic alert",
        "severity": severity,
        "evidence_event_ids": list(evidence),
        "status": "open",
        "source": source,
        "source_event_id": source_event_id,
        "synthetic": True,
    }


class EquivalenceTests(unittest.TestCase):
    def assert_equivalent(self, records):
        self.assertEqual(correlate(records), reference_correlate(records))

    def test_crafted_boundaries(self):
        cases = [
            # Exactly ten minutes inclusive; one second beyond is out.
            [endpoint("E1", 0), endpoint("E2", 5), endpoint("E3", 10)],
            [endpoint("E1", 0), endpoint("E2", 5),
             endpoint("E3", 10, timestamp=at(10, 1))],
            # Greedy consumption: four in first window, then a triple.
            [endpoint(f"E{i}", m) for i, m in
             enumerate([0, 1, 2, 9, 11, 12, 13], start=1)],
            # Sliding anchor: first window too small, later triple fires.
            [endpoint(f"E{i}", m) for i, m in
             enumerate([0, 9, 18, 19, 20], start=1)],
            # Unnamed account grouping by role.
            [endpoint(f"E{i}", i, user=None) for i in range(3)],
            [endpoint(f"E{i}", i, user="  ") for i in range(3)],
            # Users / exercises / instances never mix.
            [endpoint("E1", 0, user="a"), endpoint("E2", 1, user="b"),
             endpoint("E3", 2, user="a"), endpoint("E4", 3, user="a",
             exercise="EX-2"), endpoint("E5", 4, user="a",
             instance="PTI-02")],
            # Network exactly +/-5 minutes, both directions.
            [network("N1", 10), endpoint("E1", 5, auth=False)],
            [network("N1", 10), endpoint("E1", 15, auth=False)],
            [network("N1", 10), endpoint("E1", 16, auth=False)],
            # Earliest endpoint in (timestamp, id) order is evidence.
            [network("N1", 10), endpoint("E9", 8, auth=False),
             endpoint("E1", 8, auth=False), endpoint("E0", 12, auth=False)],
            # Medium network severity stays medium; critical stays.
            [network("N1", 10, severity="medium"),
             endpoint("E1", 10, auth=False)],
            [network("N1", 10, severity="critical"),
             endpoint("E1", 10, auth=False)],
            # Zeek security_alert is a network alert; wazuh one is not.
            [security_alert("A1", 10, source="zeek"),
             endpoint("E1", 11, auth=False)],
            [security_alert("A1", 10, source="wazuh"),
             endpoint("E1", 11, auth=False)],
            # Escalation first five, stable under later records.
            [network(f"N{i}", i, severity="critical") for i in range(8)],
            # Correlation alerts are never evidence.
            [endpoint("E1", 0), endpoint("E2", 1),
             security_alert("ALERT-CORR-abc", 2,
                            source_event_id="correlation-auth-failures")],
            # Unusable records are ignored.
            [endpoint("E1", 0), endpoint("E2", 1),
             {"kind": "endpoint_event", "timestamp": at(2)},
             "not a record", endpoint("E3", 2, timestamp="not-a-time")],
            # Non-synthetic evidence makes a non-synthetic alert.
            [endpoint(f"E{i}", i, synthetic=False) for i in range(3)],
        ]
        for records in cases:
            with self.subTest(records=[r.get("event_id") or r.get("alert_id")
                                       if isinstance(r, dict) else r
                                       for r in records]):
                self.assert_equivalent(records)

    def test_mixed_utc_offsets_keep_historical_ordering(self):
        # Timestamp text order disagrees with parsed-time order:
        # 10:00+05:30 is 04:30Z, earlier than 05:00Z.
        records = [
            endpoint("E1", 0, timestamp="2026-01-01T10:00:00+05:30"),
            endpoint("E2", 0, timestamp="2026-01-01T04:35:00+00:00"),
            endpoint("E3", 0, timestamp="2026-01-01T04:40:00+00:00"),
            endpoint("E4", 0, timestamp="2026-01-01T05:30:00+00:00"),
            network("N1", 0, timestamp="2026-01-01T10:32:00+05:30"),
            endpoint("E5", 0, auth=False,
                     timestamp="2026-01-01T05:04:00+00:00"),
        ]
        self.assert_equivalent(records)

    def test_seeded_random_sets(self):
        for seed in range(12):
            rng = random.Random(seed)
            records = []
            for index in range(rng.randrange(40, 220)):
                minute = rng.randrange(0, 240)
                exercise = rng.choice(["EX-1", "EX-2", "EX-3"])
                instance = rng.choice(["PTI-01", "PTI-02"])
                severity = rng.choice(
                    ["info", "low", "low", "medium", "high", "critical"]
                )
                kind = rng.random()
                if kind < 0.55:
                    records.append(endpoint(
                        f"E{seed}-{index}", minute,
                        user=rng.choice(
                            ["a.example", "b.example", "c.example", None]
                        ),
                        auth=rng.random() < 0.45,
                        severity=severity,
                        exercise=exercise, instance=instance,
                        synthetic=rng.random() < 0.8,
                    ))
                elif kind < 0.85:
                    records.append(network(
                        f"N{seed}-{index}", minute, severity=severity,
                        exercise=exercise, instance=instance,
                        source=rng.choice(["suricata", "zeek", "wazuh"]),
                    ))
                else:
                    # Evidence points nowhere real: no companion pair,
                    # so equivalence with the reference is exact.
                    records.append(security_alert(
                        f"A{seed}-{index}", minute, severity=severity,
                        source=rng.choice(["suricata", "zeek", "wazuh"]),
                        evidence=(f"MISSING-{index}",),
                        source_event_id=f"sig-{index}",
                        exercise=exercise, instance=instance,
                    ))
            rng.shuffle(records)
            with self.subTest(seed=seed, records=len(records)):
                self.assert_equivalent(records)


class CompanionDedupeTests(unittest.TestCase):
    def companion_pair(self, minute=10, severity="high"):
        event = network("EVT-SURICATA-1", minute, severity=severity,
                        source_event_id="2010935")
        alert = security_alert(
            "ALERT-SURICATA-1", minute, severity=severity,
            evidence=("EVT-SURICATA-1",), source_event_id="2010935",
        )
        return event, alert

    def test_pair_correlates_once_preferring_security_alert(self):
        event, alert = self.companion_pair()
        records = [event, alert, endpoint("E1", 12, auth=False)]
        alerts = correlate(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["evidence_event_ids"], ["ALERT-SURICATA-1", "E1"]
        )
        # The reference (old behaviour) produced two.
        self.assertEqual(len(reference_correlate(records)), 2)

    def test_pair_counts_once_toward_escalation(self):
        event, alert = self.companion_pair()
        others = [network(f"N{i}", 20 + i) for i in range(3)]
        # Four distinct high occurrences: no escalation. The old
        # behaviour counted the pair twice and escalated.
        alerts = correlate([event, alert, *others])
        self.assertEqual(
            [a for a in alerts
             if a["source_event_id"] == "correlation-escalation"],
            [],
        )
        others.append(network("N9", 30))
        alerts = correlate([event, alert, *others])
        escalation = [
            a for a in alerts
            if a["source_event_id"] == "correlation-escalation"
        ]
        self.assertEqual(len(escalation), 1)
        self.assertIn("ALERT-SURICATA-1", escalation[0]["evidence_event_ids"])
        self.assertNotIn(
            "EVT-SURICATA-1", escalation[0]["evidence_event_ids"]
        )

    def test_same_signature_without_evidence_link_not_deduped(self):
        # A Suricata signature ID repeats across distinct alerts;
        # sharing it alone must never drop a record.
        records = [
            network("N1", 10, source_event_id="2010935"),
            network("N2", 11, source_event_id="2010935"),
            security_alert("A1", 12, evidence=("MISSING",),
                           source_event_id="2010935"),
            endpoint("E1", 12, auth=False),
        ]
        alerts = correlate(records)
        network_alerts = [
            a for a in alerts
            if a["source_event_id"] == "correlation-network-endpoint"
        ]
        self.assertEqual(len(network_alerts), 3)
        self.assert_equivalent(records)

    def assert_equivalent(self, records):
        self.assertEqual(correlate(records), reference_correlate(records))


class StoreTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "events.db"
        self.store = EventStore(self.db_path)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()


class StorageIncrementalTests(StoreTestCase):
    def test_wal_busy_timeout_and_indexes(self):
        mode = self.store._db.execute(
            "PRAGMA journal_mode"
        ).fetchone()[0]
        self.assertEqual(mode.lower(), "wal")
        self.assertEqual(
            self.store._db.execute("PRAGMA busy_timeout").fetchone()[0],
            5000,
        )
        # synchronous NORMAL == 1.
        self.assertEqual(
            self.store._db.execute("PRAGMA synchronous").fetchone()[0], 1
        )
        names = {
            row[0]
            for row in self.store._db.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            )
        }
        for expected in (
            "idx_events_timestamp",
            "idx_events_instance_exercise_ts",
            "idx_events_exercise_ts",
            "idx_events_kind_ts",
            "idx_events_severity_ts",
            "idx_events_exercise_kind_sev_ts",
        ):
            self.assertIn(expected, names)
        # Fingerprint carries a UNIQUE index (its column constraint).
        unique_columns = []
        for index in self.store._db.execute("PRAGMA index_list(events)"):
            if index[2]:  # unique flag
                columns = [
                    row[2]
                    for row in self.store._db.execute(
                        f"PRAGMA index_info({index[1]})"
                    )
                ]
                unique_columns.append(columns)
        self.assertIn(["fingerprint"], unique_columns)

    def test_watermark_round_trip_and_reset(self):
        self.assertEqual(self.store.get_watermark("correlation"), 0)
        self.assertIsNone(self.store.get_watermark_record("correlation"))
        self.store.set_watermark("correlation", 42)
        self.assertEqual(self.store.get_watermark("correlation"), 42)
        record = self.store.get_watermark_record("correlation")
        self.assertEqual(record["pipeline"], "correlation")
        self.assertTrue(record["updated_at"])
        self.store.set_watermark("correlation", 0)  # reset allowed
        self.assertEqual(self.store.get_watermark("correlation"), 0)
        with self.assertRaises(ValueError):
            self.store.set_watermark("", 1)
        with self.assertRaises(ValueError):
            self.store.set_watermark("x", -1)

    def test_records_after_lookback_intervals(self):
        self.store.insert_many([
            endpoint("E-OLD", 0, auth=False),
            endpoint("E-MID", 120, auth=False),
            endpoint("E-LATE", 240, auth=False),
        ])
        watermark = self.store.max_rowid()
        # A backfilled record near E-OLD pulls in only its
        # neighbourhood, not everything since its timestamp.
        self.store.insert_many([endpoint("E-NEW", 5, auth=False)])
        rows = self.store.records_after(
            watermark, lookback_seconds=15 * 60
        )
        ids = [r["event_id"] for _rowid, r in rows]
        self.assertEqual(ids, ["E-OLD", "E-NEW"])
        # No lookback: only the new record.
        rows = self.store.records_after(watermark)
        self.assertEqual([r["event_id"] for _r, r in rows], ["E-NEW"])
        # Scope filter applies to new and overlap records alike.
        rows = self.store.records_after(
            watermark, lookback_seconds=15 * 60, exercise_id="EX-OTHER"
        )
        self.assertEqual(rows, [])
        self.assertEqual(self.store.count_events(), 4)
        self.assertEqual(self.store.count_events(exercise_id="EX-1"), 4)

    def test_shared_store_is_thread_safe(self):
        def worker(number):
            self.store.insert_many([
                endpoint(f"E-{number}-{i}", i % 60, auth=False)
                for i in range(50)
            ])

        threads = [
            threading.Thread(target=worker, args=(n,)) for n in range(4)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(self.store.count_events(), 200)


class IncrementalCorrelationTests(StoreTestCase):
    def test_window_straddling_watermark_and_idempotent_rerun(self):
        self.store.insert_many([
            endpoint("E1", 0), endpoint("E2", 4),
            endpoint("EP1", 30, auth=False),
        ])
        first = run_correlation_incremental(self.store)
        self.assertEqual(first["alerts_created"], 0)
        self.assertEqual(first["new_records"], 3)
        self.assertGreater(first["watermark_after"], 0)
        # Third failure completes the triple across the watermark;
        # a network alert matches the already-stored endpoint event.
        self.store.insert_many([
            endpoint("E3", 8), network("N1", 33),
        ])
        second = run_correlation_incremental(self.store)
        self.assertEqual(second["alerts_created"], 2)
        self.assertEqual(second["new_records"], 2)
        self.assertLess(
            second["records_examined"], self.store.count_events()
        )
        rules = {
            a["source_event_id"] for a in second["alerts"]
        }
        self.assertEqual(
            rules,
            {"correlation-auth-failures", "correlation-network-endpoint"},
        )
        # Rerun: the stored correlation alerts are examined as new
        # records but never used as evidence; nothing new is made.
        third = run_correlation_incremental(self.store)
        self.assertEqual(third["alerts_created"], 0)
        self.assertEqual(third["duplicates"], 0)
        self.assertEqual(
            self.store.get_watermark("correlation"),
            third["watermark_after"],
        )
        # Full reprocess agrees and only finds duplicates.
        full = run_correlation(self.store, "PTI-01", "EX-1")
        self.assertEqual(full["alerts_created"], 0)
        self.assertEqual(full["duplicates"], 2)

    def test_escalation_with_old_first_records(self):
        self.store.insert_many(
            [network(f"N{i}", i * 60) for i in range(4)]
        )
        first = run_correlation_incremental(self.store)
        self.assertEqual(first["alerts_created"], 0)
        # Fifth high record hours later: escalation evidence is the
        # first five overall, fetched by the supplement, not lookback.
        self.store.insert_many([network("N9", 600)])
        second = run_correlation_incremental(self.store)
        self.assertEqual(second["alerts_created"], 1)
        self.assertEqual(
            second["alerts"][0]["evidence_event_ids"],
            ["N0", "N1", "N2", "N3", "N9"],
        )
        self.assertGreater(second["escalation_supplement_records"], 0)

    def test_scoped_watermarks_do_not_skip_other_exercises(self):
        self.store.insert_many([
            endpoint("E1", 0, exercise="EX-1"),
            endpoint("E2", 1, exercise="EX-1"),
            endpoint("E3", 2, exercise="EX-1"),
            endpoint("F1", 0, exercise="EX-2"),
            endpoint("F2", 1, exercise="EX-2"),
            endpoint("F3", 2, exercise="EX-2"),
        ])
        one = run_correlation_incremental(
            self.store, "PTI-01", "EX-1"
        )
        self.assertEqual(one["alerts_created"], 1)
        self.assertEqual(one["pipeline"], "correlation:PTI-01:EX-1")
        two = run_correlation_incremental(
            self.store, "PTI-01", "EX-2"
        )
        self.assertEqual(two["alerts_created"], 1)
        self.assertEqual(two["new_records"], 3)

    def test_watermark_not_advanced_on_failure(self):
        self.store.insert_many([
            endpoint("E1", 0), endpoint("E2", 1), endpoint("E3", 2),
        ])
        original = self.store.insert_many
        state = {"fail": True}

        def flaky(records):
            if state["fail"] and records and records[0].get(
                "source_event_id", ""
            ).startswith("correlation-"):
                raise sqlite3.OperationalError("simulated write failure")
            return original(records)

        self.store.insert_many = flaky
        with self.assertRaises(sqlite3.OperationalError):
            run_correlation_incremental(self.store)
        self.assertEqual(self.store.get_watermark("correlation"), 0)
        state["fail"] = False
        retry = run_correlation_incremental(self.store)
        self.assertEqual(retry["alerts_created"], 1)
        self.assertGreater(self.store.get_watermark("correlation"), 0)

    def test_store_without_watermark_api_rejected_clearly(self):
        class Bare:
            def query(self, **kwargs):
                return []

            def insert_many(self, records):
                return {"imported": 0, "duplicates": 0, "rejected": []}

        with self.assertRaises(TypeError):
            run_correlation_incremental(Bare())


class IncrementalDetectionTests(StoreTestCase):
    def test_threshold_straddling_watermark(self):
        engine = DetectionEngine(self.db_path)
        try:
            engine.seed_builtin_rules()
            # DET-AUTH-001 needs five failures for one user in 10 min.
            self.store.insert_many(
                [endpoint(f"E{i}", i) for i in range(4)]
            )
            first = engine.evaluate_incremental(self.store)
            self.assertEqual(first["alerts_created"], 0)
            self.assertEqual(first["pipeline"], "detection")
            self.store.insert_many([endpoint("E9", 5)])
            second = engine.evaluate_incremental(self.store)
            self.assertEqual(second["alerts_created"], 1)
            self.assertEqual(second["new_events"], 1)
            self.assertIn(
                "DET-AUTH-001", second["alerts"][0]["title"]
            )
            third = engine.evaluate_incremental(self.store)
            self.assertEqual(third["alerts_created"], 0)
            # Full evaluation agrees; only duplicates remain.
            full = engine.evaluate(self.store)
            self.assertEqual(full["alerts_created"], 0)
            self.assertGreaterEqual(full["duplicates"], 1)
        finally:
            engine.close()


if __name__ == "__main__":
    unittest.main()
