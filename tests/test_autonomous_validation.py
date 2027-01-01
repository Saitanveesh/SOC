"""Approval-gated autonomous validation tests.

The orchestrator sequences predefined non-destructive catalogue
tests only. Development runs are isolated synthetic simulations;
laboratory runs collect genuine records read-only around pack
steps the instructor runs by hand. Nothing here executes on a
victim asset.
"""

import copy
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

try:
    import helpers  # noqa: F401  (sets up sys.path)
except ModuleNotFoundError:  # run as tests.test_* from the repo root
    from tests import helpers  # noqa: F401
from soc import bas
from soc.autonomous_validation import (
    TEST_CATALOGUE,
    AutonomousValidation,
    list_tests,
)
from soc.detection import BUILTIN_RULES
from soc.mode import REQUIRED_ISOLATION_CHECKS, IsolationConfig
from soc.platform import Platform
from soc.storage import EventStore

WINDOW_START = "2026-01-01T09:00:00+00:00"
WINDOW_END = "2026-01-01T17:00:00+00:00"
NOW = "2026-01-01T10:00:00+00:00"
VICTIMS = [
    {"asset_id": "victim-1", "role": "victim", "instance_id": "PTI-01"},
    {"asset_id": "victim-2", "role": "victim", "instance_id": "PTI-01"},
]


def fresh_isolation(verified_at="2025-12-20"):
    return IsolationConfig(
        verified_by="instructor",
        verified_at=verified_at,
        checks={check: True for check in REQUIRED_ISOLATION_CHECKS},
    )


def genuine_event(event_id="EV-1"):
    return {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": "EX-1",
        "instance_id": "PTI-01",
        "timestamp": "2026-01-01T10:05:00+00:00",
        "role": "victim",
        "event_type": "authentication_failure",
        "summary": "Recorded failed login for fictional account",
        "severity": "medium",
        "source": "wazuh",
        "user": "fictional.employee",
        "synthetic": False,
    }


def genuine_alert(alert_id="AL-1", rule_id="DET-AUTH-001"):
    return {
        "kind": "security_alert",
        "alert_id": alert_id,
        "exercise_id": "EX-1",
        "instance_id": "PTI-01",
        "timestamp": "2026-01-01T10:06:00+00:00",
        "title": f"Repeated failed logons ({rule_id})",
        "severity": "high",
        "evidence_event_ids": ["EV-1"],
        "status": "open",
        "source": "wazuh",
        "source_event_id": rule_id,
        "synthetic": False,
    }


class AutonomousValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "av.db"
        self.av = AutonomousValidation(self.db_path)
        self.addCleanup(self.av.close)

    def make_request(self, av=None, approve=True, **overrides):
        av = av or self.av
        fields = {
            "test_ids": ["BAS-T1110"],
            "victim_asset_id": "victim-1",
            "exercise_id": "EX-1",
            "instance_id": "PTI-01",
            "window_start": WINDOW_START,
            "window_end": WINDOW_END,
            "authorized_victims": VICTIMS,
            "now": "2026-01-01T09:30:00+00:00",
        }
        fields.update(overrides)
        record = av.create_request("analyst1", **fields)
        if approve:
            av.approve(
                record["id"], "admin1", "admin",
                now="2026-01-01T09:35:00+00:00",
            )
            record = av.get_request(record["id"])
        return record

    def run_dev(self, record, av=None, **overrides):
        av = av or self.av
        kwargs = {
            "actor": "analyst1",
            "mode": "development",
            "rules": copy.deepcopy(BUILTIN_RULES),
            "authorized_victims": VICTIMS,
            "now": NOW,
        }
        kwargs.update(overrides)
        return av.run(record["id"], **kwargs)

    def run_lab(self, record, store, av=None, **overrides):
        av = av or self.av
        kwargs = {
            "actor": "analyst1",
            "mode": "laboratory",
            "rules": copy.deepcopy(BUILTIN_RULES),
            "authorized_victims": VICTIMS,
            "isolation": fresh_isolation(),
            "store": store,
            "now": NOW,
        }
        kwargs.update(overrides)
        return av.run(record["id"], **kwargs)

    # -- catalogue ---------------------------------------------------

    def test_catalogue_derived_from_bas_and_packs(self):
        tests = list_tests()
        simulations = bas.list_simulations()
        self.assertEqual(
            [t["test_id"] for t in tests],
            [s["simulation_id"] for s in simulations],
        )
        for test in tests:
            self.assertTrue(test["non_destructive"])
            self.assertEqual(test["timeout_seconds"], 300)
            self.assertGreater(test["max_events"], 0)
            self.assertEqual(
                test["execution"]["development"],
                "isolated synthetic simulation only",
            )
            self.assertIn(
                "executes nothing on the victim",
                test["execution"]["laboratory"],
            )
            self.assertTrue(test["cleanup_steps"])
            self.assertTrue(test["recovery_steps"])
            self.assertTrue(test["expected_evidence"])
        brute = next(t for t in tests if t["test_id"] == "BAS-T1110")
        self.assertEqual(brute["exercise_pack_id"], "win-failed-logon")
        self.assertIn(
            "repeated-failure security alert",
            brute["expected_evidence"],
        )
        # Deep copies: mutating a copy must not mutate the catalogue.
        tests[0]["expected_rule_ids"].append("MUTATED")
        self.assertNotIn(
            "MUTATED", TEST_CATALOGUE[0]["expected_rule_ids"]
        )

    # -- request gates -----------------------------------------------

    def test_non_catalogue_test_refused(self):
        with self.assertRaisesRegex(ValueError, "not in the catalogue"):
            self.make_request(
                approve=False, test_ids=["BAS-NOPE-999"]
            )
        with self.assertRaisesRegex(ValueError, "not in the catalogue"):
            self.make_request(approve=False, test_ids=["rm -rf /"])

    def test_unauthorized_victim_refused_at_request_and_run(self):
        with self.assertRaisesRegex(
            ValueError, "not in the authorized victims"
        ):
            self.make_request(
                approve=False, victim_asset_id="monitor-1"
            )
        with self.assertRaisesRegex(ValueError, "role victim"):
            self.make_request(
                approve=False,
                authorized_victims=[
                    {"asset_id": "victim-1", "role": "monitor"}
                ],
            )
        record = self.make_request()
        with self.assertRaisesRegex(
            ValueError, "not in the authorized victims"
        ):
            self.run_dev(
                record,
                authorized_victims=[
                    {"asset_id": "victim-2", "role": "victim"}
                ],
            )

    def test_unknown_parameter_and_field_refused(self):
        with self.assertRaisesRegex(ValueError, "unknown parameter"):
            self.make_request(
                approve=False,
                parameters={"seed": 1, "command": "whoami"},
            )
        with self.assertRaisesRegex(ValueError, "max_events"):
            self.make_request(
                approve=False, parameters={"max_events": 99999}
            )
        with self.assertRaisesRegex(ValueError, "unknown request field"):
            self.av.create_request(
                "analyst1",
                test_ids=["BAS-T1110"],
                victim_asset_id="victim-1",
                exercise_id="EX-1",
                instance_id="PTI-01",
                window_start=WINDOW_START,
                window_end=WINDOW_END,
                authorized_victims=VICTIMS,
                target="anything",
            )

    def test_unapproved_pack_refused(self):
        with self.assertRaisesRegex(ValueError, "approved packs"):
            self.make_request(
                approve=False, approved_packs=["win-file-change"]
            )
        record = self.make_request()
        with self.assertRaisesRegex(ValueError, "approved packs"):
            self.run_dev(record, approved_packs=["win-file-change"])

    # -- approval gates ------------------------------------------------

    def test_no_approval_refused(self):
        record = self.make_request(approve=False)
        with self.assertRaisesRegex(ValueError, "no approval"):
            self.run_dev(record)

    def test_self_approval_refused(self):
        record = self.make_request(approve=False)
        with self.assertRaisesRegex(ValueError, "own request"):
            self.av.approve(record["id"], "analyst1", "admin", now=NOW)
        self.assertEqual(
            self.av.get_request(record["id"])["status"],
            "pending_approval",
        )

    def test_non_admin_approve_and_reject_refused(self):
        record = self.make_request(approve=False)
        for role in ("analyst", "faculty", "student", "viewer"):
            with self.assertRaisesRegex(ValueError, "only an admin"):
                self.av.approve(record["id"], "other", role, now=NOW)
        rejected = self.av.reject(
            record["id"], "admin1", "admin", now=NOW
        )
        self.assertEqual(rejected["status"], "rejected")
        with self.assertRaisesRegex(ValueError, "rejected|no approval"):
            self.run_dev(record)

    def test_expired_approval_refused(self):
        record = self.make_request()
        with self.assertRaisesRegex(ValueError, "expired"):
            self.run_dev(record, now="2026-01-01T17:00:01+00:00")
        actions = [
            entry["action"]
            for entry in self.av.audit_trail(record["id"])
        ]
        self.assertIn("run_refused", actions)

    def test_scope_mismatch_refused(self):
        record = self.make_request()
        # Simulate an edit after approval by rewriting stored scope.
        db = sqlite3.connect(self.db_path)
        row = db.execute(
            "SELECT request_json FROM autonomous_requests WHERE id = ?",
            (record["id"],),
        ).fetchone()
        stored = json.loads(row[0])
        stored["test_ids"] = ["BAS-T1136"]
        db.execute(
            "UPDATE autonomous_requests SET request_json = ? "
            "WHERE id = ?",
            (json.dumps(stored), record["id"]),
        )
        db.commit()
        db.close()
        with self.assertRaisesRegex(ValueError, "scope mismatch"):
            self.run_dev(record)

    # -- isolation gate --------------------------------------------------

    def test_lab_isolation_missing_incomplete_stale_refused(self):
        store = EventStore(Path(self.tmp.name) / "events.db")
        self.addCleanup(store.close)
        record = self.make_request()
        with self.assertRaisesRegex(ValueError, "isolation"):
            self.run_lab(record, store, isolation=None)
        incomplete = IsolationConfig(
            verified_by="instructor",
            verified_at="2025-12-20",
            checks={"exercise_network_isolated": True},
        )
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.run_lab(record, store, isolation=incomplete)
        with self.assertRaisesRegex(ValueError, "stale"):
            self.run_lab(
                record, store,
                isolation=fresh_isolation("2025-01-01"),
            )
        with self.assertRaisesRegex(ValueError, "event store"):
            self.run_lab(record, None)
        # Development needs no isolation but is labelled synthetic.
        result = self.run_dev(record, isolation=None)
        self.assertEqual(result["status"], "completed")
        self.assertFalse(result["isolation"]["required"])
        self.assertTrue(result["synthetic"])

    # -- development happy path -------------------------------------------

    def test_dev_happy_path_and_audit_completeness(self):
        record = self.make_request(
            test_ids=["BAS-T1110", "BAS-T1136"]
        )
        result = self.run_dev(record)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(
            [t["status"] for t in result["tests"]], ["pass", "pass"]
        )
        self.assertTrue(all(t["synthetic"] for t in result["tests"]))
        self.assertEqual(result["analysis"]["tests_passed"], 2)
        self.assertEqual(result["analysis"]["missed_alerts"], [])
        self.assertEqual(result["retest"]["status"], "skipped")
        self.assertIn("no remediation", result["retest"]["reason"])
        transitions = [
            entry["status"] for entry in result["transitions"]
        ]
        self.assertEqual(
            transitions,
            ["running", "collecting", "analyzing", "retesting",
             "completed"],
        )
        actions = [
            entry["action"]
            for entry in self.av.audit_trail(record["id"])
        ]
        for expected in (
            "request_created", "approved", "transition:running",
            "transition:collecting", "transition:analyzing",
            "analysis", "transition:retesting", "retest",
            "transition:completed",
        ):
            self.assertIn(expected, actions)
        self.assertEqual(
            self.av.get_request(record["id"])["status"], "completed"
        )
        runs = self.av.list_runs(record["id"])
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["status"], "completed")

    def test_dev_missed_rule_is_finding_not_crash(self):
        record = self.make_request()
        rules = [
            rule for rule in copy.deepcopy(BUILTIN_RULES)
            if rule["rule_id"] != "DET-AUTH-001"
        ]
        result = self.run_dev(record, rules=rules)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["tests"][0]["status"], "fail")
        self.assertEqual(result["tests"][0]["missed"], ["DET-AUTH-001"])
        self.assertIsNone(result["tests"][0]["incident"])
        self.assertTrue(result["recommendations"])
        self.assertTrue(
            all(
                item["approval_required"]
                for item in result["recommendations"]
            )
        )

    # -- laboratory collection ---------------------------------------------

    def test_lab_collection_happy_path_genuine_records(self):
        store = EventStore(Path(self.tmp.name) / "events.db")
        self.addCleanup(store.close)
        platform = Platform(Path(self.tmp.name) / "platform.db")
        self.addCleanup(platform.close)
        outcome = store.insert_many([genuine_event(), genuine_alert()])
        self.assertEqual(outcome["imported"], 2)
        record = self.make_request()
        result = self.run_lab(record, store, platform=platform)
        self.assertEqual(result["status"], "completed")
        test = result["tests"][0]
        self.assertEqual(test["status"], "pass")
        self.assertFalse(test["synthetic"])
        self.assertEqual(test["source_label"], "genuine_records")
        self.assertEqual(test["generated_alerts"], ["DET-AUTH-001"])
        self.assertEqual(test["missed"], [])
        self.assertEqual(len(test["evidence_hashes"]), 2)
        self.assertEqual(len(test["collection_hash"]), 64)
        self.assertIsNone(test["incident"])
        evidence = platform.list_evidence(exercise_id="EX-1")
        self.assertEqual(len(evidence), 1)
        self.assertEqual(
            evidence[0]["sha256"], test["collection_hash"]
        )
        self.assertFalse(evidence[0]["synthetic"])
        self.assertIn(
            "executes nothing on the victim", result["execution"]
        )

    def test_lab_missed_alert_creates_incident(self):
        store = EventStore(Path(self.tmp.name) / "events.db")
        self.addCleanup(store.close)
        synthetic_alert = genuine_alert("AL-SYN")
        synthetic_alert["synthetic"] = True
        store.insert_many([genuine_event(), synthetic_alert])
        record = self.make_request()
        result = self.run_lab(record, store)
        self.assertEqual(result["status"], "completed")
        test = result["tests"][0]
        self.assertEqual(test["status"], "fail")
        self.assertEqual(test["missed"], ["DET-AUTH-001"])
        # The synthetic alert must not count as genuine evidence.
        self.assertEqual(test["excluded_synthetic_records"], 1)
        self.assertIsNotNone(test["incident"])
        incidents = store.list_incidents(exercise_id="EX-1")
        self.assertEqual(len(incidents), 1)
        self.assertEqual(
            incidents[0]["incident_id"],
            test["incident"]["incident_id"],
        )
        self.assertIn("DET-AUTH-001", incidents[0]["summary"])
        self.assertTrue(result["recommendations"])

    def test_lab_no_records_records_incident_gap_honestly(self):
        store = EventStore(Path(self.tmp.name) / "events.db")
        self.addCleanup(store.close)
        record = self.make_request()
        result = self.run_lab(record, store)
        test = result["tests"][0]
        self.assertEqual(test["status"], "fail")
        self.assertIn("no genuine record", test["incident"]["error"])
        self.assertEqual(store.list_incidents(exercise_id="EX-1"), [])

    # -- stop, timeout, concurrency, restart --------------------------------

    def test_emergency_stop_between_tests(self):
        record = self.make_request(
            test_ids=["BAS-T1110", "BAS-T1136"]
        )
        calls = {"count": 0}

        def stop_check():
            calls["count"] += 1
            return calls["count"] > 1

        result = self.run_dev(record, stop_check=stop_check)
        self.assertEqual(result["status"], "stopped")
        self.assertEqual(result["tests"][0]["status"], "pass")
        self.assertEqual(result["tests"][1]["status"], "skipped")
        self.assertTrue(result["recovery_steps"])
        self.assertEqual(
            self.av.get_request(record["id"])["status"], "stopped"
        )
        with self.assertRaisesRegex(ValueError, "emergency-stopped"):
            self.run_dev(record)

    def test_persisted_stop_flag_seen_between_tests(self):
        # stop() from outside the run persists a flag; saving run
        # state after a test must not wipe it.
        record = self.make_request(
            test_ids=["BAS-T1110", "BAS-T1136"]
        )
        calls = {"count": 0}

        def stop_check():
            calls["count"] += 1
            if calls["count"] == 1:
                self.av.stop(record["id"], "prof1", "faculty")
            return False

        result = self.run_dev(record, stop_check=stop_check)
        self.assertEqual(result["status"], "stopped")
        self.assertEqual(result["tests"][1]["status"], "skipped")
        self.assertTrue(result["recovery_steps"])

    def test_stop_roles_and_stop_all(self):
        record = self.make_request()
        with self.assertRaisesRegex(ValueError, "admin or faculty"):
            self.av.stop(record["id"], "analyst1", "analyst")
        stopped = self.av.stop(record["id"], "prof1", "faculty")
        self.assertEqual(stopped["status"], "stopped")
        self.assertTrue(stopped["recovery_steps"])
        outcome = self.av.stop_all("admin1", "admin")
        self.assertEqual(outcome["stopped_request_ids"], [])

    def test_timeout_marking_with_catalogue_override(self):
        catalogue = list_tests()
        for test in catalogue:
            if test["test_id"] == "BAS-T1110":
                test["timeout_seconds"] = 0.000000001
        av = AutonomousValidation(
            Path(self.tmp.name) / "timeout.db", catalogue=catalogue
        )
        self.addCleanup(av.close)
        record = self.make_request(av=av)
        result = self.run_dev(record, av=av)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["tests"][0]["status"], "timeout")
        self.assertIn("cannot be pre-empted", result["tests"][0]["error"])

    def test_concurrency_same_victim_refused(self):
        first = self.make_request()
        second = self.make_request()
        # A persisted live run for the first request blocks the
        # second request for the same victim.
        db = sqlite3.connect(self.db_path)
        db.execute(
            "INSERT INTO autonomous_runs (id, request_id, status, "
            "state_json, started_at, finished_at) VALUES "
            "('AV-RUN-LIVE', ?, 'running', '{}', ?, NULL)",
            (first["id"], NOW),
        )
        db.commit()
        db.close()
        with self.assertRaisesRegex(
            ValueError, "one live run per victim"
        ):
            self.run_dev(second)

    def test_restart_marks_active_run_interrupted(self):
        record = self.make_request()
        db = sqlite3.connect(self.db_path)
        db.execute(
            "INSERT INTO autonomous_runs (id, request_id, status, "
            "state_json, started_at, finished_at) VALUES "
            "('AV-RUN-OLD', ?, 'collecting', '{}', ?, NULL)",
            (record["id"], NOW),
        )
        db.execute(
            "UPDATE autonomous_requests SET status = 'collecting' "
            "WHERE id = ?",
            (record["id"],),
        )
        db.commit()
        db.close()
        self.av.close()
        reopened = AutonomousValidation(self.db_path)
        self.addCleanup(reopened.close)
        runs = reopened.list_runs(record["id"])
        self.assertEqual(runs[0]["status"], "interrupted")
        self.assertEqual(
            reopened.get_request(record["id"])["status"],
            "interrupted",
        )
        actions = [
            entry["action"]
            for entry in reopened.audit_trail(record["id"])
        ]
        self.assertIn("interrupted", actions)

    # -- retest, scheduling, report -------------------------------------------

    def test_retest_after_remediation_dev(self):
        record = self.make_request()
        result = self.run_dev(record, remediation_recorded=True)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["retest"]["status"], "completed")
        comparison = result["retest"]["comparisons"][0]
        self.assertEqual(comparison["test_id"], "BAS-T1110")
        self.assertEqual(comparison["before_missed"], [])
        self.assertEqual(comparison["after_missed"], [])

    def test_retest_after_remediation_lab_improves(self):
        store = EventStore(Path(self.tmp.name) / "events.db")
        self.addCleanup(store.close)
        store.insert_many([genuine_event()])
        record = self.make_request()
        calls = {"count": 0}

        def stop_check():
            # The genuine alert arrives before retesting (the
            # fifth stop check: running, collecting, per-test,
            # analyzing, retesting), as it would after a recorded
            # remediation in the lab.
            calls["count"] += 1
            if calls["count"] == 5:
                store.insert_many([genuine_alert()])
            return False

        result = self.run_lab(
            record, store,
            remediation_recorded=True, stop_check=stop_check,
        )
        self.assertEqual(result["status"], "completed")
        comparison = result["retest"]["comparisons"][0]
        self.assertEqual(comparison["before_missed"], ["DET-AUTH-001"])
        self.assertEqual(comparison["after_missed"], [])
        self.assertTrue(comparison["improved"])

    def test_scheduling_due_requests(self):
        record = self.make_request(
            schedule_at="2026-01-01T11:00:00+00:00"
        )
        self.assertEqual(self.av.due_requests(NOW), [])
        with self.assertRaisesRegex(ValueError, "not due"):
            self.run_dev(record)
        due = self.av.due_requests("2026-01-01T11:30:00+00:00")
        self.assertEqual([item["id"] for item in due], [record["id"]])
        self.assertEqual(
            self.av.due_requests("2026-01-01T18:00:00+00:00"), []
        )
        result = self.run_dev(
            record, now="2026-01-01T11:30:00+00:00"
        )
        self.assertEqual(result["status"], "completed")

    def test_report_and_markdown_limitations(self):
        record = self.make_request()
        self.run_dev(record)
        report = self.av.report(record["id"])
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["scope"]["victim_asset_id"], "victim-1")
        self.assertEqual(
            report["approval"]["approved_by"], "admin1"
        )
        self.assertTrue(report["evidence_hashes"][0]["collection_hash"])
        self.assertTrue(report["audit_trail"])
        markdown = self.av.report_markdown(record["id"])
        self.assertIn("## Limitations", markdown)
        self.assertIn("synthetic simulations only", markdown)
        self.assertIn("executed nothing on the victim", markdown)
        self.assertIn("approval-gated", markdown.lower())
        self.assertIn("BAS-T1110", markdown)
        listed = self.av.list_requests(status="completed")
        self.assertEqual([item["id"] for item in listed], [record["id"]])

    def test_adaptive_context_recommendations(self):
        record = self.make_request()
        result = self.run_dev(
            record,
            adaptive_context={
                "coverage": {
                    "matrix": [
                        {
                            "technique": "T1110",
                            "name": "Brute Force",
                            "status": "blind",
                            "evidence_basis": "no enabled rule",
                        }
                    ]
                }
            },
        )
        self.assertTrue(result["recommendations"])
        self.assertTrue(
            all(
                item["approval_required"]
                for item in result["recommendations"]
            )
        )


if __name__ == "__main__":
    unittest.main()
