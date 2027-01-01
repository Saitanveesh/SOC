"""Detection rule tests: validation, CRUD, thresholds, dedupe."""

import tempfile
import unittest
from pathlib import Path

try:
    import helpers  # noqa: F401  (sets up sys.path)
except ModuleNotFoundError:  # run as tests.test_* from the repo root
    from tests import helpers  # noqa: F401
from soc.detection import (
    BUILTIN_RULES,
    MITRE_TECHNIQUES,
    DetectionEngine,
    rule_matches_event,
    validate_rule,
)
from soc.storage import EventStore

REQUIRED_TECHNIQUES = [
    "T1110", "T1078", "T1059", "T1059.001", "T1059.003", "T1105",
    "T1071", "T1071.001", "T1048", "T1083", "T1005", "T1136",
    "T1543", "T1562", "T1497", "T1021", "T1046", "T1190",
    "T1204", "T1486",
]


def rule(**overrides):
    record = {
        "rule_id": "DET-TEST-001",
        "title": "Test rule",
        "description": "Synthetic test rule",
        "severity": "high",
        "mitre_technique": "T1110",
        "enabled": True,
        "conditions": [
            {"field": "summary", "operator": "contains", "value": "failed login"}
        ],
        "threshold": {"count": 1, "window_minutes": 10, "group_by": None},
        "kinds": ["endpoint_event"],
        "sources": [],
    }
    record.update(overrides)
    return record


def event(event_id, minute=0, **overrides):
    record = {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": f"2026-01-01T10:{minute:02d}:00+00:00",
        "role": "victim",
        "event_type": "authentication_failure",
        "summary": "Synthetic failed login for fictional employee account",
        "severity": "medium",
        "source": "wazuh",
        "user": "fictional.employee",
        "synthetic": True,
    }
    record.update(overrides)
    return record


def network_event(event_id, minute=0, **overrides):
    record = {
        "kind": "network_event",
        "event_id": event_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": f"2026-01-01T10:{minute:02d}:00+00:00",
        "source_role": "attacker",
        "destination_role": "victim",
        "protocol": "dns",
        "summary": "DNS query training.example.invalid",
        "severity": "low",
        "source": "zeek",
        "destination_port": 53,
        "synthetic": True,
    }
    record.update(overrides)
    return record


class DetectionTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "soc.db"
        self.store = EventStore(self.db_path)
        self.engine = DetectionEngine(self.db_path)

    def tearDown(self):
        self.engine.close()
        self.store.close()
        self.tmp.cleanup()


class MitreAndValidationTests(unittest.TestCase):
    def test_required_techniques_present_with_tactic_and_name(self):
        for technique in REQUIRED_TECHNIQUES + ["T1071.004"]:
            self.assertIn(technique, MITRE_TECHNIQUES)
            tactic, name = MITRE_TECHNIQUES[technique]
            self.assertTrue(tactic)
            self.assertTrue(name)
        self.assertEqual(MITRE_TECHNIQUES["T1110"], ("Credential Access", "Brute Force"))
        self.assertEqual(MITRE_TECHNIQUES["T1071.004"][1], "Application Layer Protocol: DNS")

    def test_valid_rule_and_builtins_validate(self):
        self.assertEqual(validate_rule(rule()), [])
        self.assertEqual(len(BUILTIN_RULES), 20)
        for builtin in BUILTIN_RULES:
            self.assertEqual(validate_rule(builtin), [], builtin["rule_id"])

    def test_validation_failures_are_plain(self):
        cases = [
            ("not a dict", ["must be a JSON object"]),
            (rule(rule_id="bad id!"), ["rule_id"]),
            (rule(title=""), ["title"]),
            (rule(severity="urgent"), ["severity"]),
            (rule(mitre_technique="T9999"), ["mitre_technique"]),
            (rule(enabled="yes"), ["enabled"]),
            (rule(conditions=[]), ["conditions"]),
            (rule(conditions=[{"field": "nope", "operator": "eq", "value": "x"}]), ["field"]),
            (rule(conditions=[{"field": "summary", "operator": "like", "value": "x"}]), ["operator"]),
            (rule(conditions=[{"field": "summary", "operator": "contains", "value": ""}]), ["value"]),
            (rule(conditions=[{"field": "severity", "operator": "gte", "value": "urgent"}]), ["severity"]),
            (rule(conditions=[{"field": "summary", "operator": "in", "value": "x"}]), ["list"]),
            (rule(threshold={"count": 0, "window_minutes": 10}), ["threshold.count"]),
            (rule(threshold={"count": 1, "window_minutes": 0}), ["window_minutes"]),
            (rule(threshold={"count": 1, "window_minutes": 10, "group_by": "nope"}), ["group_by"]),
            (rule(kinds=["asset"]), ["kinds"]),
            (rule(sources=["internet"]), ["sources"]),
            (rule(extra_field=1), ["unknown field"]),
            (rule(match="some"), ["match"]),
        ]
        for candidate, fragments in cases:
            errors = validate_rule(candidate)
            self.assertTrue(errors, candidate)
            for fragment in fragments:
                self.assertTrue(
                    any(fragment in error for error in errors),
                    (candidate, errors),
                )

    def test_regex_safety_rules(self):
        def regex_rule(pattern):
            return rule(
                conditions=[{"field": "summary", "operator": "regex", "value": pattern}]
            )

        self.assertEqual(validate_rule(regex_rule(r"failed\s+login")), [])
        for bad in [r"(a+)+$", r"(.*)*x", r"a++", r"(a)\1", "x" * 201, "[unclosed"]:
            errors = validate_rule(regex_rule(bad))
            self.assertTrue(errors, bad)


class RuleCrudTests(DetectionTestCase):
    def test_create_get_list_update_delete_and_version(self):
        created = self.engine.create_rule(rule())
        self.assertEqual(created["version"], 1)
        self.assertTrue(created["created_at"])
        self.assertEqual(self.engine.get_rule("DET-TEST-001")["title"], "Test rule")
        self.assertEqual(len(self.engine.list_rules()), 1)
        with self.assertRaises(ValueError):
            self.engine.create_rule(rule())

        updated = self.engine.update_rule(
            "DET-TEST-001", {"title": "Renamed", "enabled": False}
        )
        self.assertEqual(updated["version"], 2)
        self.assertEqual(updated["title"], "Renamed")
        self.assertEqual(self.engine.list_rules(enabled_only=True), [])
        with self.assertRaises(ValueError):
            self.engine.update_rule("DET-MISSING", {"title": "x"})
        with self.assertRaises(ValueError):
            self.engine.update_rule("DET-TEST-001", {"severity": "urgent"})
        self.assertTrue(self.engine.delete_rule("DET-TEST-001"))
        self.assertFalse(self.engine.delete_rule("DET-TEST-001"))
        self.assertIsNone(self.engine.get_rule("DET-TEST-001"))

    def test_rules_persist_in_same_db_file(self):
        self.engine.create_rule(rule())
        self.engine.close()
        self.engine = DetectionEngine(self.db_path)
        self.assertIsNotNone(self.engine.get_rule("DET-TEST-001"))

    def test_seed_builtin_rules_idempotent(self):
        first = self.engine.seed_builtin_rules()
        self.assertEqual(len(first["created"]), len(BUILTIN_RULES))
        second = self.engine.seed_builtin_rules()
        self.assertEqual(second["created"], [])
        self.assertEqual(len(second["skipped"]), len(BUILTIN_RULES))
        techniques = {
            r["mitre_technique"] for r in self.engine.list_rules()
        }
        # Every bundled technique except T1497, which stays blind:
        # no normalized telemetry plausibly reports it.
        self.assertEqual(techniques, set(MITRE_TECHNIQUES) - {"T1497"})

    def test_export_import_round_trip_and_replace(self):
        self.engine.seed_builtin_rules()
        exported = self.engine.export_rules()
        path = Path(self.tmp.name) / "rules.json"
        self.assertEqual(self.engine.export_rules(path), path)

        other = DetectionEngine(Path(self.tmp.name) / "other.db")
        try:
            outcome = other.import_rules(path)
            self.assertEqual(outcome["imported"], len(BUILTIN_RULES))
            self.assertEqual(outcome["rejected"], [])
            again = other.import_rules(exported)
            self.assertEqual(again["skipped"], len(BUILTIN_RULES))
            replaced = other.import_rules(exported, replace=True)
            self.assertEqual(replaced["updated"], len(BUILTIN_RULES))
            self.assertEqual(other.list_rules()[0]["version"], 2)
            bad = other.import_rules([rule(rule_id="bad id"), rule(rule_id="DET-NEW-1")])
            self.assertEqual(bad["imported"], 1)
            self.assertEqual(len(bad["rejected"]), 1)
            with self.assertRaises(ValueError):
                other.import_rules("{not json")
            with self.assertRaises(ValueError):
                other.import_rules({"nope": []})
        finally:
            other.close()


class MatchingTests(unittest.TestCase):
    def test_operators(self):
        base = event("EVT-1", destination_port=None)
        base.pop("destination_port", None)
        net = network_event("EVT-2")
        checks = [
            ({"field": "event_type", "operator": "eq", "value": "AUTHENTICATION_FAILURE"}, base, True),
            ({"field": "event_type", "operator": "ne", "value": "login_success"}, base, True),
            ({"field": "summary", "operator": "contains", "value": "FAILED"}, base, True),
            ({"field": "summary", "operator": "startswith", "value": "synthetic"}, base, True),
            ({"field": "role", "operator": "in", "value": ["victim", "monitor"]}, base, True),
            ({"field": "role", "operator": "in", "value": ["monitor"]}, base, False),
            ({"field": "severity", "operator": "gte", "value": "medium"}, base, True),
            ({"field": "severity", "operator": "lte", "value": "low"}, base, False),
            ({"field": "destination_port", "operator": "gte", "value": 53}, net, True),
            ({"field": "destination_port", "operator": "lte", "value": 52}, net, False),
            ({"field": "summary", "operator": "regex", "value": r"failed\s+login"}, base, True),
            ({"field": "process_name", "operator": "contains", "value": "x"}, base, False),
        ]
        for condition, candidate, expected in checks:
            candidate_rule = rule(conditions=[condition], kinds=[])
            self.assertEqual(
                rule_matches_event(candidate_rule, candidate), expected, condition
            )

    def test_kind_source_filters_and_alerts_not_inputs_by_default(self):
        alert = {
            "kind": "security_alert",
            "alert_id": "ALERT-1",
            "exercise_id": "EX-TEST-001",
            "instance_id": "PTI-01",
            "timestamp": "2026-01-01T10:00:00+00:00",
            "title": "failed login summary",
            "severity": "high",
            "evidence_event_ids": [],
            "status": "open",
            "source": "manual",
        }
        self.assertFalse(rule_matches_event(rule(kinds=[]), alert))
        self.assertTrue(
            rule_matches_event(rule(kinds=["security_alert"]), alert)
        )
        self.assertFalse(
            rule_matches_event(rule(sources=["zeek"]), event("EVT-1"))
        )
        self.assertFalse(
            rule_matches_event(rule(), network_event("EVT-2"))
        )


class EvaluateTests(DetectionTestCase):
    def test_threshold_grouping_and_rerun_dedupes(self):
        self.engine.create_rule(
            rule(threshold={"count": 3, "window_minutes": 10, "group_by": "user"})
        )
        self.store.insert_many(
            [
                event("EVT-1", 0),
                event("EVT-2", 2),
                event("EVT-3", 4),
                event("EVT-4", 5, user="other.fictional"),
                event("EVT-5", 6, user="other.fictional"),
            ]
        )
        outcome = self.engine.evaluate(self.store)
        self.assertEqual(outcome["alerts_created"], 1)
        self.assertEqual(outcome["rejected"], [])
        alert = outcome["alerts"][0]
        self.assertEqual(alert["evidence_event_ids"], ["EVT-1", "EVT-2", "EVT-3"])
        self.assertEqual(alert["source_event_id"], "DET-TEST-001")
        self.assertIn("T1110", alert["title"])
        self.assertIn("Brute Force", alert["title"])
        self.assertNotIn("rule_id", alert)
        self.assertNotIn("mitre_technique", alert)

        rerun = self.engine.evaluate(self.store)
        self.assertEqual(rerun["alerts_created"], 0)
        self.assertEqual(rerun["duplicates"], 1)
        self.assertEqual(
            self.store.stats()["by_kind"].get("security_alert"), 1
        )

    def test_threshold_window_excludes_late_events(self):
        self.engine.create_rule(
            rule(threshold={"count": 3, "window_minutes": 5, "group_by": "user"})
        )
        self.store.insert_many(
            [event("EVT-1", 0), event("EVT-2", 2), event("EVT-3", 20)]
        )
        outcome = self.engine.evaluate(self.store)
        self.assertEqual(outcome["alerts_created"], 0)

    def test_single_event_rule_and_exercise_filter(self):
        self.engine.create_rule(rule())
        self.store.insert_many(
            [
                event("EVT-1", 0),
                event("EVT-2", 1, exercise_id="EX-OTHER"),
                event("EVT-3", 2, summary="Synthetic successful login"),
            ]
        )
        outcome = self.engine.evaluate(self.store, exercise_id="EX-TEST-001")
        self.assertEqual(outcome["alerts_created"], 1)
        self.assertEqual(outcome["alerts"][0]["evidence_event_ids"], ["EVT-1"])

    def test_disabled_rule_not_evaluated(self):
        self.engine.create_rule(rule(enabled=False))
        self.store.insert_many([event("EVT-1", 0)])
        outcome = self.engine.evaluate(self.store)
        self.assertEqual(outcome["rules_evaluated"], 0)
        self.assertEqual(outcome["alerts_created"], 0)

    def test_builtin_pack_fires_on_synthetic_activity(self):
        self.engine.seed_builtin_rules()
        records = [event(f"EVT-AUTH-{i}", i) for i in range(5)]
        records.append(
            event(
                "EVT-USER",
                10,
                event_type="user_created",
                summary="New local user fictional.test created on victim",
            )
        )
        records.append(
            event(
                "EVT-SVC",
                11,
                event_type="service_change",
                summary="Security service stopped on victim",
            )
        )
        records.append(
            event(
                "EVT-PROC",
                12,
                event_type="process_create",
                summary="Process started on victim",
                process_name="powershell.exe",
            )
        )
        records += [network_event(f"EVT-DNS-{i}", 20 + i) for i in range(10)]
        records.append(
            network_event(
                "EVT-NET",
                40,
                protocol="tcp",
                summary="Synthetic network alert for exercise traffic",
                severity="critical",
                destination_port=443,
            )
        )
        self.store.insert_many(records)
        outcome = self.engine.evaluate(self.store)
        self.assertEqual(outcome["rejected"], [])
        fired = {alert["source_event_id"] for alert in outcome["alerts"]}
        self.assertEqual(
            fired,
            {
                "DET-AUTH-001",
                "DET-ACCT-001",
                "DET-DEF-001",
                "DET-DNS-001",
                "DET-PROC-001",
                "DET-NET-001",
            },
        )
        rerun = self.engine.evaluate(self.store)
        self.assertEqual(rerun["alerts_created"], 0)
        self.assertEqual(rerun["duplicates"], len(outcome["alerts"]))


if __name__ == "__main__":
    unittest.main()
