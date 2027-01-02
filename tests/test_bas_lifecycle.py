"""Benign simulation (BAS) and rule lifecycle tests.

Nothing here hard-codes the built-in rule count or technique set:
the catalogue is checked against the labelled dataset grouped in
the test itself, so the suite keeps passing when the built-in
pack grows.
"""

import copy
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

try:
    import helpers  # noqa: F401  (sets up sys.path)
except ModuleNotFoundError:  # run as tests.test_* from the repo root
    from tests import helpers  # noqa: F401
from soc import bas
from soc.detection import BUILTIN_RULES, DetectionEngine
from soc.rule_lifecycle import RuleLifecycle
from soc.rule_validation import generate_labelled_dataset, validate_rules
from soc.storage import EventStore

ROOT = Path(__file__).resolve().parents[1]


def builtin_rules():
    return copy.deepcopy(BUILTIN_RULES)


def genuine_record(event_id="GENUINE-1"):
    return {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": "EX-1",
        "instance_id": "PTI-01",
        "timestamp": "2026-01-01T10:00:00+00:00",
        "role": "victim",
        "event_type": "authentication_failure",
        "summary": "Recorded failed login for fictional account",
        "severity": "medium",
        "source": "wazuh",
        "user": "fictional.employee",
        "synthetic": False,
    }


class CatalogueTests(unittest.TestCase):
    def test_catalogue_derived_from_dataset_positives(self):
        grouped = {}
        for case in generate_labelled_dataset(seed=42):
            if case["label"] != "positive":
                continue
            entry = grouped.setdefault(
                case["technique"], {"rules": set(), "count": 0}
            )
            entry["rules"].update(case["expected_rule_ids"])
            entry["count"] += 1
        simulations = bas.list_simulations()
        self.assertEqual(
            {s["technique"] for s in simulations}, set(grouped)
        )
        for simulation in simulations:
            expected = grouped[simulation["technique"]]
            self.assertEqual(
                simulation["expected_rule_ids"], sorted(expected["rules"])
            )
            self.assertEqual(simulation["record_count"], expected["count"])
            self.assertTrue(simulation["synthetic"])
            self.assertIn("isolated store only", simulation["execution"])
            self.assertTrue(simulation["simulation_id"].startswith("BAS-"))

    def test_pack_mapping_covers_all_nine_packs(self):
        index = json.loads(
            (ROOT / "scenarios" / "packs" / "index.json").read_text(
                encoding="utf-8"
            )
        )
        pack_ids = {pack["scenario_id"] for pack in index["packs"]}
        self.assertEqual(set(bas.PACK_TECHNIQUE_MAP), pack_ids)
        # File change has no labelled dataset group yet; it must be
        # mapped to None, not forced onto a wrong technique.
        self.assertIsNone(bas.PACK_TECHNIQUE_MAP["win-file-change"])
        techniques = {s["technique"] for s in bas.list_simulations()}
        for technique in bas.PACK_TECHNIQUE_MAP.values():
            if technique is not None:
                self.assertIn(technique, techniques)
        for simulation in bas.list_simulations():
            if simulation["exercise_pack_ids"]:
                self.assertEqual(
                    simulation["exercise_pack_id"],
                    simulation["exercise_pack_ids"][0],
                )
                for pack_id in simulation["exercise_pack_ids"]:
                    self.assertEqual(
                        bas.PACK_TECHNIQUE_MAP[pack_id],
                        simulation["technique"],
                    )

    def test_catalogue_copies_are_isolated(self):
        simulations = bas.list_simulations()
        simulations[0]["expected_rule_ids"].append("MUTATED")
        self.assertNotIn(
            "MUTATED", bas.list_simulations()[0]["expected_rule_ids"]
        )


class SimulationRunTests(unittest.TestCase):
    def test_simulation_passes_with_builtin_rules(self):
        for simulation in bas.list_simulations():
            result = bas.run_simulation(
                simulation["simulation_id"], builtin_rules()
            )
            self.assertEqual(result["status"], "pass", result)
            self.assertEqual(result["missed"], [])
            self.assertEqual(
                result["expected_alerts"], simulation["expected_rule_ids"]
            )
            for rule_id in result["expected_alerts"]:
                self.assertIn(rule_id, result["generated_alerts"])
            self.assertTrue(result["synthetic"])
            self.assertTrue(result["isolated"])
            self.assertGreaterEqual(result["latency_ms"], 0)
            self.assertIn("not proof", result["note"])

    def test_simulation_missed_when_expected_rule_removed(self):
        simulation = bas.list_simulations()[0]
        remaining = [
            rule
            for rule in builtin_rules()
            if rule["rule_id"] not in simulation["expected_rule_ids"]
        ]
        result = bas.run_simulation(
            simulation["simulation_id"], remaining
        )
        self.assertEqual(result["status"], "fail")
        self.assertEqual(
            result["missed"], simulation["expected_rule_ids"]
        )

    def test_simulation_missed_when_expected_rule_disabled(self):
        simulation = bas.list_simulations()[0]
        rules = builtin_rules()
        for rule in rules:
            if rule["rule_id"] in simulation["expected_rule_ids"]:
                rule["enabled"] = False
        result = bas.run_simulation(simulation["simulation_id"], rules)
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["missed"], simulation["expected_rule_ids"])

    def test_unknown_simulation_rejected(self):
        with self.assertRaises(ValueError):
            bas.run_simulation("BAS-NOPE", builtin_rules())

    def test_live_exercise_needs_instructor_approval(self):
        simulation_id = bas.list_simulations()[0]["simulation_id"]
        with self.assertRaises(ValueError):
            bas.run_simulation(
                simulation_id, builtin_rules(), live_exercise=True
            )
        with self.assertRaises(ValueError):
            bas.run_simulation(
                simulation_id,
                builtin_rules(),
                live_exercise=True,
                instructor_approval={"approved_by": "instructor"},
            )
        with self.assertRaises(ValueError):
            bas.run_simulation(
                simulation_id,
                builtin_rules(),
                live_exercise=True,
                instructor_approval={
                    "approved_by": "instructor",
                    "approved_at": "not-a-time",
                },
            )
        result = bas.run_simulation(
            simulation_id,
            builtin_rules(),
            live_exercise=True,
            instructor_approval={
                "approved_by": "instructor",
                "approved_at": datetime.now(timezone.utc).isoformat(),
                "simulation_ids": [simulation_id],
            },
        )
        self.assertEqual(result["status"], "pass")
        self.assertTrue(result["live_exercise"])
        self.assertEqual(
            result["instructor_approval"]["approved_by"], "instructor"
        )


class ReplayTests(unittest.TestCase):
    def test_replay_genuine_records_in_isolation(self):
        # Five recorded failures reach the repeated-failure
        # threshold of the authentication built-in, whatever its
        # exact count is today: use the dataset positives for that
        # technique but relabel them as recorded genuine records.
        dataset = generate_labelled_dataset(seed=42)
        positives = [
            case
            for case in dataset
            if case["label"] == "positive" and case["technique"] == "T1110"
        ]
        self.assertTrue(positives)
        records = []
        for index, case in enumerate(positives):
            record = copy.deepcopy(case["record"])
            record["event_id"] = f"RECORDED-{index + 1}"
            record["synthetic"] = False
            records.append(record)
        expected = positives[0]["expected_rule_ids"]

        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "genuine.db")
            try:
                store.insert_many([genuine_record()])
                before = store.stats()["total_events"]
                result = bas.run_replay_evaluation(
                    records, builtin_rules(), expected
                )
                # Also run a synthetic simulation; neither may touch
                # the caller's genuine store.
                bas.run_simulation(
                    bas.list_simulations()[0]["simulation_id"],
                    builtin_rules(),
                )
                after = store.stats()["total_events"]
            finally:
                store.close()
        self.assertEqual(before, after)
        self.assertEqual(result["status"], "pass", result)
        self.assertEqual(result["source_label"], "recorded_replay")
        self.assertFalse(result["synthetic"])
        self.assertTrue(result["isolated"])
        self.assertIn("nothing was written back", result["note"])

    def test_replay_rejects_invalid_and_duplicate_records(self):
        with self.assertRaises(ValueError):
            bas.run_replay_evaluation(
                [{"kind": "endpoint_event"}], builtin_rules(), []
            )
        record = genuine_record()
        with self.assertRaises(ValueError):
            bas.run_replay_evaluation(
                [record, dict(record)], builtin_rules(), []
            )
        with self.assertRaises(ValueError):
            bas.run_replay_evaluation([], builtin_rules(), [])


def custom_rule(rule_id="DET-CUSTOM-001"):
    # Mirrors the account-creation positive shape so labelled
    # validation can measure tp > 0, fp = 0, fn = 0 for it.
    return {
        "rule_id": rule_id,
        "title": "Custom account creation marker",
        "description": "Training rule for lifecycle tests.",
        "severity": "medium",
        "mitre_technique": "T1136",
        "enabled": True,
        "match": "any",
        "conditions": [
            {
                "field": "summary",
                "operator": "contains",
                "value": "new local user",
            }
        ],
        "threshold": {"count": 1, "window_minutes": 60,
                      "group_by": None},
        "kinds": ["endpoint_event"],
        "sources": [],
    }


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "soc.db"
        self.engine = DetectionEngine(self.db_path)
        self.lifecycle = RuleLifecycle(self.db_path, self.engine)

    def tearDown(self):
        self.lifecycle.close()
        self.engine.close()
        self.tmp.cleanup()

    def register(self, author="blue_team"):
        return self.lifecycle.register_rule(custom_rule(), author)

    def validate_custom(self):
        # The built-in dataset only expects built-in rule IDs, so a
        # new rule is validated against a dataset that labels its
        # expected cases (the T1136 positives) with its own ID.
        rule = custom_rule()
        rule["version"] = self.engine.get_rule(rule["rule_id"])["version"]
        dataset = generate_labelled_dataset(seed=42)
        for case in dataset:
            if case["label"] == "positive" \
                    and case["technique"] == "T1136":
                case["expected_rule_ids"] = [rule["rule_id"]]
        return validate_rules([rule], dataset=dataset)

    def test_seed_builtin_lifecycle_dynamic(self):
        self.engine.seed_builtin_rules()
        result = self.lifecycle.seed_builtin_lifecycle()
        self.assertEqual(
            sorted(result["seeded"]),
            sorted(rule["rule_id"] for rule in BUILTIN_RULES),
        )
        for rule in BUILTIN_RULES:
            record = self.lifecycle.get(rule["rule_id"])
            self.assertEqual(record["state"], "deployed")
            self.assertEqual(record["author"], "builtin")
            self.assertEqual(
                record["deployed_version"], record["version"]
            )
            bundle = self.lifecycle.export_bundle(rule["rule_id"])
            self.assertEqual(bundle["target"], "offline rule import")
            self.assertEqual(len(bundle["sha256"]), 64)
        again = self.lifecycle.seed_builtin_lifecycle()
        self.assertEqual(again["seeded"], [])

    def test_seed_skips_rules_not_in_engine(self):
        result = self.lifecycle.seed_builtin_lifecycle()
        self.assertEqual(result["seeded"], [])
        self.assertEqual(
            sorted(result["skipped"]),
            sorted(rule["rule_id"] for rule in BUILTIN_RULES),
        )

    def test_register_creates_disabled_draft(self):
        record = self.register()
        self.assertEqual(record["state"], "draft")
        self.assertFalse(record["enabled"])
        self.assertFalse(self.engine.get_rule("DET-CUSTOM-001")["enabled"])
        self.assertEqual(record["history"][0]["action"], "registered")
        with self.assertRaises(ValueError):
            self.register()

    def test_full_path_draft_to_deployed(self):
        self.register()
        run = self.validate_custom()
        entry = run["per_rule"]["DET-CUSTOM-001"]
        self.assertGreater(entry["tp"], 0)
        self.assertEqual((entry["fp"], entry["fn"]), (0, 0))
        record = self.lifecycle.attach_validation(
            "DET-CUSTOM-001", run, run_id=7
        )
        self.assertEqual(record["state"], "validated")
        self.assertEqual(record["validation_run_id"], "7")

        with self.assertRaises(ValueError):  # self-approval
            self.lifecycle.approve("DET-CUSTOM-001", "blue_team")
        record = self.lifecycle.approve("DET-CUSTOM-001", "instructor")
        self.assertEqual(record["state"], "approved")
        self.assertEqual(record["approved_by"], "instructor")

        bundle = self.lifecycle.prepare_deployment("DET-CUSTOM-001")
        self.assertEqual(bundle["target"], "offline rule import")
        self.assertTrue(bundle["rule"]["enabled"])
        record = self.lifecycle.get("DET-CUSTOM-001")
        self.assertEqual(record["state"], "deployed")
        self.assertTrue(record["enabled"])
        self.assertEqual(record["deployed_version"], bundle["version"])
        exported = self.lifecycle.export_bundle("DET-CUSTOM-001")
        self.assertEqual(exported["sha256"], bundle["sha256"])
        actions = [h["action"] for h in record["history"]]
        self.assertEqual(
            actions, ["registered", "validated", "approved", "deployed"]
        )

    def test_approve_unvalidated_and_deploy_unapproved_fail(self):
        self.register()
        with self.assertRaises(ValueError):
            self.lifecycle.approve("DET-CUSTOM-001", "instructor")
        with self.assertRaises(ValueError):
            self.lifecycle.prepare_deployment("DET-CUSTOM-001")
        with self.assertRaises(ValueError):
            self.lifecycle.export_bundle("DET-CUSTOM-001")

    def test_validation_gate_states_metrics(self):
        self.register()
        bad_run = {
            "per_rule": {
                "DET-CUSTOM-001": {
                    "tp": 1, "fp": 2, "fn": 1, "version": 1,
                }
            }
        }
        with self.assertRaises(ValueError) as caught:
            self.lifecycle.attach_validation("DET-CUSTOM-001", bad_run)
        self.assertIn("fp=2", str(caught.exception))
        self.assertEqual(
            self.lifecycle.get("DET-CUSTOM-001")["state"], "draft"
        )
        with self.assertRaises(ValueError):
            self.lifecycle.attach_validation(
                "DET-CUSTOM-001", {"per_rule": {}}
            )

    def test_editing_validated_returns_to_draft(self):
        self.register()
        self.lifecycle.attach_validation(
            "DET-CUSTOM-001", self.validate_custom()
        )
        record = self.lifecycle.update_draft(
            "DET-CUSTOM-001",
            {"title": "Custom account creation marker v2"},
            "blue_team",
        )
        self.assertEqual(record["state"], "draft")
        self.assertIsNone(record["validation_run_id"])
        self.assertFalse(record["enabled"])
        # The pre-edit validation is now stale by version.
        stale = {
            "per_rule": {
                "DET-CUSTOM-001": {
                    "tp": 2, "fp": 0, "fn": 0, "version": 1,
                }
            }
        }
        with self.assertRaises(ValueError):
            self.lifecycle.attach_validation("DET-CUSTOM-001", stale)

    def test_rollback_restores_previous_version(self):
        self.register()
        self.lifecycle.update_draft(
            "DET-CUSTOM-001",
            {"title": "Changed title"},
            "blue_team",
        )
        self.assertEqual(
            self.engine.get_rule("DET-CUSTOM-001")["title"],
            "Changed title",
        )
        record = self.lifecycle.rollback("DET-CUSTOM-001", "instructor")
        rule = self.engine.get_rule("DET-CUSTOM-001")
        self.assertEqual(
            rule["title"], "Custom account creation marker"
        )
        self.assertEqual(record["state"], "draft")
        self.assertFalse(rule["enabled"])
        # Engine version moved forward, never backwards.
        self.assertEqual(rule["version"], 3)
        detail = record["history"][-1]["detail"]
        self.assertIn("snapshot version 1", detail)
        self.assertIn("engine version 3", detail)

    def test_rollback_deployed_stays_deployed(self):
        self.register()
        self.lifecycle.attach_validation(
            "DET-CUSTOM-001", self.validate_custom()
        )
        self.lifecycle.approve("DET-CUSTOM-001", "instructor")
        self.lifecycle.prepare_deployment("DET-CUSTOM-001")
        record = self.lifecycle.rollback("DET-CUSTOM-001", "instructor")
        self.assertEqual(record["state"], "deployed")
        self.assertTrue(record["enabled"])
        self.assertEqual(
            record["deployed_version"], record["version"]
        )

    def test_retire_disables_rule(self):
        self.engine.seed_builtin_rules()
        self.lifecycle.seed_builtin_lifecycle()
        rule_id = BUILTIN_RULES[0]["rule_id"]
        self.assertTrue(self.engine.get_rule(rule_id)["enabled"])
        record = self.lifecycle.retire(rule_id, "instructor")
        self.assertEqual(record["state"], "retired")
        self.assertFalse(self.engine.get_rule(rule_id)["enabled"])
        with self.assertRaises(ValueError):
            self.lifecycle.retire(rule_id, "instructor")
        with self.assertRaises(ValueError):
            self.lifecycle.rollback(rule_id, "instructor")

    def test_list_and_get(self):
        self.register()
        records = self.lifecycle.list_lifecycle()
        self.assertEqual(
            [r["rule_id"] for r in records], ["DET-CUSTOM-001"]
        )
        self.assertIsNone(self.lifecycle.get("DET-MISSING"))


if __name__ == "__main__":
    unittest.main()
