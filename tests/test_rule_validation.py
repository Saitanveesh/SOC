"""Rule validation tests: labelled dataset, metrics, comparisons, store."""

import copy
import tempfile
import unittest
from pathlib import Path

try:
    import helpers  # noqa: F401  (sets up sys.path)
except ModuleNotFoundError:  # run as tests.test_* from the repo root
    from tests import helpers  # noqa: F401
from soc.detection import BUILTIN_RULES
from soc.monitoring import validate_record
from soc.rule_validation import (
    ValidationStore,
    compare_rule_versions,
    compare_validation_runs,
    generate_labelled_dataset,
    validate_rules,
)


def builtin(rule_id):
    return copy.deepcopy(
        next(rule for rule in BUILTIN_RULES if rule["rule_id"] == rule_id)
    )


class DatasetTests(unittest.TestCase):
    def test_deterministic_and_seed_changes_dataset(self):
        first = generate_labelled_dataset(seed=42)
        self.assertEqual(first, generate_labelled_dataset(seed=42))
        self.assertNotEqual(first, generate_labelled_dataset(seed=7))

    def test_records_valid_synthetic_and_labelled(self):
        dataset = generate_labelled_dataset()
        self.assertTrue(dataset)
        for case in dataset:
            self.assertEqual(validate_record(case["record"]), [], case)
            self.assertTrue(case["synthetic"])
            self.assertTrue(case["record"]["synthetic"])
            self.assertIn(case["label"], ("positive", "negative"))
            if case["label"] == "positive":
                # At least its own rule; the encoded PowerShell and
                # cmd.exe positives also expect DET-PROC-001.
                self.assertTrue(case["expected_rule_ids"])
            else:
                self.assertEqual(case["expected_rule_ids"], [])
        case_ids = [case["case_id"] for case in dataset]
        self.assertEqual(len(case_ids), len(set(case_ids)))

    def test_threshold_techniques_get_enough_positives(self):
        dataset = generate_labelled_dataset(per_technique=2)
        positives = {}
        for case in dataset:
            if case["label"] == "positive":
                positives[case["technique"]] = (
                    positives.get(case["technique"], 0) + 1
                )
        # Built-in thresholds: 5 login failures, 10 DNS queries,
        # 10 HTTP requests, 10 closed-port attempts, 5 encrypted
        # files.
        self.assertGreaterEqual(positives["T1110"], 5)
        self.assertGreaterEqual(positives["T1071.004"], 10)
        self.assertGreaterEqual(positives["T1071.001"], 10)
        self.assertGreaterEqual(positives["T1046"], 10)
        self.assertGreaterEqual(positives["T1486"], 5)
        # Every bundled technique except blind T1497.
        self.assertEqual(
            set(positives),
            {
                "T1110", "T1078", "T1059", "T1059.001", "T1059.003",
                "T1105", "T1071", "T1071.001", "T1071.004", "T1048",
                "T1083", "T1005", "T1136", "T1543", "T1562", "T1021",
                "T1046", "T1190", "T1204", "T1486",
            },
        )

    def test_bad_arguments_rejected(self):
        with self.assertRaises(ValueError):
            generate_labelled_dataset(per_technique=0)
        with self.assertRaises(ValueError):
            generate_labelled_dataset(instance_id=" ")


class ValidateRulesTests(unittest.TestCase):
    def test_builtin_rules_score_perfectly_on_synthetic_dataset(self):
        run = validate_rules(copy.deepcopy(BUILTIN_RULES))
        self.assertEqual(run["dataset_size"], 110)
        self.assertEqual(run["dataset_positives"], 70)
        self.assertEqual(run["dataset_negatives"], 40)
        # TP exceeds the 70 positives by 4: the PowerShell-encoded
        # and cmd.exe positives also fire DET-PROC-001, as labelled.
        self.assertEqual(run["totals"]["tp"], 74)
        self.assertEqual(run["totals"]["tn"], 2126)
        self.assertEqual(run["totals"]["fp"], 0)
        self.assertEqual(run["totals"]["fn"], 0)
        self.assertEqual(len(run["dataset_hash"]), 64)
        int(run["dataset_hash"], 16)  # hex digest
        self.assertEqual(len(run["per_technique"]), 20)
        self.assertEqual(run["per_technique"]["T1059"]["tp"], 6)
        self.assertEqual(
            sum(m["tp"] for m in run["per_technique"].values()),
            run["totals"]["tp"],
        )
        for technique, metrics in run["per_technique"].items():
            self.assertEqual(metrics["f1"], 1.0, technique)
            self.assertTrue(metrics["rule_ids"], technique)
        self.assertEqual(run["totals"]["precision"], 1.0)
        self.assertEqual(run["totals"]["recall"], 1.0)
        self.assertTrue(run["synthetic"])
        self.assertIn("isolated temporary", run["method"])
        for rule_id, metrics in run["per_rule"].items():
            self.assertEqual(metrics["f1"], 1.0, rule_id)
            self.assertGreater(metrics["tp"], 0, rule_id)
            self.assertGreaterEqual(metrics["latency_ms"], 0)
            self.assertTrue(metrics["technique"])
        self.assertTrue(all(case["correct"] for case in run["cases"]))

    def test_false_positives_measured(self):
        broad = builtin("DET-AUTH-001")
        broad["match"] = "all"
        broad["conditions"] = [
            {"field": "summary", "operator": "contains", "value": "login"}
        ]
        broad["threshold"] = {"count": 1, "window_minutes": 60,
                              "group_by": None}
        run = validate_rules([broad])
        metrics = run["per_rule"]["DET-AUTH-001"]
        # Fires on the 5 failed logins and the 2 successful ones.
        self.assertEqual(metrics["tp"], 5)
        self.assertEqual(metrics["fp"], 2)
        self.assertEqual(metrics["fn"], 0)
        self.assertAlmostEqual(metrics["precision"], 5 / 7, places=3)
        self.assertEqual(metrics["recall"], 1.0)
        wrong = [c for c in run["cases"] if not c["correct"]]
        self.assertEqual(len(wrong), 2)
        self.assertTrue(all(c["label"] == "negative" for c in wrong))

    def test_false_negatives_and_disabled_rule_measured_honestly(self):
        narrow = builtin("DET-AUTH-001")
        narrow["conditions"] = [
            {"field": "summary", "operator": "contains",
             "value": "failed login for the chief executive"}
        ]
        narrow["match"] = "all"
        run = validate_rules([narrow])
        metrics = run["per_rule"]["DET-AUTH-001"]
        self.assertEqual(metrics["tp"], 0)
        self.assertEqual(metrics["fn"], 5)
        self.assertEqual(metrics["recall"], 0.0)
        self.assertEqual(metrics["precision"], 0.0)

        disabled = builtin("DET-ACCT-001")
        disabled["enabled"] = False
        run = validate_rules([disabled])
        metrics = run["per_rule"]["DET-ACCT-001"]
        self.assertFalse(metrics["enabled"])
        self.assertEqual(metrics["tp"], 0)
        self.assertEqual(metrics["fn"], 2)

    def test_threshold_semantics_are_exact(self):
        # Three failures cannot reach the built-in threshold of 5,
        # so recall must fall: the engine, not a re-implementation,
        # decides.
        dataset = [
            case for case in generate_labelled_dataset()
            if case["technique"] != "T1110" or case["label"] == "negative"
        ]
        auth_positives = [
            case for case in generate_labelled_dataset()
            if case["technique"] == "T1110" and case["label"] == "positive"
        ][:3]
        run = validate_rules(
            [builtin("DET-AUTH-001")], dataset=dataset + auth_positives
        )
        metrics = run["per_rule"]["DET-AUTH-001"]
        self.assertEqual(metrics["tp"], 0)
        self.assertEqual(metrics["fn"], 3)

    def test_input_dataset_not_mutated(self):
        dataset = generate_labelled_dataset()
        snapshot = copy.deepcopy(dataset)
        validate_rules([builtin("DET-AUTH-001")], dataset=dataset)
        self.assertEqual(dataset, snapshot)

    def test_invalid_inputs_rejected(self):
        with self.assertRaises(ValueError):
            validate_rules([])
        with self.assertRaises(ValueError):
            validate_rules([{"rule_id": "bad id"}])
        with self.assertRaises(ValueError):
            validate_rules(
                [builtin("DET-AUTH-001"), builtin("DET-AUTH-001")]
            )
        with self.assertRaises(ValueError):
            validate_rules([builtin("DET-AUTH-001")], dataset=[])
        bad_case = generate_labelled_dataset()[:1]
        bad_case[0] = dict(bad_case[0], label="maybe")
        with self.assertRaises(ValueError):
            validate_rules([builtin("DET-AUTH-001")], dataset=bad_case)


class ComparisonTests(unittest.TestCase):
    def test_compare_rule_versions_delta(self):
        broad = builtin("DET-AUTH-001")
        broad["match"] = "all"
        broad["conditions"] = [
            {"field": "summary", "operator": "contains", "value": "login"}
        ]
        broad["threshold"] = {"count": 1, "window_minutes": 60,
                              "group_by": None}
        exact = builtin("DET-AUTH-001")
        exact["version"] = 2
        result = compare_rule_versions(broad, exact)
        self.assertEqual(result["rule_a"]["fp"], 2)
        self.assertEqual(result["rule_b"]["fp"], 0)
        self.assertEqual(result["delta"]["fp"], -2)
        self.assertGreater(result["delta"]["f1"], 0)
        self.assertEqual(result["rule_b"]["version"], 2)

    def test_compare_validation_runs_regressions(self):
        before = validate_rules(copy.deepcopy(BUILTIN_RULES))
        weakened = copy.deepcopy(BUILTIN_RULES)
        for rule in weakened:
            if rule["rule_id"] == "DET-AUTH-001":
                rule["enabled"] = False
        weakened = [
            rule for rule in weakened if rule["rule_id"] != "DET-NET-001"
        ]
        after = validate_rules(weakened)
        comparison = compare_validation_runs(before, after)
        self.assertEqual(
            comparison["per_rule"]["DET-AUTH-001"]["status"], "regressed"
        )
        self.assertEqual(
            comparison["per_rule"]["DET-NET-001"]["status"], "removed"
        )
        regressed = {
            (item["rule_id"], item["metric"])
            for item in comparison["regressions"]
        }
        self.assertIn(("DET-AUTH-001", "f1"), regressed)
        self.assertIn(("DET-AUTH-001", "recall"), regressed)
        self.assertIn(("DET-NET-001", "presence"), regressed)
        self.assertGreaterEqual(comparison["summary"]["regressions"], 3)

    def test_compare_validation_runs_no_change(self):
        run = validate_rules([builtin("DET-AUTH-001")])
        comparison = compare_validation_runs(run, run)
        self.assertEqual(comparison["regressions"], [])
        self.assertEqual(comparison["summary"]["unchanged"], 1)
        with self.assertRaises(ValueError):
            compare_validation_runs({}, run)


class ValidationStoreTests(unittest.TestCase):
    def test_save_list_get_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ValidationStore(Path(tmp) / "soc.db")
            try:
                run = validate_rules([builtin("DET-AUTH-001")])
                first_id = store.save_run(run, label="baseline")
                second_id = store.save_run(run, label="again")
                self.assertNotEqual(first_id, second_id)
                fetched = store.get_run(first_id)
                self.assertEqual(fetched["label"], "baseline")
                self.assertEqual(fetched["per_rule"], run["per_rule"])
                self.assertEqual(fetched["run"]["totals"], run["totals"])
                listed = store.list_runs(limit=1)
                self.assertEqual(len(listed), 1)
                self.assertEqual(listed[0]["id"], second_id)
                self.assertIsNone(store.get_run(9999))
                # A fetched run feeds the comparison directly.
                comparison = compare_validation_runs(fetched, fetched)
                self.assertEqual(comparison["regressions"], [])
                with self.assertRaises(ValueError):
                    store.save_run({"nope": True})
                with self.assertRaises(ValueError):
                    store.list_runs(limit=0)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
