"""Comparative methodology tests. All records are fictional."""

import copy
import json
import unittest

from soc.comparative import (
    ablation_configuration,
    ablation_configurations,
    baseline_weakening_check,
    check_fairness,
    configuration_definitions,
    controlled_variables_record,
    counterbalanced_analyst_order,
    flag_deviations,
    get_configuration,
    pair_trials,
    repeated_trials_plan,
    rules_hash,
)

DATASET_HASH = "a" * 64
RULES_HASH = "b" * 64


def trial(configuration_id, scenario_id="SC-1", repetition=1,
          analyst_id="AN-1", **overrides):
    record = {
        "trial_id": f"{scenario_id}-r{repetition}-{analyst_id}-"
                    f"{configuration_id}",
        "configuration_id": configuration_id,
        "scenario_id": scenario_id,
        "repetition": repetition,
        "analyst_id": analyst_id,
        "dataset_hash": DATASET_HASH,
        "rules_hash": RULES_HASH,
        "infrastructure_id": "PTI-01",
        "telemetry_ids": ["suricata", "wazuh"],
        "data_kind": "synthetic",
    }
    record.update(overrides)
    return record


def fair_pair(**overrides):
    return [trial("A", **overrides), trial("B", **overrides)]


def failed_checks(result):
    return {check["check"] for check in result["checks"]
            if not check["passed"]}


class DefinitionTests(unittest.TestCase):
    def test_a_is_complete_conventional_siem(self):
        config_a = get_configuration("A")
        self.assertEqual(
            config_a["component_ids"],
            ["monitoring_telemetry", "detection_rules",
             "correlation", "alerts", "manual_response"])
        self.assertEqual(config_a["added_component_ids"], [])

    def test_b_shares_a_and_adds_framework_components(self):
        definitions = configuration_definitions()
        config_a = definitions["configurations"]["A"]
        config_b = definitions["configurations"]["B"]
        # Equivalent monitoring/telemetry/rules are explicitly shared.
        self.assertEqual(config_b["shared_component_ids"],
                         config_a["component_ids"])
        self.assertEqual(definitions["shared_component_ids"],
                         config_a["component_ids"])
        self.assertEqual(
            config_b["added_component_ids"],
            ["integrated_validation",
             "infrastructure_aware_analysis", "digital_twin",
             "attack_reconstruction",
             "evidence_linked_investigation",
             "adaptive_recommendations",
             "authorized_response_retest"])
        for component in definitions["shared_components"]:
            self.assertTrue(component["shared"])
            self.assertTrue(component["label"])

    def test_definitions_are_json_serializable_and_copies(self):
        first = configuration_definitions()
        json.dumps(first)
        first["configurations"]["A"]["component_ids"].append("junk")
        second = configuration_definitions()
        self.assertNotIn(
            "junk", second["configurations"]["A"]["component_ids"])

    def test_unknown_configuration_refused(self):
        with self.assertRaises(ValueError):
            get_configuration("C")


class AblationTests(unittest.TestCase):
    def test_three_ablation_variants_each_disable_one_component(self):
        result = ablation_configurations()
        self.assertEqual(
            result["variant_ids"],
            ["B_no_twin", "B_no_evidence_analysis", "B_no_adaptive"])
        expected_disabled = {
            "B_no_twin": "digital_twin",
            "B_no_evidence_analysis": "evidence_linked_investigation",
            "B_no_adaptive": "adaptive_recommendations",
        }
        full_b = set(get_configuration("B")["component_ids"])
        for variant_id, disabled in expected_disabled.items():
            variant = result["variants"][variant_id]
            self.assertEqual(variant["based_on"], "B")
            self.assertEqual(variant["disabled_component_ids"],
                             [disabled])
            self.assertEqual(set(variant["component_ids"]),
                             full_b - {disabled})
            # Shared baseline stays fully on in every variant.
            self.assertEqual(
                variant["shared_component_ids"],
                get_configuration("A")["component_ids"])
        json.dumps(result)

    def test_evidence_ablation_keeps_reconstruction(self):
        variant = ablation_configuration("B_no_evidence_analysis")
        self.assertIn("attack_reconstruction",
                      variant["component_ids"])

    def test_unknown_ablation_refused(self):
        with self.assertRaises(ValueError):
            ablation_configuration("B_no_rules")


class BaselineWeakeningTests(unittest.TestCase):
    def test_intact_baseline_not_flagged(self):
        result = baseline_weakening_check(get_configuration("A"))
        self.assertFalse(result["weakened"])
        self.assertEqual(result["flags"], [])

    def test_missing_standard_capabilities_flagged(self):
        weakened = copy.deepcopy(get_configuration("A"))
        weakened["components"] = [
            component for component in weakened["components"]
            if component["component_id"] not in
            ("correlation", "alerts", "manual_response",
             "monitoring_telemetry")]
        result = baseline_weakening_check(weakened)
        self.assertTrue(result["weakened"])
        self.assertEqual(
            set(result["missing_standard_components"]),
            {"monitoring_telemetry", "correlation", "alerts",
             "manual_response"})
        self.assertTrue(all(
            flag["flag"] == "baseline_weakening"
            for flag in result["flags"]))


class RulesHashTests(unittest.TestCase):
    def test_rules_hash_order_independent_and_version_sensitive(self):
        rules = [{"rule_id": "R-2", "version": 1},
                 {"rule_id": "R-1", "version": "3"}]
        self.assertEqual(rules_hash(rules),
                         rules_hash(list(reversed(rules))))
        changed = [{"rule_id": "R-2", "version": 2},
                   {"rule_id": "R-1", "version": "3"}]
        self.assertNotEqual(rules_hash(rules), rules_hash(changed))

    def test_unversioned_rules_refused(self):
        with self.assertRaises(ValueError):
            rules_hash([{"rule_id": "R-1"}])
        with self.assertRaises(ValueError):
            rules_hash(["R-1"])


class FairnessTests(unittest.TestCase):
    def test_fair_pair_passes(self):
        result = check_fairness(fair_pair())
        self.assertTrue(result["fair"], result["flags"])
        self.assertEqual(result["flags"], [])
        json.dumps(result)

    def test_expected_identifiers_enforced_when_supplied(self):
        result = check_fairness(
            fair_pair(), expected_dataset_hash=DATASET_HASH,
            expected_rules_hash=RULES_HASH,
            expected_infrastructure_id="PTI-01",
            expected_telemetry_ids=["wazuh", "suricata"])
        self.assertTrue(result["fair"], result["flags"])
        wrong = check_fairness(fair_pair(),
                               expected_dataset_hash="c" * 64)
        self.assertFalse(wrong["fair"])
        self.assertIn("same_dataset_hash", failed_checks(wrong))

    def test_different_dataset_or_rules_flagged(self):
        trials = [trial("A"), trial("B", dataset_hash="c" * 64)]
        result = check_fairness(trials)
        self.assertFalse(result["fair"])
        self.assertIn("same_dataset_hash", failed_checks(result))
        trials = [trial("A"), trial("B", rules_hash="d" * 64)]
        self.assertIn("same_rules_hash",
                      failed_checks(check_fairness(trials)))

    def test_different_infrastructure_or_telemetry_flagged(self):
        trials = [trial("A"), trial("B", infrastructure_id="PTI-02")]
        self.assertIn("same_infrastructure",
                      failed_checks(check_fairness(trials)))
        trials = [trial("A"), trial("B", telemetry_ids=["wazuh"])]
        self.assertIn("same_telemetry",
                      failed_checks(check_fairness(trials)))

    def test_missing_or_invalid_hash_flagged(self):
        trials = [trial("A"), trial("B", dataset_hash=None)]
        self.assertIn("same_dataset_hash",
                      failed_checks(check_fairness(trials)))
        trials = [trial("A", dataset_hash="not-a-hash"),
                  trial("B", dataset_hash="not-a-hash")]
        self.assertIn("same_dataset_hash",
                      failed_checks(check_fairness(trials)))

    def test_weakened_baseline_flagged_in_fairness(self):
        weakened = copy.deepcopy(get_configuration("A"))
        weakened["components"] = [
            component for component in weakened["components"]
            if component["component_id"] != "correlation"]
        trials = [trial("A", configuration=weakened), trial("B")]
        result = check_fairness(trials)
        self.assertFalse(result["fair"])
        self.assertIn("baseline_not_weakened", failed_checks(result))
        self.assertIn("shared_components_present",
                      failed_checks(result))

    def test_baseline_with_b_only_component_flagged(self):
        contaminated = copy.deepcopy(get_configuration("A"))
        contaminated["component_ids"].append("digital_twin")
        contaminated["components"] = []
        trials = [trial("A", configuration=contaminated), trial("B")]
        self.assertIn("baseline_not_contaminated",
                      failed_checks(check_fairness(trials)))

    def test_mixed_or_unlabelled_data_kind_flagged(self):
        trials = [trial("A"), trial("B", data_kind="lab")]
        self.assertIn("single_data_kind",
                      failed_checks(check_fairness(trials)))
        trials = [trial("A", data_kind=None), trial("B")]
        self.assertIn("single_data_kind",
                      failed_checks(check_fairness(trials)))

    def test_missing_side_and_strict_mode(self):
        result = check_fairness([trial("A")])
        self.assertFalse(result["fair"])
        self.assertIn("both_configurations_present",
                      failed_checks(result))
        with self.assertRaises(ValueError):
            check_fairness([trial("A")], strict=True)
        self.assertTrue(check_fairness(fair_pair(), strict=True)["fair"])

    def test_ablation_comparison_can_be_fair(self):
        trials = [trial("B"), trial("B_no_twin")]
        result = check_fairness(
            trials, left_configuration="B",
            right_configuration="B_no_twin")
        self.assertTrue(result["fair"], result["flags"])


class PairingTests(unittest.TestCase):
    def test_pairs_by_scenario_and_repetition(self):
        trials = [
            trial("B", repetition=2), trial("A", repetition=1),
            trial("B", repetition=1), trial("A", repetition=2),
            trial("A", scenario_id="SC-2"), trial("B", scenario_id="SC-2"),
        ]
        result = pair_trials(trials)
        self.assertTrue(result["all_paired"])
        self.assertEqual(result["complete_pair_count"], 3)
        self.assertEqual(
            [(p["scenario_id"], p["repetition"])
             for p in result["pairs"]],
            [("SC-1", 1), ("SC-1", 2), ("SC-2", 1)])

    def test_incomplete_and_duplicate_pairs_flagged(self):
        trials = [trial("A"), trial("A", trial_id="dup-a"),
                  trial("B", repetition=2)]
        result = pair_trials(trials)
        self.assertFalse(result["all_paired"])
        self.assertEqual(result["complete_pair_count"], 0)
        reasons = " ".join(
            reason for pair in result["incomplete_pairs"]
            for reason in pair["reasons"])
        self.assertIn("exactly one is needed", reasons)
        self.assertIn("no Configuration A trial", reasons)

    def test_unpairable_trial_reported_not_dropped(self):
        bad = trial("A", scenario_id="", repetition=0)
        result = pair_trials([bad, trial("B")])
        self.assertFalse(result["all_paired"])
        self.assertEqual(len(result["problems"]), 1)

    def test_each_analyst_has_own_pair(self):
        trials = fair_pair() + fair_pair(analyst_id="AN-2")
        result = pair_trials(trials)
        self.assertTrue(result["all_paired"])
        self.assertEqual(result["complete_pair_count"], 2)


class CounterbalanceTests(unittest.TestCase):
    def test_even_analysts_split_exactly(self):
        result = counterbalanced_analyst_order(
            ["AN-1", "AN-2", "AN-3", "AN-4"], seed=7)
        self.assertEqual(result["ab_count"], 2)
        self.assertEqual(result["ba_count"], 2)
        self.assertTrue(result["balanced"])

    def test_odd_analysts_differ_by_at_most_one(self):
        result = counterbalanced_analyst_order(
            ["AN-1", "AN-2", "AN-3", "AN-4", "AN-5"], seed=3)
        self.assertEqual(abs(result["ab_count"] - result["ba_count"]), 1)
        self.assertTrue(result["balanced"])

    def test_deterministic_for_same_seed(self):
        analysts = [f"AN-{index}" for index in range(8)]
        first = counterbalanced_analyst_order(analysts, seed=42)
        second = counterbalanced_analyst_order(analysts, seed=42)
        self.assertEqual(first, second)
        for assignment in first["assignments"]:
            self.assertIn(assignment["order"], (["A", "B"], ["B", "A"]))

    def test_duplicate_analysts_refused(self):
        with self.assertRaises(ValueError):
            counterbalanced_analyst_order(["AN-1", "AN-1"])


class ControlledVariableTests(unittest.TestCase):
    def test_record_marks_unrecorded_variables(self):
        record = controlled_variables_record(
            {"dataset_hash": DATASET_HASH, "custom_note": "kept"})
        self.assertFalse(record["all_controlled"])
        self.assertIn("rules_hash", record["uncontrolled"])
        self.assertTrue(
            record["variables"]["dataset_hash"]["controlled"])
        self.assertEqual(record["extra_variables"],
                         {"custom_note": "kept"})
        json.dumps(record)

    def test_deviations_flagged_with_reasons(self):
        expected = controlled_variables_record({
            "dataset_hash": DATASET_HASH,
            "rules_hash": RULES_HASH,
            "telemetry_ids": ["wazuh", "suricata"],
            "time_limit_seconds": 1800,
        })
        trials = [
            trial("A", controlled_variables={
                "time_limit_seconds": 1800}),
            trial("B", dataset_hash="c" * 64,
                  controlled_variables={}),
        ]
        result = flag_deviations(expected, trials)
        self.assertFalse(result["no_deviations"])
        flagged = {(d["trial_id"], d["variable"])
                   for d in result["deviations"]}
        # B ran a different dataset and recorded no time limit.
        self.assertIn((trials[1]["trial_id"], "dataset_hash"), flagged)
        self.assertIn((trials[1]["trial_id"], "time_limit_seconds"),
                      flagged)
        self.assertNotIn((trials[0]["trial_id"], "dataset_hash"),
                         flagged)
        json.dumps(result)

    def test_no_deviations_when_values_match(self):
        expected = {"dataset_hash": DATASET_HASH,
                    "infrastructure_id": "PTI-01"}
        result = flag_deviations(expected, fair_pair())
        self.assertTrue(result["no_deviations"])
        self.assertEqual(result["deviation_count"], 0)


class PlanTests(unittest.TestCase):
    def plan(self, **overrides):
        kwargs = {
            "repetitions": 2,
            "analysts": ["AN-1", "AN-2", "AN-3", "AN-4"],
            "seed": 7,
            "dataset_hash_value": DATASET_HASH,
            "rules_hash_value": RULES_HASH,
            "infrastructure_id": "PTI-01",
            "telemetry_ids": ["wazuh", "suricata"],
            "data_kind": "synthetic",
        }
        kwargs.update(overrides)
        return repeated_trials_plan(["SC-1", "SC-2"], **kwargs)

    def test_plan_pairs_repeats_and_counterbalances(self):
        plan = self.plan()
        # 2 scenarios x 2 repetitions x 4 analysts x 2 configurations.
        self.assertEqual(plan["trial_count"], 32)
        self.assertEqual(plan["pair_count"], 16)
        self.assertEqual(plan["counterbalance"]["ab_count"], 2)
        self.assertEqual(plan["counterbalance"]["ba_count"], 2)
        self.assertEqual(plan["warnings"], [])
        self.assertTrue(plan["fairness_identifiers"]["all_pinned"])
        # The planned trials themselves pass the fairness checks.
        fairness = check_fairness(plan["trials"])
        self.assertTrue(fairness["fair"], fairness["flags"])
        json.dumps(plan)

    def test_plan_order_matches_counterbalance(self):
        plan = self.plan()
        expected_order = {
            assignment["analyst_id"]: assignment["order"]
            for assignment in plan["counterbalance"]["assignments"]}
        for planned in plan["trials"]:
            order = expected_order[planned["analyst_id"]]
            self.assertEqual(
                order[planned["order_position"] - 1],
                planned["configuration_id"])
            self.assertEqual(planned["status"], "planned")

    def test_plan_is_deterministic(self):
        self.assertEqual(self.plan(), self.plan())

    def test_unpinned_plan_warns_instead_of_inventing(self):
        plan = repeated_trials_plan(
            ["SC-1"], repetitions=1, analysts=["AN-1"])
        self.assertFalse(plan["fairness_identifiers"]["all_pinned"])
        self.assertEqual(
            set(plan["fairness_identifiers"]["missing"]),
            {"dataset_hash", "rules_hash", "infrastructure_id",
             "telemetry_ids"})
        self.assertTrue(all(
            planned["dataset_hash"] is None
            for planned in plan["trials"]))
        warning_text = " ".join(plan["warnings"])
        self.assertIn("not pinned", warning_text)
        self.assertIn("one repetition", warning_text)
        self.assertIn("one analyst", warning_text)

    def test_ablation_plan_counterbalances_pair(self):
        plan = self.plan(configurations=("B", "B_no_adaptive"))
        fairness = check_fairness(
            plan["trials"], left_configuration="B",
            right_configuration="B_no_adaptive")
        self.assertTrue(fairness["fair"], fairness["flags"])

    def test_invalid_plan_inputs_refused(self):
        with self.assertRaises(ValueError):
            self.plan(repetitions=0)
        with self.assertRaises(ValueError):
            self.plan(dataset_hash_value="not-a-hash")
        with self.assertRaises(ValueError):
            self.plan(data_kind="guessed")
        with self.assertRaises(ValueError):
            repeated_trials_plan(["SC-1", "SC-1"], repetitions=2,
                                 analysts=["AN-1", "AN-2"])


if __name__ == "__main__":
    unittest.main()
