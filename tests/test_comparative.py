"""Comparative methodology tests. All records are fictional."""

import copy
import json
import unittest

from soc.comparative import (
    COMPONENT_CONFIG_VERSION,
    MODULE_IDS,
    ablation_configuration,
    ablation_configurations,
    ablation_matrix,
    baseline_weakening_check,
    check_component_config_comparison,
    check_fairness,
    component_config_hash,
    component_configurations,
    configuration_definitions,
    controlled_variables_record,
    counterbalanced_analyst_order,
    flag_deviations,
    get_component_configuration,
    get_configuration,
    pair_trials,
    repeated_trials_plan,
    rules_hash,
    telemetry_ids_hash,
    validate_component_config,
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

    def test_not_comparable_without_both_sides_or_one_kind(self):
        # QA D4: comparable must be False, not just fair False,
        # when there is nothing to compare or kinds are mixed.
        single = check_fairness([trial("A")])
        self.assertFalse(single["comparable"], single["flags"])
        self.assertTrue(single["incomparable"])
        self.assertTrue(single["incomparable_reasons"])
        mixed = check_fairness(
            [trial("A"), trial("B", data_kind="lab")])
        self.assertFalse(mixed["comparable"], mixed["flags"])
        self.assertTrue(mixed["incomparable"])
        unlabelled = check_fairness(
            [trial("A", data_kind=None), trial("B")])
        self.assertFalse(unlabelled["comparable"])
        different_infra = check_fairness(
            [trial("A"), trial("B", infrastructure_id="PTI-02")])
        self.assertFalse(different_infra["comparable"],
                         different_infra["flags"])
        unpaired = check_fairness(
            [trial("A"), trial("B", repetition=2)])
        self.assertFalse(unpaired["comparable"],
                         unpaired["flags"])
        self.assertTrue(check_fairness(fair_pair())["comparable"])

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


class ComponentConfigurationTests(unittest.TestCase):
    def test_five_cumulative_configs_as_versioned_data(self):
        result = component_configurations()
        self.assertEqual(
            result["configuration_ids"],
            ["conventional_siem", "unified_evidence",
             "digital_twin", "adaptive_defense",
             "complete_framework"])
        self.assertEqual(result["config_version"],
                         COMPONENT_CONFIG_VERSION)
        # Enabled counts grow 5 -> 8 -> 10 -> 11 -> 12 and each
        # configuration is a superset of the previous one.
        counts = []
        previous = set()
        for config_id in result["configuration_ids"]:
            config = result["configurations"][config_id]
            self.assertEqual(set(config["modules"]), set(MODULE_IDS))
            self.assertTrue(all(
                isinstance(toggle, bool)
                for toggle in config["modules"].values()))
            self.assertEqual(config["config_version"],
                             COMPONENT_CONFIG_VERSION)
            self.assertEqual(
                config["config_hash"],
                component_config_hash(config_id, config["modules"]))
            enabled = set(config["enabled_module_ids"])
            self.assertTrue(previous < enabled or not previous)
            previous = enabled
            counts.append(len(enabled))
        self.assertEqual(counts, [5, 8, 10, 11, 12])
        json.dumps(result)

    def test_endpoints_match_a_and_b(self):
        self.assertEqual(
            get_component_configuration("conventional_siem")[
                "component_ids"],
            get_configuration("A")["component_ids"])
        self.assertEqual(
            get_component_configuration("complete_framework")[
                "component_ids"],
            get_configuration("B")["component_ids"])
        # get_configuration resolves the new ids too.
        self.assertEqual(
            get_configuration("unified_evidence")["config_id"],
            "unified_evidence")

    def test_hash_detects_toggle_edit_and_version_refused(self):
        config = get_component_configuration("digital_twin")
        edited = copy.deepcopy(config)
        edited["modules"]["digital_twin"] = False
        validation = validate_component_config(edited)
        self.assertFalse(validation["valid"])
        self.assertTrue(any("hash" in error
                            for error in validation["errors"]))
        self.assertTrue(validate_component_config(config)["valid"])
        with self.assertRaises(ValueError):
            get_component_configuration("digital_twin",
                                        version="0.0.1")
        with self.assertRaises(ValueError):
            get_component_configuration("everything")

    def test_mislabelled_canonical_config_invalid(self):
        # QA D3: editing toggles and recomputing the hash does
        # not make a config the canonical one it is labelled as.
        fake = get_component_configuration("conventional_siem")
        fake["modules"]["digital_twin"] = True
        fake["config_hash"] = component_config_hash(
            "conventional_siem", fake["modules"])
        validation = validate_component_config(fake)
        self.assertFalse(validation["valid"])
        self.assertTrue(any("canonical" in error
                            and "digital_twin" in error
                            for error in validation["errors"]),
                        validation["errors"])
        result = check_component_config_comparison(
            fake, "complete_framework",
            left_context={"dataset_hash": DATASET_HASH,
                          "rules_hash": RULES_HASH,
                          "telemetry_ids": ["wazuh", "suricata"]},
            right_context={"dataset_hash": DATASET_HASH,
                           "rules_hash": RULES_HASH,
                           "telemetry_ids": ["wazuh", "suricata"]})
        self.assertTrue(result["incomparable"], result["flags"])
        # Conflicting identities are invalid even when one side
        # names a non-canonical variant.
        conflicted = get_component_configuration(
            "conventional_siem")
        conflicted["config_id"] = "conventional_siem_with_twin"
        conflicted["modules"]["digital_twin"] = True
        conflicted["config_hash"] = component_config_hash(
            "conventional_siem_with_twin", conflicted["modules"])
        self.assertFalse(
            validate_component_config(conflicted)["valid"])
        # The same toggles under a non-canonical id alone are a
        # legitimate variant and still validate.
        variant = dict(conflicted)
        variant["configuration_id"] = "conventional_siem_with_twin"
        self.assertTrue(validate_component_config(variant)["valid"])

    def test_shared_module_off_is_weakening_not_ablation(self):
        config = get_component_configuration("complete_framework")
        weakened = copy.deepcopy(config)
        weakened["modules"]["correlation"] = False
        weakened["config_hash"] = component_config_hash(
            "complete_framework", weakened["modules"])
        validation = validate_component_config(weakened)
        self.assertFalse(validation["valid"])
        self.assertTrue(validation["weakened"])
        check = baseline_weakening_check(weakened)
        self.assertTrue(check["weakened"])
        self.assertEqual(check["missing_standard_components"],
                         ["correlation"])

    def test_ablation_matrix_leave_one_out_and_add_one_in(self):
        matrix = ablation_matrix(mode="both")
        # 7 added modules, each way: 14 rows.
        self.assertEqual(matrix["row_count"], 14)
        leave = [row for row in matrix["rows"]
                 if row["mode"] == "leave_one_out"]
        add = [row for row in matrix["rows"]
               if row["mode"] == "add_one_in"]
        self.assertEqual(len(leave), 7)
        self.assertEqual(len(add), 7)
        for row in leave:
            modules = row["configuration"]["modules"]
            self.assertFalse(modules[row["changed_module_id"]])
            # Exactly one module off vs the complete framework,
            # and every shared module still on.
            self.assertEqual(
                sum(modules.values()), 11)
            self.assertTrue(validate_component_config(
                row["configuration"])["valid"])
        for row in add:
            modules = row["configuration"]["modules"]
            self.assertTrue(modules[row["changed_module_id"]])
            self.assertEqual(sum(modules.values()), 6)
        json.dumps(matrix)
        with self.assertRaises(ValueError):
            ablation_matrix(mode="everything_off")


class ComponentComparisonFairnessTests(unittest.TestCase):
    def context(self, **overrides):
        context = {
            "dataset_hash": DATASET_HASH,
            "rules_hash": RULES_HASH,
            "telemetry_ids": ["wazuh", "suricata"],
        }
        context.update(overrides)
        return context

    def test_same_hashes_comparable(self):
        result = check_component_config_comparison(
            "conventional_siem", "complete_framework",
            left_context=self.context(),
            right_context=self.context())
        self.assertTrue(result["comparable"], result["flags"])
        self.assertFalse(result["incomparable"])
        self.assertEqual(len(result["differing_module_ids"]), 7)
        # Telemetry ids were hashed for the comparison.
        self.assertEqual(
            result["contexts"]["left"]["telemetry_hash"],
            telemetry_ids_hash(["suricata", "wazuh"]))
        json.dumps(result)

    def test_differing_or_missing_hashes_incomparable(self):
        for overrides in (
                {"dataset_hash": "c" * 64},
                {"rules_hash": "d" * 64},
                {"telemetry_hash": "e" * 64},
                {"telemetry_ids": ["wazuh"]},
                {"dataset_hash": None},
                {"rules_hash": "not-a-hash"}):
            right = self.context(**overrides)
            if "telemetry_hash" in overrides:
                right.pop("telemetry_ids")
            result = check_component_config_comparison(
                "unified_evidence", "digital_twin",
                left_context=self.context(), right_context=right)
            self.assertFalse(result["comparable"], overrides)
            self.assertTrue(result["incomparable"])
            self.assertTrue(result["incomparable_reasons"])

    def test_weakened_baseline_incomparable(self):
        weakened = get_component_configuration("conventional_siem")
        weakened["modules"]["alerts"] = False
        weakened["config_hash"] = component_config_hash(
            "conventional_siem", weakened["modules"])
        result = check_component_config_comparison(
            weakened, "unified_evidence",
            left_context=self.context(),
            right_context=self.context())
        self.assertTrue(result["incomparable"])
        self.assertEqual(len(result["baseline_weakening"]), 1)
        self.assertEqual(
            result["baseline_weakening"][0]["side"], "left")

    def test_fairness_flags_telemetry_hash_mismatch(self):
        telemetry_hash = telemetry_ids_hash(["wazuh", "suricata"])
        trials = [
            trial("conventional_siem",
                  telemetry_hash=telemetry_hash),
            trial("complete_framework",
                  telemetry_hash=telemetry_hash),
        ]
        result = check_fairness(
            trials, left_configuration="conventional_siem",
            right_configuration="complete_framework")
        self.assertTrue(result["fair"], result["flags"])
        self.assertTrue(result["comparable"])
        trials[1]["telemetry_hash"] = "f" * 64
        result = check_fairness(
            trials, left_configuration="conventional_siem",
            right_configuration="complete_framework")
        self.assertFalse(result["fair"])
        self.assertIn("same_telemetry_hash", failed_checks(result))
        self.assertTrue(result["incomparable"])
        self.assertTrue(result["incomparable_reasons"])

    def test_fairness_flags_mislabelled_component_config(self):
        # Labelled unified_evidence but the twin module also ran.
        config = get_component_configuration("unified_evidence")
        config["modules"]["digital_twin"] = True
        config["config_hash"] = component_config_hash(
            "unified_evidence", config["modules"])
        trials = [
            trial("conventional_siem"),
            trial("unified_evidence", configuration=config),
        ]
        result = check_fairness(
            trials, left_configuration="conventional_siem",
            right_configuration="unified_evidence")
        self.assertFalse(result["fair"])
        self.assertIn("component_config_valid",
                      failed_checks(result))
        self.assertTrue(result["incomparable"])

    def test_fairness_retains_baseline_weakening_detection(self):
        weakened = get_component_configuration("conventional_siem")
        weakened["modules"]["manual_response"] = False
        weakened["config_hash"] = component_config_hash(
            "conventional_siem", weakened["modules"])
        trials = [
            trial("conventional_siem", configuration=weakened),
            trial("adaptive_defense"),
        ]
        result = check_fairness(
            trials, left_configuration="conventional_siem",
            right_configuration="adaptive_defense")
        self.assertIn("baseline_not_weakened",
                      failed_checks(result))
        self.assertTrue(result["incomparable"])


if __name__ == "__main__":
    unittest.main()
