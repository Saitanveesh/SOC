"""Integrity tests: protocol freezing/outcomes, fair ablation
comparison, and independent verification of the statistics.

Reference values are hand/textbook values, worked in the comments
and in docs/statistics-verification.md -- not copied from the
code under test. The paired-t fixture is the classic "sleep"
data (extra hours of sleep, two drugs, 10 subjects) as printed by
R's t.test(paired=TRUE): |t| = 4.0621 on df = 9, p = 0.002833.
All trial/protocol records here are fictional.
"""

import json
import math
import unittest
from fractions import Fraction

import helpers  # noqa: F401  (path setup)
from soc.comparative import (
    COMPONENT_CONFIGURATION_IDS,
    MODULE_IDS,
    STANDARD_BASELINE_COMPONENTS,
    ablation_matrix,
    check_component_config_comparison,
    check_fairness,
    component_configurations,
    get_component_configuration,
    get_configuration,
    pair_trials,
    repeated_trials_plan,
    telemetry_ids_hash,
    validate_component_config,
)
from soc.methodology_metrics import (
    analyst_decision_consistency,
    estimate_sample_size,
)
from soc.research_protocol import ProtocolGateError, ResearchProtocol
from soc.statistics_engine import (
    ablation_comparison,
    cohen_dz,
    cohen_kappa,
    describe,
    mean_ci,
    normal_ppf,
    paired_t_test,
    percentile,
    sample_size_estimate,
    sign_test,
    t_cdf,
    t_ppf,
    wilcoxon_signed_rank,
)

AT = "2027-01-02T10:00:00+00:00"
DATASET_HASH = "a" * 64
RULES_HASH = "b" * 64
TELEMETRY = ["suricata", "wazuh"]
CONTEXT = {
    "dataset_hash": DATASET_HASH,
    "rules_hash": RULES_HASH,
    "telemetry_ids": TELEMETRY,
}

PRIMARY = {
    "outcome_id": "time_to_verdict",
    "label": "Time to analyst verdict",
    "measure": "median minutes from alert to verdict",
    "unit": "minutes",
    "direction": "lower_is_better",
}
SECONDARY = [
    {
        "outcome_id": "false_positive_rate",
        "label": "False positive rate",
        "measure": "share of alerts closed as benign",
        "direction": "lower_is_better",
    },
    {
        "outcome_id": "analyst_confidence",
        "label": "Analyst confidence",
        "measure": "mean 1-5 confidence rating",
        "direction": "higher_is_better",
    },
]


def make_protocol(content=None):
    return ResearchProtocol(
        "protocol-integrity", "Integrity protocol",
        content if content is not None else {"objective": "compare"},
        created_by="researcher", at=AT)


def declared_protocol():
    protocol = make_protocol()
    protocol.declare_outcomes(PRIMARY, SECONDARY,
                              declared_by="researcher", at=AT)
    plan = sample_size_estimate(pilot_sd=10.0, effect_size=5.0)
    protocol.record_sample_size_plan(plan, recorded_by="researcher",
                                     at=AT)
    return protocol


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
        "telemetry_ids": list(TELEMETRY),
        "data_kind": "synthetic",
    }
    record.update(overrides)
    return record


# -- 1. protocol freezing + primary outcome -----------------------------------


class OutcomeDeclarationTests(unittest.TestCase):
    def test_single_primary_and_labelled_secondary(self):
        protocol = declared_protocol()
        declaration = protocol.outcome_declaration()
        self.assertTrue(declaration["declared"])
        self.assertEqual(declaration["primary_outcome_id"],
                         "time_to_verdict")
        self.assertEqual(declaration["primary"]["role"], "primary")
        self.assertEqual(
            [o["role"] for o in declaration["secondary"]],
            ["secondary", "secondary"])
        self.assertEqual(declaration["secondary_outcome_ids"],
                         ["false_positive_rate", "analyst_confidence"])

    def test_two_primary_outcomes_refused(self):
        protocol = make_protocol()
        with self.assertRaises(ValueError):
            protocol.declare_outcomes([PRIMARY, SECONDARY[0]],
                                      declared_by="researcher")

    def test_primary_also_secondary_refused(self):
        protocol = make_protocol()
        with self.assertRaises(ValueError):
            protocol.declare_outcomes(PRIMARY, [PRIMARY],
                                      declared_by="researcher")

    def test_secondary_without_primary_refused_in_content(self):
        with self.assertRaises(ValueError):
            make_protocol({"secondary_outcomes": SECONDARY})

    def test_declaration_in_constructor_content_is_pinned(self):
        protocol = make_protocol({
            "primary_outcome": PRIMARY,
            "secondary_outcomes": SECONDARY,
        })
        record = protocol.freeze(
            approver="instructor", at=AT,
            require_primary_outcome=True)
        self.assertEqual(record["primary_outcome_id"],
                         "time_to_verdict")
        # Outcome declared; only the sample-size warning remains.
        self.assertEqual(len(record["declaration_warnings"]), 1)
        self.assertIn("sample-size",
                      record["declaration_warnings"][0])

    def test_strict_freeze_refuses_without_declaration(self):
        protocol = make_protocol()
        with self.assertRaises(ProtocolGateError) as caught:
            protocol.freeze(approver="instructor", at=AT,
                            require_primary_outcome=True,
                            require_sample_size_plan=True)
        self.assertEqual(len(caught.exception.blockers), 2)
        self.assertEqual(protocol.status, "draft")
        # Declaring first makes the same strict freeze pass.
        protocol.declare_outcomes(PRIMARY, SECONDARY,
                                  declared_by="researcher", at=AT)
        protocol.record_sample_size_plan(
            sample_size_estimate(standardized_effect=0.5),
            recorded_by="researcher", at=AT)
        record = protocol.freeze(
            approver="instructor", at=AT,
            require_primary_outcome=True,
            require_sample_size_plan=True)
        self.assertEqual(record["sample_size_required_n"], 32)
        self.assertIsNotNone(record["outcome_declaration_hash"])
        self.assertIsNotNone(record["sample_size_plan_hash"])

    def test_unstrict_freeze_flags_missing_declaration(self):
        protocol = make_protocol()
        record = protocol.freeze(approver="instructor", at=AT)
        self.assertIsNone(record["primary_outcome_id"])
        self.assertEqual(len(record["declaration_warnings"]), 2)

    def test_declare_after_freeze_blocked_and_flagged(self):
        protocol = declared_protocol()
        protocol.freeze(approver="instructor", at=AT)
        with self.assertRaises(ProtocolGateError):
            protocol.declare_outcomes(SECONDARY[0], [],
                                      declared_by="researcher", at=AT)
        self.assertEqual(
            protocol.outcome_declaration()["primary_outcome_id"],
            "time_to_verdict")
        flags = protocol.deviation_flags()
        self.assertEqual(
            [f["flag"] for f in flags],
            ["outcome_declaration_after_freeze_attempt"])

    def test_outcome_switching_via_amend_flagged_and_gated(self):
        protocol = declared_protocol()
        protocol.freeze(approver="instructor", at=AT)
        # Promote a secondary outcome to primary after the freeze.
        protocol.amend(
            {"primary_outcome": SECONDARY[0],
             "secondary_outcomes": [SECONDARY[1]]},
            changed_by="researcher", reason="looks better", at=AT)
        self.assertEqual(protocol.status, "pending_reapproval")
        flags = protocol.deviation_flags()
        self.assertEqual([f["flag"] for f in flags],
                         ["outcome_switching"])
        self.assertIn("promoted", flags[0]["detail"])
        self.assertTrue(any("outcome_switching" in blocker
                            for blocker in protocol.final_blockers()))
        # Re-approval without acknowledgement is refused.
        with self.assertRaises(ProtocolGateError):
            protocol.approve(approver="instructor", at=AT)
        self.assertEqual(protocol.status, "pending_reapproval")
        # Explicit acknowledgement re-approves; the flag stays.
        approval = protocol.approve(
            approver="instructor", at=AT,
            acknowledge_deviations=True)
        self.assertEqual(protocol.status, "approved")
        self.assertEqual(
            approval["acknowledged_deviations"][0]["flag"],
            "outcome_switching")
        flags = protocol.deviation_flags()
        self.assertTrue(flags[0]["acknowledged"])
        self.assertEqual(flags[0]["acknowledged_by"], "instructor")

    def test_secondary_change_flagged_primary_unchanged(self):
        protocol = declared_protocol()
        protocol.freeze(approver="instructor", at=AT)
        protocol.amend({"secondary_outcomes": [SECONDARY[0]]},
                       changed_by="researcher", reason="trim", at=AT)
        self.assertEqual(
            [f["flag"] for f in protocol.deviation_flags()],
            ["secondary_outcome_change"])

    def test_generic_amend_needs_no_acknowledgement(self):
        protocol = declared_protocol()
        protocol.freeze(approver="instructor", at=AT)
        protocol.amend({"objective": "clarified"},
                       changed_by="researcher", reason="wording",
                       at=AT)
        self.assertEqual(protocol.deviation_flags(), [])
        protocol.approve(approver="instructor", at=AT)
        self.assertEqual(protocol.status, "approved")

    def test_reported_outcome_checks(self):
        protocol = declared_protocol()
        ok = protocol.check_reported_outcome("time_to_verdict")
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["declared_role"], "primary")
        switched = protocol.check_reported_outcome(
            "false_positive_rate", claimed_role="primary")
        self.assertFalse(switched["ok"])
        self.assertTrue(switched["outcome_switching"])
        self.assertEqual(switched["declared_role"], "secondary")
        unregistered = protocol.check_reported_outcome("uptime")
        self.assertTrue(unregistered["outcome_switching"])
        self.assertEqual(unregistered["declared_role"],
                         "unregistered")
        secondary = protocol.check_reported_outcome(
            "analyst_confidence", claimed_role="secondary")
        self.assertTrue(secondary["ok"])
        with self.assertRaises(ProtocolGateError):
            protocol.check_reported_outcome(
                "false_positive_rate", strict=True)

    def test_sample_size_plan_recorded_with_assumptions(self):
        protocol = declared_protocol()
        plan = protocol.sample_size_plan()
        self.assertEqual(plan["required_n"], 32)
        self.assertEqual(plan["design"], "paired")
        self.assertEqual(plan["alpha"], 0.05)
        self.assertEqual(plan["power"], 0.80)
        self.assertEqual(plan["pilot_sd"], 10.0)
        self.assertEqual(plan["effect_size"], 5.0)
        self.assertTrue(plan["assumptions"])
        state = protocol.to_dict()
        json.dumps(state)  # public state stays JSON-serializable
        self.assertEqual(state["sample_size_plan"]["required_n"], 32)
        self.assertTrue(
            state["outcome_declaration"]["declared"])

    def test_sample_size_plan_needs_pilot_basis_and_assumptions(self):
        protocol = make_protocol()
        base = {"required_n": 32, "design": "paired", "alpha": 0.05,
                "power": 0.8, "effect_size": 5.0,
                "assumptions": ["pilot variance carries over"]}
        with self.assertRaises(ValueError):  # no pilot basis
            protocol.record_sample_size_plan(
                base, recorded_by="researcher")
        with self.assertRaises(ValueError):  # no assumptions
            protocol.record_sample_size_plan(
                {**base, "pilot_sd": 10.0, "assumptions": []},
                recorded_by="researcher")
        recorded = protocol.record_sample_size_plan(
            {**base, "pilot_sd": 10.0}, recorded_by="researcher")
        self.assertEqual(recorded["required_n"], 32)

    def test_sample_size_change_after_freeze_flagged(self):
        protocol = declared_protocol()
        protocol.freeze(approver="instructor", at=AT)
        with self.assertRaises(ProtocolGateError):
            protocol.record_sample_size_plan(
                sample_size_estimate(standardized_effect=0.8),
                recorded_by="researcher", at=AT)
        new_plan = sample_size_estimate(standardized_effect=0.8)
        protocol.amend({"sample_size_plan": new_plan},
                       changed_by="researcher", reason="resize",
                       at=AT)
        flags = [f["flag"] for f in protocol.deviation_flags()]
        self.assertIn("sample_size_plan_change", flags)
        with self.assertRaises(ProtocolGateError):
            protocol.approve(approver="instructor", at=AT)


# -- 2. fair baseline + component-level evaluation -----------------------------


class ComponentConfigurationTests(unittest.TestCase):
    def test_five_cumulative_configurations(self):
        self.assertEqual(
            COMPONENT_CONFIGURATION_IDS,
            ("conventional_siem", "unified_evidence", "digital_twin",
             "adaptive_defense", "complete_framework"))
        configs = component_configurations()["configurations"]
        previous = set()
        hashes = set()
        for config_id in COMPONENT_CONFIGURATION_IDS:
            config = configs[config_id]
            enabled = set(config["enabled_module_ids"])
            self.assertTrue(previous <= enabled, config_id)
            self.assertTrue(
                set(STANDARD_BASELINE_COMPONENTS) <= enabled)
            self.assertEqual(set(config["modules"]), set(MODULE_IDS))
            self.assertTrue(validate_component_config(config)["valid"])
            hashes.add(config["config_hash"])
            previous = enabled
        self.assertEqual(len(hashes), 5)
        self.assertEqual(previous, set(MODULE_IDS))

    def test_adjacent_and_end_to_end_pairs_comparable(self):
        ids = list(COMPONENT_CONFIGURATION_IDS)
        pairs = list(zip(ids, ids[1:])) + [(ids[0], ids[-1])]
        for left, right in pairs:
            result = check_component_config_comparison(
                left, right, left_context=CONTEXT,
                right_context=CONTEXT)
            self.assertTrue(result["comparable"], (left, right))
            self.assertTrue(result["differing_module_ids"])
            trials = [trial(left), trial(right)]
            fairness = check_fairness(
                trials, left_configuration=left,
                right_configuration=right)
            self.assertTrue(fairness["comparable"], (left, right))
            self.assertTrue(fairness["fair"], (left, right))
            pairing = pair_trials(trials, left_configuration=left,
                                  right_configuration=right)
            self.assertTrue(pairing["all_paired"])

    def test_incomparable_when_hashes_differ_or_missing(self):
        for field, other in (
                ("dataset_hash", "c" * 64),
                ("rules_hash", "d" * 64),
                ("telemetry_ids", ["wazuh"])):
            changed = {**CONTEXT, field: other}
            result = check_component_config_comparison(
                "conventional_siem", "complete_framework",
                left_context=CONTEXT, right_context=changed)
            self.assertTrue(result["incomparable"], field)
        missing = check_component_config_comparison(
            "conventional_siem", "complete_framework",
            left_context=CONTEXT, right_context={})
        self.assertTrue(missing["incomparable"])
        self.assertEqual(len(missing["incomparable_reasons"]), 3)
        # Same through trial-level fairness gating.
        trials = [trial("conventional_siem"),
                  trial("complete_framework", rules_hash="d" * 64)]
        fairness = check_fairness(
            trials, left_configuration="conventional_siem",
            right_configuration="complete_framework")
        self.assertTrue(fairness["incomparable"])

    def test_telemetry_hash_mismatch_incomparable(self):
        trials = [
            trial("A", telemetry_hash=telemetry_ids_hash(TELEMETRY)),
            trial("B", telemetry_hash=telemetry_ids_hash(["wazuh"])),
        ]
        self.assertTrue(check_fairness(trials)["incomparable"])

    def test_ablation_matrix_end_to_end(self):
        matrix = ablation_matrix(mode="both")
        self.assertEqual(matrix["row_count"], 14)
        self.assertEqual(matrix["warnings"], [])
        for row in matrix["rows"]:
            config = row["configuration"]
            self.assertTrue(validate_component_config(config)["valid"],
                            row["row_id"])
            # Row id alone resolves to the same configuration/hash.
            resolved = get_configuration(row["row_id"])
            self.assertEqual(resolved["config_hash"],
                             row["config_hash"])
            self.assertEqual(resolved["modules"], config["modules"])
            base_id = row["base_config_id"]
            result = check_component_config_comparison(
                base_id, row["row_id"], left_context=CONTEXT,
                right_context=CONTEXT)
            self.assertTrue(result["comparable"], row["row_id"])
            self.assertEqual(result["differing_module_ids"],
                             [row["changed_module_id"]])
            # Trials labelled with the row id alone pair and pass
            # fairness against the base.
            trials = [trial(base_id), trial(row["row_id"])]
            fairness = check_fairness(
                trials, left_configuration=base_id,
                right_configuration=row["row_id"])
            self.assertTrue(fairness["comparable"], row["row_id"])
            plan = repeated_trials_plan(
                ["SC-1"], repetitions=1, analysts=["AN-1", "AN-2"],
                configurations=(base_id, row["row_id"]),
                dataset_hash_value=DATASET_HASH,
                rules_hash_value=RULES_HASH,
                infrastructure_id="PTI-01",
                telemetry_ids=TELEMETRY, data_kind="synthetic")
            self.assertEqual(plan["pair_count"], 2)

    def test_leave_one_out_on_baseline_warns_empty(self):
        matrix = ablation_matrix(base_config_id="conventional_siem")
        self.assertEqual(matrix["row_count"], 0)
        self.assertTrue(matrix["warnings"])

    def test_b_labelled_but_baseline_components_incomparable(self):
        # Regression: an A-vs-A run labelled A-vs-B used to pass.
        trials = [trial("A"),
                  trial("B", component_ids=list(
                      STANDARD_BASELINE_COMPONENTS))]
        result = check_fairness(trials)
        self.assertTrue(result["incomparable"])
        self.assertFalse(result["fair"])
        trials = [trial("conventional_siem"),
                  trial("complete_framework",
                        component_ids=list(
                            STANDARD_BASELINE_COMPONENTS))]
        result = check_fairness(
            trials, left_configuration="conventional_siem",
            right_configuration="complete_framework")
        self.assertTrue(result["incomparable"])

    def test_supplied_config_id_must_match_label(self):
        # Regression: ablation label + complete config used to pass.
        row_id = "complete_framework_without_digital_twin"
        trials = [trial("complete_framework"),
                  trial(row_id, configuration=
                        get_component_configuration(
                            "complete_framework"))]
        result = check_fairness(
            trials, left_configuration="complete_framework",
            right_configuration=row_id)
        self.assertTrue(result["incomparable"])

    def test_duplicate_trial_ids_incomparable(self):
        trials = [trial("A", trial_id="dup"), trial("B"),
                  trial("A", scenario_id="SC-2", trial_id="dup"),
                  trial("B", scenario_id="SC-2")]
        result = check_fairness(trials)
        self.assertFalse(result["fair"])
        self.assertTrue(result["incomparable"])

    def test_weakened_baseline_incomparable(self):
        weakened = [c for c in STANDARD_BASELINE_COMPONENTS
                    if c != "manual_response"]
        trials = [trial("A", component_ids=weakened), trial("B")]
        self.assertTrue(check_fairness(trials)["incomparable"])


# -- 3. independent verification of statistical calculations -------------------

# Sleep data: extra hours, drug 1 vs drug 2, 10 subjects.
SLEEP_1 = [0.7, -1.6, -0.2, -1.2, -0.1, 3.4, 3.7, 0.8, 0.0, 2.0]
SLEEP_2 = [1.9, 0.8, 1.1, 0.1, -0.1, 4.4, 5.5, 1.6, 4.6, 3.4]
CLASSIC = [2, 4, 4, 4, 5, 5, 7, 9]  # mean 5, SS 32, sample var 32/7


class DistributionTests(unittest.TestCase):
    def test_t_table_values(self):
        # Standard t table: t(0.975, df) critical values.
        for df, crit in ((4, 2.776445), (7, 2.364624),
                         (9, 2.262157), (10, 2.228139),
                         (30, 2.042272)):
            self.assertAlmostEqual(t_ppf(0.975, df), crit, places=6)
            self.assertAlmostEqual(t_cdf(crit, df), 0.975, places=6)
        self.assertEqual(t_cdf(0.0, 5), 0.5)
        self.assertAlmostEqual(t_cdf(-1.5, 12),
                               1.0 - t_cdf(1.5, 12), places=12)

    def test_t_ppf_heavy_tail_not_capped(self):
        # df=1 is Cauchy: quantile = tan(pi*(p-1/2)); p=0.9999
        # gives 3183.099, far beyond a fixed +/-1000 bracket.
        self.assertAlmostEqual(
            t_ppf(0.9999, 1), math.tan(math.pi * 0.4999), places=6)
        self.assertAlmostEqual(t_ppf(0.0001, 1),
                               -math.tan(math.pi * 0.4999), places=6)

    def test_normal_ppf_table_values(self):
        self.assertAlmostEqual(normal_ppf(0.975), 1.959964, places=6)
        self.assertAlmostEqual(normal_ppf(0.80), 0.841621, places=6)
        self.assertAlmostEqual(normal_ppf(0.5), 0.0, places=12)

    def test_percentile_type7(self):
        values = list(range(1, 11))
        self.assertEqual(percentile(values, 25), 3.25)
        self.assertEqual(percentile(values, 50), 5.5)
        self.assertAlmostEqual(percentile(values, 90), 9.1)
        with self.assertRaises(ValueError):
            percentile([1.0, float("nan")], 50)


class PairedTestVerificationTests(unittest.TestCase):
    def test_sleep_paired_t_textbook(self):
        # Differences (drug2-drug1): mean 1.58, SD 1.229995,
        # t = 1.58/(1.229995/sqrt(10)) = 4.062128, df 9,
        # two-sided p = 0.002833 (R t.test paired, sign flipped).
        result = paired_t_test(SLEEP_1, SLEEP_2)
        self.assertAlmostEqual(result["mean_difference"], 1.58)
        self.assertAlmostEqual(result["sd_difference"], 1.229995,
                               places=6)
        self.assertAlmostEqual(result["t_statistic"], 4.062128,
                               places=6)
        self.assertEqual(result["df"], 9)
        self.assertAlmostEqual(result["p_value"], 0.002833,
                               places=6)

    def test_paired_t_p_value_no_cancellation(self):
        # t = 300 on df 9: true p ~ 2.6e-19, not 0.0.
        result = paired_t_test([0] * 10, [10.1, 9.9] * 5)
        self.assertGreater(result["p_value"], 0.0)
        self.assertLess(result["p_value"], 1e-18)

    def test_cohen_dz_hand_values(self):
        # Sleep: dz = 1.58/1.229995 = 1.284558.
        diffs = [b - a for a, b in zip(SLEEP_1, SLEEP_2)]
        self.assertAlmostEqual(cohen_dz(diffs)["value"], 1.284558,
                               places=6)
        # [2,1,3,2,3]: mean 2.2, SD sqrt(0.7), dz = 2.629503.
        self.assertAlmostEqual(cohen_dz([2, 1, 3, 2, 3])["value"],
                               2.2 / math.sqrt(0.7), places=12)

    def test_mean_ci_hand_value(self):
        # t(0.975,7)=2.364624, SE=sqrt(32/7)/sqrt(8)=0.755929,
        # margin 1.787488, CI [3.212512, 6.787488].
        ci = mean_ci(CLASSIC)
        self.assertAlmostEqual(ci["t_critical"], 2.364624, places=6)
        self.assertAlmostEqual(ci["margin"], 1.787488, places=6)
        self.assertAlmostEqual(ci["low"], 3.212512, places=6)
        self.assertAlmostEqual(ci["high"], 6.787488, places=6)

    def test_wilcoxon_hand_values(self):
        # Diffs [3,-1,4,2,5]: ranks 3,1,4,2,5; W+ = 14, W- = 1.
        # Subsets of {1,2,3,4,5} summing <= 1: {} and {1} -> 2/32,
        # two-sided p = 0.125. Rank-biserial = 13/15.
        result = wilcoxon_signed_rank(differences=[3, -1, 4, 2, 5])
        self.assertEqual(result["w_plus"], 14)
        self.assertEqual(result["w_minus"], 1)
        self.assertEqual(result["p_value"], 0.125)
        self.assertAlmostEqual(result["rank_biserial_correlation"],
                               float(Fraction(13, 15)))
        # Ties [1,1,-1,2]: average ranks 2,2,2,4; W+ = 8, W- = 2.
        # Subsets of {2,2,2,4} summing <= 2: {} + three {2} = 4/16,
        # two-sided p = 0.5.
        tied = wilcoxon_signed_rank(differences=[1, 1, -1, 2])
        self.assertEqual(tied["w_plus"], 8)
        self.assertEqual(tied["w_minus"], 2)
        self.assertEqual(tied["p_value"], 0.5)
        # Sleep: 9 positive, 1 zero excluded, W+ = 45, exact
        # p = 2/2^9 = 0.00390625.
        sleep = wilcoxon_signed_rank(SLEEP_1, SLEEP_2)
        self.assertEqual(sleep["zero_differences_excluded"], 1)
        self.assertEqual(sleep["w_plus"], 45)
        self.assertEqual(sleep["p_value"], 2 / 512)
        self.assertEqual(sleep["rank_biserial_correlation"], 1.0)

    def test_sign_test_hand_values(self):
        # 9 positive / 1 negative: p = 2*(C(10,0)+C(10,1))/1024.
        result = sign_test(differences=[1] * 9 + [-1])
        self.assertEqual(result["p_value"], float(Fraction(22, 1024)))
        sleep = sign_test(SLEEP_1, SLEEP_2)
        self.assertEqual((sleep["positive"], sleep["negative"],
                          sleep["zero_differences_excluded"]),
                         (9, 0, 1))
        self.assertEqual(sleep["p_value"], 2 / 512)

    def test_describe_generator_outliers_not_lost(self):
        # Regression: a generator input was exhausted before the
        # outlier report, which then described an empty series.
        result = describe(iter([1, 2, 3, 4, 100]))
        self.assertEqual(result["outliers"]["n"], 5)
        self.assertEqual(result["outliers"]["outliers"],
                         [{"index": 4, "value": 100.0}])

    def test_ablation_comparison_generator_baseline(self):
        result = ablation_comparison(
            {"score": iter([10, 12, 14, 16, 18])},
            {"v1": {"score": [12, 13, 17, 18, 21]},
             "v2": {"score": [11, 12, 15, 16, 19]}})
        for variant in ("v1", "v2"):
            self.assertEqual(
                result["comparisons"][variant]["score"]["n_pairs"], 5)


class KappaVerificationTests(unittest.TestCase):
    @staticmethod
    def ratings(table):
        """Paired labels for a 2x2 table [[yy, yn], [ny, nn]]."""
        a = (["y"] * (table[0][0] + table[0][1])
             + ["n"] * (table[1][0] + table[1][1]))
        b = (["y"] * table[0][0] + ["n"] * table[0][1]
             + ["y"] * table[1][0] + ["n"] * table[1][1])
        return a, b

    def test_kappa_hand_table(self):
        # [[20,5],[10,15]] n=50: po = 35/50 = 0.7. Marginals
        # A: y .5 n .5; B: y .6 n .4; pe = .5*.6+.5*.4 = 0.5.
        # kappa = (0.7-0.5)/(1-0.5) = 0.4.
        result = cohen_kappa(*self.ratings([[20, 5], [10, 15]]))
        self.assertAlmostEqual(result["agreement_rate"], 0.7)
        self.assertAlmostEqual(result["chance_agreement"], 0.5)
        self.assertAlmostEqual(result["value"], 0.4)

    def test_kappa_prevalence_table(self):
        # [[45,15],[25,15]] n=100: po = 0.6, pe = .6*.7+.4*.3
        # = 0.54, kappa = 0.06/0.46 = 3/23 = 0.130435.
        result = cohen_kappa(*self.ratings([[45, 15], [25, 15]]))
        self.assertAlmostEqual(result["value"],
                               float(Fraction(3, 23)), places=12)

    def test_kappa_perfect_and_undefined(self):
        perfect = cohen_kappa(["y", "n", "y", "n"],
                              ["y", "n", "y", "n"])
        self.assertEqual(perfect["value"], 1.0)
        # Both raters always "y": pe = 1, kappa undefined, but
        # the agreement rate (1.0) still stands.
        undefined = cohen_kappa(["y"] * 5, ["y"] * 5)
        self.assertIsNone(undefined["value"])
        self.assertEqual(undefined["agreement_rate"], 1.0)
        self.assertIn("chance agreement is 1",
                      undefined["undefined_reason"])

    def test_kappa_matches_methodology_metrics(self):
        a, b = self.ratings([[20, 5], [10, 15]])
        records = [{"decision_a": x, "decision_b": y}
                   for x, y in zip(a, b)]
        other = analyst_decision_consistency(
            records, data_kind="synthetic")
        self.assertAlmostEqual(other["cohen_kappa"],
                               cohen_kappa(a, b)["value"], places=4)

    def test_kappa_pairwise_exclusion(self):
        result = cohen_kappa(["y", None, "n"], ["y", "y", None])
        self.assertEqual(result["n"], 1)
        self.assertEqual(result["excluded_count"], 2)


class SampleSizeVerificationTests(unittest.TestCase):
    def test_standardized_effect_hand_value(self):
        # z(0.975)=1.959964, z(0.80)=0.841621; paired n =
        # ((1.959964+0.841621)/0.5)^2 = 31.3955 -> 32 pairs.
        # Two-sample per group doubles it: 62.7910 -> 63.
        paired = sample_size_estimate(standardized_effect=0.5)
        self.assertAlmostEqual(paired["z_alpha"], 1.959964,
                               places=6)
        self.assertAlmostEqual(paired["z_power"], 0.841621,
                               places=6)
        self.assertAlmostEqual(paired["unrounded_n"], 31.3955,
                               places=4)
        self.assertEqual(paired["required_pairs"], 32)
        two = sample_size_estimate(standardized_effect=0.5,
                                   design="two_sample")
        self.assertAlmostEqual(two["unrounded_n"], 62.7910,
                               places=4)
        self.assertEqual(two["required_per_group"], 63)
        self.assertEqual(two["required_total"], 126)
        self.assertTrue(paired["assumptions"])
        self.assertTrue(any("exact t-based" in w
                            for w in paired["warnings"]))

    def test_pilot_basis_forms_agree(self):
        # pilot SD 10, effect 5 -> standardized effect 0.5 -> 32.
        for kwargs in ({"pilot_sd": 10.0, "effect_size": 5.0},
                       {"pilot_variance": 100.0, "effect_size": 5.0}):
            result = sample_size_estimate(**kwargs)
            self.assertEqual(result["required_n"], 32)
            self.assertEqual(result["pilot_sd"], 10.0)
        # Pilot differences [8,10,12,10]: mean 10, SS 8, sample
        # variance 8/3, SD sqrt(8/3); effect SD/2 -> ratio 0.5.
        sd = math.sqrt(8 / 3)
        result = sample_size_estimate([8, 10, 12, 10],
                                      effect_size=sd / 2)
        self.assertEqual(result["pilot_n"], 4)
        self.assertAlmostEqual(result["pilot_sd"], sd)
        self.assertEqual(result["required_n"], 32)

    def test_sample_size_matches_methodology_metrics(self):
        for design in ("paired", "two_sample"):
            mine = sample_size_estimate(standardized_effect=0.5,
                                        design=design)
            other = estimate_sample_size(standardized_effect=0.5,
                                         design=design)
            self.assertEqual(mine["required_n"], other["value"])
            self.assertAlmostEqual(mine["unrounded_n"],
                                   other["unrounded_n"], places=4)

    def test_sample_size_unavailable_and_conflicts(self):
        no_pilot = sample_size_estimate(effect_size=5.0)
        self.assertFalse(no_pilot["available"])
        self.assertIsNone(no_pilot["required_n"])
        zero = sample_size_estimate(pilot_sd=0.0, effect_size=5.0)
        self.assertFalse(zero["available"])
        with self.assertRaises(ValueError):
            sample_size_estimate([1, 2, 3], pilot_sd=10.0,
                                 effect_size=5.0)
        with self.assertRaises(ValueError):
            sample_size_estimate(standardized_effect=0.5,
                                 effect_size=5.0)


if __name__ == "__main__":
    unittest.main()
