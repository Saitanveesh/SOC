"""Adaptive intelligence tests: ranking, uncertainty, outcomes.

The engine is recommend-only: these tests also assert that the
module exposes no execution surface at all.
"""

import copy
import inspect
import unittest

try:
    import helpers  # noqa: F401  (sets up sys.path)
except ModuleNotFoundError:  # run as tests.test_* from the repo root
    from tests import helpers  # noqa: F401
from soc import adaptive_intelligence
from soc.adaptive_intelligence import (
    ALTERNATIVE_KINDS,
    EXECUTION_NOTE,
    PRIVILEGED_ALTERNATIVES,
    compare_outcome,
    recommend_alternatives,
)


def critical_malware_context():
    return {
        "incident_id": "INC-1",
        "severity": "critical",
        "category": "malware",
        "affected_infrastructure": [{
            "role": "victim",
            "criticality": "high",
            "dependencies": ["monitor", "blue_team"],
        }],
        "evidence_strength": "strong",
        "existing_controls": [
            {"name": "endpoint_agent", "effectiveness": 0.3},
        ],
        "operational_impact": 0.4,
        "recovery_requirements": {
            "urgency": 0.6, "snapshot_available": True,
        },
        "confidence": 0.85,
    }


def low_weak_context():
    return {
        "incident_id": "INC-2",
        "severity": "low",
        "affected_infrastructure": [{
            "role": "victim", "criticality": "low",
            "dependencies": [],
        }],
        "evidence_strength": "weak",
        "existing_controls": [
            {"name": "endpoint_agent", "status": "effective"},
            {"name": "firewall", "status": "enabled"},
        ],
        "operational_impact": 0.8,
        "recovery_requirements": {
            "urgency": 0.1, "snapshot_available": False,
        },
        "confidence": 0.4,
    }


class AlternativesTests(unittest.TestCase):
    def test_multiple_alternatives_always_generated(self):
        for context in (critical_malware_context(), low_weak_context(),
                        {}, {"severity": "info"}):
            result = recommend_alternatives(context)
            self.assertGreaterEqual(len(result["alternatives"]), 2)
            kinds = {a["kind"] for a in result["alternatives"]}
            self.assertEqual(kinds, set(ALTERNATIVE_KINDS))
            for expected in (
                "isolate_asset", "restrict_account",
                "firewall_rule_review", "snapshot_and_restore",
                "monitor_only", "service_recovery",
            ):
                self.assertIn(expected, kinds)

    def test_ranked_best_first_with_ranks(self):
        result = recommend_alternatives(critical_malware_context())
        scores = [a["score"] for a in result["alternatives"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(
            [a["rank"] for a in result["alternatives"]],
            list(range(1, len(scores) + 1)),
        )
        self.assertIs(result["recommended"], result["alternatives"][0])

    def test_critical_strong_evidence_favours_containment(self):
        result = recommend_alternatives(critical_malware_context())
        self.assertIn(
            result["recommended"]["kind"],
            ("isolate_asset", "snapshot_and_restore"),
        )
        kinds = [a["kind"] for a in result["alternatives"]]
        self.assertLess(
            kinds.index("isolate_asset"), kinds.index("monitor_only")
        )

    def test_low_severity_weak_evidence_favours_monitoring(self):
        result = recommend_alternatives(low_weak_context())
        kinds = [a["kind"] for a in result["alternatives"]]
        self.assertLess(
            kinds.index("monitor_only"), kinds.index("isolate_asset")
        )
        self.assertNotEqual(
            result["recommended"]["kind"], "snapshot_and_restore"
        )

    def test_deterministic_and_no_mutation(self):
        context = critical_malware_context()
        snapshot = copy.deepcopy(context)
        first = recommend_alternatives(context)
        second = recommend_alternatives(copy.deepcopy(context))
        self.assertEqual(context, snapshot)
        self.assertEqual(first, second)
        self.assertEqual(
            first["recommendation_id"], second["recommendation_id"]
        )

    def test_authorization_flags_for_privileged_actions(self):
        result = recommend_alternatives(critical_malware_context())
        for alternative in result["alternatives"]:
            self.assertEqual(alternative["execution"], EXECUTION_NOTE)
            self.assertFalse(alternative["executable"])
            self.assertTrue(alternative["authorization_note"])
            self.assertTrue(alternative["prerequisites"])
            self.assertTrue(alternative["rollback_plan"])
            if alternative["kind"] in PRIVILEGED_ALTERNATIVES:
                self.assertTrue(
                    alternative["authorization_required"],
                    alternative["kind"],
                )
                self.assertTrue(alternative["approval_required"])
            else:
                self.assertEqual(alternative["kind"], "monitor_only")
                self.assertFalse(alternative["authorization_required"])

    def test_inputs_echoed_and_normalised(self):
        result = recommend_alternatives(critical_malware_context())
        inputs = result["inputs"]
        self.assertEqual(inputs["severity"], "critical")
        self.assertEqual(inputs["evidence_strength"], 0.85)
        self.assertEqual(inputs["affected"]["asset_count"], 1)
        self.assertEqual(inputs["affected"]["dependency_count"], 2)
        self.assertEqual(inputs["controls"]["effectiveness"], 0.3)
        self.assertTrue(inputs["recovery"]["snapshot_available"])


class RankingExplanationTests(unittest.TestCase):
    def test_score_is_sum_of_factor_contributions(self):
        result = recommend_alternatives(critical_malware_context())
        for alternative in result["alternatives"]:
            contributions = alternative["factor_contributions"]
            self.assertEqual(
                alternative["score"],
                round(sum(f["contribution"] for f in contributions), 2),
            )
            self.assertEqual(
                sum(f["weight"] for f in contributions), 100.0
            )
            factors = {f["factor"] for f in contributions}
            self.assertEqual(factors, {
                "threat_reduction", "dependency_safety",
                "operational_fit", "control_gap_fit",
                "recovery_fit", "evidence_fit",
                "reversibility_under_uncertainty",
            })
            for factor in contributions:
                self.assertTrue(factor["explanation"])
                self.assertGreaterEqual(factor["contribution"], 0)
                self.assertLessEqual(
                    factor["contribution"], factor["weight"]
                )

    def test_ranking_basis_and_explanations_present(self):
        result = recommend_alternatives(critical_malware_context())
        self.assertIn("ranks first", result["ranking_explanation"])
        self.assertIn("deciding factors", result["ranking_explanation"])
        for alternative in result["alternatives"]:
            self.assertEqual(
                len(alternative["ranking_basis"]),
                len(alternative["factor_contributions"]),
            )
            for line in alternative["ranking_basis"]:
                self.assertIn(":", line)
            self.assertIn(
                f"Rank {alternative['rank']}",
                alternative["ranking_explanation"],
            )
            self.assertIn(
                "Strongest factor", alternative["ranking_explanation"]
            )
            self.assertIn(
                "Weakest factor", alternative["ranking_explanation"]
            )

    def test_dependencies_penalise_disruptive_options(self):
        base = critical_malware_context()
        many_deps = copy.deepcopy(base)
        many_deps["affected_infrastructure"][0]["dependencies"] = [
            f"role-{n}" for n in range(8)
        ]
        few = {
            a["kind"]: a
            for a in recommend_alternatives(base)["alternatives"]
        }
        many = {
            a["kind"]: a
            for a in recommend_alternatives(many_deps)["alternatives"]
        }
        self.assertLess(
            many["isolate_asset"]["score"], few["isolate_asset"]["score"]
        )
        # Monitoring is barely disruptive, so it loses far less.
        isolate_loss = (
            few["isolate_asset"]["score"]
            - many["isolate_asset"]["score"]
        )
        monitor_loss = (
            few["monitor_only"]["score"] - many["monitor_only"]["score"]
        )
        self.assertGreater(isolate_loss, monitor_loss)

    def test_existing_controls_change_the_ranking_basis(self):
        weak = critical_malware_context()
        strong = copy.deepcopy(weak)
        strong["existing_controls"] = [
            {"name": "endpoint_agent", "effectiveness": 0.95},
            {"name": "firewall", "effectiveness": 0.95},
        ]
        weak_isolate = next(
            a for a in recommend_alternatives(weak)["alternatives"]
            if a["kind"] == "isolate_asset"
        )
        strong_isolate = next(
            a for a in recommend_alternatives(strong)["alternatives"]
            if a["kind"] == "isolate_asset"
        )
        self.assertLess(
            strong_isolate["score"], weak_isolate["score"]
        )

    def test_snapshot_availability_moves_snapshot_option(self):
        available = critical_malware_context()
        unavailable = copy.deepcopy(available)
        unavailable["recovery_requirements"]["snapshot_available"] = False
        scores = {}
        for label, context in (("yes", available), ("no", unavailable)):
            scores[label] = next(
                a["score"]
                for a in recommend_alternatives(context)["alternatives"]
                if a["kind"] == "snapshot_and_restore"
            )
        self.assertGreater(scores["yes"], scores["no"])


class UncertaintyTests(unittest.TestCase):
    def test_uncertainty_stated_for_every_alternative(self):
        result = recommend_alternatives(critical_malware_context())
        self.assertIn(result["uncertainty"]["label"],
                      ("low", "moderate", "high"))
        self.assertTrue(result["uncertainty"]["sources"])
        self.assertTrue(result["uncertainty"]["statement"])
        for alternative in result["alternatives"]:
            uncertainty = alternative["uncertainty"]
            self.assertIn(uncertainty["label"],
                          ("low", "moderate", "high"))
            low, high = uncertainty["score_range"]
            self.assertLessEqual(low, alternative["score"])
            self.assertGreaterEqual(high, alternative["score"])
            self.assertIn("uncertainty", uncertainty["statement"])
            self.assertIn(
                "estimates, not measurements",
                uncertainty["statement"],
            )

    def test_low_confidence_propagates_to_higher_uncertainty(self):
        confident = critical_malware_context()
        unsure = copy.deepcopy(confident)
        unsure["confidence"] = 0.2
        confident_result = recommend_alternatives(confident)
        unsure_result = recommend_alternatives(unsure)
        self.assertGreater(
            unsure_result["uncertainty"]["score"],
            confident_result["uncertainty"]["score"],
        )
        unsure_by_kind = {
            a["kind"]: a for a in unsure_result["alternatives"]
        }
        for sure_alt in confident_result["alternatives"]:
            self.assertGreater(
                unsure_by_kind[sure_alt["kind"]]["uncertainty"]["score"],
                sure_alt["uncertainty"]["score"],
            )

    def test_missing_inputs_are_unknowns_not_zeros(self):
        result = recommend_alternatives({"severity": "high"})
        unknowns = " ".join(result["uncertainty"]["unknowns"])
        for fragment in (
            "affected infrastructure", "evidence strength",
            "existing controls", "operational impact",
            "recovery requirements", "confidence",
        ):
            self.assertIn(fragment, unknowns)
        # Unknowns widen uncertainty beyond a fully specified,
        # confident version of the same incident.
        full = recommend_alternatives(critical_malware_context())
        self.assertGreater(
            result["uncertainty"]["score"],
            full["uncertainty"]["score"],
        )
        for alternative in result["alternatives"]:
            self.assertEqual(
                alternative["uncertainty"]["unknowns"],
                result["uncertainty"]["unknowns"],
            )

    def test_explicit_empty_controls_is_known_gap(self):
        context = critical_malware_context()
        context["existing_controls"] = []
        result = recommend_alternatives(context)
        self.assertTrue(result["inputs"]["controls"]["known"])
        self.assertEqual(result["inputs"]["controls"]["gap"], 1.0)
        self.assertNotIn(
            "existing controls not supplied",
            result["uncertainty"]["unknowns"],
        )

    def test_disruptive_options_carry_more_uncertainty(self):
        result = recommend_alternatives(low_weak_context())
        by_kind = {a["kind"]: a for a in result["alternatives"]}
        self.assertGreater(
            by_kind["isolate_asset"]["uncertainty"]["score"],
            by_kind["monitor_only"]["uncertainty"]["score"],
        )
        isolate_range = by_kind["isolate_asset"]["uncertainty"][
            "score_range"
        ]
        self.assertGreater(isolate_range[1], isolate_range[0])

    def test_validation_errors(self):
        with self.assertRaises(ValueError):
            recommend_alternatives("not a dict")
        with self.assertRaises(ValueError):
            recommend_alternatives({"severity": "severe"})
        with self.assertRaises(ValueError):
            recommend_alternatives({"evidence_strength": 150})
        with self.assertRaises(ValueError):
            recommend_alternatives({"confidence": True})
        with self.assertRaises(ValueError):
            recommend_alternatives(
                {"affected_infrastructure": "victim"}
            )
        with self.assertRaises(ValueError):
            recommend_alternatives({"existing_controls": "firewall"})


class OutcomeComparisonTests(unittest.TestCase):
    def setUp(self):
        self.result = recommend_alternatives(critical_malware_context())
        self.recommended = self.result["recommended"]

    def test_unavailable_when_no_outcome_recorded(self):
        for outcome in (None, {}):
            comparison = compare_outcome(self.recommended, outcome)
            self.assertEqual(comparison["status"], "unavailable")
            self.assertFalse(comparison["available"])
            self.assertEqual(
                comparison["effectiveness_rating"], "unavailable"
            )
            self.assertIsNone(comparison["measured_effect"])
            self.assertIsNone(comparison["effectiveness_score"])
            self.assertIn("no outcome recorded", comparison["reason"])
            self.assertEqual(
                comparison["predicted_effect"],
                self.recommended["predicted_effect"],
            )

    def test_unavailable_when_not_authorized(self):
        predicted = self.recommended["predicted_effect"]
        comparison = compare_outcome(self.recommended, {
            "authorized_implementation": False,
            "implemented_kind": self.recommended["kind"],
            "measured_effect": dict(predicted),
        })
        self.assertEqual(comparison["status"], "unavailable")
        self.assertEqual(
            comparison["effectiveness_rating"], "unavailable"
        )
        self.assertIn("authorized", comparison["reason"])

    def test_unavailable_when_no_measured_metrics(self):
        comparison = compare_outcome(self.recommended, {
            "authorized_implementation": True,
            "implemented_kind": self.recommended["kind"],
            "note": "done, but nothing measured",
        })
        self.assertEqual(comparison["status"], "unavailable")
        self.assertIn("no measured effect", comparison["reason"])

    def test_predicted_vs_measured_and_rating(self):
        predicted = self.recommended["predicted_effect"]
        measured = {
            metric: min(100.0, value + 2.0)
            for metric, value in predicted.items()
        }
        outcome = {
            "authorized_implementation": True,
            "implemented_kind": self.recommended["kind"],
            "measured_effect": measured,
            "note": "spread stopped",
        }
        snapshot = copy.deepcopy(outcome)
        comparison = compare_outcome(self.recommended, outcome)
        self.assertEqual(outcome, snapshot)
        self.assertEqual(comparison["status"], "compared")
        self.assertTrue(comparison["available"])
        self.assertTrue(comparison["implemented_as_recommended"])
        self.assertEqual(comparison["predicted_effect"], predicted)
        self.assertEqual(comparison["measured_effect"], measured)
        for metric, delta in comparison["metric_deltas"].items():
            self.assertEqual(
                delta,
                round(measured[metric] - predicted[metric], 2),
            )
        self.assertGreaterEqual(comparison["effectiveness_score"], 90)
        self.assertIn(
            comparison["effectiveness_rating"], ("exceeded", "met")
        )

    def test_poor_outcome_rates_not_met(self):
        comparison = compare_outcome(self.recommended, {
            "authorized_implementation": True,
            "implemented_kind": self.recommended["kind"],
            "measured_effect": {
                "threat_reduction_percent": 5,
                "operational_disruption_percent": 95,
                "recovery_support_percent": 5,
                "evidence_preservation_percent": 10,
            },
        })
        self.assertEqual(comparison["effectiveness_rating"], "not_met")
        self.assertLess(comparison["effectiveness_score"], 50)
        self.assertLess(
            comparison["metric_deltas"]["threat_reduction_percent"], 0
        )

    def test_whole_result_and_fraction_metrics_accepted(self):
        predicted = self.recommended["predicted_effect"]
        comparison = compare_outcome(self.result, {
            "authorized": True,
            "implemented_kind": self.recommended["kind"],
            "threat_reduction_percent": (
                predicted["threat_reduction_percent"] / 100.0
            ),
        })
        self.assertEqual(comparison["status"], "compared")
        self.assertEqual(
            comparison["recommended_kind"], self.recommended["kind"]
        )
        self.assertAlmostEqual(
            comparison["metric_deltas"]["threat_reduction_percent"],
            0.0, places=1,
        )

    def test_divergent_implementation_is_flagged(self):
        other = next(
            a for a in self.result["alternatives"]
            if a["kind"] != self.recommended["kind"]
        )
        comparison = compare_outcome(self.recommended, {
            "authorized_implementation": True,
            "implemented_kind": other["kind"],
            "measured_effect": dict(other["predicted_effect"]),
        })
        self.assertFalse(comparison["implemented_as_recommended"])
        self.assertIn("instead of the recommended",
                      comparison["summary"])

    def test_compare_validation(self):
        with self.assertRaises(ValueError):
            compare_outcome({"kind": "isolate_asset"}, None)
        with self.assertRaises(ValueError):
            compare_outcome(self.recommended, "done")


class NoExecutionSurfaceTests(unittest.TestCase):
    def test_no_execute_or_apply_function_exists(self):
        forbidden = (
            "execute", "apply", "run_action", "deploy", "enforce",
            "isolate", "restrict", "block", "restore", "restart",
            "perform", "trigger", "invoke",
        )
        public_callables = [
            name for name, member in vars(adaptive_intelligence).items()
            if not name.startswith("_") and callable(member)
            and getattr(member, "__module__", None)
            == adaptive_intelligence.__name__
        ]
        self.assertIn("recommend_alternatives", public_callables)
        self.assertIn("compare_outcome", public_callables)
        for name in public_callables:
            for word in forbidden:
                self.assertNotIn(
                    word, name.lower(),
                    f"public function {name!r} looks executable",
                )

    def test_module_has_no_execution_imports(self):
        source = inspect.getsource(adaptive_intelligence)
        for banned in (
            "import subprocess", "import socket", "import os",
            "os.system", "subprocess.", "socket.", "urllib",
            "requests", "eval(", "exec(",
        ):
            self.assertNotIn(banned, source)

    def test_every_output_says_recommend_only(self):
        result = recommend_alternatives(critical_malware_context())
        self.assertEqual(result["execution"], EXECUTION_NOTE)
        self.assertFalse(result["executable"])
        self.assertIn("no execution capability", EXECUTION_NOTE)
        comparison = compare_outcome(result["recommended"], None)
        self.assertEqual(comparison["execution"], EXECUTION_NOTE)
        self.assertFalse(comparison["executable"])


if __name__ == "__main__":
    unittest.main()
