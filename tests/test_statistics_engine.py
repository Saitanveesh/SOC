"""Statistics engine tests against hand-computed fixtures.

Fixture arithmetic (worked by hand, not copied from the code):
* [2,4,4,4,5,5,7,9]: mean 40/8 = 5; squared deviations sum to 32,
  so population SD = sqrt(32/8) = 2, sample SD = sqrt(32/7);
  median (4+5)/2 = 4.5; type-7 Q1 = 4, Q3 = 5.5, p90 = 7.6.
  95% t CI: t(0.975, df=7) = 2.364624 (t table), SE = sqrt(32/7)/sqrt(8),
  margin = 1.787488, CI = [3.212512, 6.787488].
* Paired diffs [2,1,3,2,3]: mean 2.2, SS = 2.8, sample var 0.7,
  SD = sqrt(0.7) = 0.836660, dz = 2.2/sqrt(0.7) = 2.629503,
  t = dz*sqrt(5) = 5.879747 on df=4, two-sided p = 0.004181.
* Wilcoxon diffs [3,-1,2,5,-4]: ranks 3,1,2,5,4; W+ = 10, W- = 5;
  10 of 32 sign assignments give W <= 5, so exact p = 20/32 = 0.625.
* Sign test 9 positive / 1 negative: p = 2*(C(10,0)+C(10,1))/2^10
  = 22/1024 = 0.021484375.
"""

import math
import unittest

import helpers  # noqa: F401  (path setup)
from soc.statistics_engine import (
    ablation_comparison,
    cohen_dz,
    describe,
    mean_ci,
    outlier_report,
    paired_analysis,
    paired_differences,
    paired_t_test,
    percentile,
    sign_test,
    t_cdf,
    t_ppf,
    wilcoxon_signed_rank,
)

CLASSIC = [2, 4, 4, 4, 5, 5, 7, 9]
BASELINE = [10, 12, 14, 16, 18]
TREATMENT = [12, 13, 17, 18, 21]  # diffs [2, 1, 3, 2, 3]


class DescribeTests(unittest.TestCase):
    def test_hand_computed_descriptives(self):
        result = describe(CLASSIC)
        self.assertEqual(result["n"], 8)
        self.assertAlmostEqual(result["mean"], 5.0)
        self.assertAlmostEqual(result["median"], 4.5)
        self.assertAlmostEqual(result["population_sd"], 2.0)
        self.assertAlmostEqual(result["sample_sd"], math.sqrt(32 / 7))
        self.assertAlmostEqual(result["variance"], 32 / 7)
        self.assertAlmostEqual(result["q1"], 4.0)
        self.assertAlmostEqual(result["q3"], 5.5)
        self.assertAlmostEqual(result["iqr"], 1.5)
        self.assertAlmostEqual(result["percentiles"]["90"], 7.6)
        self.assertAlmostEqual(result["percentiles"]["50"], 4.5)
        self.assertTrue(result["assumptions"])

    def test_t_ci_hand_computed(self):
        ci = mean_ci(CLASSIC)
        self.assertAlmostEqual(ci["t_critical"], 2.364624, places=6)
        self.assertAlmostEqual(ci["margin"], 1.787488, places=6)
        self.assertAlmostEqual(ci["low"], 3.212512, places=6)
        self.assertAlmostEqual(ci["high"], 6.787488, places=6)
        self.assertEqual(ci["df"], 7)

    def test_t_distribution_against_table_values(self):
        self.assertAlmostEqual(t_ppf(0.975, 4), 2.776445, places=6)
        self.assertAlmostEqual(t_ppf(0.975, 10), 2.228139, places=6)
        self.assertAlmostEqual(t_ppf(0.995, 10), 3.169273, places=6)
        self.assertAlmostEqual(t_cdf(0.0, 5), 0.5)
        self.assertAlmostEqual(t_cdf(2.228139, 10), 0.975, places=6)
        self.assertAlmostEqual(t_cdf(-1.5, 9), 1 - t_cdf(1.5, 9))

    def test_percentile_endpoints_and_single(self):
        self.assertEqual(percentile([3, 1, 2], 0), 1.0)
        self.assertEqual(percentile([3, 1, 2], 100), 3.0)
        self.assertEqual(percentile([7], 95), 7.0)
        with self.assertRaises(ValueError):
            percentile([], 50)

    def test_missing_excluded_and_reported_never_zero(self):
        result = describe([1, None, 3, float("nan"), "x", True])
        self.assertEqual(result["n"], 2)
        self.assertEqual(result["mean"], 2.0)
        self.assertEqual(result["excluded_count"], 4)
        self.assertEqual([e["index"] for e in result["excluded"]],
                         [1, 3, 4, 5])
        empty = describe([None, None])
        self.assertIsNone(empty["mean"])
        self.assertTrue(empty["undefined_reason"])
        single = describe([42])
        self.assertIsNone(single["sample_sd"])
        self.assertIsNone(single["mean_ci"]["low"])
        self.assertTrue(single["mean_ci"]["undefined_reason"])


class OutlierTests(unittest.TestCase):
    def test_iqr_outlier_reported_never_removed(self):
        # [1..5, 100]: Q1=2.25, Q3=4.75, IQR=2.5, upper fence 8.5.
        report = outlier_report([1, 2, 3, 4, 5, 100])
        self.assertAlmostEqual(report["q1"], 2.25)
        self.assertAlmostEqual(report["q3"], 4.75)
        self.assertAlmostEqual(report["upper_fence"], 8.5)
        self.assertEqual(report["outliers"],
                         [{"index": 5, "value": 100.0}])
        # The mean still includes the outlier: 115/6.
        self.assertAlmostEqual(describe([1, 2, 3, 4, 5, 100])["mean"],
                               115 / 6)

    def test_too_few_for_fences(self):
        report = outlier_report([1, 100])
        self.assertEqual(report["outliers"], [])
        self.assertTrue(report["undefined_reason"])


class PairedTests(unittest.TestCase):
    def test_paired_t_hand_computed(self):
        result = paired_t_test(BASELINE, TREATMENT)
        self.assertEqual(result["n_pairs"], 5)
        self.assertAlmostEqual(result["mean_difference"], 2.2)
        self.assertAlmostEqual(result["sd_difference"], math.sqrt(0.7))
        self.assertAlmostEqual(result["t_statistic"], 5.879747, places=6)
        self.assertEqual(result["df"], 4)
        self.assertAlmostEqual(result["p_value"], 0.004181, places=6)
        self.assertTrue(result["significant_at_alpha"])
        self.assertTrue(any("not proof" in w for w in result["warnings"]))
        self.assertTrue(result["assumptions"])

    def test_cohen_dz_hand_computed(self):
        result = cohen_dz([2, 1, 3, 2, 3])
        self.assertAlmostEqual(result["value"], 2.629503, places=6)
        zero_var = cohen_dz([1, 1, 1])
        self.assertIsNone(zero_var["value"])
        self.assertIn("zero", zero_var["undefined_reason"])

    def test_pairwise_exclusion_reported(self):
        paired = paired_differences([1, None, 3, 4], [2, 5, None, 4])
        self.assertEqual(paired["differences"], [1.0, 0.0])
        self.assertEqual(paired["excluded_count"], 2)
        self.assertEqual([e["index"] for e in paired["excluded"]], [1, 2])
        with self.assertRaises(ValueError):  # length mismatch raises
            paired_differences([1, 2], [1])

    def test_zero_variance_never_significant(self):
        result = paired_t_test([1, 2, 3], [2, 3, 4])  # diffs all 1
        self.assertIsNone(result["p_value"])
        self.assertIsNone(result["t_statistic"])
        self.assertIn("zero", result["undefined_reason"])

    def test_small_n_warning_and_unreachable_significance(self):
        result = wilcoxon_signed_rank(differences=[1, 2, 3])
        self.assertTrue(any("very small" in w for w in result["warnings"]))
        self.assertTrue(any("unreachable" in w
                            for w in result["warnings"]))
        # All positive, n=3: exact two-sided p = 2/8.
        self.assertEqual(result["p_value"], 0.25)
        self.assertFalse(result["significant_at_alpha"])


class WilcoxonSignTests(unittest.TestCase):
    def test_wilcoxon_hand_computed(self):
        result = wilcoxon_signed_rank(differences=[3, -1, 2, 5, -4])
        self.assertEqual(result["w_plus"], 10.0)
        self.assertEqual(result["w_minus"], 5.0)
        self.assertEqual(result["statistic"], 5.0)
        self.assertEqual(result["p_value"], 0.625)
        self.assertIn("exact", result["p_value_method"])

    def test_wilcoxon_ties_and_zero_exclusion(self):
        # diffs [2,1,3,2,3]: ranks 2.5,1,4.5,2.5,4.5; W+ = 15, W- = 0;
        # exact p = 2/32 = 0.0625 -- not significant at 0.05 despite
        # every pair improving; the module must not manufacture it.
        result = wilcoxon_signed_rank(BASELINE, TREATMENT)
        self.assertEqual(result["w_plus"], 15.0)
        self.assertEqual(result["w_minus"], 0.0)
        self.assertEqual(result["p_value"], 0.0625)
        self.assertFalse(result["significant_at_alpha"])
        with_zero = wilcoxon_signed_rank(differences=[0, 1, 2])
        self.assertEqual(with_zero["zero_differences_excluded"], 1)
        self.assertEqual(with_zero["n"], 2)
        empty = wilcoxon_signed_rank(differences=[0, 0])
        self.assertIsNone(empty["p_value"])
        self.assertTrue(empty["undefined_reason"])

    def test_wilcoxon_normal_approximation_labelled(self):
        diffs = [float(i) for i in range(1, 41)]  # n=40 > exact cap
        result = wilcoxon_signed_rank(differences=diffs)
        self.assertIn("normal approximation", result["p_value_method"])
        self.assertLess(result["p_value"], 0.001)

    def test_sign_test_hand_computed(self):
        result = sign_test(differences=[1] * 9 + [-1])
        self.assertEqual(result["p_value"], 22 / 1024)
        balanced = sign_test(differences=[1, -1, 2, -2])
        self.assertEqual(balanced["p_value"], 1.0)
        empty = sign_test(differences=[0, None])
        self.assertIsNone(empty["p_value"])


class AnalysisAndAblationTests(unittest.TestCase):
    def test_paired_analysis_reports_all_tests(self):
        result = paired_analysis(BASELINE, TREATMENT,
                                 data_kind="synthetic")
        self.assertEqual(result["data_kind"], "synthetic")
        for key in ("paired_t_test", "wilcoxon_signed_rank", "sign_test",
                    "cohen_dz", "baseline", "treatment", "differences"):
            self.assertIn(key, result)
        with self.assertRaises(ValueError):
            paired_analysis(BASELINE, TREATMENT, data_kind="real")

    def test_ablation_comparison(self):
        result = ablation_comparison(
            {"recall": [0.8, 0.82, 0.79, 0.81, 0.8],
             "mttd": [100, 110, 105, 95, 100]},
            {"no_correlation": {"recall": [0.6, 0.62, 0.59, 0.61, 0.6]},
             "no_twin": {"recall": [0.8, 0.82, 0.79, 0.81, 0.8],
                         "mttd": [100, 110, 105, 95, 100]}},
            data_kind="synthetic")
        recall = result["comparisons"]["no_correlation"]["recall"]
        self.assertAlmostEqual(recall["mean_change"], -0.2)
        self.assertAlmostEqual(recall["percent_change_of_mean"],
                               -100 * 0.2 / 0.804, places=4)
        missing = result["comparisons"]["no_correlation"]["mttd"]
        self.assertIsNone(missing["value"])
        self.assertIn("supplied no", missing["undefined_reason"])
        self.assertTrue(any("multiple-comparison" in w
                            for w in result["warnings"]))
        with self.assertRaises(ValueError):  # misaligned pairing raises
            ablation_comparison({"recall": [0.8, 0.9]},
                                {"v": {"recall": [0.7]}})


if __name__ == "__main__":
    unittest.main()
