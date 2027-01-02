"""Descriptive and paired-comparison statistics, stdlib ``math`` only.

Design rules (shared with ``research_metrics``):

* Nothing is invented. Missing / non-finite / non-numeric values are
  excluded *pairwise* (or per-series for descriptives), counted, and
  reported with their indices -- never imputed, never read as zero.
* Outliers are reported by the 1.5*IQR fence and **never removed**;
  every summary includes them.
* Every result states its assumptions and carries warnings for small
  samples. A p-value is reported as a number with its method (exact
  where feasible); this module never manufactures significance and
  never phrases a result as proof.
* Percentiles use linear interpolation between closest ranks
  (the common "type 7" definition: rank = p/100 * (n - 1)).
* Confidence intervals for a mean are t-based.

``data_kind`` (``"lab"`` / ``"synthetic"``) is optional here because
these are pure functions of numbers, but when supplied it is validated
via ``research_metrics.require_data_kind`` and stamped on the result so
a synthetic number cannot be quoted as a lab measurement downstream.
"""

from __future__ import annotations

import math
import statistics
from typing import Any, Iterable, Sequence

from .research_metrics import require_data_kind

# Below this many usable observations a test result is fragile; the
# result still computes, but always with an explicit warning.
SMALL_N = 10
VERY_SMALL_N = 5
# Exact Wilcoxon p-values are computed by subset-sum DP up to this
# many non-zero differences; above it a tie-corrected normal
# approximation with continuity correction is used and labelled.
WILCOXON_EXACT_MAX_N = 30


def _stamp(result: dict, data_kind: str | None) -> dict:
    if data_kind is not None:
        result["data_kind"] = require_data_kind(data_kind)
    return result


def _probability(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or not 0.0 < value < 1.0:
        raise ValueError(f"{field} must be a number in (0, 1)")
    return float(value)


def normal_ppf(p: float) -> float:
    """Inverse standard-normal CDF (z value for probability ``p``)."""
    return statistics.NormalDist().inv_cdf(_probability(p, "p"))


def _clean(values: Any, field: str) -> tuple[list[float], list[dict]]:
    """(usable floats, exclusions). Exclusions keep index + reason."""
    if values is None or isinstance(values, (str, bytes, dict)):
        raise ValueError(f"{field} must be a sequence of numbers")
    try:
        items = list(values)
    except TypeError:
        raise ValueError(f"{field} must be a sequence of numbers") from None
    usable: list[float] = []
    excluded: list[dict] = []
    for index, value in enumerate(items):
        if value is None:
            excluded.append({"index": index, "reason": "missing (None)"})
        elif isinstance(value, bool) or not isinstance(value, (int, float)):
            excluded.append({"index": index,
                             "reason": f"non-numeric ({type(value).__name__})"})
        elif not math.isfinite(value):
            excluded.append({"index": index, "reason": "non-finite (NaN/inf)"})
        else:
            usable.append(float(value))
    return usable, excluded


def _small_n_warnings(n: int, what: str) -> list[str]:
    if n == 0:
        return [f"no usable {what}: nothing can be computed"]
    if n < VERY_SMALL_N:
        return [f"very small sample (n={n} < {VERY_SMALL_N}): treat any "
                "p-value or interval as indicative only; absence of "
                "significance here is not evidence of no effect"]
    if n < SMALL_N:
        return [f"small sample (n={n} < {SMALL_N}): low statistical "
                "power; intervals will be wide"]
    return []


# -- Student t distribution (via regularised incomplete beta) ---------------


def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction for the incomplete beta function."""
    max_iter, eps, tiny = 200, 3e-14, 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < tiny:
        d = tiny
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        for aa in (m * (b - m) * x / ((qam + m2) * (a + m2)),
                   -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))):
            d = 1.0 + aa * d
            if abs(d) < tiny:
                d = tiny
            c = 1.0 + aa / c
            if abs(c) < tiny:
                c = tiny
            d = 1.0 / d
            h *= d * c
        if abs(d * c - 1.0) < eps:
            break
    return h


def _regularised_beta(x: float, a: float, b: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_bt = (math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
              + a * math.log(x) + b * math.log1p(-x))
    bt = math.exp(log_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def t_cdf(t: float, df: float) -> float:
    """CDF of Student's t distribution with ``df`` degrees of freedom."""
    if isinstance(df, bool) or not isinstance(df, (int, float)) \
            or not math.isfinite(df) or df <= 0:
        raise ValueError("df must be a positive finite number")
    if isinstance(t, bool) or not isinstance(t, (int, float)) \
            or math.isnan(t):
        raise ValueError("t must be a number (not NaN)")
    x = df / (df + t * t)
    ib = _regularised_beta(x, df / 2.0, 0.5)
    return 1.0 - 0.5 * ib if t >= 0 else 0.5 * ib


def t_ppf(p: float, df: float) -> float:
    """Inverse t CDF by bisection on :func:`t_cdf`."""
    p = _probability(p, "p")
    if isinstance(df, bool) or not isinstance(df, (int, float)) \
            or not math.isfinite(df) or df <= 0:
        raise ValueError("df must be a positive finite number")
    if p == 0.5:
        return 0.0
    # Expand the bracket until it straddles p: heavy-tailed cases
    # (df=1, p=0.9999 -> t=3183.1) lie far beyond any fixed bound,
    # and returning the bound would silently cap the quantile.
    lo, hi = (-1.0, 0.0) if p < 0.5 else (0.0, 1.0)
    for _ in range(200):
        if t_cdf(lo, df) <= p <= t_cdf(hi, df):
            break
        lo, hi = (2.0 * lo, hi) if p < 0.5 else (lo, 2.0 * hi)
    else:  # pragma: no cover - p in (0, 1) always brackets
        raise ValueError("could not bracket the t quantile")
    for _ in range(200):
        mid = 0.5 * (lo + hi)
        if t_cdf(mid, df) < p:
            lo = mid
        else:
            hi = mid
        if hi - lo < 1e-12 * max(1.0, abs(lo), abs(hi)):
            break
    return 0.5 * (lo + hi)


def _normal_cdf(z: float) -> float:
    return 0.5 * (1.0 + math.erf(z / math.sqrt(2.0)))


# -- descriptives -------------------------------------------------------------


def percentile(values: Sequence[float], p: float) -> float:
    """p-th percentile (0-100), linear interpolation (type 7).

    ``values`` must already be usable numbers; use :func:`describe`
    for missing-data handling.
    """
    if isinstance(p, bool) or not isinstance(p, (int, float)) \
            or not math.isfinite(p) or not 0.0 <= p <= 100.0:
        raise ValueError("p must be in [0, 100]")
    cleaned = []
    for value in values:
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)) \
                or not math.isfinite(value):
            raise ValueError(
                "percentile values must be finite numbers; use "
                "describe() for missing-data handling")
        cleaned.append(float(value))
    ordered = sorted(cleaned)
    if not ordered:
        raise ValueError("percentile of an empty series is undefined")
    if len(ordered) == 1:
        return ordered[0]
    rank = (p / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[int(rank)]
    frac = rank - low
    return ordered[low] * (1.0 - frac) + ordered[high] * frac


def mean_ci(values: Any, *, confidence: float = 0.95,
            data_kind: str | None = None) -> dict:
    """t-based confidence interval for the mean.

    Undefined (``low``/``high`` None + reason) for n < 2: with one
    observation there is no sample variance to base an interval on.
    """
    confidence = _probability(confidence, "confidence")
    usable, excluded = _clean(values, "values")
    n = len(usable)
    result: dict[str, Any] = {
        "method": "t-based interval for the mean",
        "confidence": confidence,
        "n": n,
        "excluded_count": len(excluded),
        "excluded": excluded,
        "assumptions": [
            "observations are independent",
            "the sampling distribution of the mean is approximately "
            "normal (exact if the data are normal; fragile at small n "
            "with skewed data)",
        ],
        "warnings": _small_n_warnings(n, "observations"),
    }
    if n == 0:
        result.update(mean=None, low=None, high=None, margin=None,
                      undefined_reason="no usable observations")
        return _stamp(result, data_kind)
    mean = math.fsum(usable) / n
    result["mean"] = mean
    if n < 2:
        result.update(low=None, high=None, margin=None,
                      undefined_reason="a t interval needs n >= 2 "
                                       "(sample SD is undefined at n=1)")
        return _stamp(result, data_kind)
    sd = math.sqrt(math.fsum((v - mean) ** 2 for v in usable) / (n - 1))
    se = sd / math.sqrt(n)
    crit = t_ppf(0.5 + confidence / 2.0, n - 1)
    margin = crit * se
    result.update(low=mean - margin, high=mean + margin, margin=margin,
                  standard_error=se, sample_sd=sd, df=n - 1,
                  t_critical=crit, undefined_reason=None)
    if sd == 0.0:
        result["warnings"].append(
            "zero variance: interval collapses to the mean; this "
            "usually means repeated/rounded measurements, not "
            "certainty about the true mean")
    return _stamp(result, data_kind)


def outlier_report(values: Any, *, data_kind: str | None = None) -> dict:
    """1.5*IQR fence outliers. Reported only -- never removed."""
    usable_with_index: list[tuple[int, float]] = []
    if values is None or isinstance(values, (str, bytes, dict)):
        raise ValueError("values must be a sequence of numbers")
    items = list(values)
    excluded = []
    for index, value in enumerate(items):
        if isinstance(value, (int, float)) and not isinstance(value, bool) \
                and math.isfinite(value):
            usable_with_index.append((index, float(value)))
        else:
            excluded.append({"index": index,
                             "reason": "missing/non-numeric/non-finite"})
    usable = [v for _, v in usable_with_index]
    result: dict[str, Any] = {
        "method": "1.5*IQR fence (Tukey); outliers are reported, "
                  "never removed from any summary",
        "n": len(usable),
        "excluded_count": len(excluded),
        "excluded": excluded,
        "outliers": [],
        "warnings": _small_n_warnings(len(usable), "observations"),
    }
    if len(usable) < 4:
        result.update(q1=None, q3=None, iqr=None, lower_fence=None,
                      upper_fence=None,
                      undefined_reason="IQR fences need n >= 4 to be "
                                       "meaningful")
        return _stamp(result, data_kind)
    q1, q3 = percentile(usable, 25), percentile(usable, 75)
    iqr = q3 - q1
    lower, upper = q1 - 1.5 * iqr, q3 + 1.5 * iqr
    result.update(
        q1=q1, q3=q3, iqr=iqr, lower_fence=lower, upper_fence=upper,
        outliers=[{"index": i, "value": v}
                  for i, v in usable_with_index if v < lower or v > upper],
        undefined_reason=None,
    )
    if iqr == 0.0:
        result["warnings"].append(
            "IQR is zero: the fence equals the quartiles, so any "
            "deviating value is flagged; interpret with care")
    return _stamp(result, data_kind)


def describe(values: Any, *, confidence: float = 0.95,
             percentiles: Iterable[float] = (5, 25, 50, 75, 90, 95, 99),
             data_kind: str | None = None) -> dict:
    """Mean/median/SD/percentiles/t-CI/outliers for one series.

    Sample SD uses n-1 (None at n < 2); population SD is also given.
    Empty input yields None fields + ``undefined_reason``, never zeros.
    """
    supplied = _as_list(values, "values")
    usable, excluded = _clean(supplied, "values")
    n = len(usable)
    result: dict[str, Any] = {
        "n": n,
        "excluded_count": len(excluded),
        "excluded": excluded,
        "assumptions": [
            "percentiles: linear interpolation (type 7)",
            "sample SD uses the n-1 denominator",
            "mean CI is t-based (see mean_ci assumptions)",
            "outliers are included in every figure",
        ],
        "warnings": _small_n_warnings(n, "observations"),
    }
    if n == 0:
        result.update(mean=None, median=None, sample_sd=None,
                      population_sd=None, variance=None, min=None,
                      max=None, range=None, iqr=None, percentiles={},
                      mean_ci=mean_ci([], confidence=confidence),
                      outliers=outlier_report([]),
                      undefined_reason="no usable observations")
        return _stamp(result, data_kind)
    mean = math.fsum(usable) / n
    ss = math.fsum((v - mean) ** 2 for v in usable)
    q1, q3 = percentile(usable, 25), percentile(usable, 75)
    result.update(
        mean=mean,
        median=percentile(usable, 50),
        sample_sd=math.sqrt(ss / (n - 1)) if n >= 2 else None,
        population_sd=math.sqrt(ss / n),
        variance=ss / (n - 1) if n >= 2 else None,
        min=min(usable), max=max(usable),
        range=max(usable) - min(usable),
        q1=q1, q3=q3, iqr=q3 - q1,
        percentiles={str(p): percentile(usable, float(p))
                     for p in percentiles},
        mean_ci=mean_ci(usable, confidence=confidence),
        outliers=outlier_report(supplied),
        undefined_reason=None,
    )
    if n == 1:
        result["warnings"].append(
            "n=1: sample SD, variance and mean CI are undefined")
    return _stamp(result, data_kind)


# -- paired comparisons --------------------------------------------------------


def paired_differences(baseline: Any, treatment: Any) -> dict:
    """treatment - baseline per pair, with pairwise exclusion.

    A pair is dropped (and reported) when either side is missing,
    non-numeric or non-finite. Lengths must match: silently truncating
    to the shorter series would hide a data problem.
    """
    base_items = _as_list(baseline, "baseline")
    treat_items = _as_list(treatment, "treatment")
    if len(base_items) != len(treat_items):
        raise ValueError(
            f"paired series must have equal length, got "
            f"{len(base_items)} baseline vs {len(treat_items)} treatment")
    pairs, excluded = [], []
    for index, (b, t) in enumerate(zip(base_items, treat_items)):
        bad = [name for name, v in (("baseline", b), ("treatment", t))
               if v is None or isinstance(v, bool)
               or not isinstance(v, (int, float))
               or not math.isfinite(v)]
        if bad:
            excluded.append({"index": index,
                             "reason": "unusable " + " and ".join(bad)
                                       + " value (pairwise exclusion)"})
        else:
            pairs.append({"index": index, "baseline": float(b),
                          "treatment": float(t),
                          "difference": float(t) - float(b)})
    return {
        "pairs": pairs,
        "differences": [p["difference"] for p in pairs],
        "n_pairs": len(pairs),
        "n_supplied": len(base_items),
        "excluded_count": len(excluded),
        "excluded": excluded,
        "direction": "difference = treatment - baseline",
    }


def _as_list(values: Any, field: str) -> list:
    if values is None or isinstance(values, (str, bytes, dict)):
        raise ValueError(f"{field} must be a sequence of numbers")
    try:
        return list(values)
    except TypeError:
        raise ValueError(f"{field} must be a sequence of numbers") from None


def cohen_dz(differences: Any, *, data_kind: str | None = None) -> dict:
    """Cohen's dz = mean(differences) / sample SD(differences)."""
    usable, excluded = _clean(differences, "differences")
    n = len(usable)
    result: dict[str, Any] = {
        "effect_size": "Cohen dz (paired)",
        "n": n, "excluded_count": len(excluded), "excluded": excluded,
        "assumptions": ["dz standardises by the SD of the differences, "
                        "not a pooled SD; it is not comparable to "
                        "between-groups Cohen d without care"],
        "warnings": _small_n_warnings(n, "paired differences"),
    }
    if n < 2:
        result.update(value=None, mean_difference=None, sd_difference=None,
                      undefined_reason="dz needs n >= 2 paired differences")
        return _stamp(result, data_kind)
    mean = math.fsum(usable) / n
    sd = math.sqrt(math.fsum((d - mean) ** 2 for d in usable) / (n - 1))
    result.update(mean_difference=mean, sd_difference=sd)
    if sd == 0.0:
        result.update(value=None,
                      undefined_reason="SD of differences is zero, so dz "
                                       "is undefined (not infinite)")
        result["warnings"].append(
            "all differences are identical; check for rounding or a "
            "constant offset before quoting an effect size")
    else:
        result.update(value=mean / sd, undefined_reason=None)
    return _stamp(result, data_kind)


def paired_t_test(baseline: Any, treatment: Any, *,
                  confidence: float = 0.95, alpha: float = 0.05,
                  data_kind: str | None = None) -> dict:
    """Paired (dependent-samples) t-test on treatment - baseline."""
    alpha = _probability(alpha, "alpha")
    paired = paired_differences(baseline, treatment)
    diffs = paired["differences"]
    n = len(diffs)
    result: dict[str, Any] = {
        "test": "paired t-test (two-sided)",
        "n_pairs": n,
        "n_supplied": paired["n_supplied"],
        "excluded_count": paired["excluded_count"],
        "excluded": paired["excluded"],
        "direction": paired["direction"],
        "alpha": alpha,
        "assumptions": [
            "pairs are independent of each other",
            "differences are approximately normally distributed "
            "(or n is large enough for the mean to be)",
            "pairing is real: each treatment value belongs to the "
            "baseline value at the same index",
        ],
        "warnings": _small_n_warnings(n, "pairs"),
    }
    if n < 2:
        result.update(t_statistic=None, df=None, p_value=None,
                      mean_difference=(diffs[0] if diffs else None),
                      undefined_reason="paired t-test needs n >= 2 pairs")
        return _stamp(result, data_kind)
    mean = math.fsum(diffs) / n
    sd = math.sqrt(math.fsum((d - mean) ** 2 for d in diffs) / (n - 1))
    result.update(mean_difference=mean, sd_difference=sd, df=n - 1,
                  mean_difference_ci=mean_ci(diffs, confidence=confidence),
                  cohen_dz=cohen_dz(diffs))
    if sd == 0.0:
        result.update(
            t_statistic=None, p_value=None,
            undefined_reason="SD of differences is zero; the t "
                             "statistic is undefined, not significant")
        result["warnings"].append(
            "all differences identical; report the constant difference "
            "itself rather than a p-value")
        return _stamp(result, data_kind)
    t_stat = mean / (sd / math.sqrt(n))
    # Two-sided p directly as the regularised incomplete beta.
    # 2*(1 - t_cdf(|t|)) cancels catastrophically for large |t|
    # and reports p=0.0 where the true p is merely very small.
    p_value = _regularised_beta(
        (n - 1) / ((n - 1) + t_stat * t_stat), (n - 1) / 2.0, 0.5)
    result.update(t_statistic=t_stat, p_value=min(1.0, max(0.0, p_value)),
                  p_value_method="exact from the t distribution",
                  significant_at_alpha=p_value < alpha,
                  undefined_reason=None)
    if p_value < alpha:
        result["warnings"].append(
            "p < alpha is not proof of a practically important "
            "effect; read it with the effect size and CI")
    return _stamp(result, data_kind)


def _average_ranks(values: list[float]) -> list[float]:
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        average = (i + 1 + j + 1) / 2.0  # ranks are 1-based
        for k in range(i, j + 1):
            ranks[order[k]] = average
        i = j + 1
    return ranks


def wilcoxon_signed_rank(baseline: Any = None, treatment: Any = None, *,
                         differences: Any = None, alpha: float = 0.05,
                         data_kind: str | None = None) -> dict:
    """Wilcoxon signed-rank test (two-sided) on paired differences.

    Pass either ``baseline`` + ``treatment`` or ``differences=``.
    Zero differences are excluded (and reported), ties get average
    ranks. Exact p by subset-sum DP for n <= 30 non-zero differences;
    otherwise a tie-corrected normal approximation with continuity
    correction, labelled as such.
    """
    alpha = _probability(alpha, "alpha")
    if differences is not None:
        if baseline is not None or treatment is not None:
            raise ValueError("pass baseline+treatment or differences, "
                             "not both")
        usable, excluded = _clean(differences, "differences")
        n_supplied = len(usable) + len(excluded)
    else:
        if baseline is None or treatment is None:
            raise ValueError("pass baseline+treatment or differences=")
        paired = paired_differences(baseline, treatment)
        usable, excluded = paired["differences"], paired["excluded"]
        n_supplied = paired["n_supplied"]
    nonzero = [d for d in usable if d != 0.0]
    zero_count = len(usable) - len(nonzero)
    n = len(nonzero)
    result: dict[str, Any] = {
        "test": "Wilcoxon signed-rank (two-sided)",
        "n": n, "n_supplied": n_supplied,
        "zero_differences_excluded": zero_count,
        "excluded_count": len(excluded), "excluded": excluded,
        "alpha": alpha,
        "assumptions": [
            "pairs are independent",
            "differences are at least ordinal and their distribution "
            "is symmetric around the median under the null",
            "zero differences carry no rank information and are "
            "excluded (standard Wilcoxon handling)",
        ],
        "warnings": _small_n_warnings(n, "non-zero differences"),
    }
    if n == 0:
        result.update(w_plus=None, w_minus=None, statistic=None,
                      p_value=None,
                      undefined_reason="no non-zero paired differences")
        return _stamp(result, data_kind)
    ranks = _average_ranks([abs(d) for d in nonzero])
    w_plus = math.fsum(r for r, d in zip(ranks, nonzero) if d > 0)
    w_minus = math.fsum(r for r, d in zip(ranks, nonzero) if d < 0)
    statistic = min(w_plus, w_minus)
    result.update(
        w_plus=w_plus, w_minus=w_minus, statistic=statistic,
        median_difference=percentile(usable, 50),
        # Matched-pairs rank-biserial correlation: +1 when every
        # ranked difference is positive, -1 when every one is
        # negative, 0 when the rank sums balance.
        rank_biserial_correlation=(
            (w_plus - w_minus) / (w_plus + w_minus)
            if (w_plus + w_minus) > 0 else None))
    if n <= WILCOXON_EXACT_MAX_N:
        # Ranks are multiples of 0.5; scale by 2 for integer DP.
        scaled = [int(round(2 * r)) for r in ranks]
        total = sum(scaled)
        counts = [0] * (total + 1)
        counts[0] = 1
        for s in scaled:
            for subtotal in range(total - s, -1, -1):
                counts[subtotal + s] += counts[subtotal]
        observed = int(round(2 * statistic))
        tail = sum(counts[:observed + 1]) / (2 ** n)
        p_value = min(1.0, 2.0 * tail)
        method = "exact (subset-sum enumeration of signed ranks)"
    else:
        mean_w = n * (n + 1) / 4.0
        tie_term = 0.0
        abs_sorted = sorted(abs(d) for d in nonzero)
        i = 0
        while i < n:
            j = i
            while j + 1 < n and abs_sorted[j + 1] == abs_sorted[i]:
                j += 1
            t = j - i + 1
            if t > 1:
                tie_term += t ** 3 - t
            i = j + 1
        var_w = n * (n + 1) * (2 * n + 1) / 24.0 - tie_term / 48.0
        if var_w <= 0:
            result.update(p_value=None,
                          undefined_reason="rank variance is zero")
            return _stamp(result, data_kind)
        z = max(0.0, (abs(w_plus - mean_w) - 0.5)
                / math.sqrt(var_w))
        p_value = min(1.0, 2.0 * (1.0 - _normal_cdf(z)))
        method = ("normal approximation, tie-corrected, with "
                  "continuity correction")
        result["z_statistic"] = z
    result.update(p_value=p_value, p_value_method=method,
                  significant_at_alpha=p_value < alpha,
                  undefined_reason=None)
    if n < VERY_SMALL_N:
        result["warnings"].append(
            f"with n={n} the smallest achievable two-sided exact "
            f"p-value is {2.0 / 2 ** n:.4g}; significance at "
            f"alpha={alpha} may be mathematically unreachable")
    return _stamp(result, data_kind)


def sign_test(baseline: Any = None, treatment: Any = None, *,
              differences: Any = None, alpha: float = 0.05,
              data_kind: str | None = None) -> dict:
    """Exact two-sided sign test (doubled smaller binomial tail)."""
    alpha = _probability(alpha, "alpha")
    if differences is not None:
        if baseline is not None or treatment is not None:
            raise ValueError("pass baseline+treatment or differences, "
                             "not both")
        usable, excluded = _clean(differences, "differences")
    else:
        if baseline is None or treatment is None:
            raise ValueError("pass baseline+treatment or differences=")
        paired = paired_differences(baseline, treatment)
        usable, excluded = paired["differences"], paired["excluded"]
    positive = sum(1 for d in usable if d > 0)
    negative = sum(1 for d in usable if d < 0)
    zeros = len(usable) - positive - negative
    n = positive + negative
    result: dict[str, Any] = {
        "test": "sign test (two-sided, exact binomial)",
        "positive": positive, "negative": negative,
        "zero_differences_excluded": zeros, "n": n,
        "excluded_count": len(excluded), "excluded": excluded,
        "alpha": alpha,
        "assumptions": [
            "pairs are independent",
            "only the direction of each difference is used; "
            "magnitudes are ignored, so power is low",
            "zero differences are excluded",
        ],
        "warnings": _small_n_warnings(n, "non-zero differences"),
    }
    if n == 0:
        result.update(p_value=None,
                      undefined_reason="no non-zero paired differences")
        return _stamp(result, data_kind)
    smaller = min(positive, negative)
    tail = math.fsum(math.comb(n, k) for k in range(smaller + 1)) / 2 ** n
    p_value = min(1.0, 2.0 * tail)
    result.update(p_value=p_value,
                  p_value_method="exact binomial, doubled smaller tail",
                  significant_at_alpha=p_value < alpha,
                  undefined_reason=None)
    return _stamp(result, data_kind)


def paired_analysis(baseline: Any, treatment: Any, *,
                    confidence: float = 0.95, alpha: float = 0.05,
                    data_kind: str | None = None) -> dict:
    """Full paired comparison: descriptives, dz, t, Wilcoxon, sign.

    All three tests are reported together so the reader can see
    whether a conclusion depends on the test chosen; picking only
    the smallest p-value afterwards would manufacture significance.
    """
    paired = paired_differences(baseline, treatment)
    diffs = paired["differences"]
    base_vals = [p["baseline"] for p in paired["pairs"]]
    treat_vals = [p["treatment"] for p in paired["pairs"]]
    result: dict[str, Any] = {
        "direction": paired["direction"],
        "n_pairs": paired["n_pairs"],
        "n_supplied": paired["n_supplied"],
        "excluded_count": paired["excluded_count"],
        "excluded": paired["excluded"],
        "baseline": describe(base_vals, confidence=confidence),
        "treatment": describe(treat_vals, confidence=confidence),
        "differences": describe(diffs, confidence=confidence),
        "cohen_dz": cohen_dz(diffs),
        "paired_t_test": paired_t_test(baseline, treatment,
                                       confidence=confidence, alpha=alpha),
        "wilcoxon_signed_rank": wilcoxon_signed_rank(
            differences=diffs, alpha=alpha),
        "sign_test": sign_test(differences=diffs, alpha=alpha),
        "assumptions": [
            "each treatment value is paired with the baseline value "
            "at the same index (same run/scenario/seed)",
            "all three tests are reported; do not select the "
            "smallest p-value after seeing the results",
        ],
        "warnings": _small_n_warnings(paired["n_pairs"], "pairs"),
    }
    return _stamp(result, data_kind)


def ablation_comparison(baseline: dict, variants: dict, *,
                        confidence: float = 0.95, alpha: float = 0.05,
                        data_kind: str | None = None) -> dict:
    """Compare each ablation variant against the full baseline.

    ``baseline``: ``{metric: [per-run values]}``; ``variants``:
    ``{variant_name: {metric: [per-run values]}}``. Values are paired
    by index (same run/scenario), so each variant series must align
    with the baseline series for that metric; misalignment raises
    rather than silently truncating. A metric a variant does not
    supply is reported unavailable, never zero.
    """
    if not isinstance(baseline, dict) or not baseline:
        raise ValueError("baseline must be a non-empty {metric: values} "
                         "object")
    if not isinstance(variants, dict) or not variants:
        raise ValueError("variants must be a non-empty "
                         "{name: {metric: values}} object")
    # Materialise every series once: a generator baseline would
    # otherwise be exhausted by the first variant and silently
    # compare later variants against nothing.
    baseline = {metric: _as_list(values, f"baseline[{metric!r}]")
                for metric, values in baseline.items()}
    variants = {
        name: ({metric: _as_list(values, f"variants[{name!r}]"
                                          f"[{metric!r}]")
                for metric, values in metrics.items()}
               if isinstance(metrics, dict) else metrics)
        for name, metrics in variants.items()}
    comparisons: dict[str, dict] = {}
    test_count = 0
    for name, metrics in variants.items():
        if not isinstance(metrics, dict):
            raise ValueError(f"variants[{name!r}] must be an object")
        per_metric: dict[str, dict] = {}
        for metric, base_values in baseline.items():
            if metric not in metrics:
                per_metric[metric] = {
                    "value": None,
                    "undefined_reason": f"variant {name!r} supplied no "
                                        f"{metric!r} values",
                }
                continue
            analysis = paired_analysis(base_values, metrics[metric],
                                       confidence=confidence, alpha=alpha)
            test_count += 1
            base_mean = analysis["baseline"]["mean"]
            treat_mean = analysis["treatment"]["mean"]
            if base_mean in (None, 0.0) or treat_mean is None:
                pct = None
                pct_reason = ("percent change undefined: baseline mean "
                              "is zero or unavailable")
            else:
                pct = 100.0 * (treat_mean - base_mean) / abs(base_mean)
                pct_reason = None
            per_metric[metric] = {
                **analysis,
                "mean_change": (treat_mean - base_mean
                                if None not in (base_mean, treat_mean)
                                else None),
                "percent_change_of_mean": pct,
                "percent_change_undefined_reason": pct_reason,
            }
        comparisons[name] = per_metric
    result: dict[str, Any] = {
        "baseline_metrics": sorted(baseline),
        "variants": sorted(variants),
        "comparisons": comparisons,
        "comparison_count": test_count,
        "assumptions": [
            "variant and baseline values are paired by index "
            "(identical run/scenario/seed per position)",
            "difference = variant - baseline; whether a positive "
            "difference is good depends on the metric",
        ],
        "warnings": [
            f"{test_count} paired comparisons are reported without "
            "multiple-comparison correction; at alpha="
            f"{alpha} some may cross the threshold by chance "
            f"(Bonferroni per-test alpha would be "
            f"{alpha / test_count:.4g})" if test_count else
            "no comparisons could be computed",
            "report every variant and metric run, not only the "
            "favourable ones",
        ],
    }
    return _stamp(result, data_kind)


# -- inter-rater agreement -----------------------------------------------------


def cohen_kappa(ratings_a: Any, ratings_b: Any, *,
                data_kind: str | None = None) -> dict:
    """Cohen's kappa for two raters labelling the same cases.

    ``ratings_a`` / ``ratings_b`` are paired category labels (text
    or numbers). A pair with a missing (``None``) label on either
    side is excluded pairwise and counted, never treated as a
    category. kappa = (po - pe) / (1 - pe), where ``po`` is the
    observed agreement rate and ``pe`` the chance agreement from
    the two raters' marginal category rates. Kappa is undefined
    (``value`` None + reason, agreement rate still reported) when
    pe = 1, which happens when both raters always use one and the
    same category. No strength label ("substantial", ...) is
    attached: those bands are conventions, not measurements.
    """
    a_items = _as_list(ratings_a, "ratings_a")
    b_items = _as_list(ratings_b, "ratings_b")
    if len(a_items) != len(b_items):
        raise ValueError(
            f"paired ratings must have equal length, got "
            f"{len(a_items)} vs {len(b_items)}")
    pairs: list[tuple[Any, Any]] = []
    excluded = []
    for index, (a, b) in enumerate(zip(a_items, b_items)):
        bad = [name for name, v in (("ratings_a", a), ("ratings_b", b))
               if v is None or isinstance(v, bool)
               or not isinstance(v, (str, int, float))
               or (isinstance(v, float) and not math.isfinite(v))
               or (isinstance(v, str) and not v.strip())]
        if bad:
            excluded.append({
                "index": index,
                "reason": "unusable " + " and ".join(bad)
                          + " label (pairwise exclusion)"})
        else:
            pairs.append((a.strip() if isinstance(a, str) else a,
                          b.strip() if isinstance(b, str) else b))
    n = len(pairs)
    result: dict[str, Any] = {
        "statistic": "Cohen kappa (two raters)",
        "n": n,
        "n_supplied": len(a_items),
        "excluded_count": len(excluded),
        "excluded": excluded,
        "assumptions": [
            "both raters labelled the same cases independently",
            "categories are nominal; kappa gives no partial credit "
            "for near-miss categories",
            "chance agreement pe is computed from the raters' own "
            "marginal category rates, so kappa depends on category "
            "prevalence and is not comparable across very different "
            "prevalences without care",
        ],
        "warnings": _small_n_warnings(n, "paired ratings"),
    }
    if n == 0:
        result.update(value=None, agreement_rate=None,
                      chance_agreement=None, categories=[],
                      undefined_reason="no case has both raters' "
                                       "labels recorded")
        return _stamp(result, data_kind)
    categories = sorted({label for pair in pairs for label in pair},
                        key=lambda v: (str(type(v)), str(v)))
    agreements = sum(1 for a, b in pairs if a == b)
    po = agreements / n
    marginals: dict[str, dict[str, float]] = {}
    pe = 0.0
    for side, index in (("ratings_a", 0), ("ratings_b", 1)):
        marginals[side] = {
            str(category): sum(1 for pair in pairs
                               if pair[index] == category) / n
            for category in categories}
    for category in categories:
        pe += (marginals["ratings_a"][str(category)]
               * marginals["ratings_b"][str(category)])
    result.update(agreement_count=agreements, agreement_rate=po,
                  chance_agreement=pe,
                  categories=[str(c) for c in categories],
                  marginals=marginals)
    if pe >= 1.0:
        result.update(
            value=None,
            undefined_reason="chance agreement is 1 (both raters "
                             "always used one and the same "
                             "category), so kappa is undefined; "
                             "the agreement rate still stands")
    else:
        result.update(value=(po - pe) / (1.0 - pe),
                      undefined_reason=None)
    return _stamp(result, data_kind)


# -- sample-size planning --------------------------------------------------------


def sample_size_estimate(pilot_differences: Any = None, *,
                         pilot_sd: float | None = None,
                         pilot_variance: float | None = None,
                         effect_size: float | None = None,
                         standardized_effect: float | None = None,
                         alpha: float = 0.05, power: float = 0.80,
                         design: str = "paired",
                         two_sided: bool = True,
                         data_kind: str | None = None) -> dict:
    """Pilot-based sample-size estimate (normal approximation).

    Paired design: ``n_pairs = ((z_alpha + z_power) * pilot_sd /
    effect)^2`` where ``pilot_sd`` is the SD of pilot paired
    differences. Two-sample design (equal groups): the same
    quantity times 2, per group. Supply exactly one pilot basis
    (``pilot_differences``, ``pilot_sd`` or ``pilot_variance``)
    plus ``effect_size``, or a ``standardized_effect``
    (effect / SD) instead. Conflicting inputs raise rather than
    silently overriding each other. With no pilot basis and no
    standardized effect the result is unavailable, never guessed.

    This is a planning estimate: the normal approximation ignores
    t critical values, so at small n the exact t-based size is
    larger (standardized effect 0.5, alpha 0.05 two-sided, power
    0.80: normal approximation 32 pairs / 63 per group; exact
    t-based 34 pairs / 64 per group). Record the assumptions with
    the protocol before freezing it.
    """
    if design not in ("paired", "two_sample"):
        raise ValueError("design must be 'paired' or 'two_sample'")
    alpha = _probability(alpha, "alpha")
    power = _probability(power, "power")
    if not isinstance(two_sided, bool):
        raise ValueError("two_sided must be true or false")
    bases = [name for name, value in (
        ("pilot_differences", pilot_differences),
        ("pilot_sd", pilot_sd),
        ("pilot_variance", pilot_variance)) if value is not None]
    if len(bases) > 1:
        raise ValueError(
            "supply exactly one pilot basis, not "
            + " and ".join(bases)
            + "; conflicting pilot inputs are not merged silently")
    if effect_size is not None and standardized_effect is not None:
        raise ValueError(
            "supply effect_size or standardized_effect, not both")
    for name, value in (("effect_size", effect_size),
                        ("standardized_effect", standardized_effect)):
        if value is not None and (isinstance(value, bool)
                                  or not isinstance(value, (int, float))
                                  or not math.isfinite(value)
                                  or value == 0):
            raise ValueError(f"{name} must be a non-zero finite number")
    assumptions = [
        "normal approximation for the mean difference (z critical "
        "values, not t); exact t-based sizing needs slightly more "
        "observations at small n",
        "pilot variance carries over to the main study and the "
        "true effect is at least the target effect; a smaller true "
        "effect or larger variance raises the required size",
        ("paired differences are independent"
         if design == "paired" else
         "two independent groups of equal size with a common SD"),
        "alpha, power, design and sidedness as recorded in this "
        "estimate; changing any of them changes the size",
    ]
    result: dict[str, Any] = {
        "statistic": "sample-size estimate from pilot variance",
        "estimate": True,
        "estimate_label": "Estimate only (normal approximation "
                          "from pilot variance)",
        "design": design, "alpha": alpha, "power": power,
        "two_sided": two_sided,
        "assumptions": assumptions,
        "warnings": [],
    }

    def unavailable(reason: str) -> dict:
        result.update(value=None, required_n=None, available=False,
                      undefined_reason=reason)
        return _stamp(result, data_kind)

    pilot_n = None
    sd = None
    if pilot_differences is not None:
        usable, excluded = _clean(pilot_differences,
                                  "pilot_differences")
        if excluded:
            raise ValueError(
                "pilot_differences contains missing/non-numeric/"
                "non-finite values; remove or explain unusable "
                "pilot observations before sizing from them")
        pilot_n = len(usable)
        if pilot_n >= 2:
            mean = math.fsum(usable) / pilot_n
            sd = math.sqrt(
                math.fsum((v - mean) ** 2 for v in usable)
                / (pilot_n - 1))
    elif pilot_sd is not None:
        if isinstance(pilot_sd, bool) \
                or not isinstance(pilot_sd, (int, float)) \
                or not math.isfinite(pilot_sd) or pilot_sd < 0:
            raise ValueError("pilot_sd must be a finite number >= 0")
        sd = float(pilot_sd)
    elif pilot_variance is not None:
        if isinstance(pilot_variance, bool) \
                or not isinstance(pilot_variance, (int, float)) \
                or not math.isfinite(pilot_variance) \
                or pilot_variance < 0:
            raise ValueError(
                "pilot_variance must be a finite number >= 0")
        sd = math.sqrt(float(pilot_variance))

    if effect_size is None and standardized_effect is None:
        return unavailable(
            "no target effect supplied (effect_size or "
            "standardized_effect), so no sample size can be "
            "estimated")
    if standardized_effect is not None:
        ratio = abs(float(standardized_effect))
    else:
        if sd is None:
            return unavailable(
                "no pilot variance available (supply at least two "
                "pilot differences, pilot_sd, or pilot_variance), "
                "so no sample size can be estimated")
        if sd == 0.0:
            return unavailable(
                "pilot SD is zero, so the formula would claim any "
                "sample size suffices; collect pilot data with "
                "real variation first")
        ratio = abs(float(effect_size)) / sd

    z_alpha = normal_ppf(1.0 - alpha / 2.0) if two_sided \
        else normal_ppf(1.0 - alpha)
    z_power = normal_ppf(power)
    unrounded = ((z_alpha + z_power) / ratio) ** 2
    if design == "two_sample":
        unrounded *= 2.0
    required = max(2, math.ceil(unrounded))
    warnings = [
        "estimate only: pilot variance is uncertain and the true "
        "effect may be smaller than the target, either of which "
        "raises the required size",
        "normal approximation; exact t-based sizing at small n "
        "needs slightly more observations",
    ]
    if pilot_n is not None and pilot_n < SMALL_N:
        warnings.append(
            f"pilot sample is small (n={pilot_n}); its variance "
            "estimate is fragile")
    if power <= alpha:
        warnings.append(
            "target power is not above alpha; check the design "
            "inputs")
    result.update(
        value=required, required_n=required, available=True,
        undefined_reason=None,
        unit=("pairs" if design == "paired"
              else "observations per group"),
        required_pairs=required if design == "paired" else None,
        required_per_group=(required if design == "two_sample"
                            else None),
        required_total=(required if design == "paired"
                        else 2 * required),
        unrounded_n=unrounded,
        z_alpha=z_alpha, z_power=z_power,
        effect_size=(float(effect_size)
                     if effect_size is not None else None),
        standardized_effect=ratio,
        pilot_sd=sd,
        pilot_variance=(sd ** 2 if sd is not None else None),
        pilot_n=pilot_n,
        warnings=warnings,
    )
    return _stamp(result, data_kind)



__all__ = [
    "SMALL_N", "VERY_SMALL_N", "WILCOXON_EXACT_MAX_N",
    "t_cdf", "t_ppf", "percentile", "describe", "mean_ci",
    "outlier_report", "paired_differences", "cohen_dz",
    "paired_t_test", "wilcoxon_signed_rank", "sign_test",
    "paired_analysis", "ablation_comparison", "cohen_kappa",
    "sample_size_estimate", "normal_ppf",
]
