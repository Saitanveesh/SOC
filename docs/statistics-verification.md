# Statistics verification

How the numbers in `src/soc/statistics_engine.py` (and the kappa /
sample-size figures in `src/soc/methodology_metrics.py`, which
share the formulas) were checked against hand and textbook
values, what each method assumes, and where the implementation
deliberately differs from a common reference. The checks are
executable: `tests/test_integrity_protocol_stats.py` (plus the
older fixtures in `tests/test_statistics_engine.py`). Run them
with:

```
PYTHONPATH=src:tests python3 -m unittest test_integrity_protocol_stats test_statistics_engine
```

No result in this document is a measurement from the lab. Every
fixture is a published textbook data set or arithmetic worked by
hand below, used only to verify the calculations.

## Methods and formulas

| Statistic | Formula / method | Notes |
| --- | --- | --- |
| Percentile | Linear interpolation, rank = p/100 × (n−1) ("type 7") | Same definition as R/numpy default |
| Mean CI | mean ± t(0.5+confidence/2, n−1) × SD/√n | Sample SD (n−1); undefined at n<2 |
| Paired t-test | t = mean(d) / (SD(d)/√n), df = n−1, d = treatment − baseline | Two-sided p computed directly as the regularised incomplete beta I(df/(df+t²), df/2, 1/2), not 2×(1−CDF), which cancels to p=0 for large t |
| Cohen dz | mean(d) / SD(d) | Standardises by the SD of the differences; not interchangeable with between-groups d |
| Wilcoxon signed-rank | Average ranks for ties, zero differences excluded; exact two-sided p by subset-sum enumeration of the signed ranks for n≤30, else tie-corrected normal approximation with continuity correction | Matched-pairs rank-biserial correlation (W+−W−)/(W++W−) reported as the effect size |
| Sign test | Exact binomial, doubled smaller tail, zeros excluded | Direction only; low power by construction |
| Cohen kappa | κ = (po − pe)/(1 − pe), pe from the two raters' marginal category rates | Undefined when pe=1; no strength bands attached |
| Sample size | Normal approximation: paired n = ((z(α)+z(power))·pilot SD/effect)², two-sample per group ×2, rounded up | Planning estimate only; exact t-based sizing is larger at small n (see below) |

Missing / non-numeric / non-finite values are excluded pairwise
(or per series), counted, and reported with indices — never
imputed and never read as zero. Outliers (1.5×IQR fence) are
reported and kept in every summary.

## Reference values checked

Tolerances: exact fractions are asserted exactly; table values to
the printed precision (6 decimal places unless stated).

### t and normal quantiles (standard tables)

| Quantity | Reference | Source |
| --- | --- | --- |
| t(0.975, df=4) | 2.776445 | t table |
| t(0.975, df=7) | 2.364624 | t table |
| t(0.975, df=9) | 2.262157 | t table |
| t(0.975, df=10) | 2.228139 | t table |
| t(0.975, df=30) | 2.042272 | t table |
| t(0.9999, df=1) | 3183.099 | df=1 is Cauchy: tan(π(p−½)) |
| z(0.975) | 1.959964 | normal table |
| z(0.80) | 0.841621 | normal table |

The df=1 case matters: a fixed search bracket (for example
±1000) silently caps the quantile at the bracket edge. The
implementation expands the bracket until it straddles p, and a
test pins the Cauchy value.

### Paired t, effect size, Wilcoxon, sign — "sleep" data

Extra hours of sleep for 10 subjects under two drugs (the data
set printed in R's `t.test` examples; differences are
drug 2 − drug 1, so signs flip versus R's drug 1 − drug 2):

- Differences: mean 1.58, SD 1.229995.
- Paired t = 1.58 / (1.229995/√10) = **4.062128**, df 9,
  two-sided **p = 0.002833** (R prints |t| = 4.0621, p = 0.002833).
- Cohen dz = 1.58 / 1.229995 = **1.284558**.
- Wilcoxon: one zero difference excluded, 9 positive, W+ = 45,
  W− = 0, exact **p = 2/2⁹ = 0.00390625**, rank-biserial = 1.0.
  Note: R's `wilcox.test` switches to a normal approximation
  when zeroes/ties are present and prints a different p for this
  data. The exact conditional enumeration over the observed
  ranks is the defensible small-sample value; the method is
  labelled in every result (`p_value_method`).
- Sign test: 9 positive, 0 negative, 1 zero excluded,
  **p = 2/512 = 0.00390625**.

Hand fixtures also checked: differences [2,1,3,2,3] give
dz = 2.2/√0.7 = 2.629503 and t = 5.879747 (df 4, p = 0.004181);
Wilcoxon differences [3,−1,4,2,5] give W+ = 14, W− = 1,
p = 0.125 (2 of 32 sign assignments sum to ≤1, doubled),
rank-biserial 13/15; tied differences [1,1,−1,2] give average
ranks 2,2,2,4, W+ = 8, W− = 2, p = 0.5; a 9-positive/1-negative
sign test gives p = 22/1024 = 0.021484375 exactly.

A large-t guard is pinned too: differences alternating 10.1/9.9
(n=10) give t = 300, df 9, p ≈ 2.6×10⁻¹⁹ — reported as that
small number, not 0.0.

### Confidence interval

Series [2,4,4,4,5,5,7,9]: mean 5, sum of squared deviations 32,
sample SD √(32/7) = 2.138090, SE = 0.755929,
t(0.975, 7) = 2.364624, margin 1.787488,
95% CI **[3.212512, 6.787488]**.

Percentiles (type 7) on 1..10: p25 = 3.25, p50 = 5.5, p90 = 9.1.

### Cohen kappa

Table [[20,5],[10,15]] (rows rater A yes/no, columns rater B
yes/no, n=50): observed agreement po = 35/50 = 0.7; marginals
A: 0.5/0.5, B: 0.6/0.4, so chance agreement
pe = 0.5×0.6 + 0.5×0.4 = 0.5 and
**κ = (0.7−0.5)/(1−0.5) = 0.4**.

Table [[45,15],[25,15]] (n=100): po = 0.6,
pe = 0.6×0.7 + 0.4×0.3 = 0.54,
**κ = 0.06/0.46 = 3/23 ≈ 0.130435** — the same 60% agreement
earns a much smaller kappa at higher prevalence, which is why
the result carries a prevalence warning and no strength label.

Perfect agreement across varied categories gives κ = 1. Both
raters always choosing one category gives pe = 1: kappa is
undefined (reported as such) while the agreement rate still
stands. The statistics-engine kappa is also cross-checked
against `methodology_metrics.analyst_decision_consistency` on
the same table.

### Sample size (pilot-based, normal approximation)

Standardized effect 0.5, α = 0.05 two-sided, power 0.80:
z(0.975) = 1.959964, z(0.80) = 0.841621.

- Paired: ((1.959964 + 0.841621)/0.5)² = 31.3955 → **32 pairs**.
- Two-sample: 2 × 31.3955 = 62.7910 → **63 per group** (126 total).

The same numbers come out of pilot SD 10 with target effect 5,
pilot variance 100 with effect 5, and pilot differences
[8,10,12,10] (SD √(8/3)) with effect SD/2; the statistics-engine
and methodology-metrics implementations are cross-checked
against each other.

**Normal approximation vs exact t-based sizing.** Cohen's
published tables (exact t) give 34 pairs and 64 per group for
the same inputs. The normal approximation therefore
*understates* the required size by about 2 pairs / 1 per group
here, more at smaller n. Every estimate says so in its warnings,
records alpha/power/design/sidedness, the pilot basis (pilot n,
SD/variance, target effect) and its assumptions, and is labelled
an estimate. It is a planning figure to record in the protocol
before freezing — not a guarantee of power, and not a substitute
for re-estimating from the pilot actually collected.

## What this verification does not establish

- That any particular comparison in the range is powered,
  unbiased, or significant — that depends on the real pilot
  variance, the declared primary outcome, and fair trial
  execution (same telemetry/rules/dataset hashes, intact
  baseline), which the protocol and comparative modules gate.
- Normality or independence of real measurements; each result
  states its assumptions and small-sample warnings instead.
- Exactness of the Wilcoxon normal approximation above n=30
  (labelled as an approximation in the result) or of the
  sample-size normal approximation (above).
