# Digital twin research evaluation

Reproducible evaluation of the twin subsystem on synthetic data with
known ground truth. These numbers measure how the software handles
one small synthetic story on one development machine. They do not
prove detection quality, twin accuracy against the real lab, or
research novelty. Physical validation in the college Cyber Range is
still required.

Run it:

```bash
PYTHONPATH=src python3 benchmarks/twin_eval.py --scale 1000,10000,100000
# or
PYTHONPATH=src python3 -m soc research-eval --scales 1000,10000
```

## Methodology

- One deterministic seeded scenario (seed 7, 15 records, 4 roles):
  benign noise, attacker-to-victim traffic, five victim
  authentication failures, a suspicious victim process, one alert,
  monitor observation. Ground truth (roles, edges, affected role,
  techniques T1110/T1059, expected recommendation categories) is
  known by construction.
- Records go into temporary SQLite stores. No lab machine, real
  tool or network is contacted. Replay executes nothing.
- Accuracy is precision/recall/F1 against ground truth.
  Reconstruction scoring also checks that inferred edges are
  labelled inferred, never confirmed.
- Event-to-state latency inserts one record and rebuilds twin
  state, five samples, wall clock.
- Scaling inserts N synthetic records into a fresh store and times
  insert, twin build and replay build. Peak memory is the process
  `ru_maxrss` (Linux), cumulative for the process.

```mermaid
flowchart LR
    G[Seeded ground-truth scenario] --> DB[(Temporary store)]
    DB --> T[Twin build]
    DB --> R[Reconstruction]
    DB --> C[Coverage + rule validation]
    T --> P[Posture]
    C --> AD[Adaptive recommendations]
    DB --> RP[Replay twice<br/>hash comparison]
    T --> M[Accuracy / latency / memory]
    R --> M
    AD --> M
    RP --> M
```

## Measured results (2027-01-01, development VM, Python 3.12)

Scenario hash `f84d87d30c4eefc…`, synthetic, seed 7.

| Measure | Result |
| --- | --- |
| Twin synchronization accuracy (roles + edges) | 1.000 (precision/recall/F1 all 1.0) |
| Event-to-state latency | median 0.735 ms, p95 0.931 ms (5 samples) |
| Reconstruction edge accuracy | F1 0.857 (precision 0.75, recall 1.0) |
| Reconstruction labelling | OK: 1 inferred edge (monitor→victim), labelled inferred, 0 confirmed claims |
| Reconstruction technique recall | 0.5 (T1110 found; process technique not confirmed from alert) |
| Coverage | 6 validated / 21 techniques (28.6%), 15 blind, 0 telemetry-missing |
| Rule validation (35 labelled cases) | TP 23, FP 0, FN 0, TN 187, precision/recall/F1 1.0 |
| Recommendation category accuracy | F1 0.857 (precision 0.75, recall 1.0; 21 recommendations, all 3 expected categories present, one extra category) |
| Replay consistency | 16 frames, identical consistency hash on rebuild |
| Processing | 15 ground-truth records inserted in 0.858 ms |

The reconstruction precision below 1.0 is the honest cost of the
inferred monitor→victim edge: it is a labelled hypothesis, not
confirmed activity, and the evaluation counts it as an extra edge
rather than hiding it.

## Scaling (synthetic records, same run)

| Records | Insert | Twin build | Replay build | Frames | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 33.7 ms | 9.6 ms | 34.4 ms | 1,000 | 32 MB |
| 10,000 | 383 ms | 117 ms | 508 ms | 10,000 | 104 MB |
| 100,000 | 4,902 ms | 1,868 ms | 5,686 ms | 100,000 | 811 MB |

Replay holds all frames in memory; the API returns a labelled
frame slice (`frame_offset`/`frame_limit`, default 1,000) with the
full frame count and consistency hash. Very large exercises should
be replayed by exercise/incident window, not whole-database.

## Continuous validation extension (2027-01-01, same machine)

Detection coverage and rule validation after expanding the
built-in rule pack from 6 to 20 rules over the bundled
21-technique subset. Labelled synthetic dataset: 110 cases
(70 positive, 40 negative), hash
`c3d3ae1d86aad2df1da2d54e890e0bebfbb0ae1ec12c84b73a46a50391167de0`,
seed 42. Per-technique and per-rule precision/recall/F1,
false positives/negatives and latency are reported by
`validate_rules` (`per_technique`, `per_rule`).

| Measure | Before | After |
| --- | --- | --- |
| Configured coverage | 6/21 (28.6%) | 20/21 (95.2%) |
| Validated coverage | 6/21 (28.6%) | 20/21 (95.2%) |
| Blind techniques | 15 | 1 (T1497, no plausible telemetry) |
| Rule validation | TP 23, FP 0, FN 0, TN 187 (35 cases) | TP 74, FP 0, FN 0, TN 2126 (110 cases) |
| Precision / recall / F1 | 1.0 / 1.0 / 1.0 | 1.0 / 1.0 / 1.0 |
| Per-rule validation latency | — | median about 5.9 ms, max about 9.5 ms |

Coverage improvement is technique coverage, not recall: the old
6 rules also score FN 0 on the new dataset because expected
alerts only cover their own cases. Perfect synthetic scores do
not prove detection quality against real tool output; see
continuous-validation.md for campaign/simulation benchmarks
(campaign 44.2 ms, cached rerun 0.8 ms, 20/20 simulations pass).

## Limits

- One small synthetic story; ground truth known by construction.
- Single machine, single run timings; college hardware will differ.
- Synthetic records are cleaner than real Wazuh/Suricata/Sysmon
  output. Twin accuracy against real infrastructure, detection
  latency on real tools, and recommendation quality in live
  exercises can only be measured in the lab.
- No novelty claim is made. The value to test in the lab is
  whether provenance-labelled state, coverage gaps and replay help
  faculty and students see and assess exercises better.
