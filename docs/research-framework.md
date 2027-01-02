# Research framework

Paper title: Design, Development and Experimental Evaluation of a
Unified Security Operations Framework for Threat Simulation,
Detection, Analysis and Response.

Hypothesis: integrating security testing, threat detection,
incident analysis and defensive response within a unified framework
can improve the consistency, traceability and effectiveness of
security operations.

The framework is the research contribution. The college cyber
range is the experimental infrastructure. Final experiments use
real operating systems, actual network traffic, genuine security
events and real monitoring tools in an isolated physical network.
Development fixtures verify software only. They are never
laboratory results, and this document reports no results.

## Comparative evaluation

Configuration A is the conventional SIEM workflow: standard
endpoint and network monitoring, event collection and correlation,
alert generation, conventional analyst investigation and manual
defensive response.

Configuration B is the proposed unified framework: equivalent
monitoring, integrated security validation, infrastructure-aware
analysis, Cyber Digital Twin, incident reconstruction,
evidence-linked investigation, adaptive defensive recommendations,
and authorized response with retesting.

Both configurations use the same infrastructure, telemetry,
detection rules and experimental conditions wherever possible.
The conventional baseline is never deliberately weakened; the
fairness check flags a weakened baseline, a different dataset or
rules hash, different telemetry, mixed data kinds, and unpaired
trials. Trials are paired by scenario and repetition, repeated,
and analyst order is counterbalanced (A then B, or B then A).
Component ablation variants switch off one part of B at a time:
Digital Twin, evidence analysis, or adaptive defense.

```mermaid
flowchart TD
    R[Real Cyber Range] --> C[Common Experimental Conditions]
    C --> A[Conventional SIEM Workflow]
    C --> B[Our Unified Framework]
    A --> MA[Measured Results]
    B --> MB[Measured Results]
    G[Independent Ground Truth] --> E[Comparative Evaluation]
    MA --> E
    MB --> E
    E --> S[Statistical Analysis]
    S --> F[Research Findings]
```

## Experiment records

Every experiment records its identifier, objective, hypothesis,
framework configuration, hardware configuration, operating system
version, security tool versions, detection rule versions, initial
infrastructure state, approved scenario, independent and dependent
variables, start and end timestamps, expected and actual
observations, evidence, measurements and limitations. Records are
versioned: every change creates a new immutable version with a
content hash, so a record can be checked for tampering.
Configurations can be cloned or stored as templates for repeatable
trials. Clock synchronization source and uncertainty are recorded
with the experiment.

## Evidence model

Experiment, asset, security event, alert, incident,
infrastructure state, supporting evidence, analyst decision,
defensive recommendation, authorized response, recovery and retest
result are connected in one evidence graph. Every relationship
carries a source, a timestamp and a supporting basis. Original
logs and their hashes are preserved; a human-readable description
is a separate field and never overwrites the original. A
traceability report shows which stages of the chain are present,
missing or unreachable.

Incident analysis separates confirmed findings, inferred findings
and unknown information. Duplicate alerts are consolidated,
conflicting evidence is reported rather than silently resolved,
root-cause hypotheses list supporting and contradicting evidence,
and alternative explanations are kept visible. An incident is
never reported as fully reconstructed when essential evidence is
missing.

## Digital Twin analysis

The twin supports historical state reconstruction, temporal
dependency graphs, security state transitions, incident impact
propagation, configuration drift, missing telemetry detection,
conflicting state reconciliation, dependency-aware defensive
impact, pre-response and post-response comparison, and what-if
analysis. Predicted outcomes are labelled predicted and kept
separate from measured outcomes. State accuracy is measured only
against independently verified infrastructure records; without a
reference it is unavailable.

## Adaptive defensive intelligence

Recommendations consider incident severity, affected
infrastructure and dependencies, available evidence, existing
controls, operational impact, recovery requirements, and
confidence and uncertainty. Several alternatives are ranked, and
the basis for the ranking is explained factor by factor.
Privileged actions need authorization. The engine recommends only;
it cannot execute. After an authorized implementation, the
predicted effect is compared with the measured outcome.

## Telemetry resilience

Missing endpoint or network records, delayed, duplicated,
out-of-order and conflicting telemetry, monitoring disconnection
and recovery are evaluated on copies of captured telemetry. The
original dataset is hashed before and after and must be unchanged.
Operational monitoring is never disrupted by these experiments.
Effects on detection, reconstruction, confidence and accuracy are
measured against the undegraded copy.

## Independent ground truth

Ground truth is recorded independently: instructor-verified
records, reference infrastructure snapshots and independent
observations. It is never generated by the detection engine being
evaluated; such sources are refused. Ground truth is accessible
only for evaluation, only to faculty and admin roles, and every
access is logged. Comparison with observed results happens only
during evaluation, so ground truth cannot leak into detection or
investigation logic.

## Statistics

Repeated paired trials are summarized with mean, median, standard
deviation, confidence intervals and percentiles. Paired
comparisons report effect size and significance tests (paired
t-test, Wilcoxon signed-rank, sign test) with their assumptions.
Missing pairs are excluded and reported. Outliers are reported,
never removed. Small samples carry warnings, and a result is
never presented as significant when the test cannot support it.
Ablation comparisons estimate the contribution of the Digital
Twin, evidence analysis and adaptive defense separately.

## Export

Experimental records export as CSV and JSON: raw measurements,
metric definitions, experiment metadata, framework versions,
evidence references, comparison results, statistical summaries and
limitations, with a manifest of file hashes. Publication-ready
SVG plots cover latency, accuracy, resource use and comparative
performance. Credentials, addresses, hostnames and identifiable
student data are redacted from exports.

## Laboratory readiness

Repeatable workflows cover authentication security, endpoint
monitoring, network security monitoring, file integrity, security
configuration changes, incident investigation, defensive control
validation, monitoring availability, infrastructure state
synchronization, and recovery with retesting. Each needs
instructor approval, a registered laboratory system, verified
isolation, an emergency stop, preserved evidence and independent
ground truth. The software is ready to collect genuine data after
physical deployment; until then there are no laboratory results.

## Limitations

- No physical laboratory experiment has run yet.
- Synthetic and fixture measurements verify software behaviour;
  they do not estimate laboratory performance.
- Detection quality depends on genuine tool wording in the lab.
- Statistical power depends on the number of repeated trials and
  analysts the faculty can schedule.
- Clock uncertainty limits the precision of time-based metrics.

## Methodology strengthening (2027-01-02)

The objective is not to prove that the framework is superior at
any cost. The objective is to determine scientifically where it
performs better, where it does not, and why.

- An independent evidence collector preserves original laboratory
  telemetry in a separate write-once, hash-chained store.
  Analytical results never overwrite originals, and the
  collector's own CPU, memory, throughput and append latency are
  measured so its overhead is reported, not assumed away.
- Reference observations and ground truth live in an
  evaluation-only store. Detection, incident analysis and
  defensive recommendations cannot read them; access requires
  the evaluation purpose and is logged.
- Component-level evaluation compares five versioned
  configurations: conventional SIEM, unified evidence
  management, Digital Twin, adaptive defense and the complete
  framework, plus leave-one-out and add-one-in ablation rows.
  Comparisons require identical telemetry, rules and dataset
  hashes or they are flagged incomparable. The baseline is never
  artificially weakened.
- Legitimate network activity is recorded alongside authorized
  experiments so false alerts are measured, not only detections.
- Investigation correctness, evidence completeness, analyst
  decision consistency, response effectiveness, resource
  overhead and defensive-response impact on legitimate service
  availability are measured with documented definitions;
  missing values are unavailable, never zero.
- Resilience experiments use controlled copies of captured
  telemetry with missing, delayed or contradictory records.
  Originals are preserved and hash-verified.
- Experiments repeat with randomized or counterbalanced task
  order. Confidence intervals and effect sizes are reported.
  The final sample size is estimated from pilot variance after
  pilot measurements, and labelled an estimate.
- Investigation results are scored blind where feasible:
  configuration identity stays sealed until scores lock.
  Analyst experience is recorded. Institutional approval and
  participant consent must be recorded before analyst tasks can
  be marked final.
- Failed experiments, incorrect conclusions, missing
  measurements and negative results are recorded and retained.
  Exclusion requires a reason and a sensitivity note; nothing
  is selectively discarded.
- Experimental configurations, software releases, measurement
  definitions and evidence manifests are versioned and hashed.
- The evaluation protocol is frozen and approved before final
  results are collected. A post-freeze change creates a new
  protocol version and blocks final marking until re-approved.
  Development and pilot measurements stay separate from final
  results and are never pooled silently.
- Exports are reproducible bundles: dataset, definitions,
  versions, evidence manifest, limitations and a standalone
  analysis script that recomputes headline statistics from the
  exported data alone, for independent verification.

Real laboratory observations are used for the paper. Development
fixtures verify software only.
