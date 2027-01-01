# Continuous security validation

This cycle adds repeatable, non-destructive validation on top of
the digital twin and detection work. It answers four questions
from stored records: what detection coverage is configured,
validated or blind; which security controls pass, fail or are
unknown; what gaps remain; and whether a change improved or
regressed the range.

Nothing in this subsystem executes commands on any machine.
Simulations use labelled synthetic records in isolated temporary
stores. A simulation pass measures software behaviour on synthetic
data; it is not real-world proof and never becomes a genuine lab
observation. Live exercises still need instructor approval.

## Detection coverage

The built-in rule pack grew from 6 to 20 defensive rules over the
bundled 21-technique MITRE ATT&CK subset. Rules match normalized
record fields only (event type, summary text from Wazuh rule
descriptions, Suricata signatures, Sysmon summaries, ports,
counts in a time window). Each rule has labelled synthetic
positive and negative cases in the validation dataset.

Measured on the labelled dataset (110 cases: 70 positive,
40 negative; dataset hash
`c3d3ae1d86aad2df1da2d54e890e0bebfbb0ae1ec12c84b73a46a50391167de0`):

| Measure | Before | After |
| --- | --- | --- |
| Configured techniques | 6/21 (28.6%) | 20/21 (95.2%) |
| Validated techniques | 6/21 with the old run | 20/21 (95.2%) |
| Blind techniques | 15 | 1 |
| Rule validation totals | TP 23, FP 0, FN 0, TN 187 (35 cases) | TP 74, FP 0, FN 0, TN 2126 (110 cases) |
| Precision / recall / F1 | 1.0 / 1.0 / 1.0 | 1.0 / 1.0 / 1.0 |

Configured, validated and blind stay distinct: a technique is
validated only when a rule-validation run passed for its rule.
T1497 (Virtualization/Sandbox Evasion) stays blind honestly: no
normalized telemetry in this platform plausibly reports
sandbox-evasion checks, so no rule is claimed for it. The
coverage matrix carries that reason in `gap_reason`.

Perfect scores on a small synthetic dataset mean the rules match
their own labelled cases. Real Wazuh/Suricata/Sysmon wording in
the lab will differ; phrase-based rules must be re-checked
against genuine records during lab acceptance.

## Control validation

`src/soc/controls.py` evaluates a control catalogue against twin
state, coverage, platform records, configuration and ingestion
health. Categories: endpoint monitoring (agent present and fresh
per asset), network monitoring (sensor per segment),
authentication (MFA-required roles, demo users absent in
laboratory mode, session timeouts, login throttle), firewall
(configured paths versus observed cross-segment edges, isolation
attestation) and logging (sources configured, ingestion
heartbeat fresh, retention set).

Every check reports expected, observed, status
(pass/fail/unknown), evidence and provenance. Missing input is
unknown, never a pass. Effectiveness is pass / (pass + fail);
unknown checks are excluded from the percentage and listed.

## Validation campaigns

A campaign is a named set of checks plus benign simulations,
with an optional schedule interval. Runs record expected versus
observed per check and a failure report. Validation is
incremental: each run stores a hash of its inputs (including
rule content); an unchanged rerun returns the cached run instead
of re-executing. A failed check execution is recorded as a
failed run, not hidden. Interrupted campaign state is recovered
honestly on restart.

```mermaid
flowchart TD
    C[Create campaign<br/>checks + simulations + interval] --> S{Due or manual run}
    S --> H{Input hash<br/>changed?}
    H -->|No| CACHE[Return cached run<br/>labelled cached]
    H -->|Yes| RUN[Run checks<br/>expected vs observed]
    RUN --> SIM[Run simulations<br/>isolated synthetic store]
    SIM --> REC[Record run + failures]
    REC --> CMP[Before/after comparison<br/>improvement / regression]
```

Checks include coverage thresholds, no blind techniques, no
control failures, posture threshold, no high-severity gaps,
clean rule validation and simulations passing. A check with
missing input reports unknown.

## Benign simulations and replay

`src/soc/bas.py` holds 20 benign simulations, one per covered
technique, tied to exercise packs where a pack exists. A
simulation injects its labelled synthetic record sequence into
an isolated temporary store, runs detection there, and measures
expected alerts generated or missed plus latency. It never
writes into the genuine event store, in either mode. Recorded
replay evaluation does the same for supplied records. A
simulation linked to a live exercise requires a recorded
instructor approval. No commands are executed anywhere.

## Gap analysis

`src/soc/gaps.py` combines coverage, controls, twin state,
records and validation results into prioritized gaps: missing
rule, missing telemetry, unavailable or stale agent,
insufficient evidence (alerts without evidence links), missed
alerts from simulation or validation false negatives, and
control failures. Each gap carries severity and a remediation
recommendation. Absent input produces no gap and no claim of
health.

## Before/after comparison

Validation state (coverage, controls, posture, gaps) can be
captured before a change and compared with the state after.
The comparison reports per-area deltas with improvement and
regression flags, so a rule or control change that helps one
area and hurts another is visible.

## Rule lifecycle

Rules move draft → validated → approved → deployed (prepared)
→ retired, with version snapshots and history.

```mermaid
stateDiagram-v2
    [*] --> draft: register (forced disabled)
    draft --> validated: clean labelled validation run attached
    validated --> draft: edit clears validation + approval
    validated --> approved: approver != author and != last editor
    approved --> deployed: deployment preparation<br/>enables rule + export bundle with hash
    deployed --> approved: rollback to previous version
    deployed --> retired: retire (disables rule)
    approved --> retired: retire
```

Gates: an unvalidated rule cannot be approved (validation needs
TP > 0, FP = 0, FN = 0 on the labelled set); an unapproved rule
cannot be deployed; built-in rules are seeded as deployed.
Deployment preparation produces an offline bundle with a
SHA-256 hash; it does not push anything to lab machines.

## Assessment reports

`src/soc/assessment.py` builds evidence-backed assessment
reports at asset, exercise and range scope, as JSON and
Markdown: coverage, controls, posture, gaps, validation
history and evidence-integrity status, generated from stored
records only. Evidence integrity is unknown unless recorded;
limitations are stated in every report.

## Approval-gated autonomous validation

Instructor-requested orchestration of predefined
non-destructive tests. The wording matters: this is
approval-gated autonomous validation of predefined
non-destructive tests. It is never autonomous exploitation,
and the orchestrator executes nothing on the victim in either
mode.

- Only catalogue tests (derived from the benign simulation
  catalogue and approved exercise packs), only assets
  registered with role victim, only approved packs. Anything
  else is refused. Parameters are allowlisted (`seed`,
  `max_events`); there is no arbitrary shell, no exploit
  generation and no autonomous targeting.
- An analyst (or admin) requests an exact scope: tests, victim,
  exercise, instance, time window, optional schedule. An admin
  who is not the requester must approve that exact scope; the
  approval carries a scope hash and expires at window end.
  No approval, self-approval, expired window or changed scope
  all refuse the run.
- Laboratory mode additionally requires a fresh isolation
  attestation with no external route; without it the run is
  refused fail-closed. Development mode is simulation-only.
- One live run per victim at a time. Per-test timeout, campaign
  timeout and event limits apply.
- Development: each test runs as an isolated synthetic
  simulation, labelled synthetic. Laboratory: the instructor
  runs the exercise-pack steps on the victim by hand; the
  orchestrator collects genuine endpoint/network records for
  the window read-only, hashes the evidence, runs detection
  and correlation analysis, compares expected versus observed
  alerts, and links incidents and reconstruction.
- Recommendations come from the adaptive engine and stay
  approval-gated, manual and recorded. After a recorded
  remediation, retesting runs and the campaign report
  (Markdown and JSON) records expected versus observed,
  evidence hashes, transitions and the full audit trail.

```mermaid
stateDiagram-v2
    [*] --> pending_approval: request exact scope
    pending_approval --> approved: admin approver != requester
    pending_approval --> rejected: admin rejects
    approved --> running: window + isolation + victim gates pass
    running --> collecting: tests sequenced
    collecting --> analyzing: evidence collected + hashed
    analyzing --> retesting: remediation recorded
    analyzing --> completed: no retest needed
    retesting --> completed
    running --> stopped: emergency stop (admin/faculty)
    collecting --> stopped: emergency stop
    running --> failed: timeout or gate failure
    approved --> stopped: emergency stop before start
```

Emergency stop (admin or faculty, API or CLI) halts the
orchestrator between tests and steps, marks the request
stopped and surfaces cleanup and recovery steps. Every
transition, approval, refusal and stop is audit-recorded. If
the process restarts with a run active, the run is marked
interrupted and is never auto-resumed; a new approval is
required. Roles: student none, viewer read, analyst request
and run, admin approve/reject, admin or faculty stop.

## Interface and API

The Validation page (grouped navigation, see
[ui-standards.md](ui-standards.md)) shows control
effectiveness, campaigns with create/run/history, filterable
controls table, gaps, benign simulations, before/after
comparison, assessment report generation and download, and
the autonomous validation section (catalogue, request form,
approval queue actions, emergency stop, report). The
Detection page shows rule lifecycle state and actions. The
Coverage page shows the gap reason for blind techniques.

Main endpoints: `/api/validation/controls|gaps|state|campaigns|
simulations|assessment|compare`,
`/api/validation/campaigns/{id}/run|runs`,
`/api/validation/campaigns/run-due`,
`/api/detection/lifecycle` and
`/api/detection/lifecycle/{id}/validate|approve|
prepare-deployment|rollback|retire|bundle`,
`/api/autonomous/catalogue|requests`,
`/api/autonomous/requests/{id}/approve|reject|run|stop|report`.

CLI: `python -m soc validation campaigns|create-campaign|
run-campaign|run-due|history|controls|gaps|assessment|
simulations|simulate|autonomous-catalogue|autonomous-requests|
autonomous-request|autonomous-approve|autonomous-reject|
autonomous-run|autonomous-stop|autonomous-report`.

## Performance (measured, synthetic, development VM)

`benchmarks/validation_bench.py`, Python 3.12, synthetic context:

| Measure | Result |
| --- | --- |
| Campaign run (3 checks + 5 simulations) | 44.2 ms, outcome pass |
| Incremental cached rerun (unchanged inputs) | 0.8 ms, cached |
| 4 concurrent campaigns | 202.4 ms wall, all pass, no errors |
| 20 simulations sequential | 172.8 ms, 20/20 pass |
| 20 simulations concurrent | 343.0 ms wall, 20/20 pass |

Concurrency is slower than sequential here (interpreter and
temporary-store overhead); it is safe, not faster, at this
scale. Validation reads are bounded (windowed queries, input
hashing); there are no full-database scans in the validation
path. These numbers measure software speed on synthetic data,
not detection quality or lab performance.

## Limits and physical validation still required

- All results above are synthetic or stored-record analysis on
  a development machine. No lab machine, real sensor or real
  victim was involved.
- Phrase-based rules depend on real tool wording; validate
  against genuine Wazuh/Suricata/Sysmon/Zeek records in the lab.
- T1497 remains blind until telemetry exists that can see it.
- Autonomous validation in laboratory mode has never run
  against genuine records; isolation attestation freshness,
  evidence collection windows and instructor pack steps need
  lab acceptance (see the lab deployment guide checklist).
- Control checks judge recorded state; a pass means records
  say the control is present, not that the physical control
  works. Firewall and agent checks need physical verification.
