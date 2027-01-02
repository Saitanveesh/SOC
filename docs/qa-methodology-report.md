# Methodology strengthening — independent QA report

Scope: main `07f9cf3` plus the uncommitted methodology cycle in
this working tree (`evidence_collector`, `methodology_metrics`,
`research_protocol`, component configurations in `comparative`,
reproducible bundle in `research_export`, methodology section in
`server`/`web/app.js`). Method: black-box probes of the modules,
the real in-process HTTP API (`SOCApplication.handle`, seeded demo
users admin/analyst/viewer), hand-checked metric arithmetic, the
exported `analysis.py` run as a subprocess, and real Chromium
screenshots of the research page. No other report was accepted as
evidence; every claim below was reproduced by this QA pass.
Regression tests live in `tests/test_methodology_qa_e2e.py`
(28 tests: 16 verified-behaviour passes, 12 defect tests that fail
against the unfixed tree). This pass edited no production code.

## Checks actually run

| Suite | Result |
| --- | --- |
| Cycle test files (`test_evidence_collector`, `test_methodology_metrics`, `test_research_protocol`, `test_comparative`, `test_research_export`, `test_research_api`) | 154 tests, OK |
| Wider research set (above plus `test_research_qa_e2e`, `test_research_metrics`, `test_research_eval`, `test_statistics_engine`, `test_experiment_engine`, `test_ground_truth`) | 261 tests, OK |
| `tests/test_methodology_qa_e2e.py` (this pass) | 28 tests, 12 failures = D1–D12 below, 16 passes |
| Exported `analysis.py` subprocess on `dataset.csv` and `dataset.json` | Output exactly equals bundle headline statistics (both files) |
| Chromium screenshots, research page + methodology section scrolled into view, 1366×768 / 1920×1080 / 2560×1440 | 6 PNGs, correct dimensions, all inspected; see UI finding D10 |

Screenshots: `~/workspace/soc-method-screenshots/research-{1366x768,1920x1080,2560x1440}.png`
(page top) and `research-methodology-{1366x768,1920x1080,2560x1440}.png`
(methodology section in view, captured over CDP after
`scrollIntoView`). The methodology section is present at all three
sizes, shows 11 rows, no raw JSON in the rendered text, and no
page-level horizontal overflow (`scrollWidth == innerWidth`).
Long status text is clipped inside its cells — D10.

Checks not run: the full test suite and the full browser suite
(`test_browser_qa.py` over all pages) were not rerun in this pass;
no laboratory hardware, collector, or analyst data exists, so
nothing here is a lab measurement. Physical/lab validation remains
outstanding exactly as the coverage matrix states.

## Defects

### D1 — HIGH: blinded mapping is recoverable before scores lock

`ResearchProtocol.create_blinded_evaluation` exposes two routes to
the sealed mapping in the public record. (1) A supplied `seed` is
stored in the public evaluation dict, so anyone who knows the
config ids (the five component configurations are published in the
workspace API) can replay `random.Random(seed).shuffle` and read
the mapping. (2) `sealed_mapping_hash` is an unsalted SHA-256 of
the mapping JSON; with two known configs there are only two
permutations, and QA brute-forced the exact mapping from the hash
alone. Either route defeats blinding while `unblind()` correctly
refuses and logs. Fix direction: do not publish the seed (keep it
sealed with the mapping, reveal at unblind), and commit with a
salted/HMAC hash whose salt stays sealed until unblinding.
Regression: `test_defect_d1_*`.

### D2 — MEDIUM: `REPLACE INTO` bypasses the collector write-once triggers

Direct SQL `UPDATE`/`DELETE` on `ec_records` are refused by
triggers, as claimed. `REPLACE INTO ec_records ...` with the same
sequence/record_id rewrites the stored original in place without
firing either trigger (SQLite does not fire delete triggers for
REPLACE conflict resolution unless `recursive_triggers` is on).
The hash chain does detect the change afterwards
(`verify_chain` named sequence 1), so this is not silent — but
"even a direct SQL write through another connection is refused"
is not true as written. The same applies to the reference and
access-log tables. Fix direction: enable `recursive_triggers` on
collector connections is not enough (another connection sets its
own pragmas); add a `BEFORE INSERT` guard that aborts when the
sequence or record_id already exists, and correct the docstring.
Regression: `test_defect_d2_*`.

### D3 — MEDIUM: mislabelled component configuration compares as comparable

`check_component_config_comparison` validates toggles/version/hash
but never checks that a canonical `config_id` carries the canonical
toggles. QA took `conventional_siem`, switched `digital_twin` on,
recomputed `config_hash` over the edited toggles, and got
`validate_component_config(...)["valid"] == True` and
`comparable == True` against `complete_framework` — a baseline
that is not the conventional SIEM, labelled as if it were.
`check_fairness` already catches this label mismatch; the
comparison function and the validator do not. Arbitrary unknown
config ids also validate if their self-computed hash matches
(needed for ablation rows, but canonical ids must match their
definition). Regression: `test_defect_d3_*`.

### D4 — MEDIUM: `check_fairness` reports `comparable` with one side missing or kinds mixed

`comparable` is True for a single-sided trial set (no right-side
trials at all) and for lab+synthetic mixed trials, because
`both_configurations_present` and `single_data_kind` are not in
the incomparable check set. `fair` is correctly False in both
cases, but a reader quoting `comparable` (the field the docs tell
them to gate on) would compare nothing, or compare across data
kinds. Different infrastructure and unpaired trials behave the
same way. Fix direction: include at least both-sides-present and
single-data-kind in the incomparable set. Regression:
`test_defect_d4_*`.

### D5 — MEDIUM: expired institutional approval accepted; consent refusal silently overwritten

`task_final_blockers` checks that an approval id exists on record
but never compares `valid_until` with the finalisation time: QA
marked a task final under an approval that expired in 2020.
Separately, `record_participant_consent` overwrites any previous
record for the participant, so a recorded refusal can be replaced
by a later "given" with no trace in the consent record itself
(only the audit detail word changes). Consent history and
approval validity are exactly what the gate exists to prove.
Related, not separately tested: the consent's `approval_id` is not
checked against the task's approval, participant and analyst may
be different people, and an empty-content protocol can be frozen
by its own creator. Regression: `test_defect_d5_*`.

### D6 — MEDIUM: methodology metrics ignore per-record `data_kind`

Every metric takes `data_kind` as a parameter and stamps it on the
result, but records carrying their own `data_kind` are never
checked against it. QA computed lab-labelled benign windows with
`data_kind="synthetic"` and got a synthetic-stamped result; mixed
lab/synthetic record sets pool silently. The same pattern exists
in the reproducible export: a dataset record with
`"data_kind": "lab"` is exported inside a synthetic bundle
(`dataset.json` keeps the lab label, the bundle claims synthetic).
Lab/synthetic separation is a stated invariant of the cycle.
Regression: `test_defect_d6_*`.

### D7 — MEDIUM: export redaction still leaks planted secrets

The reproducible bundle redacts `password=...` and IPs planted in
dataset notes, experiment, config, and evidence content (verified).
Three leaks remain. (1) `export_bundle(versions=...)` values are
never redacted: `password=QA-SECRET-99 10.77.66.55` planted as a
tool version appears in clear in `metadata.json` and
`manifest.json`, while the manifest reports redaction applied.
(2) The exempt-key handling propagates into subtrees:
`{"status": {"nested": "10.77.66.55"}}` and the same under
`version` survive redaction, although the code comment says
exemption is exact-key scalar only. (3) A bare `Bearer <token>`
(without `Authorization:`), a JWT, `the secret is <value>`, and
secrets/IPs used as object keys are not redacted. Fix direction:
redact `framework_versions` like everything else, make exemption
scalar-only, and extend credential patterns. Regression:
`test_defect_d7_*`.

### D8 — MEDIUM: `verify_bundle` accepts manifest tampering that deletes a file

Editing a listed file is detected (hash/size mismatch named).
But deleting `dataset.csv` together with its manifest entry
verifies `ok: True`, as does editing manifest metadata
(`record_count`, `data_kind`). A reproducible bundle has a known
required file set (`dataset.csv/json`, `analysis.py`,
`headline_statistics.json`, definitions, evidence manifest,
limitations, reproduce note, per-origin files for origins
present); `verify_bundle` checks none of it, and extra files are
reported but still `ok`. The manifest-cannot-hash-itself
limitation is documented, but required-file completeness and
manifest/dataset consistency (record counts, data kind) are
checkable without an external anchor. Regression:
`test_defect_d8_*`.

### D9 — MEDIUM: methodology controls are not wired into the product

The workspace API displays the five component configurations and
honest unavailable methodology state (verified, all roles), but
nothing can be recorded through the product: creating an
experiment with `configuration="complete_framework"` /
`baseline_configuration="conventional_siem"` returns 400 (only
A/B/ablation ids accepted), `GET /api/research/export` still
serves the older measurements bundle (no `dataset.csv`, no
`analysis.py`), and the collector, protocol freeze, blinded
evaluation, consent/approval, benign-activity and negative-result
records have no API, CLI, or persistence — `_research_methodology`
returns hardcoded `not_connected` / `not_frozen` / empty records.
The unavailable labelling is honest; the coverage-matrix wording
"Implemented (software)" overstates what an operator can actually
use in the lab workflow. Either wire these through or state
plainly that they are library-only in this cycle. Regression:
`test_defect_d9_*`.

### D10 — MEDIUM (UI): methodology status text is clipped at every width

In the Chromium screenshots the methodology table puts long prose
in the `status` column, which the table renderer draws as a
single-line status chip. At 1366×768 four rows run off the right
edge; at 1920×1080 the collector and approval rows still clip;
at 2560×1440 the collector row still clips. The text is reachable
only by horizontal scrolling inside the table or expanding the
row, and rows render with large empty height. No overlap and no
raw JSON were seen, and the section itself is present and honest
(Unavailable states, ablation rows: 14, five configuration names).
Fix direction: rename the column to `detail`/`summary` (or
otherwise opt out of chip rendering) so the prose wraps.
Regression: `test_defect_d10_*` (source-level; screenshots above
are the visual evidence).

### D11 — LOW: exported SVG attribute quote injection via metric name

`comparative_bar_svg` builds the chart title from the metric name
and `_svg_open` escapes it with `xml.sax.saxutils.escape` without
quote escaping, so a metric named `m" onload="alert(1)` breaks
out of the `aria-label` attribute in the exported SVG. The plot
endpoint serves a restrictive CSP, but an exported SVG file opened
directly carries the injected attribute. Regression:
`test_defect_d11_*`.

### D12 — LOW: reinstating an excluded outcome erases its exclusion history

`exclude_outcome` records reason, sensitivity note, who and when;
`reinstate_outcome` blanks all of them on the record. The audit
log keeps the exclusion event and reason, but the sensitivity
note — the part that says how the exclusion could affect the
result — is gone from every exported record. Retention should
keep the full exclude/reinstate history on the record.
Regression: `test_defect_d12_*`.

## Minor observations (probed, not separately tested)

- Two `EvidenceCollector` instances appending concurrently to the
  same directory lose records: 1 of 40 appends failed with a
  misleading "record already exists" (sequence primary-key
  conflict mapped to the duplicate-id message). One instance is
  thread-safe as documented; multi-instance/multi-process writers
  are not handled.
- `overhead_summary()` exposes reference record count and byte
  total without an evaluation purpose. Counts only, no content,
  but it is reference-store metadata outside the gate.
- `list_reference(after_sequence=...)` does not validate its
  argument (`-1`, `"x"`, `True`, `1.5` silently return rows or
  none), unlike `list_records`.
- Benign-activity records: duplicate `activity_id` windows are
  counted twice, `false_alert_count` disagreeing with `alert_ids`
  is silently resolved in favour of the count, and
  `is_benign: "false"` (string) is accepted as benign.
- Grouped analyst decisions: a second decision from the same
  analyst for the same case silently overwrites the first before
  kappa is computed.
- Availability probes: an explicit `phase` contradicting the
  probe timestamp and response window is accepted as labelled.
- `check_statistics_inputs(purpose="pilot")` accepts final-only
  records (not stamped final, but not refused); non-boolean
  `include_in_statistics` values are treated as included, which
  fails closed for final statistics but is not validated.

## Verified correct

- Collector: byte-exact originals (binary, CRLF), frozen read-only
  copies, separate evidence/reference files, refusal to open an
  existing file as the store, direct SQL update/delete refused,
  hash chain detects raw tampering, metadata tampering and a
  removed middle record, naming the first bad sequence.
- Reference store: append returns metadata only; every
  non-evaluation purpose is refused and logged for get/list (and
  verify/log reads are gated the same way); reference records are
  invisible through evidence reads; `evaluation_only` /
  `usable_for_detection=False` flags set.
- Analytical boundary: AST scan of detection, correlation,
  adaptive, adaptive_intelligence, SOAR, twin, twin_analytics,
  validation, measurement and incident-analysis modules shows no
  import of, reference to, or string naming the evidence collector
  or reference store.
- Component configurations: exactly five, strictly cumulative
  (shared modules always on), versioned with matching config
  hashes, ablation matrix 14 rows (7 leave-one-out + 7 add-one-in).
- Fairness: dataset, rules and telemetry hash mismatches (and
  telemetry-id mismatch) are incomparable in both `check_fairness`
  and `check_component_config_comparison`; a weakened baseline
  (shared module off, hash recomputed) is flagged and
  incomparable; a mislabelled baseline supplied to
  `check_fairness` is caught.
- Metrics hand-checks: benign false alerts 0.75/window and
  1.5/hour over 4 windows/2 hours with unmeasured windows
  unavailable (not zero); availability degradation −0.5, recovery
  0, downtime 20 s for the 4/4–2/4–4/4 probe set; Cohen kappa
  0.6 for the 4/1/1/4 confusion set (agreement 0.8, chance 0.5).
  Sample-size estimate also hand-checked during probing
  (SD 2, effect 1, paired → 32 pairs).
- Protocol: draft protocol blocks final marking; post-freeze
  amend blocks until re-approval; missing approval and missing or
  refused consent block with all blockers named; unblind before
  lock is refused, logged, and reveals nothing; unblind after
  lock reveals the mapping; negative results are retained when
  excluded (reason + sensitivity note mandatory) and accounted in
  the export view; pilot/final mixing and pilot-only final
  statistics are refused, and the sensitivity-label path is
  stamped not-final.
- Reproducible export: dataset split by origin and never pooled
  in headline statistics, failed record retained and counted as
  excluded, negative-status record included, planted
  `password=...`/IP redacted from dataset/experiment/config/
  evidence, evidence content exported as hash only, manifest
  detects a tampered listed file, `write_bundle` refuses path
  traversal, and the standalone `analysis.py` recomputes the
  headline statistics exactly from both `dataset.csv` and
  `dataset.json` as a subprocess.
- Workspace API: methodology section present for admin, analyst
  and viewer with honest unavailable state (collector
  `not_connected`, protocol `not_frozen`, blinded/legitimate/
  sample-size values `None`, negative records empty), five
  configuration ids, 14 ablation rows, 8 methodology metric
  definitions, and the not-prove-superiority objective.

## Fix status (integration lead, 2027-01-02)

D1-D12 all fixed same cycle and regression-tested in
`tests/test_methodology_qa_e2e.py`: salted blinded commitment
with no seed in the public record; REPLACE refused by insert
guards; mislabelled canonical configs incomparable; comparable
gated on both sides, one data kind, same infrastructure and
pairing; expired approval blocks final and consent refusal
cannot be overwritten; record data-kind mismatch refused;
redaction leaks closed; manifest self-hash with required file
set and recomputed metadata; component configurations usable
in experiment creation and export serves the reproducible
bundle; methodology prose wraps in a detail column; SVG
attribute escaping; reinstate retains exclusion history.
