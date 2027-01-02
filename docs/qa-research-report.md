# Research cycle — independent integration QA report

Scope: main `147ef6c` plus the uncommitted research cycle in this
working tree. Method: black-box probes of the real in-process HTTP
API (`SOCApplication.handle`, seeded demo users admin/analyst/
viewer) and hand-checked module calls. No other agent's report was
accepted as evidence; every claim below was reproduced by this QA
pass. Regression tests live in `tests/test_research_qa_e2e.py`
(13 tests: 8 verified-behaviour passes, 5 defect tests that fail
against the unfixed tree). Source fixes are for the integration
lead; this pass edited no source.

## Test counts actually run by this pass

| Suite | Result |
| --- | --- |
| 13 new research test files (`test_research_api`, `test_research_export`, `test_research_security_perf`, `test_experiment_engine`, `test_ground_truth`, `test_comparative`, `test_statistics_engine`, `test_telemetry_resilience`, `test_evidence_model`, `test_adaptive_intelligence`, `test_twin_analytics`, `test_measurement_engine`, `test_incident_analysis`) | 269 tests, OK (3.5 s) |
| `test_frontend` + `test_ui_contract_perf` | 46 tests, OK |
| `tests/test_research_qa_e2e.py` (this pass) | 13 tests, 5 failures = D1 (×2), D3, D4, D5 below |
| Full discovery count | 1373 tests discovered (matches the claim; see full-suite note below) |
| Screenshots | `research-1366x768.png`, `research-1920x1080.png`, `research-2560x1440.png` exist, correct PNG dimensions; 1920 shot inspected visually (honest Unavailable states, development-fixture banner). Full browser suite not rerun (slow); frontend/DOM subset above instead. |

## Defects

### D1 — HIGH: export redaction leaks secrets/IPs under "version"-like keys

Planting `password=<secret>` and an IP in an experiment's
`os_version`, `tool_versions`, or `rule_versions` (all normal
experiment fields) and downloading `GET /api/research/export?
format=json` as viewer returns both values in clear text, while
the manifest still reports redaction applied. Root cause in
`src/soc/research_export.py`: `_EXEMPT_KEY` matches any key
*containing* `version|metric|unit|status|formula|boundary|
direction|method|test`, and `redact_obj` propagates the exemption
to the whole subtree and also lets it override the sensitive-key
check (so `password_version`, `latest_test_result`, `metric_note`,
`status_detail` all leak; verified by direct `redact_obj` probes,
counts `{}`). The final text sweep in `export_bundle` skips `.json`
files, so nothing catches it later. Redaction of ordinary fields
(title/objective/hardware_config) works: credential/IP/email/
student-id/hostname were removed and counted (16 redactions in the
planted probe), and the CSV export was clean. Fix direction:
exempt only exact version-shaped scalar values (e.g. `^\d+(\.\d+){1,3}$`)
under exact version keys, never whole subtrees, and never let an
exempt substring override a sensitive key. Regression:
`test_defect_d1_*` (2 tests).

### D2 — MEDIUM: workspace/export comparisons, statistics, evidence trace and raw measurements are hardcoded empty

`_research_workspace` always returns `"comparisons": []`,
`"statistics": {}`, `"evidence_trace": {}` and `_research_export`
always passes `raw_measurements=[]`, regardless of recorded
experiments. The comparative/statistics/evidence modules work
in-process (verified below) but no API path populates them, so the
research page can never show a comparison, statistic, evidence
trace, or raw measurement. The UI note ("appear only after paired
trials… are recorded") is therefore not achievable through the
API as shipped. Either wire recorded trials/measurements through,
or state plainly in UI/docs that these panels are definitions-only
in this cycle. No regression test: the correct population path is
a design decision for the lead.

### D3 — MEDIUM: unknown or inverted configurations accepted as experiments

`POST /api/research/experiments` returns 201 for
`configuration="Z"`, `baseline_configuration="Z"`, and inverted
`configuration="A", baseline_configuration="B"`. Only A == B is
refused. The fairness machinery assumes A is the conventional
baseline and B/ablations are the treatment; a draft recorded
against "Z" or with B as baseline silently breaks that contract
(the create form also uses free-text inputs, inviting this).
Fix: validate against `comparative` configuration ids (A, B,
named ablations) with baseline fixed to A, or document arbitrary
variants as intended and make fairness handle them. Regression:
`test_defect_d3_*`.

### D4 — MEDIUM: tampered experiment version is served as valid by workspace/export

The immutability triggers block ordinary UPDATE/DELETE on
`experiment_versions` (verified), and `ExperimentEngine.verify()`
correctly reports `valid: False` ("content hash does not match
content", "config fingerprint does not match") after a
database-write attacker drops the triggers and rewrites
`content_json` (objective changed, status forged to `completed`).
But `get_experiment`, `GET /api/research/workspace`, and the JSON
export then present the tampered record as a normal completed
experiment with no integrity flag. Verification exists but is not
consulted on the read path. Fix: verify on list/export (or store
and surface the verdict) and flag/exclude failures. Regression:
`test_defect_d4_*`. Note `experiments.status` is also directly
updatable (no trigger), though the served status comes from
version content.

### D5 — MEDIUM-LOW: lowest role (viewer) reads raw experiment metadata, including planted secrets

`GET /api/research/workspace` as viewer returns full experiment
records unredacted: a planted `hardware_config.password` and
`ip_address` were readable verbatim. Export redaction (D1 aside)
does not help if the lowest authenticated role already sees the
raw values. If viewer is meant to be a read-only observer of
research plans, metadata should be redacted on this endpoint too,
or hardware/tool configuration restricted to analyst+. Regression:
`test_defect_d5_*`. If the lead decides viewer-sees-all is the
intended lab policy, close as by-design and say so in
`docs/research-framework.md`.

### D6 — LOW: measurement rows show value 0 with status/source/sample-size "Unavailable"

In the 1920×1080 screenshot the Validation Campaigns row shows
value `0` but STATUS/SOURCE/SAMPLE SIZE/MEASURED AT all
"Unavailable", and the summary line says live measurement status
is Unavailable. The API metric objects carry only
`value/unit/undefined_reason/data_kind`; the frontend expects
`status/state`, `source`, `sample_size`, `measured_at`. Shape
mismatch between `_research_overview` and `web/app.js` research
measurement rendering. Cosmetic but it undermines the
"Unavailable is never zero" honesty story on the same screen.

## Verified correct (own probes, not reports)

- **Workspace/create**: analyst creates a draft, fixture-labelled
  (`data_origin=development_fixture`, `is_lab=false`); viewer
  create is 403; unauthenticated workspace/export/plots/
  ground-truth are 401; precision/recall are `null` with a reason,
  not 0 or 1.0.
- **Export/plots**: JSON bundle has 12 files + manifest with
  hashes; CSV is `text/csv` with metric rows; all four plots are
  `image/svg+xml` containing `<svg>`, unknown plot 404. Direct
  `bar_chart_svg` escapes `<script>` in labels (but does not
  redact secrets in titles — bundle sweep covers exported SVGs;
  API plot labels are fixed strings).
- **Ground truth**: analyst and viewer get 403 on list/create/
  compare (faculty/admin only, despite analyst rank); detection
  sources refused in all probed spellings (`detection_engine`,
  `Detection_Engine`, padded, `siem`, `alert_engine`,
  `soc_detection`, `wazuh_alerts`) and when nested in the payload;
  admin self-verification refused (verifier must be
  instructor/faculty); compare math with duplicates
  (GT {e1,e2}, observed {e1,e3} after de-duplication) gives
  tp=1, fp=1, fn=1, precision=recall=F1=0.5, duplicate counts
  reported, TN honestly undefined; `require_verified` refuses an
  unverified record.
- **Fairness**: weakened Configuration A (correlation removed) is
  flagged by `baseline_weakening_check` and makes
  `check_fairness` return `fair=False` with
  `baseline_not_weakened` + `shared_components_present` failed;
  different dataset hash fails `same_dataset_hash`; B-only trials
  fail presence/pairing; a clean A/B pair is fair.
- **Statistics hand-check**: baseline [10,12,11,13,12,14,11,13],
  treatment [12,14,14,15,15,16,13,16]; differences mean 2.375,
  SD 0.517549, t = 12.979471, Cohen dz = 4.588936, 95% CI
  [1.942318, 2.807682] using t-critical 2.364624 (df 7) — all
  match the engine to 6+ places; Wilcoxon W+ = 36, p = 0.0078125
  (= 2/256, all differences positive); sign test p = 0.0078125.
  Zero-variance and n=1 cases return undefined with reasons, not
  fake significance.
- **Telemetry resilience**: missing-endpoint, duplicates, and
  out-of-order experiments leave the input list unmutated;
  `original_hash_before == original_hash_after == dataset_hash(
  records)`, `original_preserved=True` in all three.
- **Evidence trace**: a fully linked 12-stage chain
  (experiment → … → retest) reports complete; unlinked stages and
  an experiment → retest shortcut both report incomplete with the
  missing/unreachable stages named; `verify_original` detects
  altered original text. (Completeness is reported, not gated:
  nothing blocks export on an incomplete trace — see D2.)
- **Adaptive**: `recommend_alternatives` returns
  `executable=False`, "recommend-only; no execution capability",
  all non-monitor alternatives require authorization, input
  unmutated, deterministic across calls.
- **Twin**: `what_if_analysis` returns
  `predicted_is_measured=False`, measured state labelled
  separately with a predicted-vs-measured diff, `measured=None`
  when none supplied, input state unmutated;
  `state_accuracy` without reference records is unavailable
  (`match_rate=None`), and 1/2 field matches give 0.5.

## Not verified

- Full browser QA suite (slow) — frontend/DOM subset + screenshot
  inspection only.
- Laboratory-mode behaviour (no lab hardware); all probes are
  development-fixture/synthetic and labelled as such.
- Performance under load beyond the existing
  `test_research_security_perf` file (included in the 269).

## Full-suite run

Discovery counts exactly 1373 tests, matching the claimed total
before this pass added its 13 (1386 with them). A full discovery
run was executed in the background and completed, but its
unittest summary line was not captured (output tailing kept only
trailing checksum-tool noise, and the pipeline exit code was the
tail command's), so this report does not claim a full-suite pass.
The verified subsets above (269 research + 46 frontend) are the
pass evidence from this pass; the lead should rerun the full
suite after fixing D1/D3/D4/D5, at which point
`tests/test_research_qa_e2e.py` should go fully green.

## Fix status (integration lead, same cycle)

- D1 fixed: redaction exemption is exact-key/value-pattern only,
  sensitive keys always win; QA regression tests pass.
- D2 partially fixed: workspace comparisons/statistics/evidence
  trace now populated with honest unavailable states; real values
  still need paired laboratory trials (no API can invent them).
- D3 fixed: configuration/baseline validated (A, B, B ablations).
- D4 fixed: workspace flags integrity_valid/integrity_failures;
  tampered records excluded from export.
- D5 fixed: workspace experiment records are redacted on read.
- D6 fixed: validation_campaigns carries status/source/sample.
