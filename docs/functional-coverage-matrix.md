# Functional coverage matrix — independent QA pass (Agent 8)

Date: 2027-01-02. Every claim below is from this pass's own evidence:
authenticated API probe (51 endpoints), 35 screenshots visually
inspected, CDP interactions, and a self-run test suite
(883 tests OK, in-process). Detail and defect definitions (D1–D10)
are in `docs/qa-browser-report.md`.

State classes: **Implemented** = works against stored/demo data in
this build. **Simulated** = labelled training/synthetic data or
catalogue simulation, not real lab activity. **Disconnected** =
adapter present but mock/not connected; no real service attached.
**Pending physical** = cannot be verified without the physical lab.
A module can carry several classes at once; the most limiting one is
listed first.

| # | Module | Feature | UI | Backend / API (probed) | Functional result | Browser result | External dependency / state | Outstanding defects |
|---|---|---|---|---|---|---|---|---|
| 1 | Overview | Counts, services, adapters, health summary | Rendered, tables + search/pagination | `GET /api/overview` 200, demo_data true | Implemented (demo counts: 14 events, 5 alerts, 4 assets, 2 VMs) | Clean at 1366/1920/2560, training banner + mock chips | Simulated data; services Disconnected | D10 raw service names/units |
| 2 | Assets | Add/edit/delete assets, role/host/address | Form + table with actions | `GET /api/assets` 200, 4 items | Implemented (CRUD not mutation-tested this pass) | Clean; human names shown | Simulated (demo assets); Pending physical for real inventory | D10 clipped placeholder |
| 3 | Virtual Machines | Create VM, start/stop/snapshot/restore/isolation/delete, templates | Form + 2 tables, actions per row | `GET /api/vms` 200 (2), `/api/vm-templates` 200 (4) | Implemented against mock adapter; results labelled not-connected | Clean; "no real machine is started" stated | Disconnected (Proxmox mock); Pending physical | D8 Start+Stop both enabled |
| 4 | Network | Segments, assets by role, isolation, services | Sections + tables | `GET /api/network` 200, demo_data true | Implemented (stored state only) | Renders, but dumps + only-MOCK isolation table | Simulated; isolation Pending physical | D2, D4, D5, D10 "verified" wording |
| 5 | Events | Import logs, filter/search/sort/paginate events | Import form + filter bar + dense table | `GET /api/events` 200, 14 items | Implemented; table search 14→2 and sort verified via CDP | Clean at 3 resolutions; IDs wrap | Simulated (seeded Wazuh/Suricata records); live ingestion Disconnected | D6 snake_case kind, D9 CSP inline style |
| 6 | Alerts | Acknowledge/close correlated alerts | Table with actions | `GET /api/alerts` 200, 5 items | Implemented (correlation-produced demo alerts) | Clean, human titles/severities | Simulated | — |
| 7 | Incidents | Open incident, change status | Form + table | `GET /api/incidents` 200, 1 item | Implemented | Clean | Simulated | D10 clipped placeholder |
| 8 | Exercises | Create/start/stop/complete/retest, scenario catalogue | Form + exercises + 15 scenarios | `GET /api/exercises` 200 (1), `/api/scenarios` 200 (15) | Implemented state recording; "do not launch attacks by themselves" stated | Clean | Simulated scenarios; live exercise Pending physical + faculty approval | D8 Start on Running exercise |
| 9 | Sandbox | Isolation state, templates, VM checks | Sections + tables | `GET /api/sandbox` 200, demo_data true | Implemented (stored checks) | Renders; isolation dump clipped at fold | Disconnected (mock hypervisor); isolation Pending physical | D5 |
| 10 | Automation | Proposed responses, human approve/reject | Sections + tables | `GET /api/automation` 200, `/api/automation/responses` 200 (0) | Implemented API; approval flow not mutation-tested | **Alerts/Incidents tables show only STATUS** — approve path not visible | Simulated; execution manual/recorded only | D2 (major) |
| 11 | Detection | Rules CRUD (JSON), evaluate over stored events, MITRE mapping | Evaluate form + JSON editor + 20-rule table | `GET /api/detection/rules` 200 (20), `/lifecycle` 200 (20), `/mitre` 200 (21), `/validation-runs` 200 (0) | Implemented | Clean; JSON editor is intentional | Simulated events; live sensors Disconnected | — |
| 12 | Forensics | Timeline merge, gaps, evidence SHA-256/custody verify | Verify form + 24-row timeline | `GET /api/forensics/timeline` 200, `/report` 200 | Implemented | Renders; duplicate summary/title, raw gap minutes | Simulated records | D4 (below fold), D6, D10 |
| 13 | Threat Intel | Offline IOC list, add/match | Form + empty state | `GET /api/threat-intel/iocs` 200 (0) | Implemented; empty state explicit | Clean | Offline by design; no feed dependency | — |
| 14 | Topology | Configured vs observed paths graph | SVG graph, hover titles | `GET /api/topology` 200, 6 nodes | Implemented | Renders, but raw `fictional-*` labels, sparse/disconnected segments | Simulated; observed paths from demo events | D6 |
| 15 | SOAR | Playbooks, runs, step approval | Page shell only — error banner | `GET /api/soar/playbooks` **500**, `/api/soar/runs` **500** over HTTP (200 in-process) | **Broken over real HTTP** (SQLite thread defect, root-caused) | "Could not load this page: internal server error" | Manual/recorded execution by design | **D1 (critical)** |
| 16 | Digital Twin | Node graph, filters, hierarchy, timeline, snapshots, what-if | Toolbar, SVG, filters, hierarchy, timeline table | `GET /api/twin` 200 (4 nodes, demo), `/twin/snapshots` 200 (0) | Implemented; zoom/fit/reset/search/inspector/pagination verified via CDP; fullscreen not verified (headless gesture rule) | Human node names, clean at 3 resolutions, toolbar wraps at 1366 | Simulated/demo state; live sync Pending physical | D4, D6 inspector title/"Soc", D9 |
| 17 | Reconstruction | Incident activity graph, evidence basis | Form + affected assets + 12 edges | `GET /api/reconstruction` 200 | Implemented; confirmed/inferred labelling stated | Renders; raw IDs in target/evidence columns | Simulated records | D4 (below fold) |
| 18 | Coverage | MITRE matrix, configured vs validated, synthetic validation run | Summary + 21-technique matrix | `GET /api/coverage` 200 | Implemented; 20 configured / 0 validated / 1 blind (T1497) honestly reported | Renders, but latency/FP/FN cells are raw JSON | Simulated validation; validated coverage Pending physical/observed alerts | D3, D10 Registered vs Configured |
| 19 | Posture | Weighted score, components, asset/segment posture | Summary + component/asset tables | `GET /api/posture` 200 | Implemented; score 49.2, confidence 76%, unknown widens range | Renders, but ISO time, `[42,56.5]`, snake_case evidence dumps | Simulated/demo evidence | D4, D5, D10 |
| 20 | Adaptive Defense | Prioritised incidents, generated recommendations, record/approve | Record form + incidents + 10 recommendations | `GET /api/adaptive/recommendations` 200 | Implemented; approval-by-different-person + manual execution stated | Renders, but TARGET cells are raw JSON | Simulated; execution manual only | D3 |
| 21 | Replay | Read-only historical replay, frames, annotations | Player controls + frame detail + annotations | `GET /api/replay` 200 (17 frames) | Implemented; "executes nothing" stated | Renders, but Before/After raw JSON, ISO frame time | Simulated records | D3, D4, D8 Pause enabled |
| 22 | Validation | Control effectiveness, campaigns, gaps, simulations, autonomous catalogue | Summary + campaign form + 16 controls | `GET /api/validation/campaigns` 200 (0), `/controls` 200, `/gaps` 200, `/simulations` 200 (20), `/state` 200, `/api/autonomous/catalogue` 200 (20), `/requests` 200 (0) | Implemented; 6 pass / 1 fail / 9 unknown, unknown never counted as pass | Clean at 3 resolutions; ISO source line | Simulated (labelled synthetic, isolated stores); real control proof Pending physical | D4, D8, D10 effectiveness denominator |
| 23 | Faculty | Students, assignments, rubric results, class report | 3 forms + empty states | `GET /api/faculty/students` 200 (0), `/assignments` 200 (0), `/report` 200 | Implemented; empty states explicit | Clean; Due field is raw ISO text input | No external dependency | D4, D8 Record result enabled empty |
| 24 | AI Analysis | Read-only analysis, labelled evaluation, simulations catalogue | Analyse form + evaluation tables + catalogue | `GET /api/ai/simulations` 200 (3); evaluation rendered from API | Implemented rule-based analyser; synthetic-only stated, metrics labelled as saying nothing about real detection | Renders, but absolute server path + unrounded floats/dumps | Simulated; ai-model Disconnected; offline by design | D5, D7 |
| 25 | Reports | Exercise report load/download, evidence register | Report form + evidence form/table | `GET /api/evidence` 200 (1); report route is per-exercise (`/api/reports/<id>`) | Implemented; download correctly disabled until loaded | Clean; duplicate ID columns | Simulated records; evidence files stay outside Git | D10 |
| 26 | System Health | Storage, backend, adapters, services, integrity | Summary sections + services table | `GET /api/health` 200, demo_data true | Implemented; all 7 services honestly Not connected | Renders, but Adapters/Health cells are large dumps duplicating the table below | Disconnected services; Pending physical | D4, D5, D10 |
| 27 | Settings | Platform settings JSON, users, MFA, sessions, security posture | JSON editor + user/MFA/session sections | `GET /api/settings` 200, `/api/users` 200 (3), `/api/audit` 200 (6), `/api/security` 200, `/api/mfa/status` 200 | Implemented; safety settings backend-rejected if unsafe (stated); MFA not enrolled for demo admin | Renders; TLS dump; Confirm/Disable MFA enabled while unenrolled | Loopback HTTP; TLS Pending physical deployment | D5, D8 |

## Summary counts

- Pages loading cleanly in a real browser: **26/27** (SOAR broken, D1).
- API endpoints probed: 51; 48×200, 2×500 (SOAR), 1×404 + 1×400
  from probe-guessed routes the UI does not use.
- Screenshots: 35, all visually inspected; no overlap/clipping
  layout failures at 1366×768 / 1920×1080 / 2560×1440 on the four
  multi-resolution pages; no horizontal overflow on any page (CDP).
- Interactions verified: nav (27), global search, twin
  zoom/fit/reset/search/node-inspector, events search/sort,
  pagination (twin timeline). Fullscreen and sort `aria-sort` not
  verified (headless/re-render limits, stated in the report).
- Test suite self-run: 883 OK in-process; new
  `tests/test_browser_qa.py` 7 tests OK with 3 expected failures
  (D1/D3/D4), clean skip without Chromium.
- Nothing in this pass verifies physical-lab behaviour: Proxmox,
  Wazuh, Suricata, Zeek, ingestion, isolation, and the AI model are
  all mock/not-connected in this build, and the UI says so. Those
  rows stay **Disconnected / Pending physical** until lab acceptance
  tests run on real hardware.

## Fix status after independent QA (integration lead)

Defects D1–D10 from `docs/qa-browser-report.md` were fixed in the
same cycle (SOAR real-HTTP 500, sparse table columns, raw JSON/ISO
operator text, flattened dumps, raw internal names, server-path
leak, dead-looking controls, CSP inline styles, isolation/effectiveness
wording). The browser regression tests now pass as plain tests.
Module state classes above are unchanged: most modules remain
Implemented against labelled Simulated data, infrastructure adapters
remain Disconnected mocks, and isolation/live sync/validated coverage
remain Pending physical lab verification. The range is not
operational and no training data is presented as real evidence.

## Complete platform cycle (2027-01-02, Agent 10 QA)

32 pages. New modules verified by independent QA (real HTTP server,
Chromium screenshots 46 + 3 post-fix, own test run); detail in
`docs/qa-complete-report.md`. Defects D1–D7 found by QA were fixed
in the same cycle (exercise-run authorize/stop/report UI +
emergency-stop control, alerts reach Blue queue without manual
incident, training assignment creation API/UI, navigation race,
research metrics undefined-with-reason instead of tautological 1.0,
forensics timeline cap, terminal advance message) and the two
expected-failure tests now pass as plain tests.

| Module | State | Evidence | Physical dependency |
|---|---|---|---|
| Red Team workspace | Implemented (records/approval); Simulated scenarios | API + browser; self-approval refused; 12 bounded advanced scenarios | Instructor-approved lab exercise; genuine telemetry |
| Blue Team workspace | Implemented | Queue sync incl. unlinked alerts, triage/hunt/remediation workflow | Genuine incidents from lab sensors |
| Victim environments | Implemented templates; Disconnected | 8 environment profiles, official-media CONFIGURE, deployed:false | Licensed media, Proxmox host, isolation |
| Central Monitor | Implemented parsers/classification; Disconnected sensors | Firewall/Windows/Proxmox parsers added; observed/suspected/unverified | Wazuh/Suricata/Zeek/Sysmon/Auditd in lab |
| Digital Twin | Implemented | Drift, control impact prediction, before/after, incident viz, future-dated downgrade | Live collectors vs real infrastructure |
| Training | Implemented | 7 tracks, assignment creation, evidence, student isolation | Faculty + students in lab |
| Research | Implemented metrics; Simulated data labelled | Undefined rates explicit; lab/synthetic label mandatory | Laboratory measurements |
| Exercise Run | Implemented orchestration | 12-stage common-ID workflow, report hash verified | Genuine end-to-end lab exercise |
| Monday deployment | Implemented package/docs | docs/monday-deployment.md Gates 0–9, T20–T28 | Faculty approval, survey, media, credentials |

Nothing above proves Monday lab behaviour. The range is not
operational until Gates 0–9 and T01–T28 pass on real hardware.

## Research framework cycle (2027-01-02)

Comparative A/B evaluation with fairness checks and ablation
variants, versioned experiment records, unified evidence graph,
advanced incident analysis with a reconstruction completeness
gate, twin analytics (predicted kept separate from measured),
adaptive recommendations with explained ranking, telemetry
resilience on copies with original-hash preservation, 18 defined
metrics, independent ground truth (faculty/admin, evaluation
only, access logged), statistics with hand-verified fixtures,
redacted CSV/JSON/SVG export, research workspace, and 10
laboratory readiness workflows. Detail:
`docs/research-framework.md`, `docs/research-metrics.md`.

State: Implemented (software); development fixtures labelled and
never presented as laboratory results. Pending physical: paired
A/B trials on real infrastructure, genuine telemetry, instructor
ground truth, analyst counterbalancing with real analysts.

## Research methodology strengthening (2027-01-02)

Independent write-once hash-chained evidence collector with
evaluation-only reference store and measured collector overhead;
five versioned component configurations with ablation matrix and
mandatory-hash fairness; legitimate-activity false-alert
measurement; investigation correctness, evidence completeness,
analyst consistency, response effectiveness, resource overhead
and availability-impact metrics; protocol freeze with
development/pilot/final separation; blinded scoring with sealed
mapping; institutional approval, participant consent and analyst
experience gates; failed/negative result retention; versioned
configs/releases/definitions/manifests; reproducible export
bundle with standalone analysis script; pilot-based sample-size
estimate. Detail: `docs/research-framework.md`.

State: Implemented (software), fixtures labelled development.
Pending physical: laboratory collector records and overhead,
frozen protocol approval, institutional approval and consent,
pilot measurements, blinded analyst evaluation, final results.

## Research integrity and deployment qualification (2027-01-02)

Independent collector with failure isolation, recorded gaps and
load-measured overhead (synthetic-labelled); evidence integrity
and relevance verification (orphan/mismatched flagged); twin
accuracy per level (asset/service/configuration/relationship)
against an independent reference; time to correct, independently
verified resolution; analyst consistency and legitimate service
availability wired end to end; protocol freeze with a single
declared primary outcome (post-freeze switching blocked/flagged)
and pilot-based sample-size planning; fair-baseline and
component-level gating; statistics independently verified
against published values (`docs/statistics-verification.md`);
export reproduction with a standalone analysis script;
clean-room offline install, stdlib-only dependency verification,
backup/restore drill including verified collector snapshots.
Methodology records (collector, protocol, blinded evaluation,
consent/approval, legitimate activity, negative results) are
recordable through the product with faculty/admin RBAC and
durable persistence; workspace status comes from real records.
Release record: `docs/monday-release.md` (version 0.2.0).
Independent QA: `docs/qa-integrity-report.md`.

State: Implemented and qualified (software). Pending physical:
laboratory collector records and overhead on lab hardware,
frozen protocol and institutional approval, pilot/final
measurements, twin accuracy against the real range, offline
package carried into the lab with official-media slots filled,
Gate 9 restore drill and acceptance T01-T28 in the lab.
