# Browser QA report — independent pass (Agent 8)

Date: 2027-01-02. Tree: `~/workspace/soc-qa` integrated working tree
(uncommitted changes from parallel agents present; app code was not
edited by this pass). Method and evidence are from this pass only;
no other agent's report was used.

## Method

- Seeded a throwaway demo database (`python -m soc seed-demo`), served
  it on loopback, logged in with the documented demo admin, and put a
  cookie-injecting proxy in front so headless Chromium
  (Chrome for Testing 159.0.8154.6) could load authenticated pages.
  Adapted from the reference capture script; screenshots are outside
  the repo in `~/workspace/soc-qa-screenshots/`.
- Captured **35 screenshots**: all 27 pages at 1920×1080, plus
  overview / twin / events / validation at 1366×768 and 2560×1440.
  Every screenshot was visually inspected (twin at all three
  resolutions, every page at 1920×1080, the other three pages at all
  resolutions).
- Probed 51 API endpoints with my own authenticated calls
  (`api-probe.json` beside the screenshots).
- Drove interactions over CDP (Node 24 WebSocket to
  `--remote-debugging-port`): navigation to all 27 pages, global nav
  search, twin zoom/fit/reset/search, twin node click → inspector,
  fullscreen attempt, events table search/sort/pagination controls,
  twin timeline pagination. Raw results in `interactions.json`
  beside the screenshots.
- Ran the test suite myself: `python3 -m unittest discover` from
  `tests/` — **883 tests, OK** (82 s). Note this suite drives
  `SOCApplication.handle()` in-process on one thread, which is
  exactly why defect D1 escaped it.
- Added `tests/test_browser_qa.py`: real Chromium against the real
  HTTP server, skips cleanly when Chromium is absent (verified with
  `SOC_CHROME=none`: 7 skipped). With Chromium: 7 tests OK,
  3 expected failures encoding D1/D3/D4. Run time ~79 s.

## Headline result

26 of 27 pages load and render in a real browser with the training
banner, mock/not-connected labelling, and no horizontal overflow at
any tested resolution. **The SOAR page is completely broken over
real HTTP (D1)** even though all 883 in-process tests pass. The
remaining defects are presentation-layer: raw JSON, raw ISO
timestamps, and flattened key:value dumps leaking into operator
text on roughly half the pages, plus a few dead-looking controls.
Nothing found suggests training data is presented as real lab
evidence; the training indicator was present and correct on every
page and in the header chips ("Training mode", "Mock services — not
connected", "API: ok").

## Defects for the integration lead

### D1 — CRITICAL: SOAR page/API returns HTTP 500 over real HTTP

- Page/resolution: `soar`, all resolutions. Screenshot shows
  "Could not load this page: internal server error".
- `GET /api/soar/playbooks` and `GET /api/soar/runs` both return
  `500 {"error": "internal server error"}` over HTTP (my probe and a
  separate curl reproduction). In-process `handle()` returns 200.
- Root cause verified: `src/soc/soar.py:500` opens
  `sqlite3.connect(self.path)` **without `check_same_thread=False`** —
  the only store in `src/soc/` missing it. `ThreadingHTTPServer`
  serves on worker threads, so every SOAR request raises
  `sqlite3.ProgrammingError: SQLite objects created in a thread can
  only be used in that same thread` (reproduced directly).
- Fix: `check_same_thread=False` plus a lock around connection use,
  matching the other stores. Then remove the `expectedFailure`
  marker in `tests/test_browser_qa.py::test_soar_page_loads_over_real_http`.

### D2 — MAJOR: generic table renderer drops identifying columns

- `automation` 1920×1080: the Alerts table (5 rows) and Incidents
  table (1 row) show **only a STATUS column** — no title, ID, or
  actions visible without expanding each row. The page's whole point
  (approve/reject a proposed response) is not reachable from what is
  rendered in the viewport.
- `network` 1920×1080: the Isolation table shows only a MOCK column.
- Same renderer family as D5; column selection needs per-section
  priority columns (title/id/status/actions) instead of whatever
  survives flattening.

### D3 — MAJOR: raw JSON in operator text

Verified in screenshots and by DOM text scan (`{"key":` pattern):

- `coverage`: Detection Latency / False Positive / False Negative
  cells are raw JSON objects with `null`s.
- `adaptive`: every recommendation's TARGET cell is raw JSON
  (`{"incident_id":"INC-DEMO-001","type":"incident"}`).
- `replay`: Before/After cells are raw JSON; Affected Roles shows
  `["victim"]`, Active Edges shows `[]`.
- Not counted: `settings` and `detection` JSON textareas are
  intentional editors.

### D4 — MAJOR/MINOR: raw ISO-8601 timestamps in operator text

DOM scan found `2027-01-02T04:02:57.650950+00:00`-style values on
`network`, `forensics`, `twin` (Source/Freshness and Sync lines, all
resolutions), `reconstruction`, `posture` (Generated At), `replay`
(frame Timestamp), `validation` (Source line and evidence cells),
`health` (Last Checked inside dumps). Also the twin inspector
(Freshness, First Seen) and the `faculty` Due field, which asks the
operator to type a raw ISO timestamp. Table timestamps elsewhere are
already humanised ("Jan 01, 2026, 10:01 AM") — apply the same
formatter to these lines.

### D5 — MAJOR: flattened `key: value; key: value` dumps

The generic key/value renderer flattens nested objects into
semicolon dumps instead of tables:

- `health`: Adapters and Health cells are multi-line dumps including
  raw ISO times and `Status: not_connected` snake_case; the same
  data is rendered properly in the Services table below.
- `network`: Assets By Role cells dump every asset field including
  Created/Updated ISO times.
- `sandbox`: VM Isolation cell is a checks dump, clipped at the
  viewport bottom.
- `ai`: Evidence Quality / Latency / Resources cells are dumps with
  unrounded floats (`0.8333333333333334`, `0.017777777777777778`).
- `settings`: TLS cell is a dump (`Tls Enabled: no; Tls Required: no`).
- `posture`: compliance/freshness evidence cells are snake_case
  dumps (`external_connectivity_disabled: not passed; ...`,
  `last seen 31600817 second(s) ago`).

### D6 — MINOR: raw internal names where display names exist

- `topology`: nodes are labelled `fictional-attacker-host`,
  `fictional-windows-victim`, etc., while the twin correctly shows
  "Attacker Workstation" / "Windows Workstation" for the same
  assets. Node text touches the box edges; the canvas is mostly
  empty and the two segment boxes float disconnected from their
  assets.
- Twin inspector title: "Twin node — fictional-attacker-host" while
  its own Properties table says Label "Attacker Workstation".
- Twin segment headings render as "Exercise" and "Soc" (not "SOC").
- `events`/`forensics` KIND column: `endpoint_event`,
  `security_alert`, `network_event` snake_case.

### D7 — MINOR: information leakage / precision noise on AI page

- `ai` Evaluation Source shows an absolute server path
  (`/home/hatch/workspace/soc-qa/ai/labelled-training-cases.json`).
  Show a repo-relative name instead.
- Precision/recall/accuracy render as bare `1` / `0`; latency and
  relevance floats are unrounded (see D5).

### D8 — MINOR: dead-looking or state-inappropriate controls

All enabled, none explain why they would do nothing useful now:

- `exercises`: Start button on an exercise already "Running"
  (Stop/Complete/Retest/Record response also all enabled).
- `faculty`: "Record result" enabled with empty Assignment/Student
  selects and no students or assignments in the system.
- `settings`: Confirm MFA / Disable MFA enabled while MFA is not
  enrolled.
- `replay`: Pause enabled before Play is pressed.
- `vms`: Start and Stop both enabled for Stopped, not-connected VMs
  (the mock labelling in text mitigates this).
- `validation`: "Run due campaigns" enabled with no campaigns.
- Contrast: `reports` Download .md is correctly disabled with an
  explanatory note — that is the pattern to copy.

### D9 — MINOR: CSP blocks inline styles; favicon 404

Console during CDP run: repeated "Applying inline style violates
Content Security Policy directive 'style-src 'self''" — the two
`style="margin-top:8px"` labels in `web/app.js` (events log-text
label, twin node-type label) lose their margin. Move to a CSS class.
One 404 (favicon) on load.

### D10 — MINOR: assorted presentation issues

- `network`: "Isolation Status: verified" sits above mock/
  not-connected isolation data — reads as a real verification claim
  in training mode. Qualify it (e.g. "verified (training record)").
- `validation`: Effectiveness 85.7% with 9 of 16 controls Unknown —
  the denominator is pass+fail only. The page text says unknown is
  never a pass, but the headline percentage should say what it
  excludes.
- `coverage`: matrix STATUS chip says "Registered" where the summary
  and text say "Configured" — one term should win.
- `forensics`: SUMMARY and TITLE columns are identical for every
  row; a gap row reads "Gap of 526679.9 minutes" (≈1 year) instead
  of a human duration.
- `posture`: Score Range renders as `[42,56.5]` array syntax.
- `reports`: Evidence table has duplicate EVIDENCE ID and ID columns
  with the same value; Note placeholder text is clipped
  ("Where the file is kept (outsid…"). `assets` Host placeholder is
  likewise clipped ("role name, not a real addres…").
- `overview`/`health`: "Db Bytes 565248" style raw units; service
  names (`wazuh-manager`, `ai-model`) are raw identifiers, though
  consistently labelled Not connected.

## Interactions actually run (CDP, 1920×1080)

| Interaction | Result |
|---|---|
| Navigate all 27 pages via nav click | 26 load clean; `soar` shows error banner (D1). No horizontal overflow on any page. |
| Global nav search "twin" | Nav filters to exactly the twin entry; clearing restores. |
| Twin zoom in | SVG transform `scale(1)` → `scale(1.2)`. |
| Twin Fit to screen | Transform → `scale(1.5)`. |
| Twin Reset view | Transform back to `scale(1)`. |
| Twin node search "Windows" | 1 search-hit node, 3 dimmed, 4 total. |
| Twin node click | Inspector opens; title uses raw name (D6), body shows properties incl. raw ISO (D4). |
| Twin Full screen button | Present; click handler fires but headless synthetic click is not a user gesture, so fullscreen entry is **not verified** (`requestFullscreen` rejected: "API can only be initiated by a user gesture"). Needs a manual check. |
| Events table search "failed login" | 14 rows → 2 rows. Clearing restores 14. |
| Events sort by severity | Rows reorder (High first); `aria-sort` could not be read post-click because the table re-renders and replaces the button — sort effect verified, ARIA state not verified. |
| Events pagination controls | Previous/Next + rows-per-page present; single page at demo volume. |
| Twin timeline pagination Next | "Showing 1-10 of 19" → "Showing 11-19 of 19", Page 2 of 2. |

Not run: form submissions that mutate state (create asset/VM/rule,
approve/reject, MFA enrolment), drag-pan/wheel-zoom on the twin,
keyboard-only navigation, student-role UI. Those need either a
disposable-state pass or manual verification; they are not claimed
here.

## What looked right

- Training banner + header chips on every page; demo/mock/
  not-connected labelling is consistent and honest, including
  "isolation is not proven until the lab acceptance tests pass"
  (sandbox) and "a pass is not real-world proof" (validation).
- Twin nodes use human-readable names with provenance chips; legend
  distinguishes seen-in-telemetry / registered / unconfirmed /
  overdue; toolbar wraps cleanly at 1366×768 with no overlap.
- No overlapping or clipped layout at 1366×768, 1920×1080, or
  2560×1440 on overview/twin/events/validation; tables wrap instead
  of overflowing.
- Empty states are explicit (intel, faculty, validation campaigns)
  rather than blank.
- API probe: 48 of 51 endpoints returned 200 with sensible shapes.
  Exceptions: the two SOAR endpoints (500, D1);
  `/api/faculty/results` 404 and `/api/reports/summary` 400 are my
  probe guessing wrong routes, not defects — the UI does not call
  them that way.

## Fix status (integration lead, same cycle)

All defects D1–D10 were addressed in the integrated tree and the
browser regression tests in `tests/test_browser_qa.py` now run as
plain tests (no expected-failure markers):

- **D1 fixed**: `SoarEngine` opens SQLite with
  `check_same_thread=False` and serialises connection use with an
  `RLock` on every public method. Regression tests:
  `test_soar_page_loads_over_real_http` (real Chromium + real HTTP)
  and a cross-thread unit test in `tests/test_qa_cycle.py`.
- **D2 fixed**: the generic table renderer augments sparse preferred
  columns with priority identifying columns (title/summary/id/
  severity/status/timestamp), so Automation alerts/incidents and
  Network isolation show identifying data and actions.
- **D3 fixed**: coverage/adaptive/replay (and campaign/simulation/
  autonomous result panels) pass structured values to the human
  formatter instead of `JSON.stringify` text.
- **D4 fixed**: `displayText`/`fmtVal`/`sourceLine` humanise ISO
  timestamps everywhere in operator text, including report panels,
  twin sync/stale lines, snapshot option labels and the faculty Due
  field (now a `datetime-local` input).
- **D5 fixed**: nested objects render as nested key/value tables;
  floats are rounded; byte counts use KB/MB; the Network page renders
  isolation, assets-by-role and services as proper tables.
- **D6 fixed**: topology nodes use display names, inspector title uses
  the human name, segment heading reads "SOC", kind/category/role
  columns read as plain English. Raw IDs stay raw in ID columns.
- **D7 fixed**: absolute server paths are reduced to the file name in
  operator text; evaluation floats are rounded by the formatter.
- **D8 fixed**: state-inappropriate controls are disabled with a
  reason (exercise Start/Stop/Complete/Retest by state, VM Start/Stop
  by state, Faculty Record result without student/assignment, MFA
  Confirm/Disable before enrolment, Replay Pause before Play,
  Run due campaigns with no campaigns).
- **D9 fixed**: inline `style=` labels moved to a CSS class (CSP
  clean); inline empty favicon added.
- **D10 fixed**: isolation status is "Verified (training record)"
  unless every check is isolated, none is mock/not-connected, and the
  laboratory is verified; effectiveness states its denominator;
  coverage wording uses "Registered" consistently; long gaps/durations
  read as human durations; score range reads "42 – 56.5"; duplicate
  evidence ID column dropped; placeholders shortened.

Re-verification: browser QA suite re-run against the fixed tree
(screenshots in `~/workspace/soc-qa-screenshots-fixed/`, outside the
repo), twin and validation screenshots visually inspected by the
integration lead. Fullscreen entry remains unverified in headless
Chromium (needs a real user gesture). Nothing here verifies physical
lab behaviour; the range is not operational.
