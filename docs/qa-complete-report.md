# QA Report — Complete Platform Cycle (Independent E2E)

Agent 10, independent verification. Baseline: `main` af23794 plus the
uncommitted complete-platform cycle in `~/workspace/soc-complete`.
Nothing below accepts another agent's report; every line was produced
by this QA pass against a real server process over real HTTP and a
real Chromium browser.

## Method

- Seeded a throwaway demo database with `python -m soc seed-demo`,
  served it with `python -m soc serve` on loopback, logged in over
  HTTP as admin / analyst / viewer (documented demo accounts), and
  created faculty and student accounts through the API.
- Probed every new endpoint, ran the exercise lifecycle end to end,
  imported labelled synthetic logs, exercised RBAC and student
  isolation, killed and restarted the server process, ran concurrent
  load, and imported 5,000 synthetic log lines.
- Browser: Chromium (Playwright cache build 159.0.8154.6) driven over
  CDP from Node, logged in in-page, all 32 pages screenshotted at
  1920×1080 plus redteam / blueteam / training / research /
  exerciserun / twin / overview at 1366×768 and 2560×1440
  (46 screenshots in `~/workspace/soc-complete-screenshots/`, with
  `qa-screenshot-metrics.json`). Every screenshot was visually
  inspected; DOM overflow/console metrics were collected per page.
- New regression tests: `tests/test_e2e_complete_qa.py` (13 tests,
  real HTTP; 2 expected failures encode gaps D2 and D3 below).

## Evidence table

Labels: **Verified** = exercised end to end here. **Simulated** =
works, but on labelled synthetic/demo data only. **Incomplete** =
present but a required path is missing. **Physical** = needs lab
hardware, not run.

| Subsystem | Label | Evidence from this pass |
|---|---|---|
| Red Team API | Verified (simulated data) | Overview 200, 12 scenarios; target create 201 (registered asset only, unregistered refused 400); assessment create/approve/stop; findings import 201 |
| Red Team approvals | Verified | Self-approval refused 400 ("requester cannot approve their own assessment"); different faculty approves 200; analyst approve 403 |
| Blue Team API | Verified with gap D2 | Queue/triage/hunt/remediation all work; queue syncs incidents, **not** bare alerts (D2) |
| Training tracks | Incomplete (D3) | 7 tracks listed for all roles incl. student; assignments table can never be populated via API/UI (D3) |
| Training evidence | Verified | Student submits against faculty assignment 201; spoofed `student_username` forced to caller; unassigned student refused 400 |
| Research metrics | Simulated, weak (D5) | Labelled synthetic; precision/recall trivially 1.0; experiments always empty |
| Exercise runs API | Verified | Create → advance-before-authorize 400 → self-authorize 400 → faculty authorize → out-of-order 400 → all 11 stages → report_ready; terminal advance refused |
| Exercise run report | Verified | `integrity_sha256` recomputed independently and matched; labelled "Simulated training run"; evidence refs collected |
| Exercise Run UI | Incomplete (D1) | No authorize/stop/report/emergency-stop control anywhere in the UI |
| Emergency stop API | Verified | Faculty stop-all stops authorized runs and approved red-team assessments; analyst/viewer/student 403 |
| Profiles / victim environments | Simulated | 8 environments, `deployed: false`, templates only — no VM exists |
| Ingestion → correlation → alerts | Verified (synthetic) | Wazuh sample import → correlation alert; 5,000-line linux import → 650 alerts total |
| Twin + sync | Simulated | `/api/twin/sync` returns cursor + reconciliation with `provenance_display_counts`; UI shows Seen in telemetry / Registered / Last update overdue separately; nothing invented |
| RBAC | Verified | Anonymous 401 on all new endpoints; viewer reads all, mutates none (8/8 denied 403); student denied redteam/blueteam/research/exercise-runs/profiles/health/overview/alerts/events (403), training allowed |
| Student isolation | Verified | Faculty assignments visible only to the assigned student; evidence ownership enforced |
| Health / disconnected services | Verified | `mode: development`, `demo_data: true`, mock services listed; every adapter `connected: false`, status `not_connected`, labelled mock placeholder. UI badges agree ("Mock services — not connected") |
| Persistence / failure recovery | Verified | SIGTERM stop, restart on same DB: exercise run (report_ready), red-team target/assessments and imported events all present after relogin |
| Concurrency | Verified | 80 parallel GETs across 4 users × 10 endpoints: all 200, wall 0.39 s, max latency 0.20 s; 12 parallel hunt writes: all 201 |
| Large dataset spot check | Verified (synthetic) | See performance below |
| Browser UI, 32 pages | Verified with D1/D4 | All pages render logged-in, no horizontal overflow at any resolution, no raw JSON, no NaN; navigation race D4 |
| Physical lab (Proxmox, Wazuh, Suricata, Zeek, VMs, victim/monitor/blue machines) | Physical — not run | All adapters not connected; nothing here proves lab behaviour |

## Defects for the lead

### D1 — Major: Exercise Run cannot be authorized (or stopped/reported) from the UI
`web/app.js` `pageExerciseRun` renders only "Start run" and an
"Advance step" row action. There is no authorize, stop, report or
emergency-stop control anywhere in `web/` (grep: no `emergency`).
A run created in the UI is stuck in draft: Advance always fails with
"authorization needs an instructor; use the authorize action", and
the UI offers no such action. The API path works (verified above);
the operator path does not. Also, "Advance step" is enabled for
complete and stopped runs because `statusOf()` reads `row.status`
while runs carry `stage`, so the terminal check never fires
(visible in `exerciserun-1920x1080.png`: all three runs, including
complete and stopped, show an enabled Advance button).

### D2 — Major: correlated alerts never reach the Blue Team queue by themselves
`BlueTeamService.sync_queue` enqueues incidents only. Verified live:
imported a synthetic Wazuh log, correlation raised 3 alerts, Blue
Team queue count stayed 1 (the demo incident) and the new alert was
absent; only after manually creating an incident for the alert did
the queue grow to 2 with the alert attached. Ingestion → alert
works; alert → blue queue requires an undocumented manual step, so
in a live exercise new detections sit outside the defence queue.
Encoded as expected-failure test
`test_alert_reaches_blue_queue_without_manual_incident`.

### D3 — Major: training assignments cannot be created
`faculty.create_training_assignment` exists and is unit-tested, but
no API route exposes it (`POST /api/training/assignments` and
`POST /api/training` both 404) and the Training page has no form.
Faculty assignments (a separate system) do not appear in the
Training view. Result: the Training page Assignments table is
permanently "No assignments yet" in any real deployment, and track
progress can never start. Encoded as expected-failure test
`test_training_assignment_can_be_created_via_api`.

### D4 — Medium: navigation race leaks JS errors across pages
With realistic data volume (5,000 events / 658 alerts), navigating
quickly between pages makes stale async renders throw
`Cannot set properties of null (setting 'innerHTML')`; the error
flash then displays on subsequent unrelated pages for ~6 s
(observed on Posture, Adaptive Defense and Replay screenshots, and
reproduced deterministically with 700 ms/page navigation: flash
error from Replay persisted through Faculty/AI/Reports/Red Team/
Blue Team, plus an unhandled rejection
`renderAutonomousSection … Cannot read properties of null (reading
'addEventListener')` at app.js:2872). Root cause: page renders are
not guarded by a navigation token, and several write to
`getElementById(...)` after awaiting. Pages still render correctly;
the operator sees a raw JS error banner on healthy pages.

### D5 — Medium: research metrics are tautological; experiments hard-coded empty
`GET /api/research` builds records as "every alert is positive,
detected = not closed", so precision and recall are 1.0 by
construction (denominator 658 in this pass) and false-positive rate
is undefined. The page labels the data as training data, which is
honest, but the numbers measure nothing and could mislead a
researcher. `experiments` is hard-coded `[]` in the handler, so the
Experiments section can never populate.

### D6 — Low: forensics timeline ships the whole dataset to the browser
With 5,765 timeline records the Forensics page DOM text was
~1.37 M characters (all rows rendered, pagination is display-only).
It worked, but page weight grows linearly with stored events; on
lab hardware with a full exercise history this will get slow.
Related minor text artifact: "HTTP request to
training-training.example.invalid" (double word from the
synthetic→training relabelling).

### D7 — Low: advance-past-terminal error message is misleading
Advancing a completed run returns 400 `unknown stage: ` (empty stage
name) instead of "run is complete". Refusal itself is correct.

## Performance (this VM, loopback, synthetic data)

| Operation | Result |
|---|---|
| GET each new endpoint (demo data) | 0.002–0.024 s |
| Import 5,000 synthetic linux lines (4 chunks, role_map supplied) | 5,000 imported, 0 rejected, 0.54 s total |
| Import without role_map for the host | 0 imported, every line rejected "host … is not in the role map" (strict by design; rejection list returned) |
| GET /api/events?limit=50 after 5k import | 0.003 s |
| GET /api/alerts after 5k import (650 alerts) | 0.012 s |
| GET /api/blueteam after 5k import | 0.012 s |
| GET /api/overview after 5k import | 0.056 s |
| GET /api/twin after 5k import | 0.135 s |
| GET /api/research after 5k import | 0.018 s |
| 80 concurrent GETs (16 workers, 4 users) | all 200, wall 0.39 s, max 0.20 s |
| 12 concurrent hunt writes | all 201 |

## Screenshots

46 PNGs in `~/workspace/soc-complete-screenshots/`:
32 pages at 1920×1080; redteam, blueteam, training, research,
exerciserun, twin, overview also at 1366×768 and 2560×1440.
All show real logged-in pages (admin) with the QA data created in
this pass. DOM metrics per page in `qa-screenshot-metrics.json`:
no horizontal overflow, no overflowing elements, no raw JSON, no
NaN at any resolution; the only console entry was a verbose
autocomplete suggestion on Settings. Visual inspection found D1
(enabled Advance on terminal runs), D3 (empty Training
assignments), D4 (error banner on Posture/Adaptive/Replay) and D6
(forensics volume). No overlap or clipping at 1366×768 or
2560×1440; tables wrap, sidebar scrolls.

## Test suite

Run by this QA pass: `python3 -m unittest discover -s tests` —
**1099 tests, OK (expected failures=2)**, 181.9 s. The 2 expected
failures are this pass's D2/D3 gap tests. (An earlier run before the
new test file landed: 1086 tests, OK.)

## Not verified / physical

- No lab hardware: Proxmox, Wazuh, Suricata, Zeek, AI model and all
  VM operations are not-connected mocks; victim/monitor/blue-team
  machines, isolation, snapshot restore and Monday deployment are
  unproven.
- Laboratory mode was not exercised in this pass (development mode
  with labelled synthetic data only).
- Student browser experience was verified at API level; the student
  UI navigation restriction was read in code, not screenshotted.
