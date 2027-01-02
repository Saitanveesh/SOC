# QA report — integrity cycle (independent)

Scope: SOC main `ed5139d` plus the uncommitted integrity-cycle
changes in this tree (1523-test baseline as handed over; the full
baseline was not rerun by QA). All results below are from QA's own
probes, run 2027-01-02 against a throwaway demo-seeded database.
No other agent's report was accepted as evidence. QA edited only
`tests/test_integrity_qa_e2e.py` and this report; defects in other
files are reported for the lead to fix. Nothing was committed or
pushed, and no lab system was touched.

Regression suite: `tests/test_integrity_qa_e2e.py` — 11 tests,
9 pass, 2 expected failures (D1, D2 below), ~5 s:

```
cd tests && python3 -m unittest test_integrity_qa_e2e
Ran 11 tests — OK (expected failures=2)
```

## Probes and results

### Methodology API over real HTTP (server subprocess, not in-process)

- RBAC matrix: analyst and viewer received 403 on all 16
  methodology/ground-truth writes (collector append, protocol
  create/freeze/amend/approve, blinded create/score/lock/unblind,
  analyst-experience, institutional-approvals, consents, outcomes,
  legitimate-activity, availability-probes, ground-truth) and on
  all 8 methodology reads; anonymous received 401 on all 24.
  Workspace/methodology status remain viewer-readable by design.
  Faculty is in the allowed tuple but has no demo-seed account,
  so the faculty path itself was not exercised over HTTP.
- Admin flow: collector append ×2 (201, 64-hex content hash),
  duplicate record id refused (400, write-once), chain verify
  valid over 2 records; protocol create → freeze (freeze hash
  issued, second freeze 400); blinded evaluation create → unblind
  before lock refused (400) → unknown-label score refused (400) →
  scores recorded → lock → score after lock refused (400);
  consent referencing a nonexistent institutional approval
  refused (400), then approval → consent → analyst experience →
  negative-result outcome all 201; legitimate-activity duplicate
  refused (400, retained); availability probe 201.
- Sealed mapping: the blinded evaluation was created with
  recognisable config identities (`cfg-alpha-secret`,
  `cfg-beta-secret`). Every response body received before
  unblinding — all roles (admin/analyst/viewer/anonymous) across
  workspace, methodology, research overview, export, protocol
  list/get, blinded-evaluation get, collector list/verify,
  legitimate-activity, availability-probes, audit and overview —
  was searched: neither identity appeared anywhere. The server
  was then restarted after lock; the mapping still did not leak,
  and unblind after restart returned the correct mapping
  (persistence of sealed state verified). A second unblind is
  idempotent (200, same mapping).
- Workspace status: viewer-visible counts matched the records
  actually created (collector 2 with valid chain, protocols 1 /
  frozen, blinded evaluations 1 / unblinded 1, approvals 1,
  consents 1, analysts 1, negative results 1, legitimate
  activity 1, availability probes 1). Before any records, the
  same fields report unavailable with reasons, not zeros.

### Export bundle reproduction

- `GET /api/research/export` (viewer) returned the reproducible
  bundle (analysis.py, dataset CSV/JSON, per-origin dataset,
  definitions, evidence manifest, limitations, headline
  statistics, manifest). Written to a clean directory, the
  exported `analysis.py` run standalone with `python3 -I` and an
  empty environment reproduced `headline_statistics` exactly.
  On demo data the headline groups are honestly null (metrics
  unavailable), so QA also built a paired fixture bundle
  (baseline mean 0.804, treatment mean 0.904): standalone
  reproduction matched exactly, `verify_bundle` passed untouched
  and failed after a one-value edit to `dataset.json`.

### Offline package (developer mode)

- `build-offline-package.py --dev` on this tree: exit 0, 224
  repository files, 12 slots, explicit "NOT ready for the
  laboratory" with 7 missing CONFIGURE slots named. Without
  `--dev` the same build exits 1. The zip carries no `tests/`
  tree and no database/token files.
- Extracted package: `verify-offline-package.py --dev --package`
  passes (0 failures, 12 slot warnings); laboratory mode
  (`--package` alone) fails as required; appending one line to
  the extracted `README.md` makes dev verification fail with
  SIZE/CHECKSUM MISMATCH.

### Backup / restore drill

- Python path: `create_backup` → `verify_backup` ok →
  `restore_backup` to a new directory ok. A byte-corrupted copy
  fails verification and restore refuses, leaving the destination
  absent/untouched.
- Shell path: **broken once the collector has records — D1.**
- Observation O1: the database-only CLI backup/restore carries
  no collector state and gives no warning: restoring into a fresh
  directory yields protocol records but a collector count of 0
  with a zero head hash, i.e. silently inconsistent methodology
  state. Acceptable only if the shell archive (D1) is the
  documented full backup and the CLI is labelled database-only.

### Statistics spot recompute (published values)

- `t_ppf(0.975, 10)` = 2.2281388520 (table 2.2281388520);
  `t_ppf(0.975, 1)` = 12.7062047362; `normal_ppf(0.975)` =
  1.9599639845; type-7 percentile of [1,2,3,4] at 25 = 1.75.
- R sleep data paired t-test: mean difference 1.58,
  t = 4.0621276834, df 9, p = 0.0028328902 (R: t = 4.0621,
  p = 0.002833). Cohen dz for differences [1,2,3] = 2.0.
  Mean CI for [1..5] = [1.0367568385, 4.9632431615].
  Cohen kappa for the [[20,5],[10,15]] table = 0.4.
  Wilcoxon on differences [1,2,3,4]: W+ = 10, exact p = 0.125.
  Sign test 9+/1−: p = 0.021484375. All match.

### Twin per-level accuracy

- No reference supplied: overall and every level report
  `available: false` / `status: unavailable` with precision,
  recall and F1 all null and a stated reason — never 0 or 1.
- Asserted empty reference is distinguished: precision is a
  measured 0.0, recall null with reason. Identical reference
  scores a measured 1.0. Correct unavailable handling.

### Collector chain tamper (on a copy)

Write-once triggers refuse direct UPDATE/DELETE; QA dropped the
triggers on the copy (file-access tamperer) and then edited:
raw-content edit, source/metadata edit and entry-hash edit are
each detected by `verify_chain()` with the first bad sequence
identified. Tail truncation (deleting the newest record) is not
detectable from the chain alone — the verify detail says so
explicitly — and is detected when an externally recorded head
hash/count is supplied. That limitation is documented in the
product output, not hidden.

## Defects

### D1 — Major: backup.sh archive unrestorable after collector use

Repro (also the expected-failure regression test
`test_shell_backup_with_collector_restores_d1`):

1. Seed a data directory, append ≥1 evidence-collector record
   (creates `evidence-collector/evidence_collector.sqlite3` and
   `reference_observations.sqlite3` beside `soc.db`).
2. `SOC_DATA_DIR=<data> bash deployment/backup.sh` — succeeds.
   Archive members include
   `./evidence-collector/evidence_collector.sqlite3` and
   `./evidence-collector/reference_observations.sqlite3` (tarred
   live, not snapshot-verified).
3. `SOC_DATA_DIR=<target> bash deployment/restore.sh <archive>
   --apply` — exits 1:
   `ERROR: raw database member in archive …:
   evidence-collector/reference_observations.sqlite3`.
   Nothing is restored.

Impact: the documented Gate-9 procedure in
`docs/monday-release.md` / `docs/monday-deployment.md`
(backup.sh → restore.sh --apply) fails exactly when the
methodology collector has been used. The archive still contains
the data, so manual recovery is possible, but there is no
supported restore path and no warning at backup time. Suggested
fix direction for the lead: snapshot the collector stores the
same verified way as `soc.db` (named snapshot members restore.sh
accepts, chain/head verified on restore), or exclude the live
files and include verified snapshots; do not simply whitelist
raw `.sqlite3` members, which would also tar live WAL state.

### D2 — Low: Research header counts a placeholder comparison

`GET /api/research/workspace` always returns one hardcoded
comparison row (fairness `unavailable`, `sample_size: 0`,
"no paired A/B trials recorded yet"), so the Research page
header reads "Comparisons: 1" on a fresh database with zero
experiments. The row itself is honestly labelled unavailable;
only the count is wrong. Regression test
`test_workspace_comparison_count_is_real_d2` (expected failure).

## Browser evidence

Chromium (`~/.cache/ms-playwright/chromium-1255`), demo-seeded
throwaway DB, authenticated admin via cookie-injecting proxy,
capture script adapted from the earlier QA pattern at
`~/workspace/soc-integrity-screenshots/capture.py` (ports
18941/18942). All 9 images were inspected by QA:

| Page | 1366×768 | 1920×1080 | 2560×1440 |
| --- | --- | --- | --- |
| research | 148,184 B | 209,275 B | 274,487 B |
| overview | 93,847 B | 134,384 B | 222,058 B |
| twin | 147,894 B | 232,722 B | 306,553 B |

No overlap, clipping, raw JSON or error banners at any size.
Research shows training/development-fixture labelling and
Unavailable (never zero) for unmeasured metrics; Overview shows
real demo counts with services "Not connected"; Twin renders the
segment diagram with planned/registered/overdue states kept
separate. The only inaccuracy visible is D2 ("Comparisons: 1").
Screenshots: `~/workspace/soc-integrity-screenshots/*.png`.

## Verdict per area

| Area | Verdict |
| --- | --- |
| Methodology API + RBAC (HTTP) | Qualified (software). Faculty path unexercised — no demo account. |
| Sealed blinded mapping | Qualified (software), incl. restart persistence. |
| Workspace real counts | Qualified, except D2 placeholder count (low). |
| Export reproduction | Qualified (software), standalone script exact. |
| Offline package dev mode | Qualified (software). Laboratory readiness pending physical: 7 CONFIGURE slots unfilled, no package carried into the lab. |
| Backup/restore | **Not qualified** — D1 breaks the documented shell drill once the collector is used. Python DB-only path qualified with O1 caveat. Lab restore drill (T25) still pending physical. |
| Statistics | Qualified (software) against published values. |
| Twin per-level accuracy | Qualified (software) unavailable handling; accuracy against a real lab reference pending physical. |
| Collector tamper detection | Qualified (software); tail truncation needs an externally recorded head, as the product states. |
| Browser UI (3 pages × 3 sizes) | Qualified (software), D2 only. |

Overall: the integrity cycle is software-qualified except
backup/restore, where D1 must be fixed and the shell drill
re-proven (the expected-failure test will turn green) before
the Monday Gate-9 backup/restore step can be relied on. All
laboratory/physical validation remains pending; nothing here
claims the range is operational.

## Fix status (integration lead, same cycle)

- D1 FIXED: `deployment/backup.sh` snapshots both collector
  stores with manifests and excludes the live collector files;
  `deployment/restore.sh` accepts only the named verified
  collector snapshots, verifies manifests and both hash chains
  in staging before touching live files, then restores them.
  Regression test now passes as a plain test.
- D2 FIXED: workspace returns an empty comparisons list with an
  explanatory note; header count is real. Regression test now
  passes as a plain test.
- O1: the shell archive is the documented full backup (database
  + collector + env); the CLI backup is database-only. See
  `docs/monday-release.md`.
