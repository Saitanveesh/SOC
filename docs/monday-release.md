# Monday release — SOC Platform

Release record for the first day in the college Cyber Range
(2027-01-04). This page records what software is being carried in,
what is **not** proven, and the exact order of work. The detailed
guides stay authoritative: [monday-deployment.md](monday-deployment.md)
for the day plan and acceptance checks T01–T28,
[deployment.md](deployment.md) for install mechanics, and
[lab-deployment-guide.md](lab-deployment-guide.md) for the full
first-deployment phases.

| Item | Value |
| --- | --- |
| Version | 0.2.0 (`pyproject.toml`, `src/soc/__init__.py`) |
| Main commit | Release merge commit, tagged `v0.2.0` |
| Automated tests | 1685 passing (1523 baseline + 162 new), full suite OK |
| Runtime | Python 3.11+, standard library only, `dependencies = []` |
| Install method | `PYTHONPATH=src` (deployment scripts set it). Do not `pip install` in the lab: the build-system setuptools requirement would need an index the isolated lab does not have. It is build-time only. |

Role names only (attacker, victim, monitor, blue team,
administrator). Never write fixed workstation numbers, real lab
addresses or credentials in Git, this page or the package. Every
real value is `CONFIGURE` here and lives only in the private local
inventory, private lab config and private `soc.env`. Faculty
approval is required before any live exercise. Laboratory mode is
fail-closed: a missing real tool shows DOWN; never use demo data,
mock adapters or synthetic records to make a check pass.

## Completed software vs physical validation

| Area | Software state | Physical/lab state |
| --- | --- | --- |
| SOC console, backend, ingestion, exercise/research workspaces | Implemented; automated tests on synthetic data | Not run on lab hardware |
| Offline package build/verify | Implemented and clean-room tested: build → verify → extract → import `soc`/`soc.doctor`/`soc.backup` from the extracted tree → doctor with no FAIL in development posture | Installer/media slots still `CONFIGURE` until filled from official sources; no package has been carried into the lab |
| Doctor preflight (`soc.doctor`) | Implemented: Python, stdlib-only scan of `src/` + `deployment/`, dependency manifest, package/checksum integrity incl. unlisted extra files, config slots, isolation attestation, database, TLS, disk, port | Not run against a real lab config/database |
| Backup/restore | Implemented and tested: verified snapshot + manifest, strict restore (manifest required by default), restore verifies before touching live files, raw database members refused | Restore drill in the real lab not run (T25) |
| Proxmox / Wazuh / Suricata / Sysmon integration | Clients/adapters implemented; tested against fakes/synthetic data only | Not connected to real lab services |
| Networks, isolation, capture, agents, time sync | Templates and checklists only | Not built or proven (Gates 2 and 5) |
| First exercise, acceptance T01–T28 | Checklists written | **Not run.** All remain unproven until recorded in the real lab |

Software complete does not mean the range is operational.

## Limitations

- Nothing physical is validated: hardware survey, switch/VLAN/mirror
  behaviour, firewall isolation, hypervisor and victim VM, agents,
  capture in both directions, performance under pilot load and
  restore timing are all unmeasured. Initial targets (alert within
  10 seconds, restore within 5 minutes) are unverified engineering
  targets, not results.
- The offline package is not lab-ready while any required slot is
  `CONFIGURE`. The build exits non-zero in that state; `--dev`
  builds/verifies are developer-only and must never be carried in
  as the lab package.
- `deployment/checksums.sha256` is a source-checkout check only and
  is deliberately excluded from the offline package (it names files
  the package does not carry). In the extracted tree,
  `manifest.json` is authoritative; doctor and
  `deployment/verify-install.sh` use it there.
- Filled/private files are never packaged (filled lab config,
  `*.local.*`, token/secret/credential files, keys, databases,
  filled slots copy). Keep them in private storage outside the
  package tree; an unlisted file added to an unpacked package makes
  verification fail, by design.
- Restore is strict: `restore_backup` requires the manifest sidecar
  by default, and `deployment/restore.sh` verifies the snapshot
  before copying anything over live state. An archive with a raw
  `soc.db`/`*.db`/WAL member, a missing manifest or a corrupt
  snapshot is refused with live data untouched. There is no
  supported "restore anyway" path in the lab; fix the archive.
- Windows install/verify scripts are written to be simple and
  reviewable; verify them on the target machine before trusting
  them.
- No autonomous exploitation, arbitrary shell, credential
  collection or live control is in scope. Validation is predefined,
  non-destructive and approval-gated; the instructor runs exercise
  steps by hand.

## Rollback

- Software: keep the previous verified offline package (zip +
  manifest) in private offline storage. To roll back, stop the
  platform (`deployment/stop.sh`), unpack the previous package to a
  fresh folder, verify it without `--dev`, point the private
  `soc.env`/config at it, run `deployment/verify-install.sh` and
  doctor, then start. Never edit files inside a verified package
  tree to "fix" it; rebuild and re-verify instead.
- Data: before any upgrade or exercise, run `deployment/backup.sh`
  and keep the archive offline, outside Git. Restore with the dry
  run first, then `--apply` with the server stopped (see Gate 9).
  Prove restore into a spare data directory before trusting it.
- Victim: restore the training-baseline snapshot; confirm monitoring
  reconnects before any further exercise.
- Networks: the administrator/faculty disconnect for the exercise
  network must work without losing management access. If isolation
  is in doubt, disconnect first and investigate second.
- If a gate fails, the rollback is to stop at that gate: survey and
  preparation only, no exercise. Record the failure privately.

## Gates 0–9 checklist

A failed safety check stops the day at that gate. Record what
failed, privately, and fix the cause; do not work around it.

- [ ] **Gate 0 — Approvals and package.** Faculty approval,
  licences/media, credential owners and the verified offline
  package (built from the final merged tree, verified without
  `--dev`) are present. Roles and the disconnect owner are named.
- [ ] **Gate 1 — Survey.** 3–4 hosts surveyed (CPU, virtualization,
  RAM, storage, network cards, existing OS, power/location), switch
  VLAN/mirror and firewall recorded, roles assigned by name. Every
  `CONFIGURE` in the lab config can be filled from real values.
- [ ] **Gate 2 — Networks and isolation.** Exercise, protected SOC
  and management networks built; default-deny; only approved paths
  work; no route to internet or campus; mirror capture proven;
  isolation attestation (who, when, all five checks) recorded.
- [ ] **Gate 3 — Monitor.** SOC platform installed from the verified
  package, laboratory mode, unique administrator, no demo users or
  demo data; Wazuh and Suricata (IDS mode) installed offline;
  internal time source set; `verify-install.sh` and doctor pass.
- [ ] **Gate 4 — Virtualization and victim.** Proxmox from official
  media, minimum-privilege API token, Windows victim VM from
  official licensed media (checksum verified), fictional users and
  approved apps, host sharing off, clean + baseline snapshots.
- [ ] **Gate 5 — Monitoring and ingestion.** Sysmon and Wazuh agent
  on the victim; ingestion sources point at real logs; one harmless
  test event arrives end to end; timestamps agree; duplicates are
  counted, not double-recorded. Missing telemetry stops the day.
- [ ] **Gate 6 — Red and blue workspaces.** Attacker reaches only
  the victim; blue reaches console/Wazuh only via the protected
  path with named accounts (MFA/TLS where required); stop control
  known to red, blue and faculty.
- [ ] **Gate 7 — Startup, health, verification.** Cold start in the
  documented order; health check passes with honest DOWN states;
  no mock/demo labels; ingestion counts grow; clocks agree.
- [ ] **Gate 8 — First exercise.** Instructor-approved benign pack;
  approval, snapshot, isolation and telemetry confirmed first; blue
  investigates genuine evidence, remediates, retests; snapshot
  restored and monitoring reconnects.
- [ ] **Gate 9 — Acceptance, backup, sign-off.** T01–T28 recorded
  privately with evidence references; backup taken and restore
  proven into a spare data directory; sign-off record kept
  privately. Repeat the full exercise three times before claiming
  the pilot works (T11).

## Exact Monday steps

Before Monday, on an approved preparation computer, after all code
has landed and merged (the lead rebuilds; any later change makes
the manifest stale):

```bash
# 1. Copy deployment/offline-package/package-slots.example.json to a
#    private filled-slots.json. Fill every CONFIGURE value from the
#    official source: source, filename, sha256, local_path.
#    Never commit the filled copy or the installer/media files.

# 2. Build manifest + zip from the final merged tree.
#    Exits non-zero while a required slot is missing; no --dev.
python3 deployment/offline-package/build-offline-package.py \
    --slots /path/to/filled-slots.json \
    --manifest /path/to/manifest.json \
    --out /path/to/offline-package.zip

# 3. Verify for laboratory use. No --dev flag.
python3 deployment/offline-package/verify-offline-package.py \
    /path/to/manifest.json --root .
```

On Monday, in gate order:

```bash
# Gate 0-1: approvals, licences, survey. If either cannot pass,
# Monday is survey/preparation only. Stop there.

# Gate 2: build networks, prove isolation, record attestation
# in the private lab config.

# Gate 3: unpack the package on the monitor, verify the unpacked
# tree before installing anything, then install.
python3 deployment/offline-package/verify-offline-package.py \
    /path/to/package/manifest.json --root /path/to/package --package
deployment/install-linux.sh            # check / dry-run first
deployment/install-linux.sh --apply    # data dir, soc.env, init-db
# Edit the private soc.env: SOC_MODE=laboratory, SOC_CONFIG set to
# the filled private lab config, loopback bind unless the approved
# design allows remote management with TLS + attested isolation.
deployment/verify-install.sh
PYTHONPATH=src python3 -m soc.doctor \
    --config /path/to/private/lab-config.json \
    --db ~/.local/share/soc-platform/soc.db
# Create the unique administrator in laboratory mode; do not seed
# demo data. Install Wazuh/Suricata offline; set the time source.

# Gate 4-6: Proxmox + victim VM + snapshots; agents + ingestion +
# one harmless test event; red/blue workspaces and stop control.

# Gate 7: cold start in order, health check.
deployment/start.sh
deployment/status.sh
SOC_CONFIG=/path/to/private/lab-config.json \
  bash deployment/health-check.sh

# Gate 8: first approved exercise only if Gates 0-7 pass.

# Gate 9: acceptance T01-T28, then backup and proven restore.
deployment/backup.sh
deployment/restore.sh <backup.tar.gz>             # dry run
deployment/stop.sh
deployment/restore.sh <backup.tar.gz> --apply     # verifies first
deployment/verify-install.sh
```

Stop conditions — any one stops the exercise: traffic leaves the
approved network or an unexpected device becomes reachable;
monitoring or capture fails or timestamps cannot be trusted; the
victim cannot be restored from snapshot; demo data, mock adapters
or synthetic records appear in laboratory mode; a required licence,
medium or credential is unofficial, missing or shared. Disconnect
the exercise network first, keeping management access, and record
the incident privately before restarting.
