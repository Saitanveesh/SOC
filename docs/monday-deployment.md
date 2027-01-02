# Monday deployment package — 2027-01-04

One package for the first day in the college Cyber Range. It joins
the existing guides into one order of work for Monday. It does not
replace them:

- Software install mechanics: [deployment.md](deployment.md)
- Full first-deployment phases: [lab-deployment-guide.md](lab-deployment-guide.md)
- Hardware survey detail: [infrastructure.md](infrastructure.md)
- Lab acceptance checks T01–T19: [../tests/acceptance.md](../tests/acceptance.md)

Simple rules for the whole day:

- Role names only: attacker (red team), victim, monitor, blue team,
  administrator. Never write fixed workstation numbers, real lab
  addresses or credentials in Git, this guide or the package.
- Every real value is `CONFIGURE` here. Real values live only in the
  private local inventory, the private lab config and the private
  `soc.env` / secret store on the lab machine.
- Faculty approval is required before any live exercise.
- Laboratory mode is fail-closed. If a real tool is missing, it
  shows DOWN. Never use demo data, mock adapters or synthetic
  records to make a check pass.
- A failed safety check stops the day at that gate. Record what
  failed, privately, and fix the cause. Do not work around it.

## Monday at a glance

```mermaid
flowchart TD
    A[Gate 0: approvals, media, licences, credentials ready] --> B[Gate 1: survey 3 or 4 hosts]
    B --> C[Gate 2: networks built and isolation proven]
    C --> D[Gate 3: monitor - central SOC, Wazuh, Suricata]
    D --> E[Gate 4: Proxmox host and Windows victim VM]
    E --> F[Gate 5: agents, ingestion, time sync]
    F --> G[Gate 6: red and blue workspaces]
    G --> H[Gate 7: health check and install verification]
    H --> I[Gate 8: first approved exercise]
    I --> J[Gate 9: acceptance T01-T28, backup, restore test]
    J --> K[Sign-off record kept privately]
    B -.->|survey or licence missing| S[Stop: survey and preparation only, no exercise]
    C -.->|isolation not proven| S
    F -.->|telemetry missing| S
```

If Gate 0 or Gate 1 cannot pass on Monday, Monday is a survey and
preparation day only. That is a valid result. Do not install onto
physical lab machines, switches or firewall settings until the
survey is recorded and the lead and faculty approve the filled-in
design.

## Exact dependencies — bring or confirm before Monday

Nothing below is optional for a live exercise unless marked
"later" or "if used". Versions are chosen from official sources
after the survey; do not invent a version, checksum or licence.

### Physical

- [ ] Faculty approval for the design, traffic matrix and first
      exercise, recorded.
- [ ] Three or four suitable computers for one pilot instance
      (PTI-01). Four roles: attacker, victim host, monitor, blue
      team. Three hosts only if the monitor runs in a dedicated VM
      on the blue team computer with enough resources and verified
      capture.
- [ ] Planning estimates only (measure the real machines):
      attacker 8 GB RAM / 60 GB free disk; Windows victim host
      16 GB or more / 120 GB; monitor 32 GB / 500 GB; blue team
      8 GB / 50 GB. See [requirements.md](requirements.md).
- [ ] Victim host CPU with virtualization support, enabled in
      firmware; RAM and storage for the Windows VM plus snapshots.
- [ ] Monitor storage and CPU for Wazuh manager, indexer and
      dashboard, the SOC platform, logs and backups.
- [ ] Network cards: exercise, protected SOC, management and a
      passive capture interface for mirrored traffic.
- [ ] Managed switch with VLAN support and a mirror (SPAN) port,
      or an approved equivalent that gives the same isolation and
      capture. Record mirror session count.
- [ ] Firewall or equivalent isolation control (OPNsense if used),
      default-deny, with an approved traffic matrix.
- [ ] Cables and spare ports for exercise, management and capture
      networks; a way for faculty/administrator to disconnect the
      exercise network without losing management access.
- [ ] Power and physical location for each role; no other lab
      workstations are changed.
- [ ] Approved removable/offline transfer process and private
      offline storage for the package, installers, media,
      snapshots, backups and evidence.
- [ ] Internal time source reachable by every role, so timestamps
      line up. No external DNS, cloud login or internet at run time.
- [ ] A browser on the blue team station and on the administrator
      station. Python 3.11 or newer on the monitor (preinstalled
      and verified, or the offline Python slot filled).

### Licences and official media

Each item: official source, exact version, filename and SHA-256
checksum recorded in the private inventory and in the filled
offline-package slots file. Product keys never enter Git or the
package manifest; the administrator activates licences locally.

- [ ] Windows 11 official installation media, licence type and
      offline activation method (first victim).
- [ ] Proxmox VE official installer (victim host virtualization).
- [ ] Kali Linux official image (attacker role).
- [ ] Wazuh manager, indexer, dashboard and agent installers.
- [ ] Suricata installer and approved rule set.
- [ ] Sysmon installer and reviewed configuration.
- [ ] Approved desktop and training applications for the victim.
- [ ] Python 3.11+ offline installer, if not already present and
      verified on the monitor.
- [ ] OPNsense official installer, if used as the firewall.
- [ ] Later phase, not required Monday: Ubuntu image, Windows
      Server media, Zeek installer (only if CPU/storage allow).
      Their package slots are marked not required so a Windows-first
      pilot is not blocked; fill them before those phases start.
- [ ] No unofficial OS images. No macOS (no Apple hardware).

### Credentials and accounts

Values are created in the lab and stored only in the private
secret store / `soc.env` on the lab machine. This list names what
must exist, never the values.

- [ ] Laboratory administrator OS account on the monitor and on the
      victim host, separate from student accounts.
- [ ] Switch and firewall administrator accounts (administrator
      only, management network only).
- [ ] Proxmox administrator account, plus a dedicated SOC platform
      API token with minimum privileges. Token value only in the
      private environment/secret file (`SOC_PROXMOX_TOKEN`).
- [ ] Wazuh administrator account and agent enrolment process.
      Password/token values only in the private environment
      (`SOC_WAZUH_PASSWORD` / `SOC_WAZUH_TOKEN`).
- [ ] SOC platform unique administrator account, strong password,
      created in laboratory mode. Demo users and demo passwords
      must not exist. Then named analyst, viewer, faculty and
      student accounts as needed; MFA and TLS for non-loopback
      laboratory access.
- [ ] Fictional victim user accounts only. No real student data,
      real accounts or production data anywhere in the range.
- [ ] Lab CA private key custodian named; CA key stays offline
      and private on the management machine
      (`deployment/generate-lab-ca.sh`). Blue team browser trusts
      the lab CA certificate.
- [ ] Backup custodian named; backups stored offline, outside
      Git, access recorded.

## Before Monday: build the offline package (lead, after all code lands)

The offline manifest lists every repository software file with its
SHA-256 checksum, so any later code or document change makes an
earlier manifest stale. **The lead must rebuild the package after
all agents' work has landed and merged**, then verify it. Do not
carry a manifest built from an older tree into the lab.

On an approved preparation computer:

```bash
# 1. Copy deployment/offline-package/package-slots.example.json to a
#    private filled-slots.json. Fill every CONFIGURE value from the
#    official source: source, filename, sha256, local_path.
#    Never commit the filled copy or the installer/media files.

# 2. Build manifest + zip from the final merged tree:
python3 deployment/offline-package/build-offline-package.py \
    --slots /path/to/filled-slots.json \
    --manifest /path/to/manifest.json \
    --out /path/to/offline-package.zip

# 3. Verify for laboratory use. No --dev flag: a missing required
#    slot must fail.
python3 deployment/offline-package/verify-offline-package.py \
    /path/to/manifest.json --root .

# 4. Also generate the plain checksum list carried with the copy:
python3 deployment/verify-packages.py generate
python3 deployment/verify-packages.py verify
```

`--dev` is for developers only; it turns missing slots into
warnings. A package verified with `--dev` is **not** ready for the
lab. After unpacking in the lab, verify again against the unpacked
folder before installing anything:

```bash
python3 deployment/offline-package/verify-offline-package.py \
    /path/to/package/manifest.json --root /path/to/package
```

Dependency manifest for the platform itself:
[../deployment/package-manifest.txt](../deployment/package-manifest.txt)
— Python 3.11+, standard library only, no pip packages, no npm, no
downloads at install or run time. Everything else (Proxmox, Wazuh,
Suricata, Sysmon, Kali, firewall, media, applications) arrives
through the offline package slots above.

## Monday sequence

### Gate 0 — Approvals and package

Do: confirm faculty approval, the dependency lists above, and the
verified offline package. Confirm who is administrator, who runs
red, who runs blue, and who can disconnect the exercise network.

Pass: every required licence, medium and credential owner is
present or confirmed. Fail: survey/preparation only.

### Gate 1 — Survey

Do: record in the private inventory, per candidate computer: CPU,
virtualization support and firmware state, RAM, storage, network
cards, existing OS and whether it may be replaced, power/location.
Record switch model, VLAN and mirror support, firewall
availability, and the three-vs-four-host decision. Assign roles by
name.

Pass: every `CONFIGURE` value in
`config/lab-laboratory.example.json` can now be filled from real
values. Fail: stop; do not guess hardware values.

### Gate 2 — Networks and isolation

Network templates are planning shapes, not importable configs:
`automation/templates/opnsense/` (firewall placeholders) and the
traffic matrix in [lab-deployment-guide.md](lab-deployment-guide.md).
Fill real values privately; apply only after Gate 1 approval.

Do: build exercise, protected SOC and management networks.
Default-deny firewall; only approved paths work: attacker to
victim, victim logs to monitor, blue team to dashboard/console,
administrator to management. Mirror exercise traffic to the
capture interface. Prove no route to internet or campus.

Pass: from the attacker station only the victim is reachable; from
the victim only log delivery to the monitor works. Record the
isolation attestation (who checked, when) in the private lab
config. Fail: stop. No laboratory mode, no exercise.

### Gate 3 — Monitor: central SOC install

Do, on the monitor role, from the verified package:

```bash
deployment/install-linux.sh            # check / dry-run first
deployment/install-linux.sh --apply    # data dir, soc.env, init-db
deployment/verify-install.sh
```

`--apply` creates the data directory (default
`~/.local/share/soc-platform`, override with `SOC_DATA_DIR`),
writes a private `soc.env` from `deployment/env.example`, and
initialises the database (`python3 -m soc init-db`). Edit the
private `soc.env` before first start: `SOC_MODE=laboratory`,
`SOC_CONFIG` pointing at the filled private lab config, bind
address on loopback unless the approved design allows remote
management with TLS and attested isolation. Secret values go only
in that private file; never commit it.

Install Wazuh manager/indexer/dashboard and Suricata in IDS
(detection-only) mode on the mirror interface from the offline
package. Zeek only if resources allow. Record versions and
checksums. Set the internal time source on every machine. For a
long-running host, review every `{{PLACEHOLDER}}` in
`deployment/soc.service` and `deployment/soc-ingestion.service`
before installing them as systemd units; the Ansible template in
`deployment/ansible/` stays check-mode (`--check --diff`) with a
private inventory outside Git.

Create the unique administrator account in laboratory mode (see
Phase 6 of the lab guide; confirm the exact subcommand on the
final build with `python3 -m soc --help`). Do not seed demo data
into the lab database.

Pass: `deployment/verify-install.sh` passes and the console banner
says LABORATORY MODE. Fail: read each FAIL line; it names the
problem. Do not switch to development mode to make it pass.

### Gate 4 — Virtualization and victim

Do: install Proxmox VE from official media on the victim host.
Create the minimum-privilege API token; note node name and CA
certificate for TLS verification. Build the Windows victim VM from
the profile in `automation/templates/vm-profiles/` using official
licensed media; verify the media SHA-256 before use. Apply the
employee workstation template (`automation/templates/workstation/`):
fictional users, approved applications from verified offline
installers, synthetic documents generated locally. Host file
sharing off; guest cannot reach host or management.

Take two snapshots: clean install, then training baseline.

Pass: VM boots, resources match the profile, network segment is
the exercise network only, snapshots exist. Fail: unofficial media
or wrong segment means stop and rebuild correctly.

### Gate 5 — Monitoring and ingestion

Do: install Sysmon (reviewed configuration) and the Wazuh agent on
the Windows victim. Point ingestion sources in the private lab
config at the real log files: Wazuh alerts, Suricata EVE, Zeek
logs if present, Sysmon forwarded events, Linux auth/audit later.
Start ingestion (`python3 -m soc ingestion run --db CONFIGURE
--config CONFIGURE`, or the reviewed systemd unit). Generate one
harmless test event.

Pass: agent active in Wazuh; Sysmon events arrive; Suricata sees
mirrored traffic in both directions; ingestion shows each source
ok with growing counts; timestamps agree; re-imported lines count
as duplicates, not double records. Fail: missing telemetry is a
stop condition. Never substitute sample data.

### Gate 6 — Red and blue workspaces

Red team (attacker) workspace:

- Kali role station on the exercise network only. Approved tools
  and the approved exercise pack only; target is the victim VM
  only. No route to monitor, hypervisor, switch/firewall
  management, blue team, campus or internet.
- Separate red accounts; no administrator credentials on this
  station. Exercise steps, start/stop times and observations
  recorded for the report.
- Stop control known to red, blue and faculty before starting.

Blue team workspace:

- Browser access to the SOC console and Wazuh dashboard over the
  protected/management path only, named accounts, MFA/TLS where
  required. No direct exercise-network access except an approved
  response path.
- Investigation notes tied to genuine evidence (alert, endpoint
  and network records). Evidence stays in private lab storage,
  never in Git or external services.
- Remediation is applied through the approved path, documented,
  then retested with the same steps.

Pass: red can reach only the victim; blue can see genuine events
and cannot reach management services it should not. Fail: fix
network/accounts before any exercise.

### Gate 7 — Startup, health and install verification

Start order: time source, networks/firewall, Proxmox host and
victim VM, Wazuh/Suricata, SOC platform, ingestion, then red/blue
stations. Shutdown is the reverse; stop the exercise network
first if anything is wrong.

```bash
deployment/start.sh        # platform, pid file + log in data dir
deployment/status.sh       # process state + /api/health
SOC_CONFIG=/path/to/private/lab-config.json \
  bash deployment/health-check.sh
deployment/stop.sh         # graceful stop
```

`deployment/health-check.sh` runs install verification, checks the
process and `/api/health` endpoint, and — when `SOC_CONFIG` is set
— platform verification plus Proxmox and Wazuh health. A service
that is down must show DOWN with a reason; that is honest, not a
pass. Also run the automated tests on the monitor if time allows
(`python3 -m unittest discover -s tests -v`): they prove software
behaviour on synthetic data, never lab readiness.

Pass: health check passes with real adapter states, no mock or
demo labels, isolation attestation present. Fail: fix or record
the exact DOWN reason and stop before exercises that need it.

### Gate 8 — First exercise

Do: instructor-approved pack from `scenarios/packs/`; approval,
snapshot, isolation and telemetry confirmed first. Red runs the
benign steps on the real victim. Blue investigates genuine
evidence, applies the remediation, retests the same steps, then
the snapshot is restored and monitoring reconnects.

Pass: expected endpoint and network evidence both appear;
detection time recorded; restore works. Fail: pack stop conditions
apply; record the gap; never fabricate events.

### Gate 9 — Acceptance, backup and sign-off

Run the acceptance checklist below in the real lab and record
evidence privately: date, reviewer, result, private evidence
reference, open issues. Then back up and prove restore:

```bash
deployment/backup.sh                              # timestamped archive, owner-only
deployment/restore.sh <backup.tar.gz>             # dry run: list contents
deployment/stop.sh && deployment/restore.sh <backup.tar.gz> --apply
deployment/verify-install.sh
```

Backups can contain lab records and `soc.env` secrets: store
offline, outside Git. Test restore into a spare data directory
before trusting it. Repeat the full exercise three times before
claiming the pilot works (T11).

## Lab acceptance checklist

T01–T19 are the existing checks in
[../tests/acceptance.md](../tests/acceptance.md), summarised here
for Monday use; that file stays the source of truth. T20–T28 are
new Monday checks proposed by this package — the lead should add
them to `tests/acceptance.md` when accepted. All are **not run**
until recorded in the real lab. Initial targets (alert visible
within 10 seconds under pilot load; restore within 5 minutes if
feasible) are unverified engineering targets.

| ID | Check | Pass condition |
| --- | --- | --- |
| T01 | Role assignment | All roles recorded without fixed PC numbers |
| T02 | External isolation | No route to internet or campus |
| T03 | Access controls | Only approved paths work; management and analyst services protected |
| T04 | Network capture | Both directions of approved exercise traffic observed |
| T05 | Endpoint events | Windows agent and Sysmon events visible |
| T06 | Alert | Approved scenario produces expected genuine alert |
| T07 | Investigation | Blue team identifies source, target and supporting evidence |
| T08 | Response | Approved fix or protective control applied and documented |
| T09 | Retest | Same test validates the stated improvement |
| T10 | Recovery | Clean VM restored and monitoring reconnects |
| T11 | Repeatability | Three consecutive complete exercises |
| T12 | Offline use | Required services operate without external connectivity |
| T13 | Monitoring failure | Missing logs or capture noticed and exercise stopped |
| T14 | Performance | Event delay, storage and packet loss recorded |
| T15 | Victim realism | Approved apps, synthetic users and files present |
| T16 | Guest isolation | Host and management access restricted |
| T17 | Image and licensing | Official media and approved licence recorded |
| T18 | Continuous validation | One campaign in the lab; controls/gaps vs reality; genuine tool wording checked; blind techniques recorded honestly |
| T19 | Approval-gated autonomous validation | Registered victim + approved pack only; different-admin approval; fresh isolation attestation; instructor runs steps by hand; evidence hashes reviewed; emergency stop tested first |
| T20 | Red workspace | Red reaches only the victim; approved tools/pack only; no monitor, hypervisor, management, campus or internet route; stop control works |
| T21 | Blue workspace | Named accounts, MFA/TLS as required; console/Wazuh only via protected path; evidence kept private; no unapproved exercise-network access |
| T22 | Training run | Instructor pack with objectives and roles; timed run; report written; remediation and retest done; snapshot restored |
| T23 | Research run | Synthetic/replay or approved benign work only; data provenance recorded; no live control; unknown is never recorded as a pass |
| T24 | Startup and health run | Cold start in documented order; health check passes; DOWN states honest; ingestion counts grow; clocks agree |
| T25 | Backup and recovery run | Backup taken; restore proven into spare data directory; login and records verified; VM snapshot restore timed |
| T26 | Credential and licence audit | Unique accounts; no demo users; minimum-privilege tokens; licences/media checksums recorded privately; no secrets in Git or package |
| T27 | Offline package run | Manifest verified in laboratory mode (no `--dev`); required slots present; install works with external connectivity disconnected |
| T28 | Failure and stop run | Exercise network disconnect works without losing management; monitoring failure noticed; emergency stop tested; incident recorded privately |

Failed or untested safety checks (T02, T03, T13, T16, T20, T28)
block exercises. Scaling past the pilot needs an accepted pilot
and faculty approval.

## Stop conditions — any one stops the exercise

- Traffic leaves the approved network, or an unexpected device
  becomes reachable.
- Monitoring or capture fails, or timestamps cannot be trusted.
- The victim cannot be restored from snapshot.
- Demo data, mock adapters or synthetic records appear in
  laboratory mode.
- A required licence, medium or credential turns out to be
  unofficial, missing or shared.

Record the incident privately before restarting. Faculty or the
designated administrator disconnects the exercise network first,
keeping management access for investigation.
