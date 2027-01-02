# Laboratory deployment guide

One step-by-step guide for the first physical deployment in the
college Cyber Range. The software is prepared before entering the
lab. In the lab we only configure real infrastructure and test it.

Read this whole guide before touching lab machines. Faculty
approval is required before live exercises. For the first day,
[monday-deployment.md](monday-deployment.md) puts these phases into
one gated sequence with the exact physical, licence and credential
dependencies and the T01–T28 acceptance checklist.

Words used in this guide:

- **CONFIGURE** — a real lab value only the administrator can fill
  in (address, licence, media checksum). The software refuses to
  start in laboratory mode while important CONFIGURE values are
  missing.
- **Development mode** — for automated tests and labelled demo
  data. Mock services are allowed and labelled.
- **Laboratory mode** — for the real lab. Mock services and
  synthetic records are refused. If a real tool is unavailable, the
  console shows it as down or unavailable. It never pretends.

## Topology

```mermaid
flowchart LR
    ATK[Attacker station] -->|approved exercise traffic| EXNET[Exercise network]
    EXNET --> VIC[Victim VM on Proxmox]
    EXNET -->|mirror copy| SUR[Suricata sensor]
    VIC -->|Sysmon + Wazuh agent| MON[Monitor: Wazuh manager]
    SUR -->|EVE JSON| MON
    ZEEK[Zeek] -->|logs| MON
    MON --> PLAT[SOC platform, laboratory mode]
    PLAT --> BLUE[Blue team browser]
    ADMIN[Administrator] -->|management network only| PLAT
    ADMIN -->|management network only| PVE[Proxmox host]
    NET[Internet / campus] -.->|no route| EXNET
```

## Deployment sequence

```mermaid
flowchart TD
    A[1 Survey] --> B[2 Network and isolation]
    B --> C[3 Proxmox host]
    C --> D[4 Monitor stack]
    D --> E[5 Platform install, laboratory mode]
    E --> F[6 Administrator credentials]
    F --> G[7 VM profiles and official media]
    G --> H[8 Employee workstation]
    H --> I[9 Agents and ingestion]
    I --> J[10 Verification]
    J --> K[11 First exercise]
    K --> L[12 Acceptance tests and backup]
```

## Mode separation

```mermaid
flowchart LR
    subgraph DEV[Development mode]
        D1[Demo seed allowed, labelled]
        D2[Mock adapters, labelled]
        D3[Synthetic records allowed]
    end
    subgraph LAB[Laboratory mode]
        L1[Demo seed refused]
        L2[Demo credentials refused]
        L3[Real adapters or DOWN]
        L4[Synthetic records rejected]
        L5[Isolation attestation required]
    end
```

## Ingestion flow

```mermaid
flowchart LR
    W[Wazuh alerts.json] --> ING[Ingestion service]
    S[Suricata eve.json] --> ING
    Z[Zeek logs] --> ING
    SY[Sysmon forwarded events] --> ING
    LX[Linux auth/audit] --> ING
    ING -->|normalize, dedupe| DB[(SQLite event store)]
    DB --> COR[Correlation]
    COR --> AL[Alerts and incidents]
    AL --> UI[Blue team console]
```

## Approval flow for state-changing VM operations

```mermaid
flowchart TD
    R[Analyst requests VM start/stop/snapshot/restore] --> A{Admin approver, not the requester}
    A -->|reject| X[Recorded, nothing runs]
    A -->|approve| E[Platform calls Proxmox API]
    E --> AU[Audit record with result]
```

## Phase 1 — Survey

Do: record in the private local inventory (never in Git): host CPU,
virtualization support, RAM, storage, network cards; switch model
and mirror (SPAN) support; firewall availability; Windows licence
and offline activation method; approved applications; tool
versions; 3 or 4 physical hosts decision; AI compute if any.

Check: every CONFIGURE value in `config/lab-laboratory.example.json`
can now be filled.

Expected: a completed private inventory.

Fail action: stop. Do not guess hardware values.

## Phase 2 — Network and isolation

Do: build the exercise network, protected SOC network and
management network. Configure the firewall so only approved paths
work: attacker to victim, victim logs to monitor, blue team to
dashboard, administrator to management. Mirror exercise traffic to
the sensor port. Confirm there is no route to the internet or the
campus network.

Check: from the attacker station, only the victim is reachable.
From the victim, only log delivery to the monitor works.

Expected: isolation checks pass and are recorded with who checked
and when (the isolation attestation in the lab config).

Fail action: stop. Do not start exercises or laboratory mode.

## Phase 3 — Proxmox host

Do: install Proxmox VE from official media on the victim host.
Create a dedicated API token for the SOC platform with the minimum
privileges. Store the token only in the environment/secret file on
the monitor, never in Git or the database. Note the node name and
the CA certificate for TLS verification.

Check: `python -m soc proxmox-health --config CONFIGURE` reports
the real version and node resources.

Expected: health shows connected, not mock.

Fail action: fix network/token/TLS. Laboratory mode will show
Proxmox as down until this works; it will not fake it.

## Phase 4 — Monitor stack

Do: install Wazuh manager/indexer/dashboard, Suricata in IDS
(detection-only) mode on the mirror interface, and Zeek if
resources allow, from the offline package. Record versions and
checksums. Set the internal time source on every machine.

Check: Wazuh dashboard opens from the blue team station; Suricata
sees mirrored traffic in both directions; timestamps agree.

Expected: `python -m soc wazuh-health --config CONFIGURE` shows
manager status and agent counts.

Fail action: fix capture/agent/time problems before exercises.
Missing telemetry is a stop condition.

## Phase 5 — Platform install, laboratory mode

Do: copy the offline package to the monitor. Run the install
script in check mode first, then apply. Copy
`config/lab-laboratory.example.json` to a private lab config and
fill every CONFIGURE value. Set `SOC_MODE=laboratory`.

Check: `python -m soc verify-install --db CONFIGURE --mode
laboratory --config CONFIGURE` passes, including: no demo
credentials, isolation attestation present, adapters configured.

Expected: verification passes with real adapter states.

Fail action: read each FAIL line; it names the exact problem.

## Phase 6 — Administrator credentials

Do: create the unique administrator account:

```bash
SOC_USER_PASSWORD='CONFIGURE-strong-unique-password' \
  python -m soc create-admin --db CONFIGURE \
  --username CONFIGURE --mode laboratory
```

Laboratory mode enforces a strong password policy and refuses the
known demo passwords. Delete any demo users if the database was
ever seeded. Keep management access on the management network
only; the platform binds to loopback by default and refuses a
non-loopback bind unless remote management is explicitly allowed
and isolation is attested.

Check: login works; demo logins do not exist.

Expected: only real named accounts can sign in.

## Phase 7 — VM profiles and official media

Do: choose profiles from `automation/templates/vm-profiles/`
(Windows 11, Ubuntu, Windows Server). Fill the official media
filename and SHA-256 from the licensed installation media supplied
by the administrator. Verify the checksum before use. Create the
VMs on Proxmox from the profiles (clone from template after first
install). No product keys are stored in this repository; licence
activation is the administrator's step with official media only.

Check: each VM boots, resources match the profile, network segment
is correct, host file sharing is off.

Expected: clean-install snapshot taken for every victim VM.

Fail action: do not use unofficial images. Stop and obtain
official media.

## Phase 8 — Employee workstation

Do: apply the workstation template
(`automation/templates/workstation/`): fictional users, approved
desktop applications from offline installers with verified
checksums, synthetic documents generated locally, browser/desktop
settings. Install Sysmon and the Wazuh agent on Windows; auditd
and the Wazuh agent on Linux.

Check: the victim looks like a fictional employee computer; agent
shows active in Wazuh; Sysmon events arrive.

Expected: training-baseline snapshot taken.

## Phase 9 — Agents and ingestion

Do: point the ingestion sources in the lab config at the real log
files (Wazuh alerts, Suricata EVE, Zeek logs, Sysmon forwarded
events, Linux auth/audit). Start ingestion:

```bash
python -m soc ingestion run --db CONFIGURE --config CONFIGURE
```

or install the systemd unit from `deployment/`. Generate one
harmless test event and watch it appear in the console.

Check: ingestion status shows each source ok with growing counts;
re-importing the same lines creates duplicates counted, not double
records; synthetic-marked records are rejected in laboratory mode.

Expected: genuine endpoint and network events in the console.

Fail action: check file paths, permissions, role mapping and
agent health. Do not substitute sample data.

## Phase 10 — Verification

Do: run the full verification again and the automated test suite
on the monitor. Confirm the console banner says LABORATORY MODE,
health shows real adapter states, and unavailable tools show DOWN
with a reason.

Check: no mock badges, no demo banner, no synthetic records.

Expected: every service is either genuinely healthy or honestly
down with a known reason.

## Phase 11 — First exercise

Do: pick an instructor-approved pack from `scenarios/packs/`.
Record instructor approval. Confirm snapshot, isolation and
telemetry. Run the benign steps on the real victim. Blue team
investigates genuine evidence, applies the remediation, retests
the same steps, then restores the snapshot.

Check: expected endpoint and network evidence both appear;
detection time is recorded; restore works and monitoring
reconnects.

Expected: a complete exercise report with real evidence.

Fail action: stop conditions in the pack apply. Record the gap;
never fabricate events to pass.

## Phase 12 — Acceptance and backup

Do: run acceptance checks T01–T19 from `tests/acceptance.md` and
the proposed Monday checks T20–T28 from `docs/monday-deployment.md`
(red/blue workspaces, training run, research run, startup/health,
backup/recovery, credential/licence audit, offline package,
failure/stop) in the real lab and record evidence privately. Back up the platform
database and configuration. Repeat the full exercise three times
before claiming the pilot works.

Expected: signed acceptance record and a tested restore.

## Final deployment checklist

- [ ] Faculty approval recorded
- [ ] Hardware/network survey in private inventory
- [ ] Isolation verified and attested (who/when)
- [ ] No internet/campus route from exercise network
- [ ] Proxmox API token minimum privilege, TLS verified
- [ ] Wazuh/Suricata/Zeek versions + checksums recorded
- [ ] Internal time source on all machines
- [ ] Laboratory mode config filled, no CONFIGURE left
- [ ] Unique admin credentials, demo users deleted
- [ ] Management access restricted to management network
- [ ] Official licensed media checksums verified
- [ ] Victim snapshots: clean install + training baseline
- [ ] Agents active, ingestion sources ok, dedupe verified
- [ ] Console shows LABORATORY MODE, no mock/demo labels
- [ ] First exercise pack approved by instructor
- [ ] Acceptance T01–T19 and Monday T20–T28 recorded with private evidence
- [ ] Database backup taken and restore tested
- [ ] Digital twin checked against the real range: every node/edge
      label (observed/configured/inferred/stale/unknown) matches
      reality; snapshot saved before first exercise; coverage
      matrix reviewed (configured is not validated); replay of the
      first exercise checked frame by frame
- [ ] Continuous validation checked in the lab: run one validation
      campaign and review controls/gaps against reality (unknown
      is not a pass); confirm phrase-based detection rules match
      genuine Wazuh/Suricata/Sysmon wording; T1497 stays blind
      until telemetry exists
- [ ] Approval-gated autonomous validation instructor step: only
      registered victim assets and approved exercise packs;
      analyst requests the exact tests/victim/exercise/window, a
      different admin approves, isolation attestation is fresh,
      instructor runs pack steps by hand on the victim (the
      orchestrator executes nothing there), evidence collection
      window and hashes reviewed, emergency stop tested once
      before the first real run

## Measured software performance (development machine)

Continuous ingestion tail benchmark, synthetic Suricata lines on a
shared development VM, Python 3.12.3: 5,000 lines imported as
10,000 records in 0.54 s (about 9,260 lines/second); a second poll
with no new data imported nothing. This measures software only;
lab throughput depends on monitor hardware and real log rates.


Enterprise twin acceptance: verify entity identity against real VMID/agent/hostname records, check sync reconciliation conflicts, confirm exposure findings against the range, and run one what-if simulation before any approved change. Predictions are not verified outcomes.
