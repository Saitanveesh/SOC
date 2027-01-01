# Project phases

The project lead approves each phase based on evidence, not just completed documentation.

```mermaid
flowchart TD
    P0[0 - Design and survey] --> P1[1 - Isolation and infrastructure]
    P1 --> P2[2 - Monitoring]
    P2 --> P3[3 - Windows victim]
    P3 --> P4[4 - Manual purple team pilot]
    P0 --> A1[AI track - synthetic logs and simulations]
    P4 --> G{Pilot accepted?}
    A1 --> A2[Offline AI prototype evaluation]
    G -->|No| P4
    G -->|Yes| P5[5 - Additional operating systems]
    G -->|Yes| A3[AI-assisted lab trial with approval]
    A2 --> A3
    P5 --> P6[6 - Enterprise simulation]
    P6 --> P7[7 - Repeatable deployment]
    P7 --> P8[8 - Management interface]
    P8 --> P9[9 - Scale to more workstations]
```

| Phase | Work | Exit check | State |
| --- | --- | --- | --- |
| 0 | Approve scope, survey hosts, network and licenses | Lead accepts baseline and survey | Design proposed |
| 1 | Isolated network, VM host, time source, offline packages | Isolation and permitted paths verified | Not started |
| 2 | Wazuh, Suricata and dashboard | Known endpoint and network events visible | Not started |
| 3 | Windows VM, approved apps, Sysmon and snapshot | Guest works, sends logs and restores | Not started |
| 4 | One approved exercise and defensive retest | All applicable pilot checks pass | Not started |
| AI-A | Synthetic data, benign replay and read-only analysis | Offline evaluation and safety checks pass | Foundation code and synthetic tests exist; no model selected, no lab trial |
| AI-B | Controlled AI-assisted trial | Pilot passed and lead approves trial | Blocked by pilot |
| 5 | Add Linux then Windows Server | Each target has its own accepted tests | Deferred |
| 6 | Simulated company network | Identity, services and monitoring validated | Deferred |
| 7 | Ansible, VM templates and repeatable recovery | Rebuild reference lab from documented steps | Deferred |
| 8 | Management interface (stdlib backend + vanilla JS console, decision D14) | Integration tests and role access checks | Platform software built for local/demo use; lab integration deferred to pilot |
| 9 | Capacity test and staged expansion | Faculty approval and measured capacity | Simulated capacity measured (docs/capacity.md); real measurement needs lab |

macOS is not a dependency of any phase. FreeBSD or Android emulation can be explored later if resources allow.

## Current work

Local foundation development (configuration, monitoring formats, offline log import pipeline with persistent local event storage, synthetic-only AI, templates, automated tests) supports phase 0 and AI-A. The platform software (backend API, web console, real Proxmox/Wazuh adapters, continuous ingestion, laboratory mode, offline deployment; see [platform.md](platform.md) and [lab-deployment-guide.md](lab-deployment-guide.md)) is prepared for direct deployment in the college Cyber Range — this pulls phase 8 software forward without changing the lab gates: it does not make the range operational, and laboratory mode refuses the demo/mock data used in development. The pipeline is benchmarked on synthetic logs; see [monitoring-pipeline.md](monitoring-pipeline.md). The next milestone is still the hardware and network survey and approval of the revised design; see the checklist in [infrastructure.md](infrastructure.md). No live installation or lab test results have been recorded.

## Long-term tools

Proxmox, Docker, OPNsense, Wazuh, Suricata, Zeek, Sysmon, Linux Auditd, Kali Linux, Ansible and MITRE ATT&CK remain the proposed infrastructure baseline. Select exact supported versions after the survey. Keep AI optional, with a manual fallback.

Extension software (detection, forensics, threat intel, topology, SOAR, faculty, MFA/TLS) is built and automated-tested; see extensions.md. Physical validation remains blocked on the lab.

Digital-twin software (twin state with provenance labels and
snapshots, incident reconstruction, detection-coverage analysis,
rule validation, explainable posture scoring, adaptive defensive
recommendations with human approval, read-only replay and a
synthetic research-evaluation framework) is built and
automated-tested; see digital-twin.md and research-evaluation.md.
Twin accuracy against the real range is unproven until lab testing.

Continuous-security-validation software (expanded detection
coverage, control validation, campaigns, benign simulations, gap
analysis, rule lifecycle, assessment reports and approval-gated
autonomous validation of predefined non-destructive tests) is
built and automated-tested on synthetic data; see
continuous-validation.md. It does not make the range operational
and needs the same lab acceptance before any live use.
