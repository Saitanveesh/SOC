# Design decisions

This file records the proposed shared design for approval by the project lead. Once merged to main, the accepted baseline is authoritative. It does not certify that hardware or software has been tested.

| ID | Decision | State |
| --- | --- | --- |
| D01 | One pilot on three or four systems before any scale-up | Agreed scope |
| D02 | Role names instead of physical computer numbers | Agreed scope |
| D03 | Full OS VMs as primary sandboxes; containers optional | Proposed baseline |
| D04 | Windows first, Linux second; web-only pilot replaced | Proposed baseline |
| D05 | macOS deferred because no Apple hardware is available | Hardware confirmed unavailable |
| D06 | Wazuh, Suricata, Sysmon, Zeek and existing security tools | Proposed baseline |
| D07 | Proxmox, OPNsense and Ansible subject to hardware and network checks | Proposed baseline |
| D08 | Offline operation; no campus or internet route | Agreed scope |
| D09 | AI work in parallel with synthetic data; live use only after pilot and approval | Proposed baseline |
| D10 | Approved Git main branch is the source of truth | Agreed workflow |
| D11 | No arbitrary AI offensive execution; reviewed benign tests and human-approved response | Proposed baseline |
| D12 | Custom frontend, enterprise expansion and 50-system rollout are later work | Proposed baseline |

| D13 | Python for configuration, monitoring integration, automation and local model work; Rust only for measured performance or isolation needs | Agreed development direction |
| D14 | Platform backend in Python standard library only and console in vanilla HTML/CSS/JS with no build step, so the whole platform installs and runs offline with zero downloads (supersedes the earlier FastAPI/React/PostgreSQL idea for phase 8) | Agreed development direction |
| D15 | Mock boundaries stay explicit and development-only: in laboratory mode unavailable infrastructure is reported down/unavailable, never substituted with mocks or synthetic records; demo data is synthetic, banner-labelled and refused in laboratory mode | Agreed scope |
| D17 | Development mode and laboratory mode are separate (SOC_MODE); laboratory mode is fail-closed: no demo seed/credentials, no synthetic records, real Proxmox/Wazuh adapters or honest DOWN, isolation attestation and unique strong admin credentials required, state-changing VM operations need admin approval by a different person | Agreed scope |
| D18 | First physical deployment and testing happen directly in the college Cyber Range, not on a personal laptop; software and integrations are prepared beforehand, lab time is configuration and real validation | Agreed scope |
| D16 | Rust rewrite not justified for the pilot: measured pipeline throughput on synthetic logs is adequate in Python; revisit only if sustained real-time load or the 50-workstation stage shows a measured need | Agreed development direction |

| D19 | Detection rules, IOC matching and SOAR playbooks are defensive and record-based: they read stored events and create alerts or guided manual steps with human approval; no automatic infrastructure execution and no Sigma dependency | Agreed development direction |
| D20 | Console security: TLS required for non-loopback laboratory access (loopback-only exception documented), TOTP MFA with recovery codes, idle/absolute session timeouts; faculty/student roles added without weakening admin/analyst/viewer | Agreed development direction |
| D21 | Incremental watermark processing for correlation/detection with lookback overlap; full reprocess only on explicit request; retention archives before deleting and never auto-deletes evidence/audit/incidents; backups carry a verified manifest | Agreed development direction |

| D22 | Cyber Digital Twin is a provenance-labelled view over existing records (observed/configured/inferred/stale/unknown), never a source of invented state; inferred activity is never confirmed; configured detection coverage is separate from validated coverage; adaptive recommendations are approval-gated and manual/recorded only; replay is read-only and executes nothing | Agreed development direction |

| D23 | Continuous security validation is record-based and non-destructive: campaigns, control checks, gap analysis and assessments judge stored state (unknown is never a pass); benign simulations run labelled synthetic records in isolated stores only; rule lifecycle gates validation before approval and approval before deployment preparation; approval-gated autonomous validation orchestrates predefined catalogue tests against registered victim assets only, executes nothing on the victim, requires admin approval by a different person plus fresh isolation attestation in laboratory mode, and emergency stop is always available to admin/faculty | Agreed development direction |

| D24 | Enterprise twin: asset-level entity identity with per-field provenance, idempotent sync with conflict records, typed knowledge graph, exposure and what-if prediction (never infrastructure modification); UI follows docs/ui-standards.md operational design system; Python retained, scale measured at 50-1000 assets |

## Open questions

- Exact hardware, RAM, storage, switch models and capture interfaces.
- Whether three or four physical hosts will be used.
- Windows licensing, approved OS version and offline activation.
- Exact approved training application and scenario.
- Stable versions of monitoring tools and offline installer checksums.
- Available compute resources for a local AI model.
- Assigned contributors and review responsibilities.

## Changes

To propose a change, record the affected decision, the reason, alternatives, impact on safety, affected files and required tests. The project lead decides whether to approve it. Do not silently overwrite an accepted decision.
