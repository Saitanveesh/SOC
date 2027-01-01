# SOC

A cybersecurity training lab for learning how security incidents are detected, investigated and fixed.

Start with one isolated exercise using four roles: attacker, victim, monitor and blue team. Any suitable computer can serve a role. The first victim is a complete Windows virtual machine. Linux comes next. Expand to the other workstations only after the first setup passes its tests.

```mermaid
flowchart LR
    A[Red team] -->|Approved exercise| V[Windows victim VM]
    V -->|System and app events| M[SOC monitor]
    N[Network sensor] -->|Network alerts| M
    M -->|Alerts| B[Blue team]
    B -->|Approved fix and retest| V
```

## Start here

| Read | Why |
| --- | --- |
| [Project scope](docs/scope.md) | What we are building and what is not included |
| [Architecture](docs/architecture.md) | How the parts connect |
| [Diagrams](docs/diagrams.md) | Visual guide to the whole project |
| [Roadmap](docs/roadmap.md) | Phases and when to move forward |
| [Decisions](docs/decisions.md) | Agreed design and open questions |
| [Requirements](docs/requirements.md) | Hardware and software checks |
| [Setup](docs/setup.md) | Order of installation |
| [Victim](victim/README.md) | Operating systems and training apps |
| [AI automation](ai/README.md) | AI-assisted testing and defense |
| [First exercise](scenarios/first-exercise.md) | The first end-to-end test |
| [Acceptance tests](tests/acceptance.md) | How to prove it works |
| [Development guide](docs/development.md) | Set up, run tests and understand the foundation code |
| [Infrastructure preparation](docs/infrastructure.md) | Templates and the hardware survey checklist |
| [Monitoring pipeline](docs/monitoring-pipeline.md) | Offline log import, event storage, incidents, measured performance |
| [Platform](docs/platform.md) | Web console, backend, roles, mock boundaries |
| [Lab deployment guide](docs/lab-deployment-guide.md) | Step-by-step first deployment in the college lab |
| [Deployment](docs/deployment.md) | Offline install, run, backup, physical-setup checklist |
| [Contributing](CONTRIBUTING.md) | How the team works |
| [Agent instructions](AGENTS.md) | What coding assistants must read and follow |

## Project folders

- docs: design, project plan and development guide
- src/soc: platform backend and foundation code (API, auth, storage, ingest, configuration checking, optional synthetic-only AI)
- web: browser console (vanilla HTML/CSS/JS, no build step)
- deployment: offline install/start/stop/backup/verify scripts and templates
- config: example role assignments and validated configuration files
- monitoring: synthetic sample records in the shared formats
- network: connections and access rules
- attacker, victim, monitor, blue-team: the four roles
- scenarios, tests, reports: exercises, checks and results
- automation: repeatable setup and infrastructure templates
- ai: AI-assisted exercise and defense design
- offline: offline software preparation

## Status

Platform software is prepared for laboratory deployment: a Python standard-library backend with login and roles, a vanilla-JS web console (twenty-seven pages, including Detection, Forensics, Threat Intel, Topology, SOAR, Faculty, Digital Twin, Reconstruction, Coverage, Posture, Adaptive Defense, Replay and Validation), validated configuration, real Proxmox and Wazuh API clients, continuous ingestion of Wazuh/Suricata/Zeek/Sysmon/Linux logs into a persistent local event store, VM profiles and employee workstation templates, instructor exercise packs, an optional AI module with human approval and rule fallback, detection engineering with MITRE ATT&CK mapping, digital forensics, an offline threat-intelligence database, topology visualisation, reviewed SOAR playbooks, faculty assignments and assessment, MFA/TLS/session security, enterprise templates, simulated capacity testing, a provenance-labelled cyber digital twin with incident reconstruction, detection-coverage analysis, posture scoring, approval-gated adaptive recommendations and read-only replay (see [docs/digital-twin.md](docs/digital-twin.md), [docs/research-evaluation.md](docs/research-evaluation.md) and [docs/continuous-validation.md](docs/continuous-validation.md)), offline deployment scripts and automated tests (see [docs/extensions.md](docs/extensions.md) and [docs/capacity.md](docs/capacity.md)). Development mode uses labelled demo data and mock adapters for tests; laboratory mode refuses demo credentials, mocks and synthetic records and reports unavailable infrastructure as down (see [docs/lab-deployment-guide.md](docs/lab-deployment-guide.md)). **The cyber range is not operational yet.** Nothing has been deployed or tested in the college lab, no hardware has been surveyed, and all lab acceptance checks are still not run. Keep real lab settings and evidence outside Git, even if this repository becomes private.

## Run the demo (4 commands)

```bash
deployment/install-linux.sh --apply
PYTHONPATH=src python3 -m soc create-user --db ~/.local/share/soc-platform/soc.db --username admin --role admin
PYTHONPATH=src python3 -m soc seed-demo --db ~/.local/share/soc-platform/soc.db
deployment/start.sh   # then open http://127.0.0.1:8765/
```

Windows and full detail: [docs/deployment.md](docs/deployment.md).
