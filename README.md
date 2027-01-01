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

Platform software exists for local/demo use: a Python standard-library backend with login and roles, a vanilla-JS web console (fourteen pages: overview, assets, VMs, network, events, alerts, incidents, exercises, sandbox, automation, AI analysis, reports, health, settings), validated configuration, an offline pipeline that imports exported Wazuh/Suricata/Sysmon logs into a persistent local event store, an optional synthetic-only AI module with human approval, offline deployment scripts, infrastructure templates and automated tests. Demo data is synthetic and labelled; VM control and live monitoring are mock / not connected and badged as such (see [docs/platform.md](docs/platform.md)). **The cyber range is not operational.** The pilot has not been deployed or tested in the lab, no hardware has been surveyed, and all lab acceptance checks are still not run. Keep real lab settings and evidence outside Git, even if this repository becomes private.

## Run the demo (4 commands)

```bash
deployment/install-linux.sh --apply
PYTHONPATH=src python3 -m soc create-user --db ~/.local/share/soc-platform/soc.db --username admin --role admin
PYTHONPATH=src python3 -m soc seed-demo --db ~/.local/share/soc-platform/soc.db
deployment/start.sh   # then open http://127.0.0.1:8765/
```

Windows and full detail: [docs/deployment.md](docs/deployment.md).
