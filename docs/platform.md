# SOC platform

This page explains the platform software in simple English: the web
console students and instructors use, the backend behind it, and — just
as important — what is real, what is mock (fake, for development), and
what is not connected yet.

**Honest status:** the platform software runs locally and offline with
synthetic (made-up) demo data. **The cyber range is not operational.**
No lab hardware has been surveyed or installed, no live Wazuh/Suricata/
Proxmox connection exists, and all lab acceptance checks
([tests/acceptance.md](../tests/acceptance.md)) are still not run.

## How it fits together

```mermaid
flowchart LR
    B[Browser<br/>web/ console<br/>vanilla HTML/CSS/JS] -->|JSON API<br/>session cookie| API[Backend API<br/>src/soc, Python stdlib]
    API --> AUTH[Auth + roles<br/>RBAC]
    API --> CORE[Assets, VMs, network,<br/>exercises, incidents]
    API --> PIPE[Event pipeline<br/>import, alerts]
    API --> AUTO[Automation<br/>human approval]
    API --> AI[AI analysis<br/>synthetic-only, read-only]
    API --> REP[Reports + evidence<br/>+ audit log]
    AUTH --> DB[(SQLite database<br/>local file)]
    CORE --> DB
    PIPE --> DB
    AUTO --> DB
    AI --> DB
    REP --> DB
    CORE -.->|mock adapter<br/>not connected| HV[Proxmox / hypervisor<br/>later, after survey]
    PIPE -.->|offline log import<br/>today| LOGS[Exported Wazuh /<br/>Suricata / Sysmon logs]
    PIPE -.->|live feed<br/>later| MON[Wazuh + Suricata<br/>in the lab]
```

- **Browser console (`web/`)** — plain HTML, CSS and JavaScript. No
  build step, no npm, no external fonts or assets, so it works fully
  offline. It holds no data of its own: every page reads from the API.
- **Backend API (`src/soc/`)** — Python standard library only. It serves
  the console, checks logins and roles, validates input, and owns all
  records. Errors come back as `{"error": "..."}` in plain English.
- **SQLite database** — one local file in the data directory. It stores
  users (passwords hashed, never plain), assets, VMs, events, alerts,
  incidents, exercises, responses, evidence notes, settings and the
  audit log. Back it up with `deployment/backup.sh`.
- **Event pipeline** — today it imports exported log files offline
  (Wazuh, Suricata, Sysmon). A live feed from lab sensors comes only
  after the physical pilot is built and accepted.

## The fourteen console pages

| Page | What it does |
| --- | --- |
| Overview | Counts, health summary, demo-data and mock-service warnings |
| Assets | Attacker / victim / monitor / blue-team assets (role names only) |
| Virtual Machines | VM records, templates, start/stop/snapshot/restore, isolation view |
| Network | Exercise, management and capture network records |
| Events | Filter/search events; import exported logs (synthetic flag) |
| Alerts | Acknowledge and close alerts |
| Incidents | Open incidents, track status |
| Exercises | Create exercises, start/stop/complete/retest, record responses |
| Sandbox | Victim sandbox / isolation state |
| Automation | Response requests with human approve/reject and results |
| AI Analysis | Read-only analysis, synthetic evaluation, approved simulations |
| Reports | Markdown exercise report (view + download), evidence notes |
| System Health | Backend and per-service health, mock labels |
| Settings | Platform settings, user accounts, audit log |

## Module map

| Place | Job |
| --- | --- |
| `web/` | Browser console (this page's frontend) |
| `src/soc/` | Backend: API server, auth/RBAC, storage, ingest, AI, CLI |
| `src/soc/config.py` | Lab configuration checking with safety invariants |
| `src/soc/monitoring.py` | Shared record formats (events, alerts, assets, …) |
| `src/soc/ingest.py` | Offline Wazuh/Suricata/Sysmon log parsers |
| `src/soc/storage.py` | SQLite event store, duplicate detection, incidents |
| `src/soc/ai/` | Synthetic-only AI: catalogue, rule-based analyser, approval |
| `deployment/` | Offline install/start/stop/backup/verify (see [deployment.md](deployment.md)) |
| `automation/templates/` | Planning templates for the physical lab stack |
| `tests/` | Automated tests on synthetic data; lab acceptance checks |

## Mock boundaries — what is not real yet

The console labels these in the UI (demo banner, "mock / not connected"
badges, synthetic chips). Never present mock output as lab evidence.

| Area | Today | Becomes real when |
| --- | --- | --- |
| VM start/stop/snapshot | Mock hypervisor adapter; records change, no machine runs | Proxmox host surveyed, installed, isolation verified |
| Network values | Placeholder records | Physical network designed and approved |
| Monitoring feed | Offline import of exported logs | Wazuh/Suricata installed in the lab, known events verified |
| Sandbox isolation | Reported state only | Acceptance tests prove isolation and snapshot restore |
| AI analysis | Rule-based, synthetic events only, read-only | Manual pilot passes; local model chosen after survey |
| Automation responses | Approval records only; nothing executes | Verified manual procedure exists to automate |
| Demo data | Seeded synthetic records, labelled | Deleted or left labelled; never mixed silently with real records |

## Roles and access (RBAC)

Login uses a session cookie. Each account has one role; the backend —
not the browser — enforces what each role may do, and every important
action is written to the audit log.

| Role | Typical use |
| --- | --- |
| `admin` | Full access, user management, settings |
| `analyst` | Exercises, events, alerts, incidents, responses, approvals (blue team / instructor) |
| `viewer` | Read-only viewing |

Separation rules that the design keeps:

- **Requester cannot self-approve.** An automation response needs a
  second person to approve it.
- **AI never acts alone.** Analysis is read-only and synthetic-only in
  this phase; suggested actions go through human approval, and nothing
  executes automatically.
- **Safety invariants cannot be configured away.** Offline operation,
  no external AI APIs, human approval and victim snapshots stay on; the
  backend rejects settings that would switch them off.
- **Role names, not real addresses.** Assets and networks use role names
  (attacker, victim, monitor, blue team). Real lab addresses, passwords
  and evidence stay outside Git.
- **Untrusted input stays data.** Imported logs and model output are
  displayed escaped and never treated as instructions.
- **Faculty approval for live exercises.** The software records exercise
  state; it does not authorise or launch attacks.

## Data honesty rules

- Synthetic/demo records carry a synthetic marker and are labelled in
  the console and in reports.
- Empty states say so plainly ("No alerts yet…") instead of showing
  invented numbers.
- A clean automated test run proves the software behaves as written on
  synthetic data. It does not prove the lab works; that is what the
  acceptance tests are for, and they are not run yet.
