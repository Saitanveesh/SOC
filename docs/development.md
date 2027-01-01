# Development guide

This guide explains the foundation code in simple English. The
foundation is local development software: configuration checking,
monitoring record formats, an optional synthetic-only AI module,
templates and automated tests. **The cyber range is not operational.**
Nothing here is deployed on lab computers, and no lab test has run.

You do not need a cybersecurity background to work on this code. Where
a security word is used, it is explained the first time.

## Set up your computer

You need Python 3.11 or newer. That is all: the foundation uses only
the Python standard library (the tools that come with Python), so
there is nothing to download and everything works offline.

1. Get the repository and open a terminal in its top folder.
2. Check Python: `python3 --version`
3. Run the tests (next section). If they pass, you are set up.

Optional tools, only if you already have them: `ruff` for formatting
and linting (`ruff check src tests`, `ruff format src tests`), and
`pytest` as an alternative test runner. Neither is required, and the
project must keep working without them so it stays offline-friendly.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
```

These are automated tests on synthetic (made-up) data. They prove the
code behaves as written; they do **not** prove the lab works. The lab
checks live in [tests/acceptance.md](../tests/acceptance.md) and are
all still "not run". See [tests/README.md](../tests/README.md).

## Run the platform locally (demo)

Four commands from the repository top folder:

```bash
deployment/install-linux.sh --apply
PYTHONPATH=src python3 -m soc create-user --db ~/.local/share/soc-platform/soc.db --username admin --role admin
PYTHONPATH=src python3 -m soc seed-demo --db ~/.local/share/soc-platform/soc.db  # optional, labelled synthetic
deployment/start.sh                        # then open http://127.0.0.1:8765/
```

Windows and full detail: [deployment.md](deployment.md). The console
(`web/`) is plain HTML/CSS/JavaScript — edit the files and refresh; there
is no build step. All console data comes from the backend JSON API, demo
data is banner-labelled, and mock / not-connected services are badged.
See [platform.md](platform.md) for pages, roles and mock boundaries.

## Check a configuration file

```bash
PYTHONPATH=src python3 -m soc validate-config config/lab.fictional.example.json
PYTHONPATH=src python3 -m soc validate-config --template config/lab.example.json
```

The first file is a completely fictional example that passes strict
checking. The second is the blank template; `--template` allows empty
placeholders. Without `--template`, the blank template correctly
fails and lists every field that still needs a real value. Real lab
values go in `config/lab.local.json` on the administrator's computer
only; that file is ignored by Git. See
[config/README.md](../config/README.md).

## Tour of the codebase

| Place | What it is |
| --- | --- |
| `src/soc/config.py` | Checks a lab configuration file and explains problems in plain English |
| `src/soc/monitoring.py` | Shared record formats for events, alerts, assets, health, exercises and incidents, plus a mock (fake) in-memory store for tests |
| `src/soc/ai/` | Optional AI foundation: approved simulation catalogue, rule-based analyser, output checking, human approval, accuracy scoring |
| `src/soc/ingest.py` | Offline parsers turning exported Wazuh, Suricata and Sysmon logs into the shared record formats |
| `src/soc/storage.py` | Persistent local SQLite event store: duplicate detection, filtering, incident records |
| `src/soc/cli.py` | Commands: `validate-config`, `import-logs`, `list-events`, `stats`, `incidents` |
| `config/` | Blank template and fictional example configuration |
| `monitoring/samples.synthetic.json` | Made-up sample records in the shared formats |
| `monitoring/samples/` | Synthetic Wazuh/Suricata/Sysmon log samples and a role-map example |
| `web/` | Browser console: vanilla HTML/CSS/JS, no build step, talks only to the JSON API |
| `deployment/` | Offline install/start/stop/backup/verify scripts and templates |
| `benchmarks/benchmark_pipeline.py` | Measures import speed, memory and query latency on synthetic logs |
| `ai/` | Catalogue example, labelled synthetic cases, AI design notes |
| `automation/templates/` | Planning templates for Proxmox, VMs, Wazuh, Suricata, Zeek, Sysmon, OPNsense, Ansible and offline packages |
| `tests/` | Automated tests (synthetic) and lab acceptance checks (not run) |

The role folders (`attacker/`, `victim/`, `monitor/`, `blue-team/`,
`network/`, `offline/`, `scenarios/`, `reports/`) hold the design
notes for each part of the lab.

## How the modules communicate

Modules pass plain dictionaries (the same shape as JSON) to each
other. Nothing talks to a network.

```mermaid
flowchart TD
    CFG[config/lab.local.json<br/>real values, never in Git] --> CV[soc.config<br/>validate]
    CV -->|valid settings| CORE[Core foundation]
    TOOLS[Wazuh / Suricata / Sysmon<br/>exported log files] --> ING[soc.ingest<br/>offline parsers]
    ING -->|normalized records| STORE[(soc.storage<br/>SQLite event store)]
    STORE --> BLUE
    MON[soc.monitoring<br/>record formats + adapter]
    SAMPLES[monitoring/samples.synthetic.json] --> MON
    MON -->|events and alerts| BLUE[Blue team review]
    MON -->|synthetic events only| AI[soc.ai<br/>optional]
    CAT[ai/catalogue.example.json<br/>approved simulations] --> AI
    AI -->|checked suggestion| APPROVAL[Human approval<br/>requester cannot self-approve]
    APPROVAL -->|decision + audit record| BLUE
    AI -.->|invalid or missing model| RULES[Rule-based fallback]
    RULES --> BLUE
```

Key ideas:

- **Configuration first.** Roles, networks, victim OS, monitoring,
  virtualization, safety and AI settings come from one validated
  file. Code never hardcodes PC numbers, addresses or passwords;
  password-like fields are rejected outright.
- **Safety invariants cannot be configured away.** External
  connectivity, AI external APIs and AI live actions must stay off,
  AI mode stays synthetic-only, human approval stays required, and a
  victim snapshot stays required. The validator enforces these in
  both strict and template mode.
- **Monitoring formats, not a monitoring tool.** Wazuh, Suricata and
  Zeek do the real collecting later. `soc.monitoring` only defines
  the shared record shapes (endpoint event, network event, security
  alert, asset, monitoring health, exercise, incident) and a mock
  in-memory adapter so other code can be tested today.
- **AI is optional and contained.** It reads synthetic events,
  refers only to catalogue IDs, and returns a structured suggestion
  that is validated field by field. Command-like fields, unknown
  catalogue IDs and invented evidence IDs are rejected. A second
  human must approve any suggested action, every step is written to
  an audit log, and the rule-based analyser keeps working with no
  model at all. No model is selected yet; that waits for the
  hardware survey.

## Configuration checking flow

```mermaid
flowchart TD
    A[Read JSON file] --> B{Valid JSON?}
    B -->|No| E[List plain-English problems]
    B -->|Yes| C{Template or strict?}
    C -->|Template| D[Empty placeholders allowed]
    C -->|Strict| F[Every field must be filled]
    D --> G[Check types, unknown fields,<br/>addresses, subnets, checksums]
    F --> G
    G --> H[Check safety invariants<br/>in both modes]
    H --> I{Any problems?}
    I -->|Yes| E
    I -->|No| J[Configuration accepted]
```

## AI approval flow

```mermaid
flowchart TD
    A[Synthetic events] --> B[Rule-based analyser<br/>or future local model]
    B --> C{Output passes validation?}
    C -->|No| D[Discard it, use rule-based result]
    C -->|Yes| E[Suggestion shown to humans]
    D --> E
    E --> F[Person A requests an approved<br/>catalogue simulation]
    F --> G{Person B approves?<br/>A cannot approve own request}
    G -->|No| H[Rejected, audit record written]
    G -->|Yes| I[Approved on record<br/>nothing is executed by this code]
```

## Add a new component

1. Read [AGENTS.md](../AGENTS.md) and the design doc for the area.
2. Put code in `src/soc/` as a small module with one job. Use only
   the standard library; new dependencies need lead approval and an
   offline installation story.
3. Exchange plain dictionaries with other modules. Validate inputs
   and return plain-English problem lists instead of crashing.
4. Add synthetic sample data if the component consumes records, and
   mark it `"synthetic": true`.
5. Add tests in `tests/test_<area>.py`. Cover the valid case, invalid
   input, missing input and failure handling.
6. Update the relevant README or design doc and its Mermaid diagram
   if behaviour changed.
7. Run the full test suite before opening a pull request.

## Language choices

Keep the existing Python foundation. Use Rust for a new low-level service only when profiling shows a real need for speed, memory use or a small standalone binary. Do not rewrite Wazuh, Suricata or Zeek. The management interface is vanilla HTML/CSS/JavaScript with no build step
(decision D14), and SQL (SQLite) is for persistent records. Every new runtime dependency must have an offline installation plan.

Monitoring records require non-empty text fields, explicit time zone offsets and a Boolean synthetic marker when present. The mock adapter copies nested data on input and output so an analyst cannot accidentally change stored evidence by editing a returned record.

## Known limitations

- No lab hardware has been surveyed, installed or tested. All
  infrastructure files are templates with placeholders.
- No live Wazuh, Suricata or Zeek connection exists yet. The
  pipeline imports exported log files offline (see
  [monitoring-pipeline.md](monitoring-pipeline.md)); the in-memory
  adapter remains a mock for tests.
- No AI model is selected or integrated. Only the interface, the
  rule-based baseline, validation, approval and scoring exist.
- The rule-based analyser only recognises the labelled synthetic
  patterns. Its synthetic accuracy score says nothing about real
  attack detection.
- Configuration validation checks shape and safety invariants. It
  cannot prove isolation, licensing or snapshot recovery; those are
  lab acceptance tests.
- The web console (`web/`) and platform backend exist for local/demo use
  with labelled synthetic data; see [platform.md](platform.md) for the
  mock boundaries. VM control, live monitoring and isolation are still
  mock / not connected until the physical pilot is built and accepted.

## Pending hardware information

See the survey checklist in
[docs/infrastructure.md](infrastructure.md). Until it is filled in,
versions, sizing and the local AI model choice stay open.
