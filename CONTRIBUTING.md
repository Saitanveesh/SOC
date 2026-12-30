# Working together

Sai is the project lead and repository owner. The team can suggest changes, but the lead approves the shared design and decides when a phase is complete.

```mermaid
flowchart TD
    A[Read approved repository] --> B[Choose assigned task]
    B --> C[Create task branch]
    C --> D[Make small changes]
    D --> E[Check and test]
    E --> F[Open pull request]
    F --> G{Lead approves?}
    G -->|No| D
    G -->|Yes| H[Merge to main]
    H --> I[Team updates local copies]
```

## How to work

Use the latest approved main branch, or the specific reference given by the lead. While the pilot proposal is under review, use pilot only when assigned. Read AGENTS.md before using any AI tool.

Use simple branch names such as task/monitor or task/victim. Coordinate ownership before changing shared files. Keep changes small. Do not modify other people's work without coordination.

Write simple English. Keep commit messages minimal and pull request descriptions blank. Record technical decisions in the decision log, not in long commit messages. Record actual test results in a report without private data. Do not merge your own PR unless the lead explicitly authorizes it.

## Suggested work split

| Work area | Responsibility |
| --- | --- |
| Project lead | Architecture, scope, network approval, reviews |
| Infrastructure and victim | VM, offline setup and recovery |
| Monitoring and blue team | Logs, alerts, investigation and tests |
| AI and automation | Offline prototype, safe simulations and evaluation |

One person can cover multiple areas. The project lead assigns names later. Everyone should understand the full exercise, not just their own part.

## Development commands

The foundation code needs only Python 3.11 or newer; there is nothing
to install and everything works offline. See
[docs/development.md](docs/development.md) for the full guide.

```bash
python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m soc validate-config config/lab.fictional.example.json
PYTHONPATH=src python3 -m soc validate-config --template config/lab.example.json
```

Run the automated tests before opening a pull request and report the
actual result. Automated tests use synthetic data only; they do not
replace the lab acceptance checks.

## Using AI to learn

Ask the assistant to explain why a change is needed and how to test it. Read the change yourself, run the approved checks, and explain the result to a teammate. Never approve code solely because an AI says it works.

## Repository controls

The lead should protect main from unreviewed changes where GitHub settings and the account plan support it. These rules are team policy; branch protection and collaborator permissions have not been configured by this document.
