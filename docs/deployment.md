# Deployment guide

The single entry point for installing and running the SOC platform.
Everything is offline: the platform needs **Python 3.11 or newer and
nothing else** — standard library only, no pip packages, no npm, no
downloads at install or run time (see
[deployment/package-manifest.txt](../deployment/package-manifest.txt)).

**Honest status:** for the college lab, follow [monday-deployment.md](monday-deployment.md) for the first day (2027-01-04) and [lab-deployment-guide.md](lab-deployment-guide.md) step by step. This page covers the software install mechanics. It installs the platform software for local/demo
use. It does **not** build the physical cyber range. Lab machines,
network isolation and monitoring tools are a separate, later step —
see the CONFIGURE checklist at the end. Nothing here may be applied to
physical lab computers, switches or firewall settings until the
hardware survey is done and the lead and faculty approve the design.

## Prerequisites

- Python 3.11+ (`python3 --version` on Linux, `python --version` on Windows)
- A web browser for the console
- This repository, copied offline if needed. To check the copy arrived
  intact, generate checksums on the source machine and verify them here:

```bash
python3 deployment/verify-packages.py generate
python3 deployment/verify-packages.py verify
```

## Install — Linux

Check first (dry run, changes nothing), then apply:

```bash
deployment/install-linux.sh            # check / dry-run (default)
deployment/install-linux.sh --apply    # create data dir, soc.env, database (init-db)
```

The data directory defaults to `~/.local/share/soc-platform`; override
with `SOC_DATA_DIR` or `--data-dir=DIR`. Edit `$SOC_DATA_DIR/soc.env`
before first start (bind address/port, demo flag). It contains no
secrets; never commit the edited copy.

## Install — Windows

```powershell
powershell -ExecutionPolicy Bypass -File deployment\install-windows.ps1          # check (default)
powershell -ExecutionPolicy Bypass -File deployment\install-windows.ps1 -Apply   # apply
```

Data directory defaults to `%LOCALAPPDATA%\soc-platform`. The script
downloads nothing and refuses placeholder values. It is kept simple and
reviewable; verify it on the target machine before relying on it.

## Create the first admin account

Passwords are set interactively and stored hashed in the database —
never in files or Git:

```bash
PYTHONPATH=src python3 -m soc create-user --db ~/.local/share/soc-platform/soc.db --username admin --role admin
```

(On Windows: set `PYTHONPATH=src` first, then `python -m soc create-user --db <data-dir>\soc.db --username admin --role admin`.)
Add further users from the console's Settings page.

## Seed demo data (optional, labelled)

For training and evaluation only:

```bash
PYTHONPATH=src python3 -m soc seed-demo --db ~/.local/share/soc-platform/soc.db
```

Seeded records are synthetic and labelled as demo data in the console
(banner + synthetic chips) and in reports. Do not seed demo data into a
database that will hold real lab records, and never present demo output
as evidence.

## Start, stop, status

```bash
deployment/start.sh     # background, pid file + log in the data directory
deployment/status.sh    # process state + /api/health check
bash deployment/health-check.sh   # install verification + health endpoint;
                                  # with SOC_CONFIG set, also platform
                                  # verification and Proxmox/Wazuh health
deployment/stop.sh      # graceful stop
```

Then open `http://127.0.0.1:8765/` (or your `SOC_HOST`/`SOC_PORT`) and
sign in. Keep the bind address on localhost unless the approved lab
design says otherwise; the range is offline and must not be exposed to
the campus network or internet.

For a long-running Linux host, `deployment/soc.service` is a systemd
unit **template**: review every `{{PLACEHOLDER}}` and path, then install
it manually as described in the file. The Ansible template under
`deployment/ansible/` runs in check mode by default and contains no
real hosts.

## Backup and restore

```bash
deployment/backup.sh                              # timestamped .tar.gz in $SOC_DATA_DIR/backups
deployment/restore.sh <backup.tar.gz>             # dry run: list contents
deployment/stop.sh && deployment/restore.sh <backup.tar.gz> --apply
```

Backups can contain lab records: store them offline, outside Git.

## Verify the installation

```bash
deployment/verify-install.sh        # Linux
powershell -ExecutionPolicy Bypass -File deployment\verify-install.ps1   # Windows
python3 -m unittest discover -s tests -v    # automated tests (synthetic data)
```

Verification checks Python, files, placeholders and health. Passing
tests prove the software behaves as written; they do not prove the lab
works. Lab acceptance checks ([tests/acceptance.md](../tests/acceptance.md),
plus proposed T20–T28 in [monday-deployment.md](monday-deployment.md))
remain not run until the physical pilot exists.

The offline package manifest lists every repository file with its
checksum, so it must be rebuilt by the lead after the final code lands
and verified without `--dev` before it is carried into the lab; see
[deployment/offline-package/README.md](../deployment/offline-package/README.md).

## CONFIGURE — physical lab checklist (later, gated)

Do not start these until the survey is complete and the lead and
faculty approve the filled-in design. Record real values only in the
private local inventory/config (`config/lab.local.json`, ignored by
Git), never in this repository. Detail: [infrastructure.md](infrastructure.md),
[setup.md](setup.md), [automation/templates/](../automation/templates/README.md).

- [ ] **Hardware survey** — each candidate computer: CPU/virtualization,
      RAM, storage, NICs (one for passive capture), OS, power/location;
      decide three vs four machines for PTI-01.
- [ ] **Proxmox** — host choice, version, victim VM sizing, snapshot and
      restore procedure proven on the bench.
- [ ] **Windows licence and media** — version, licence type, offline
      activation method, official install media and checksums, approved
      applications and training app.
- [ ] **Network values** — exercise / management / capture subnets,
      addresses by role name, switch model and VLAN support, physical
      disconnection from campus/internet proven.
- [ ] **SPAN / mirror port** — switch mirroring support, session count,
      capture interface, packet-loss measurement method.
- [ ] **Firewall** — OPNsense (or equivalent) placement, approved traffic
      matrix, default-deny verified.
- [ ] **Tool versions and checksums** — Wazuh, Suricata, Zeek (later),
      Sysmon, Kali, Ansible: exact supported versions, offline
      installers and SHA-256 checksums recorded.
- [ ] **Time source** — internal NTP so timestamps line up across roles.
- [ ] **Offline storage** — where packages, snapshots, backups and
      evidence live; who may access them.
- [ ] **Faculty approval** — design, traffic matrix and first exercise
      approved in writing before any live exercise.
- [ ] **Acceptance tests** — run tests/acceptance.md in order
      (isolation, known events, snapshot restore, pilot exercise) and
      record results outside Git.
