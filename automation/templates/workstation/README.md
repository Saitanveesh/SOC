# Workstation template

The fictional employee workstation that sits inside a victim VM
(see `../vm-profiles/`). Everything here is invented: people,
departments, documents and amounts. Never copy real personal or
college data onto a training workstation.

| File | Purpose |
| --- | --- |
| `employee-template.json` | Fictional users, approved applications, browser/desktop settings, synthetic document folders |
| `generate-synthetic-documents.py` | Creates the labelled fictional documents (stdlib, offline, deterministic) |
| `setup-workstation-windows.example.ps1` | Windows setup plan, dry-run by default |
| `setup-workstation-ubuntu.example.sh` | Ubuntu setup plan, dry-run by default |

## Fictional people and applications

`employee-template.json` lists three invented employees with roles
and departments and `.example` addresses that can never be real,
plus fictional groups, labelled document templates, and the
catalogue environments it applies to (`employee-workstation`,
`windows11-victim`, `ubuntu-victim`).
Approved applications carry `CONFIGURE` slots for the offline
installer file name and SHA-256 checksum; the administrator fills
them in a private local copy after choosing versions, and installs
only from the verified offline package. `src/soc/profiles.py`
validates the template.

## Synthetic documents

```bash
python3 generate-synthetic-documents.py /path/to/workstation --dry-run
python3 generate-synthetic-documents.py /path/to/workstation
```

The generator writes clearly labelled fictional `.txt`, `.md` and
`.csv` documents into the target folder. It is deterministic (same
template, same bytes), writes only inside the target folder, and
refuses to overwrite existing files unless `--force` is given.

## Setup scripts

Both scripts are dry-run by default and download nothing:

```powershell
.\setup-workstation-windows.example.ps1            # dry-run
.\setup-workstation-windows.example.ps1 -Apply -TargetRoot <folder>
```

```bash
./setup-workstation-ubuntu.example.sh               # dry-run
./setup-workstation-ubuntu.example.sh --apply --target <folder>
```

With the apply flag they create only the document folders and a
labelled readme. They refuse to apply while the target is still
`CONFIGURE`. Creating the fictional local accounts and installing
approved applications stay manual instructor steps, printed by the
scripts: account passwords are set at build time and never written
to a file or Git.

After setup, confirm the guest agents reach the monitor, take the
`training-baseline` snapshot, and test restore before any exercise.
