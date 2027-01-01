# Deployment

All deployment instructions live in one place:
**[docs/deployment.md](../docs/deployment.md)** — prerequisites, offline
install on Linux and Windows, first admin account, demo data, start/stop,
backup/restore, verification, and the CONFIGURE checklist for physical
lab setup.

Files here: install scripts (check/dry-run by default), start/stop/status,
backup/restore, install verification, `package-manifest.txt` (Python
3.11+, standard library only, no pip packages), `verify-packages.py`
(SHA-256 manifest), the `soc.service` systemd template, `env.example`,
and the Ansible template under `ansible/` (check mode default, no real
hosts). Nothing here downloads anything or touches lab machines by itself.
