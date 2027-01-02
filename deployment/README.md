# Deployment

All deployment instructions live in one place:
**[docs/deployment.md](../docs/deployment.md)** — prerequisites, offline
install on Linux and Windows, first admin account, demo data, start/stop,
backup/restore, verification, and the CONFIGURE checklist for physical
lab setup. For the first day in the college lab, follow
**[docs/monday-deployment.md](../docs/monday-deployment.md)** and
[docs/lab-deployment-guide.md](../docs/lab-deployment-guide.md).

Files here: install scripts (check/dry-run by default), start/stop/status,
`health-check.sh` (install verification + health endpoint, plus real
Proxmox/Wazuh health when `SOC_CONFIG` is set), backup/restore, install
verification, `package-manifest.txt` (dependency manifest: Python 3.11+,
standard library only, no pip packages), `verify-packages.py` (SHA-256
checksum list), `offline-package/` (manifest + zip builder and verifier
for the package carried into the lab; rebuild it after the final code
lands, see its README), `generate-lab-ca.sh` (lab CA and console
certificate; keys stay private on the management machine), the
`soc.service` and `soc-ingestion.service` systemd templates,
`env.example`, and the Ansible template under `ansible/` (check mode
default, no real hosts). Nothing here downloads anything or touches lab
machines by itself. Role names and `CONFIGURE` placeholders only: no real
lab addresses, workstation numbers or credentials in this folder.
