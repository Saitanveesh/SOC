# Infrastructure templates

Reusable planning templates for the proposed lab stack. Every file
uses obvious `{{PLACEHOLDER}}` values and is marked do-not-apply:
nothing here may be used to change physical lab computers, switches
or firewall settings in the foundation phase.

Templates live under `automation/` because that folder already owns
repeatable setup; keeping them here avoids a second, competing
infrastructure folder.

| Folder | Contents |
| --- | --- |
| proxmox | Victim VM planning values |
| vm | Windows and Linux victim build checklists |
| wazuh | Agent settings shape |
| suricata | Passive IDS capture fragment |
| zeek | Later-phase protocol logging note |
| sysmon | Configuration skeleton |
| opnsense | Firewall planning placeholders (no importable config) |
| ansible | Example inventory and harmless playbook skeleton |
| offline | Offline package process and manifest template |
| windows-victim | PowerShell setup plan for the Windows victim VM (dry-run default) |
| central-soc | Bash setup plan for the monitor role (dry-run default) |

See [docs/infrastructure.md](../../docs/infrastructure.md) for the
hardware survey checklist that must be completed first.
