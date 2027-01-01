# Enterprise environment templates

Templates for the later simulated-organisation stage. They are
**preparation only**: nothing here installs or changes a real system
until an administrator fills every `CONFIGURE` value, uses official
licensed media, and runs a script with its explicit apply switch in
the college lab. Dry-run/check mode is the default everywhere.

| Template | File | Purpose |
| --- | --- | --- |
| Active Directory | `active-directory.json` + `setup-active-directory.example.ps1` | Fictional domain, OUs, users, groups, GPO checklist |
| Windows Server roles | `windows-server-roles.json` | Server role plan and monitoring |
| DNS | `dns-zone.example.json` | Internal fictional DNS zone |
| File server | `file-server.json` | Shares and permission plan |
| Linux services | `linux-services.json` + `setup-linux-services.example.sh` | SSH, web, file and DNS service plan |

Rules that apply to every template:

- Fictional people and the `.example` / `.lab.example` names only.
  Never put real student data, real passwords or product keys here.
- Official licensed installation media only, checksum recorded in
  the private lab inventory before use.
- Every server gets monitoring (Sysmon + Wazuh agent on Windows,
  auditd + Wazuh agent on Linux) and a clean snapshot before any
  exercise.
- Servers sit on the exercise or protected segment named in the
  profile; no internet or campus route.
- Faculty approval is required before any live exercise uses these
  systems.

Physical validation still required in the lab: domain promotion,
DNS resolution inside the isolated network, share permissions,
agent log delivery and snapshot restore. None of that has been
tested on real hardware yet.
