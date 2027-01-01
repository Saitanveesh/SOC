# Windows victim setup template

`setup-windows-victim.example.ps1` is the planned setup order for the
Windows victim VM as a PowerShell script. It extends, and does not
replace, the checklist in
[../vm/windows-victim-checklist.md](../vm/windows-victim-checklist.md)
and the Sysmon skeleton in [../sysmon/](../sysmon/README.md).

**Do not run it on lab hardware yet.** The hardware survey
([docs/infrastructure.md](../../../docs/infrastructure.md)), Windows
licensing, approved applications and tool versions are still open.
The project lead and faculty approve the filled-in values first.

How it behaves:

- **Dry-run by default.** Without `-Apply` it only prints the plan
  and checks what it can see (administrator rights, Windows build,
  whether the offline installers are present).
- **No downloads.** Sysmon and the Wazuh agent installers must
  already be in the local offline folder, copied by the approved
  process with checksums recorded. See
  [../offline/](../offline/README.md).
- **Placeholders refuse to apply.** With `-Apply`, the script stops
  if any `REPLACE-ME` value is still set. Real addresses and names
  are filled in locally and never committed.
- It enables logon auditing, sets event log sizes, installs Sysmon
  with the reviewed configuration, and installs the Wazuh agent
  pointing at the monitor role.
- Accounts, applications, hypervisor sharing settings and the clean
  snapshot stay manual steps; the script prints them as reminders.

PowerShell cannot run on the development machine where this template
was written, so the script has **not** been executed. It uses only
built-in Windows tools (`auditpol`, `wevtutil`, `msiexec`) and simple
syntax on purpose. First real run happens on a disposable VM clone,
in dry-run mode, before any `-Apply`.
