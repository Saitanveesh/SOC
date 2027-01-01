# Infrastructure preparation

Planning templates for the proposed stack live in
[automation/templates/](../automation/templates/README.md). They are
inside `automation/` because that folder already owns repeatable
setup; a second infrastructure folder would split the same topic.

**Nothing in the templates may be applied to physical lab computers,
switches or firewall settings yet.** Every value is a placeholder.
The hardware survey below comes first, then the project lead and
faculty approve the design, then the manual pilot is built and
tested. Automation repeats a verified setup; it does not invent one.

## What each template prepares

| Component | Template | Still unknown |
| --- | --- | --- |
| Proxmox VE | Victim VM planning values | Host CPU virtualization support, RAM, storage, NICs |
| Windows VM | Build checklist | Licence, offline activation, approved apps, training app |
| Linux VM | Build checklist (later phase) | Distribution and version |
| Wazuh | Agent settings shape | Version, manager sizing, enrolment process |
| Suricata | Passive IDS capture fragment | Capture interface, mirror capability, rule set version |
| Zeek | Later-phase note | Whether storage and CPU allow it |
| Sysmon | Configuration skeleton | Reviewed baseline configuration and version |
| OPNsense | Planning placeholders only | Interfaces, switch design, approved traffic matrix |
| Ansible | Example inventory, harmless playbook | Everything real; added after the manual pilot |
| Offline packages | Process and manifest template | Official versions, checksums, licences |
| Windows victim setup | PowerShell plan, dry-run default | Licence, approved apps, Sysmon/Wazuh versions |
| Central SOC setup | Bash plan, dry-run default | Monitor sizing, capture interface, Wazuh/Suricata versions |

## Hardware survey checklist

Fill this in the private local inventory, not in Git. Do not assume
the lab specifications; measure and record them.

### Each candidate computer

- [ ] CPU model, cores, virtualization support (VT-x/AMD-V) and
      whether it is enabled in firmware
- [ ] RAM size and free slots
- [ ] Storage size, type (SSD/HDD) and free space
- [ ] Network interfaces: count, speed, and whether one can be
      dedicated to passive capture
- [ ] Existing operating system and whether it may be replaced
- [ ] Power and physical location constraints

### Network equipment

- [ ] Switch model, managed or unmanaged, VLAN support
- [ ] Port mirroring (SPAN) support and how many mirror sessions
- [ ] Firewall or equivalent isolation control available
- [ ] Cabling and spare ports for exercise, management and capture
- [ ] How the exercise network is physically disconnected from the
      campus network and internet

### Software and licensing

- [ ] Windows version, licence type and offline activation method
- [ ] Official installation media availability and checksums
- [ ] Approved desktop applications and training application
- [ ] Kali Linux version for the attacker role
- [ ] Wazuh, Suricata, Sysmon versions that support the chosen OS
- [ ] Internal time source for consistent timestamps
- [ ] Offline storage location for packages and VM snapshots

### Capacity checks (against docs/requirements.md estimates)

- [ ] Monitor RAM and disk for Wazuh manager, indexer and dashboard
- [ ] Victim host RAM and disk for the Windows VM plus snapshots
- [ ] Expected event rate and log retention period
- [ ] Capture packet loss measurement method
- [ ] Whether three computers suffice or four are needed

### AI compute (only after the above)

- [ ] Spare CPU cores, RAM, GPU model and GPU memory, if any
- [ ] Whether a local model can run without slowing the monitor
- [ ] Model licence suitability

No local AI model is selected until this section is answered. The
rule-based fallback remains the baseline either way.

## Order of work after the survey

1. Lead and faculty approve the filled-in design and traffic matrix.
2. Build the isolated network and verify isolation (acceptance T02).
3. Install monitoring and verify known events arrive (T04, T05).
4. Build the Windows victim, snapshot it, verify restore (T10).
5. Run the first exercise and the remaining acceptance checks.
6. Only then turn verified steps into Ansible automation.

See [docs/setup.md](setup.md) for the setup order and
[tests/acceptance.md](../tests/acceptance.md) for the lab checks.
All of those checks are currently not run.
