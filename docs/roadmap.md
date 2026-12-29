# Development plan

## Stage 1: One working lab

- [ ] Survey the hardware and network.
- [ ] Set up network isolation and traffic capture.
- [ ] Prepare the monitor.
- [ ] Prepare one victim VM.
- [ ] Verify endpoint and network monitoring.
- [ ] Run one approved purple team exercise.
- [ ] Investigate, respond, retest and restore.
- [ ] Repeat the exercise and record the results.

## Stage 2: Repeat the setup

After Stage 1 passes, use Ansible and VM templates to make the setup repeatable. Keep each instance's settings separate from its deployment instructions.

## Stage 3: Expand the lab

Only after the pilot is approved, measure monitor capacity and plan independent exercise networks and access controls. Up to 50 workstations is the long-term scope, not the pilot scope.

## Long-term tools

Proxmox for VMs, Docker for training apps, OPNsense for firewall control, Wazuh for central monitoring, Suricata for network alerts, Zeek for network records, Sysmon for Windows logs, Auditd for Linux logs, Kali Linux for testing, Ansible for automation, and MITRE ATT&CK for describing security behaviors.

A Python/FastAPI backend, React/TypeScript interface and PostgreSQL database may be added for lab management after the underlying tools work. They are not needed for the pilot.

Windows targets, IPS blocking, scoring and multiple simultaneous exercises are later features.
