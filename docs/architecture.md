# How the lab works

The first version is called PTI-01. It is one complete training exercise, not a rollout to all 50 workstations.

## The four roles

| Role | Main tool | Job |
| --- | --- | --- |
| Attacker | Kali Linux | Approved security testing |
| Victim | Ubuntu VM and Docker | Run a weak training application |
| Monitor | Wazuh and Suricata | Collect events and find suspicious activity |
| Blue team | Wazuh Dashboard | Read alerts, investigate and respond |

A virtual machine (VM) is a separate operating system running inside a computer. Docker runs an application in a container inside the victim VM.

```mermaid
flowchart LR
    A[Attacker] -->|Approved test| V[Victim VM]
    A -->|Network activity| S[Managed switch]
    V -->|Network activity| S
    S -->|Traffic copy| M[Monitor]
    V -->|System and application logs| M
    M -->|Alerts and evidence| B[Blue team]
    B -->|Approved response| V
```

The switch forwards normal traffic; its mirror port sends a copy to the monitor. The diagram shows logical flows, not a wiring diagram.

## Physical placement

Four computers are preferred for the pilot: one for each role. Three are possible if the monitor runs in a dedicated VM on the blue team computer and can receive the required traffic. The roles stay the same either way.

Use the local inventory to record which machine serves each role. Do not name a computer by its physical seat or assume its address never changes.

## Trust boundaries

The victim VM is disposable. The monitor and hypervisor are trusted infrastructure and must not be part of the attack exercise. Separate management access from exercise traffic. The monitor has a management connection for logs and a passive capture connection for mirrored packets.

## Design decisions

Start with Suricata in detection-only mode and the existing Wazuh dashboard. Add Zeek if protocol detail is needed. Keep the Proxmox, Docker, OPNsense, Ansible and MITRE ATT&CK baseline for future stages. See [future plans](roadmap.md).

The exact hypervisor placement, switch settings and firewall rules depend on the lab survey. This is not a verified deployment.
