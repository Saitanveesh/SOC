# Architecture

PTI-01 is one exercise environment, not a 50-system rollout. The four roles can be assigned to any suitable machines.

```mermaid
flowchart LR
    A[Attacker] -->|Approved traffic| E[Exercise network]
    E --> V[Windows victim VM]
    E -->|Mirror copy| N[Passive sensor - Suricata]
    V -->|Endpoint logs| W[Wazuh manager and indexer]
    N -->|Network events| W
    W --> D[Wazuh dashboard]
    D --> B[Blue team]
    B -->|Approved response| V
```

## Roles

| Role | Tool | Job |
| --- | --- | --- |
| Attacker | Kali Linux | Approved security exercise |
| Victim | Windows VM | Employee-style training system |
| Monitor | Wazuh, Suricata | Collect events and raise alerts |
| Blue team | Wazuh Dashboard | Investigate and respond |

Four physical computers are preferred. Three may be used if the monitor runs in a dedicated VM on the blue team computer, with sufficient resources and verified capture. No fixed machine numbers.

Use a separate protected management path and passive capture path. Mirrored traffic is a copy, not a forwarding path. Only explicitly approved traffic may cross network boundaries. The actual switch, firewall and hypervisor placement are still pending the hardware survey.

## Virtualization

Use Proxmox VE for full guest VMs where the hardware and lab setup permit it. Use Docker only for applications where appropriate, preferably inside the victim VM. A container is not the same isolation boundary as a full VM. See [target plan](../victim/README.md).

## Monitoring

Use Wazuh agents and Windows Event Logs with Sysmon for Windows. Use Wazuh and Linux audit logs for Linux later. Suricata observes mirrored traffic in IDS mode. Add Zeek later for protocol details. Check timestamps, packet loss, agent health and log coverage. Do not assume every packet or attack is visible.

## Future

The [diagrams](diagrams.md) show later platforms, enterprise simulation and shared monitoring. The [AI track](../ai/README.md) can be designed in parallel using synthetic data, but it cannot control the live lab until the manual pilot passes and the lead approves the next gate.

See [decisions](decisions.md) for baseline choices and [roadmap](roadmap.md) for phase gates.
