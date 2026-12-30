# SOC Cyber Range

### A safe lab for learning attack, detection and response

## 1. Project idea

- A small cybersecurity training lab inside the college.
- One isolated setup for practice and learning.
- Students see both the attack side and the defense side.
- No connection to the campus network or the internet during exercises.

## 2. Main goal

Build one isolated cyber range instance where:

- the **Attacker** runs an approved exercise,
- the **Victim** system is watched closely,
- the **Monitor** detects suspicious activity,
- the **Blue Team** investigates and responds.

## 3. Why this project

- Practical, hands-on learning.
- Real security monitoring experience.
- Practice in both attack and defense.
- A base that can grow step by step later.

## 4. Architecture overview

```mermaid
flowchart LR
    A[Attacker] -->|Approved exercise| V[Victim<br/>Windows VM]
    V -->|System logs| M[Monitor]
    A -.->|Network traffic copy| N[Network sensor]
    V -.->|Network traffic copy| N
    N -->|Network alerts| M
    M -->|Alerts| B[Blue Team]
    B -->|Fix and retest| V
```

The network sensor only watches a copy of the traffic.
It does not sit in the path of the exercise.

## 5. Main components

| Role | Purpose |
| --- | --- |
| Attacker | Runs the approved exercise on the victim. |
| Victim | Training computer that receives the exercise. |
| Monitor | Collects logs and raises alerts. |
| Blue Team | Investigates alerts and applies the fix. |

## 6. How the system works

1. Set up the victim system.
2. Start monitoring.
3. Run the approved attack exercise.
4. Monitor detects suspicious activity.
5. Blue Team investigates the alert.
6. Apply the fix or protection.
7. Retest with the same exercise.
8. Restore the victim to its clean state.

## 7. First pilot setup

- One Attacker station.
- One Victim system.
- One Monitor.
- One Blue Team station.
- Four roles on three or four computers.
- Fully isolated network.
- Windows victim first, Linux later.

This is the approved design for the pilot stage.
The pilot is not deployed yet.

## 8. Monitoring and security tools

- **Wazuh** — log collection and alerts.
- **Suricata** — network traffic monitoring.
- **Sysmon** — detailed Windows activity logs.
- **Proxmox** — runs the victim virtual machine.
- **Docker** — only if a training app needs it.

## 9. Future expansion

- Add Linux target systems.
- Add server systems.
- Simulate a small organization network.
- Later, scale to the full cyber range.

## 10. Conclusion

This project helps students learn real cybersecurity operations —
attack, detection, investigation and recovery —
in a safe and controlled lab environment.
