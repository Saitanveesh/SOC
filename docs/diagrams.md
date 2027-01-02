# Project diagrams

These diagrams describe the intended design. They are not proof of an installed system. GitHub renders Mermaid code blocks in Markdown.

## 1. Single instance

```mermaid
flowchart LR
    R[Red team] --> E[Exercise network]
    E --> V[Windows victim VM]
    E -->|Mirrored traffic| I[Suricata IDS]
    V -->|Sysmon and system logs| S[Wazuh SOC]
    I -->|Network alerts| S
    S --> B[Blue team]
    B -->|Approved response| V
```

## 2. Victim workstation

```mermaid
flowchart TD
    H[Physical host] --> P[Hypervisor]
    P --> V[Windows VM]
    V --> U[Fictional employee accounts]
    V --> A[Approved desktop applications]
    V --> F[Synthetic files]
    V --> M[Sysmon and Wazuh agent]
    V --> S[Clean and hardened snapshots]
    A --> D[Browser and document tools]
    A --> T[Training application]
```

## 3. Target platforms over time

```mermaid
flowchart TD
    P[One validated instance] --> W[Windows desktop]
    P --> L[Linux desktop and server - later]
    P --> WS[Windows Server - later]
    P -.-> O[Other OS research]
    P -.-> MAC[macOS deferred]
    W --> S[Central SOC]
    L --> S
    WS --> S
    O -.-> S
```

## 4. Network boundaries

```mermaid
flowchart TD
    R[Red team] -->|Approved exercise traffic| F[Firewall or isolation controls]
    F --> V[Victim network]
    F -->|Selected traffic copy| N[Passive capture sensor]
    V -->|Selected traffic copy| N
    V -->|Required log delivery| M[Protected SOC network]
    N -->|Events| M
    B[Blue team] -->|Dashboard access| M
    A[Administrator] --> G[Protected management network]
    X[Internet and campus network] -.->|No route| F
```

The diagram is logical; actual mirror sources and access rules depend on the switch and hypervisor. A mirror port must not be used as a routed uplink.

## 5. Purple team exercise

```mermaid
flowchart TD
    A[Approve scope and snapshot] --> B[Check isolation and telemetry]
    B --> C[Run approved exercise]
    C --> D[Collect alerts and evidence]
    D --> E[Investigate]
    E --> F[Approve and apply fix]
    F --> G[Repeat same test]
    G --> H{Evidence supports improvement?}
    H -->|No| I[Record gap and review]
    I --> E
    H -->|Yes| J[Report and restore]
```

## 6. Future simulated organization

```mermaid
flowchart TD
    N[Simulated company network] --> W[Windows employee PCs]
    N --> L[Linux employee PCs]
    N --> A[Directory and identity services]
    N --> F[File server]
    N --> H[Internal web server]
    N --> D[Database server]
    W --> S[Central SOC]
    L --> S
    A --> S
    F --> S
    H --> S
    D --> S
    S --> B[Blue team]
```

This is a later stage. Use fictional identities and synthetic data only.

## 7. AI-assisted testing and defense

```mermaid
flowchart TD
    C[Approved simulation catalogue] --> R[AI test suggestions]
    R --> G[Human approval and policy checks]
    G --> T[Fixed benign simulation or event replay]
    T --> M[Monitor and SOC]
    M --> D[AI analyst - read only]
    D --> E[Evidence and response suggestion]
    E --> H[Blue team review]
    H -->|Approved change| F[Admin response]
    H -->|Reject or uncertain| J[Manual investigation]
    F --> K[Retest and compare]
    J --> K
```

AI has no direct control of the network, arbitrary commands or target selection. See the AI track for details.

## 8. Expansion

```mermaid
flowchart TD
    P[PTI-01] --> A{Pilot passes?}
    A -->|No| F[Fix and retest]
    F --> P
    A -->|Yes| T[Repeatable templates]
    T --> I[Separate exercise instances]
    I --> S[Shared SOC after capacity checks]
    S --> O[College cyber range - up to 50 workstations]
```

## 9. Team workflow

```mermaid
flowchart LR
    A[Approved main branch] --> B[People and coding assistants]
    B --> C[Assigned task branches]
    C --> D[Checks and review]
    D --> E[Project lead]
    E -->|Merge approved work| A
```

## 5. Complete platform workflow

One exercise run identifier traces every stage. The software records
and sequences the work; people carry out approved actions in the lab.

```mermaid
flowchart LR
    I[Instructor authorizes] --> V[Victim prepared]
    V --> R[Red Team approved campaign]
    R --> T[Genuine telemetry]
    T --> M[Central Monitor correlates]
    M --> A[Alerts raised]
    A --> D[Digital Twin updated]
    D --> B[Blue Team investigates]
    B --> C[Recommendations]
    C --> X[Authorized actions recorded]
    X --> E[Recovered and retested]
    E --> P[Evidence report]
```

## 6. Platform workspaces

```mermaid
flowchart TD
    S[Central SOC platform] --> R[Red Team workspace]
    S --> B[Blue Team workspace]
    S --> M[Monitor: Wazuh, Suricata, Zeek, Sysmon, Auditd, firewall, Windows events, Proxmox]
    S --> D[Enterprise Digital Twin]
    S --> F[Faculty and student training]
    S --> Q[Research metrics]
    S --> V[Victim environments]
    R -.->|approved targets only| V
    V -.->|telemetry| M
    M -.->|alerts and incidents| B
    M -.->|observed state| D
```

## 7. Comparative research evaluation

```mermaid
flowchart TD
    R[Real Cyber Range] --> C[Common Experimental Conditions]
    C --> A[Conventional SIEM Workflow]
    C --> B[Our Unified Framework]
    A --> MA[Measured Results]
    B --> MB[Measured Results]
    G[Independent Ground Truth] --> E[Comparative Evaluation]
    MA --> E
    MB --> E
    E --> S[Statistical Analysis]
    S --> F[Research Findings]
```
