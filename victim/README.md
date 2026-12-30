# Victim

A victim is a disposable, complete training operating system. It should look like a fictional employee's computer, not just a single website.

## First victim

Use a Windows 11 Enterprise VM from official installation media or a university-licensed copy, after licensing and offline setup are confirmed. Install a small set of approved desktop applications and a training application. Use fictional employee accounts and synthetic files. Keep Windows Event Logs, Sysmon and the Wazuh agent working.

Choose any intentional weakness with the instructor. Record its learning goal, expected evidence and safe remediation. An old OS or random old application is not automatically a suitable target. Do not download unofficial prebuilt Windows images or malware.

```mermaid
flowchart LR
    A[Official OS media] --> B[Clean Windows VM]
    B --> C[Approved apps and monitoring]
    C --> D[Clean snapshot]
    D --> E[Approved training baseline]
    E --> F[Exercise]
    F --> G[Approved fix or protection]
    G --> H[Retest]
    H --> I[Restore training baseline]
```

## Later targets

| Platform | Purpose | Scope |
| --- | --- | --- |
| Windows desktop | Employee security | Pilot |
| Ubuntu Desktop or Server | Linux endpoint and service security | Next |
| Windows Server | Enterprise services and identity | Later |
| Debian or Rocky Linux | Linux variety | Optional |
| FreeBSD | Unix research | Optional |
| Android emulator | Mobile security research | Optional |
| macOS | Apple endpoint security | Deferred; no Apple hardware |

Docker can host selected training apps inside a Linux VM, including OWASP Juice Shop if useful. Docker does not replace the Windows or Linux VM.

## Requirements

Use official licensed media, supported monitoring versions, dedicated exercise networking and snapshots. Never mount sensitive host files or expose privileged container controls. Disable unnecessary guest-to-host sharing. Verify restoration and agent reconnection before exercises. Keep all images and evidence in private lab storage, not Git.

## References

- Microsoft evaluation center: https://www.microsoft.com/en-us/evalcenter/
- Ubuntu: https://ubuntu.com/download
- Apple licensing: https://www.apple.com/legal/sla/
- Wazuh agent: https://documentation.wazuh.com/current/getting-started/components/wazuh-agent.html
