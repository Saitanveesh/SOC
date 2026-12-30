# Setup order

This is a checklist, not an installer. Check each step on the assigned lab machines before moving on.

1. Obtain faculty approval and record hardware and network details in a private local inventory.
2. Assign the four roles. Confirm Windows licensing, compatible virtualization and official installation media.
3. Prepare the isolated exercise and management networks, firewall rules and mirror port.
4. Set up an internal time source and offline software storage.
5. Install the approved Wazuh and Suricata versions on the monitor.
6. Check dashboard access from the blue team and verify passive traffic capture.
7. Create the Windows victim VM using official media.
8. Install approved apps, Sysmon and Wazuh agent. Check events and create a clean snapshot.
9. Prepare the attacker and verify only the approved target is reachable.
10. Generate a harmless test event and normal network traffic. Confirm both reach monitoring.
11. Obtain instructor approval and run the first exercise.
12. Complete the acceptance checks, report results and restore the victim.

Do not proceed past a failed safety check. Do not disable monitoring or isolation to make a test pass.

AI development may begin separately with synthetic records only. It does not depend on live access and must not modify the pilot before approval.

## Official documentation

- Proxmox: https://pve.proxmox.com/pve-docs/
- Microsoft evaluation center: https://www.microsoft.com/en-us/evalcenter/
- Sysmon: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- Wazuh: https://documentation.wazuh.com/
- Suricata: https://docs.suricata.io/
- OPNsense: https://docs.opnsense.org/

Select compatible versions and verify offline installation before the exercise.
