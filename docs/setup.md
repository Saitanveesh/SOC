# Setup order

Follow this guide after the hardware survey and safety checks. It is a checklist, not an automatic installer.

1. Assign the four roles in a local copy of the example inventory.
2. Create the isolated exercise and management networks.
3. Check the firewall rules and traffic mirroring.
4. Prepare the monitor using approved offline Wazuh and Suricata packages.
5. Open the Wazuh dashboard from the blue team station.
6. Prepare the victim VM and its monitoring agent. Create a clean snapshot.
7. Load the approved training application into the victim VM.
8. Prepare the attacker station and restrict it to the approved target.
9. Check the time on every role using an internal time source.
10. Verify the monitor sees a harmless test event and network traffic.
11. Run the [first exercise](../scenarios/first-exercise.md).
12. Complete the [acceptance checks](../tests/acceptance.md).

Do not mark a step as complete until someone verifies it in the lab. Do not disable safety controls just to make a test pass.

## Official documentation

- Proxmox: https://pve.proxmox.com/pve-docs/
- Wazuh: https://documentation.wazuh.com/
- Suricata: https://docs.suricata.io/
- Docker: https://docs.docker.com/
- OWASP Juice Shop: https://owasp.org/www-project-juice-shop/
- OPNsense: https://docs.opnsense.org/

Select and record compatible versions before preparing the offline installation bundle.
