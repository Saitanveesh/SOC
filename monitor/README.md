# Monitor

The monitor collects activity from the lab. It should remain outside the attack exercise.

## Tools

Wazuh collects system logs and shows security alerts. Suricata checks network traffic for patterns that may indicate an attack. Zeek can be added later for extra network detail.

## What to collect

| Source | Information |
| --- | --- |
| Victim agent | System events, file changes and agent health |
| Training application | Requests and relevant application events, when available |
| Suricata | Network alerts and capture health |
| Firewall | Allowed or blocked connections, if available |

The Wazuh manager, indexer and dashboard make up the central monitoring service. Collect Suricata EVE JSON events using a supported Wazuh integration. Confirm that timestamps and source information are preserved.

Start with detection-only mode. The blue team reads the alerts and requests or performs approved responses. Do not turn on automatic blocking in the pilot.

## Check the monitor

Verify that an agent is connected, a known harmless event arrives, mirrored packets are captured, and a selected alert is visible on the dashboard. Record event delay and any lost packets.

No monitoring tool detects every attack. Record missing logs, unavailable rules and encrypted traffic limitations.
