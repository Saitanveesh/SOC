# Network layout

The pilot needs an exercise network for the attacker and victim, a protected management network for administration, and a way to send security data to the monitor.

A managed switch can copy selected traffic to a SPAN (mirror) port. A passive capture interface on the monitor reads this copy. Do not rely on ordinary switch traffic being visible to every computer.

## Allowed connections

| From | To | Purpose |
| --- | --- | --- |
| Attacker | Assigned victim | Approved exercise traffic only |
| Victim | Monitor | Required security log delivery |
| Attacker | Monitor ingestion service, if enabled | Required endpoint logs only |
| Blue team | Monitor dashboard | Investigation |
| Approved administrator | Managed systems | Setup and recovery |

Everything else should be denied unless a documented exercise requirement needs it. If the blue team needs direct victim access, grant it separately for the approved response.

Use a firewall or equivalent network control to enforce these boundaries. A VLAN alone is not a firewall. If devices share a VLAN, traffic may not pass through the gateway; use separate segments or appropriate switch controls where isolation is needed.

## Visibility checks

Verify traffic on both directions of the exercise connection, monitor capture health and victim log delivery. Traffic between VMs on one host may need virtual switch mirroring. Encrypted traffic usually needs endpoint or application logs for context.

Do not proceed without verified isolation and capture. Actual switch commands and IP addresses depend on the hardware survey.
