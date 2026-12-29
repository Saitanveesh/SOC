# What we need

## Before installing anything

- Confirm faculty approval for the machines and network used in the pilot.
- Record CPU model, RAM, free disk space, operating system and virtualization support.
- Check whether a switch can copy traffic to a monitoring port (SPAN).
- Check the monitor has a suitable capture interface and a separate management connection.
- Confirm a firewall or equivalent control can limit traffic to approved destinations.
- Confirm the lab has no route to the internet or campus network.
- Decide where approved offline installers and backups will be stored.

## Suggested pilot resources

These are starting estimates, not measured requirements.

| Role | RAM | Free disk space |
| --- | --- | --- |
| Attacker | 8 GB | 60 GB |
| Victim | 16 GB | 100 GB |
| Monitor | 32 GB | 500 GB |
| Blue team | 8 GB | 50 GB |

For a shared blue team and monitor computer, allow extra capacity for both roles. Measure CPU, memory, disk use and lost packets during the pilot.

## Local details

Keep actual addresses, device names, switch ports and hardware serial numbers in a private local inventory. The public example is in [config](../config/lab.example.json).
