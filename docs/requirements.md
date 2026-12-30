# Requirements

Before installing anything, confirm faculty approval, host CPU and virtualization support, RAM, storage, existing operating systems, NICs and switch mirroring. Confirm the monitor can receive passive traffic and has a separate management path. Confirm firewall or equivalent controls and no route to the internet or campus network.

## Starting estimates

| Role | RAM | Free disk |
| --- | --- | --- |
| Attacker | 8 GB | 60 GB |
| Windows victim host | 16 GB or more | 120 GB |
| Monitor | 32 GB | 500 GB |
| Blue team | 8 GB | 50 GB |

These are planning estimates, not measured requirements. A shared monitor and blue team host needs extra capacity. Verify Windows guest requirements, host overhead and snapshot storage before sizing. Measure event rate, disk use, CPU and dropped packets.

## Software and licensing

Use official OS images and approved application packages. Confirm Windows license and offline activation, exact monitoring version compatibility and package checksums. No Apple hardware is available, so macOS is deferred.

For AI research, survey available CPU, RAM, GPU and GPU memory. Choose a local model only after this survey. A rule-based fallback must work without the model. No runtime cloud service is required.

Keep actual addresses, serial numbers and device names in a private local inventory. Use config/lab.example.json as a blank template.
