# Monitoring data formats and samples

`samples.synthetic.json` contains made-up records in the shared
monitoring formats defined in `src/soc/monitoring.py`: endpoint
events, network events, security alerts, asset information,
monitoring health, exercise identification and incident records.

`samples/` contains synthetic log files in the formats the real
tools export, for the offline import pipeline
([docs/monitoring-pipeline.md](../docs/monitoring-pipeline.md)):

| File | What it is |
| --- | --- |
| `samples/wazuh.synthetic.jsonl` | Wazuh alert JSON lines, including one duplicate line |
| `samples/suricata.synthetic.jsonl` | Suricata EVE JSON lines, including one duplicate line |
| `samples/sysmon.synthetic.jsonl` | Sysmon JSON lines (winlog-style fields) |
| `samples/sysmon.synthetic.xml` | Sysmon Windows Event XML export |
| `samples/role-map.example.json` | Fictional address/hostname to role mapping |

These formats describe what Wazuh, Suricata and (later) Zeek produce;
they do not replace those tools. Imported records are stored in a
local SQLite file by `soc.storage`; the in-memory adapter in the
code remains a mock for tests and synthetic data. A live connection
to Wazuh comes after the lab is built and surveyed.

Every sample is synthetic, uses fictional people and TEST-NET
example addresses, and is not lab evidence.
