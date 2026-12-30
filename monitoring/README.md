# Monitoring data formats

`samples.synthetic.json` contains made-up records in the shared
monitoring formats defined in `src/soc/monitoring.py`: endpoint
events, network events, security alerts, asset information,
monitoring health, exercise identification and incident records.

These formats describe what Wazuh, Suricata and (later) Zeek produce;
they do not replace those tools. The in-memory adapter in the code is
a mock for tests and synthetic data. A real adapter reading from
Wazuh comes after the lab is built and surveyed.

Every sample record is marked `"synthetic": true`, uses a fictional
exercise and fictional people, and is not lab evidence.
