# Offline monitoring pipeline

Wazuh, Suricata and Sysmon do the real collecting in the lab. This
pipeline reads log **files exported from those tools** (or synthetic
samples in the same formats), turns every entry into the shared
monitoring record formats, and stores the records in one local
SQLite file the blue team can filter and work incidents from.

Everything is local and offline. No network connection is opened, no
command is run, and the database file is never committed to Git.
**The cyber range is not operational**; today this runs on synthetic
samples only.

```mermaid
flowchart TD
    W[Wazuh alert export<br/>JSON lines or array] --> P[soc.ingest<br/>parsers]
    S[Suricata EVE JSON] --> P
    Y[Sysmon JSON or XML export] --> P
    MAP[role map<br/>address/hostname to role] --> P
    P -->|normalized records<br/>+ source + fingerprint| STORE[(soc.storage<br/>SQLite event store)]
    P -->|malformed or unmapped entries| REJ[rejected list<br/>line number + reason]
    STORE -->|duplicate fingerprint| DUP[counted, not stored twice]
    STORE --> FILTER[list-events filters<br/>kind, severity, exercise,<br/>source, time, text]
    FILTER --> BLUE[Blue team review]
    STORE --> INC[incident records<br/>open, investigating,<br/>resolved, closed]
    INC --> BLUE
```

## How records are normalized

| Source | Input | Becomes | Severity mapping |
| --- | --- | --- | --- |
| Wazuh | Alert JSON lines, array, or one object | Endpoint event, or network event when source/destination addresses are present; level 10+ also raises a security alert | Rule level 0-3 info, 4-6 low, 7-9 medium, 10-12 high, 13-15 critical |
| Suricata | EVE JSON lines (alert, flow, dns, http, tls, anomaly) | Network event; alert severity 1-2 also raises a security alert | Alert severity 1 high, 2 medium, 3 low; other event types info, anomaly medium |
| Sysmon | JSON lines (winlog-style or flat) or Windows Event XML | Endpoint event, type named from the EventID (1 process creation, 11 file creation, 22 DNS query, ...) | Mostly info; remote thread high, process access/tampering medium |

Every record keeps its provenance: `source` (which tool),
`source_event_id` (the tool's own ID, such as a Wazuh rule ID,
Suricata signature ID or Sysmon EventID) and `fingerprint`, a
SHA-256 of the original entry. Event IDs are derived from the
fingerprint, so importing the same file twice produces the same IDs
and the store counts the second import as duplicates instead of
storing everything again.

## Safety rules

- **Roles are never invented.** A role map file says which address
  or hostname plays which role (attacker, victim, monitor,
  blue_team). An entry from an unmapped machine is rejected with a
  plain-English reason; fix the map, do not guess.
- **Log text is untrusted data.** A summary containing instructions
  or SQL is stored as inert text. All database queries use bound
  parameters, and text search escapes SQL wildcards.
- **Malformed lines do not stop the import.** They are reported
  with line numbers; good entries still import. The command exits
  with code 1 when anything was rejected, so scripts notice.
- **Size guards.** Lines over 64 KB, files over 64 MB, or files with
  over 100,000 entries are refused or truncated with a clear
  message. Stored text is capped at 2,000 characters per field.
- XML exports with `DOCTYPE`/`ENTITY` declarations are refused.

## Try it with the synthetic samples

Samples live in `monitoring/samples/` and are fully fictional
(TEST-NET addresses, fictional people). From the repository root:

```bash
PYTHONPATH=src python3 -m soc import-logs --format wazuh \
  --db /tmp/events.db --instance PTI-01 --exercise EX-SYN-001 \
  --role-map monitoring/samples/role-map.example.json --synthetic \
  monitoring/samples/wazuh.synthetic.jsonl
# imported 6, duplicates 1, rejected 0

PYTHONPATH=src python3 -m soc import-logs --format suricata \
  --db /tmp/events.db --instance PTI-01 --exercise EX-SYN-001 \
  --role-map monitoring/samples/role-map.example.json --synthetic \
  monitoring/samples/suricata.synthetic.jsonl

PYTHONPATH=src python3 -m soc import-logs --format sysmon \
  --db /tmp/events.db --instance PTI-01 --exercise EX-SYN-001 \
  --role-map monitoring/samples/role-map.example.json --synthetic \
  monitoring/samples/sysmon.synthetic.jsonl

PYTHONPATH=src python3 -m soc stats --db /tmp/events.db
PYTHONPATH=src python3 -m soc list-events --db /tmp/events.db \
  --min-severity high
```

Running the same import again reports `imported 0` and counts every
record as a duplicate. That is duplicate detection working.

## Incidents

An incident is the blue team's record of investigating one stored
alert. It cannot be opened for an alert that is not in the store,
resolving or closing needs a resolution note, and closed is final.

```bash
PYTHONPATH=src python3 -m soc incidents create --db /tmp/events.db \
  --id INC-SYN-001 --exercise EX-SYN-001 --instance PTI-01 \
  --alert <alert-id-from-list-events> \
  --summary "Investigate synthetic repeated failures" --synthetic
PYTHONPATH=src python3 -m soc incidents update --db /tmp/events.db \
  --id INC-SYN-001 --status resolved \
  --resolution "Synthetic fix applied and retested"
PYTHONPATH=src python3 -m soc incidents list --db /tmp/events.db
```

## Performance, measured

`benchmarks/benchmark_pipeline.py` generates synthetic Wazuh,
Suricata and Sysmon lines, imports them into a temporary store and
measures query latency. Actual run on the development machine
(shared x86_64 VM, load average about 2.6 during the run, so treat
these as conservative; Python 3.12.3):

| Measurement | 30,000 log lines |
| --- | --- |
| Records produced (alerts included) | 37,084 |
| Parse + normalize | 6.12 s (4,900 lines/s) |
| SQLite insert | 4.79 s (7,748 records/s) |
| Total pipeline | 10.91 s (2,750 lines/s) |
| Filtered query + stats, average | 15.5 ms |
| Peak traced memory | 55.7 MB |
| Peak process RSS | 153 MB |
| Database size | 35.6 MB |

Reproduce with:

```bash
PYTHONPATH=src python3 benchmarks/benchmark_pipeline.py
PYTHONPATH=src python3 benchmarks/benchmark_pipeline.py --events 90000
```

### Is Rust needed?

No, not for the pilot, and the measurements are why. One instance
is 3-4 machines and one exercise at a time; even a busy exercise
producing 100 log lines per second sustained would use under 4% of
the measured import rate, and a whole 30,000-line exercise export
imports in about 11 seconds. Queries answer in tens of
milliseconds. Decision D13 already says Rust only for measured
needs.

Revisit Rust if any of these become true, measured on lab hardware:

- Sustained real-time ingestion (not batch import) above roughly
  1,000 lines/second, for example at the 50-workstation stage.
- The pipeline must run on the capture sensor itself with tight
  memory limits.
- Profiling shows parsing, not the tools or the network, is the
  bottleneck after the Python optimizations already applied
  (cached role lookup, batched inserts, precomputed validation
  tables).

## Limits

- Batch file import only. There is no live connection to Wazuh,
  Suricata or Sysmon yet; that waits for the lab build.
- The role map is manual. In the lab it should be generated from
  the validated configuration file instead of edited by hand.
- Sysmon network-connection events are stored as endpoint events;
  the destination address is in the summary text, not a role field.
- Timestamps are normalized to UTC. Sysmon `UtcTime` is UTC by
  definition and is read that way.
- The store is one SQLite file with no user accounts. Access
  control is the operating system's file permissions; keep the
  file in a private directory (the central SOC template uses
  `0750`).
