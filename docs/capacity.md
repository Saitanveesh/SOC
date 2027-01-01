# Capacity and load testing (simulated)

These are **simulated** measurements: synthetic records generated
on one shared development VM (Python 3.12.3), inserted into a
temporary SQLite store, correlated and queried. They are not
measurements of the college lab, Proxmox, Wazuh, Suricata or any
real workstation.

Workload model: 20 events per workstation per minute for 10
simulated minutes; about one third network records, two thirds
endpoint records. Run it again with
`python3 benchmarks/capacity_test.py` (options: `--events-per-minute`,
`--minutes`, `--json`).

| Workstations | Events | Insert ev/s | Correlation s | Alerts | Query ms | Stats ms | DB KB | Peak MB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 200 | 6,369 | 0.011 | 15 | 0.56 | 0.36 | 252 | 0.13 |
| 5 | 1,000 | 6,762 | 0.187 | 68 | 2.81 | 0.87 | 1,016 | 0.60 |
| 10 | 2,000 | 7,122 | 0.742 | 135 | 3.73 | 1.52 | 1,988 | 0.54 |
| 25 | 5,000 | 6,699 | 0.751 | 135 | 5.96 | 4.10 | 4,624 | 0.50 |
| 50 | 10,000 | 7,097 | 0.734 | 135 | 7.96 | 7.91 | 9,048 | 0.50 |

Reading the table honestly:

- At the modelled rate, 50 workstations produce about 17
  events/second. Measured insert throughput is about 7,000
  events/second, roughly 400 times the modelled load.
- Database growth is about 0.9 MB per workstation for the
  10-minute simulated window, before real log verbosity is known.
- Correlation time above is for a deterministic sample of at most
  2,000 records per scale (insert/query/stats cover all records).
  Uncapped correlation is currently quadratic: the network/endpoint
  rule compares pairs with per-pair timestamp parsing, and full
  correlation of the 10,000-record scale alone took about 57
  seconds in the worker run. An index/sort fix for correlation is
  recommended before real 50-workstation ingestion; this is a
  Python algorithm fix, not by itself a reason for Rust.

## Rust decision

Rust is **not** introduced. The measured Python throughput is far
above the modelled pilot and 50-workstation load, and the real
bottlenecks in the lab will be log generation, network capture and
the monitoring tools themselves. Revisit only if real lab
measurements show sustained ingestion near the measured ceiling,
or a component needs memory isolation that Python cannot give.

## Limits

- Synthetic records are smaller and cleaner than real Wazuh,
  Suricata, Sysmon and Zeek output.
- One shared VM, not lab hardware; numbers will move.
- No concurrent API users, ingestion tailing or VM load included.
- Physical validation (real event rates, disk growth over a full
  exercise day, capture loss) remains a lab task.
