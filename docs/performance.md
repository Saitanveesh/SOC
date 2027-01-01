# Performance

Simple English. All numbers on this page are **simulated**: synthetic
events on one shared development machine (Python 3.12), not lab
hardware and not real tool output. Real numbers must be measured in
the college lab.

## What changed

Correlation used to compare records in pairs. Full correlation of
10,000 records took about 57 seconds. It now:

- parses each timestamp once,
- groups records by instance, exercise and user,
- sorts each group once,
- finds time-window members with binary search.

Alert meaning is unchanged: equivalence tests compare the new code
against a copy of the old pairwise code on crafted boundary cases
and seeded random sets, byte for byte. One deliberate fix: a
Suricata/Zeek network event and its own security-alert companion no
longer correlate twice or count twice toward escalation.

## Incremental processing

```mermaid
flowchart LR
    A[Ingestion poll] --> B[New records only]
    B --> C[Watermark: last processed row]
    C --> D[Lookback window overlap]
    D --> E[Correlation + detection]
    E --> F[Deduplicated alerts]
    F --> G[Advance watermark on success only]
```

Correlation and detection keep a processing watermark per pipeline.
Each run examines only new records plus a lookback overlap (merged
intervals around each new record, so one old-timestamped backfill
record does not refetch the whole database). Re-running creates no
duplicate alerts. A full reprocess is still available explicitly
(`correlate --full`, `detection evaluate --full`) and is needed
after creating or editing a detection rule.

Known limits: greedy window consumption can in principle depend on
records older than the lookback; the first incremental run on an old
database is a full scan; after purging the newest events, reset the
watermarks (SQLite may reuse row numbers).

## Measured scale (simulated)

Command: `python3 benchmarks/scale_test.py 10000` (also `100000`,
`1000000`; the 1M run needs over 1 GB of temp disk, use
`--tmp-dir`).

| Events | Insert | Full correlation | Full detection | Incremental correlation (+1k) | Incremental detection | Query p50/p95 | DB / peak RSS |
| ---: | --- | --- | --- | --- | --- | --- | --- |
| 10,000 | 0.55 s, 18,143 ev/s | 0.23 s, 599 alerts | 0.26 s | 0.032 s, examined 1,487 | 0.18 s, examined 2,992 | 0.86 / 0.96 ms | 13 MB / 54 MB |
| 100,000 | 16.1 s, 6,216 ev/s | 3.75 s, 6,197 alerts | 3.12 s | 0.091 s, examined 1,492 | 0.050 s, examined 3,038 | 0.97 / 1.24 ms | 123 MB / 289 MB |
| 1,000,000 | 833 s, 1,200 ev/s | 204 s, 55,769 alerts | 73 s | 0.103 s, examined 1,502 | 0.64 s, examined 3,072 | 1.29 / 1.56 ms | 1,219 MB / 2,632 MB |

The 1M run was measured while other workers shared the machine, so
its insert and full-scan times are contention-affected. The
important result is deterministic: incremental examined-count stays
about 1,500 records from 10k to 1M events. Full correlation at 1M
loads all records into memory (2.6 GB RSS); normal operation uses
incremental processing and never needs that.

## Concurrency

SQLite runs in WAL mode with a 5-second busy timeout. Automated
tests run parallel ingestion writers, parallel correlation, and
parallel API clients against a live server: exact final counts, no
lost records, deduplication holds, no locked-database errors escape.

## Rust decision

Rust is **not** introduced. Profiling shows the old cost was an
algorithm problem (pairwise comparison), now fixed in Python.
Incremental processing at 1M stored events takes about 0.1 s per
1,000 new events, and modelled 50-workstation load is about
17 events/second. Revisit only if real lab measurement shows
sustained ingestion or correlation saturating a core.
