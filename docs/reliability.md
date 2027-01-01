# Reliability: backup, restore, retention and recovery

This page explains, in simple words, how the SOC platform survives
crashes, how backups work, and how old data is archived safely.
Everything here is local and offline. No cloud service is used.

## The short version

- All records live in one SQLite database file.
- A backup is a verified copy of that file, plus a small JSON
  manifest that proves what the copy contains.
- Restore checks the backup first. A bad backup is refused and the
  current database is left untouched.
- Old events can be moved into a compressed archive file. Rows are
  deleted only after the archive has been read back and verified.
- Evidence, audit records and incidents are **never** deleted
  automatically.

## Recovery flow

```mermaid
flowchart TD
    A[Something failed] --> B{Is the database file intact?}
    B -->|Yes| C[Restart the service]
    C --> D[Check health page and login]
    B -->|No / file missing| E[Stop server and ingestion]
    E --> F[Pick the newest backup]
    F --> G[Verify backup: hash, counts, integrity]
    G -->|Verification fails| H[Do not restore.<br/>Try an older backup]
    H --> F
    G -->|Verification passes| I[Restore backup over the database]
    I --> J[Start server and ingestion]
    J --> D
    D --> K{Health OK?}
    K -->|Yes| L[Done. Note what happened in the audit log]
    K -->|No| E
```

## Backup

`src/soc/backup.py` provides three functions:

| Function | What it does |
| --- | --- |
| `create_backup(db_path, dest)` | Copies the database with the SQLite backup API (safe even while the server is writing and in WAL mode), verifies the copy, then writes it to `dest` plus a manifest sidecar `dest.manifest.json`. |
| `verify_backup(path)` | Checks integrity, and when the manifest exists also the file hash, per-table row counts, schema and `user_version`. Returns a report with plain error messages; it does not raise for a corrupt file. |
| `restore_backup(backup, dest, overwrite=False)` | Verifies first, refuses a bad backup, restores through the backup API into a temporary file, verifies again, then replaces `dest`. Stale `-wal`/`-shm`/`-journal` files of the old database are removed. |

The manifest records: creation time, application version, backup
file name, SHA-256 of the backup file, file size, SQLite
`user_version`, a schema fingerprint, and the row count of every
table.

Rules:

- `create_backup` refuses to overwrite an existing backup unless
  `overwrite=True` is passed. Timestamped names avoid the question.
- Backups contain lab records and password hashes. Keep them
  outside Git, with the same care as the database itself. Copy at
  least one backup off the SOC machine.
- A backup that has never been restore-tested is a hope, not a
  backup. The test suite runs a full drill (seed, backup, delete,
  restore, compare) in `tests/test_retention_backup.py`; repeat the
  same drill by hand after big changes.

Example (until CLI wiring lands, this is the supported way):

```bash
PYTHONPATH=src python3 - <<'EOF'
from soc.backup import create_backup, verify_backup
print(create_backup("soc.db", "backups/soc-2027-01-01.db"))
print(verify_backup("backups/soc-2027-01-01.db", require_manifest=True))
EOF
```

## Restore procedure

1. Stop the SOC server and the ingestion service
   (`systemctl stop soc soc-ingestion`, or Ctrl+C in a terminal).
   Restore refuses while another process holds a write lock, but a
   process that merely has the file open cannot always be
   detected — stopping the services is the operator's job.
2. Keep the broken database file. Rename it, do not delete it;
   it may still be useful for diagnosis.
3. Verify the backup you plan to use (`verify_backup` with
   `require_manifest=True`). If it fails, use an older backup.
4. Restore: `restore_backup(backup, "soc.db", overwrite=True)`.
5. Start the services, log in, and check the health page:
   database integrity must read OK and event counts must look
   right for the backup's date.
6. Ingestion resumes from its stored offsets. Log lines written
   while the system was down are imported on the next poll;
   duplicates are absorbed by fingerprint dedupe.

Note: restoring an old backup also restores old ingestion
offsets, so some log lines may be re-read. That is safe — they
are counted as duplicates, not stored twice.

## Retention and archival

`src/soc/retention.py` provides a policy, storage statistics and
archival.

Default policy (days to keep, `None` = keep forever):

| Kind | Default | Notes |
| --- | --- | --- |
| `endpoint_event` | 180 days | |
| `network_event` | 180 days | |
| `security_alert` | 365 days | |
| `evidence` | forever | Never auto-deleted; a finite value is refused. |
| `audit` | forever | Never auto-deleted; a finite value is refused. |
| `incidents` | forever | Never auto-deleted; a finite value is refused. |

Extra safety rules, not configurable:

- An event or alert referenced by an incident is never archived
  away from under that incident, whatever its age. The report
  counts these as `protected_by_incident`.
- Records whose timestamp cannot be parsed are never deleted.
- Alert acknowledgement rows for archived alerts are removed in
  the same transaction, so no orphan state remains.
- Archival is a **dry run by default**. The report says exactly
  how many rows of each kind would move, and their time range,
  without writing or deleting anything.
- With `dry_run=False`, rows are first exported to
  `soc-events-archive-<time>-<id>.jsonl.gz` (one JSON object per
  line) with a manifest sidecar (counts per kind, SHA-256, time
  range, policy, schema). The archive is then read back and
  verified line by line. Only then are the rows deleted, in one
  transaction, by exact event ID. If verification fails, nothing
  is deleted.

`storage_stats(db_path)` reports database and WAL size, per-table
row counts, free disk space and a level of `ok`, `warn` or
`critical` with plain reasons. Defaults: warn below 20% free
disk or at a 1 GiB database, critical below 10% free disk or at
4 GiB. Archiving frees pages inside the file; the file itself
shrinks only after a `VACUUM`, which needs the services stopped
and is a manual operator step for now.

## What happens when things fail

| Failure | Behaviour |
| --- | --- |
| Server process killed (`kill -9`) or machine power loss | SQLite recovers the file on next open. Committed records survive; the in-flight request may be lost. Restart, log in, check health. Covered by `tests/test_reliability.py`. |
| Ingestion process killed | Offsets are stored in the database after each poll. On restart it resumes where it stopped; dedupe absorbs any overlap. No duplicates, no gap for lines still in the log file. |
| Log file missing or tool down | Source state is `unavailable`/`down` with a plain reason. Never reported healthy, no data invented. |
| Database file corrupted | Backup verification and storage stats fail with a plain message. Restore from the newest verified backup (flow above). |
| Backup file corrupted or tampered | Hash/count/integrity mismatch against the manifest; restore is refused and the destination is untouched. |
| Disk filling up | `storage_stats` level becomes `warn`, then `critical`, before the disk is full — if something is watching it (see limits). Archive old events and move archives/backups off the machine. |
| Service crash-loops under systemd | `Restart=on-failure` with a 5-second delay, giving up after 5 starts in 5 minutes (`StartLimitBurst`) so a human looks at the journal instead of the machine spinning forever. |
| Many writers at once | Parallel ingestion, correlation and API writes are tested for exact final counts and no leaked "database is locked" errors (`tests/test_concurrency.py`). SQLite serialises writers; at lab scale this is a throughput limit, not a correctness risk. |
| Bad config file | `validate-config` prints the plain reason and exits non-zero, without a traceback. |

## Honest limits

- This is one SQLite file on one machine. There is no
  replication and no automatic failover. If the disk dies, the
  newest off-machine backup is the recovery point; work since
  that backup is lost.
- Backups are not encrypted by this module. Protect the backup
  folder with filesystem permissions (and disk encryption where
  available), the same as the database.
- Nothing yet runs backups, retention or `storage_stats` on a
  schedule, and the health page does not yet show the storage
  level. Until that wiring lands, these are operator-run tools —
  a disk can still fill up unnoticed.
- Archival loads the candidate rows into memory before writing
  the archive. That is fine at lab scale (thousands to hundreds
  of thousands of rows) and would need batching for much larger
  databases.
- Restore cannot detect a process that has the database open but
  idle. Stop the services first, every time.
- Kill/restart behaviour is proven by tests on temporary
  databases, not on the physical lab machines. The lab acceptance
  tests (T01–T17) remain the proof for real hardware.
