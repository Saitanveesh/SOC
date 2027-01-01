# Platform extensions

These modules extend the laboratory platform while the college lab
is closed. Everything is offline and standard-library only.
Laboratory-mode rules are unchanged: no mock substitution, no
synthetic records, no demo credentials. Simulated data is labelled
simulated; nothing here has been tested on real lab hardware.

## Detection engineering

Custom defensive rules with plain-English validation and MITRE
ATT&CK mapping (bundled subset, for example T1110 Brute Force).
Rules match stored events by field conditions and thresholds, and
evaluation creates deduplicated alerts naming the rule and
technique. A built-in defensive rule pack is seeded automatically.

```mermaid
flowchart LR
    E[Stored events] --> R[Detection rules]
    R -->|match + threshold| A[Alert with rule and MITRE technique]
    A --> I[Incident]
    R -.->|rerun| D[Deduplicated - no copies]
```

CLI: `python -m soc detection seed|list|evaluate --db soc.db`

## Digital forensics

Evidence integrity verification (SHA-256 recompute plus custody
chain check), file metadata without executing the file, merged
event timelines with gaps marked, and investigation reports in
Markdown. CLI: `python -m soc forensics-report --db soc.db`

## Offline threat intelligence

IOC database for IPs, domains, URLs, hashes and emails, imported
from offline CSV/JSON files with provenance (source), confidence
and expiration. Matching scans stored events and creates
deduplicated alerts; expired IOCs are excluded and reported.
Sample fictional IOCs: `monitoring/samples/ioc.synthetic.csv`.
CLI: `python -m soc ioc import|list|match --db soc.db`

```mermaid
flowchart LR
    F[Offline IOC file] --> DB[(IOC database)]
    DB -->|active only| M[Matching]
    E[Stored events] --> M
    M --> A[Alert with IOC provenance]
```

## Network topology

The Topology page draws configured assets and allowed paths
(dashed) beside observed network telemetry (solid), grouped by
segment. It is a picture of records, not a live network scan;
empty means no assets or network events have been recorded yet.

## SOAR playbooks

Reviewed defensive playbooks run as guided, recorded steps:
notify, collect evidence, request snapshot/isolation/restore,
manual checks. Approval steps need an approver who is not the
requester. Nothing is executed against infrastructure
automatically; every transition is audited and recovery steps are
shown on cancel/fail.

```mermaid
flowchart TD
    A[Alert or incident] --> P[Reviewed playbook]
    P --> S[Step]
    S -->|approval required| H[Human approver, not requester]
    H --> S
    S --> N[Next step or recovery]
    N --> R[Run record + audit]
```

## Local AI evaluation

`python -m soc ai-eval` scores the rule fallback (and a configured
local model, when present) on a synthetic labelled set: accuracy,
precision/recall, hallucination rate (invented evidence IDs),
evidence quality, latency p50/p95 and memory use. Synthetic-set
scores do not prove real-world detection quality.

## Enterprise templates

`automation/templates/enterprise/` holds Active Directory,
Windows Server roles, internal DNS, file server and Linux service
templates with fictional users, CONFIGURE media/checksum slots and
dry-run scripts. Official licensed media only; physical setup and
validation happen in the lab.

## Faculty console

Faculty and student roles, class lists (CSV import), assignments
linked to exercise packs, rubric scoring (detection, investigation,
remediation, report, time) and class/student performance reports
(Markdown/CSV). Students can read only their own assignments and
results; this is enforced in the API and tested.

```mermaid
flowchart LR
    F[Faculty] --> A[Assignment + rubric]
    A --> S[Students run approved exercise]
    S --> R[Rubric scores]
    R --> P[Performance report]
```

## Platform security

- TLS for the console: lab CA script
  `deployment/generate-lab-ca.sh`; laboratory mode on a
  non-loopback address refuses plain HTTP. Loopback-only remains
  the documented exception.
- MFA: TOTP enrolment with recovery codes
  (`python -m soc mfa enrol|confirm|status|reset --db soc.db
  --username NAME`). Confirmed enrolment always requires a code at
  login. Set `security.mfa_required_roles` in the lab config (for
  example `["admin", "faculty"]`) to require enrolment.
- Sessions: 30-minute idle and 12-hour absolute timeouts
  (configurable), session list and revoke-all in the API.
- Authorization matrix tests cover every role against mutating
  endpoints, including student isolation.

## Capacity

See [capacity.md](capacity.md) for simulated 1–50 workstation
measurements and the Rust decision.
