# Cyber Digital Twin and adaptive defense

The digital twin is a picture of the cyber range built only from
records the platform already holds: registered assets, configuration,
adapter health, services and stored telemetry. It never invents
infrastructure. How accurately it matches the real lab can only be
established by lab testing; see
[research-evaluation.md](research-evaluation.md) for the synthetic
evaluation and its limits.

## Provenance labels

Every node, edge, service and control carries one label:

| Label | Meaning |
| --- | --- |
| observed | Seen in telemetry or adapter health, with a last-seen time |
| configured | Registered or planned in assets/configuration only |
| inferred | Suggested by a stated basis; never confirmed activity |
| stale | Was observed, but not within the stale threshold (default 15 minutes) |
| unknown | No information; shown as unknown, never guessed |

Events name roles, not individual assets. When several assets share
one role, last-seen is reported at role level (`last_seen_scope:
role`) instead of guessing which asset produced the event.

```mermaid
flowchart LR
    A[Assets and configuration] --> T[Digital twin state]
    B[Adapter health] --> T
    C[Stored telemetry<br/>endpoint and network events] --> T
    T --> S[Snapshots with SHA-256<br/>historical states]
    S --> D[Before / after diff]
    T --> P[Posture scoring]
    T --> R[Reconstruction]
    C --> R
    T --> AD[Adaptive recommendations]
    AD --> AP{Human approval<br/>different person}
    AP --> M[Manual / recorded action only]
```

## Modules

| Module | Job |
| --- | --- |
| `src/soc/twin.py` | Twin state, provenance, snapshots, diff, incremental `update_twin` |
| `src/soc/reconstruction.py` | Evidence-based incident reconstruction |
| `src/soc/coverage.py` | MITRE detection coverage: configured vs validated |
| `src/soc/rule_validation.py` | Labelled synthetic rule testing, regression, versions |
| `src/soc/posture.py` | Explainable posture score with confidence and range |
| `src/soc/adaptive.py` | Defensive recommendations, approval, remediation evaluation |
| `src/soc/replay.py` | Read-only historical replay with faculty annotations |
| `src/soc/research_eval.py` | Synthetic ground-truth evaluation framework |

## Incident reconstruction

Confirmed edges come only from direct records: network events
(role pair traffic) and alerts citing their evidence events.
Inferred edges come from temporal proximity or the same user on two
roles; they carry a basis and confidence, are listed under
uncertain relationships, and are never presented as confirmed.
MITRE techniques from detection-alert titles are
`confirmed-from-alert`; keyword mappings are `inferred`. Missing
telemetry lists what was expected (endpoint agent on the victim,
network sensor, monitor health) but not seen in the window.

```mermaid
flowchart TD
    E[Endpoint events] --> G[Activity graph]
    N[Network events] --> G
    AL[Alerts with evidence links] --> G
    G --> C[Confirmed edges<br/>direct records]
    G --> I[Inferred edges<br/>basis + confidence, uncertain]
    G --> MT[Missing telemetry]
    G --> MI[MITRE mapping<br/>confirmed-from-alert or inferred]
```

## Detection coverage

Status precedence per technique: **validated** (labelled validation
passed, or a detection alert was observed) above
**telemetry_missing** (rule exists but its required source was never
observed) above **configured** (enabled rule only) above **blind**
(no rule). Configured coverage is not proof of detection. The
matrix also reports endpoint coverage per asset, network coverage
per segment, detection latency from alert/evidence timestamps, and
false positives/negatives from the latest validation run (explicit
`unknown` when no run exists). Before/after comparison is available
through `compare_coverage` and `POST /api/coverage/compare`.

## Posture scoring

Weights: monitoring 25, compliance 20, incidents 20, controls 15,
coverage 10, freshness 5, recovery 5. Each component shows its
score (or `null`), confidence, evidence and unknown reason. Missing
information is left out of the point score, reduces confidence and
widens the reported score range (low end counts unknowns as 0, high
end as 100). A missing input never silently means secure or
insecure. Scores exist per asset, per network segment and for the
whole range; `trend` compares posture across twin snapshots.

## Adaptive defense

Recommendations are generated only from evidence: blind techniques,
missing telemetry, stale assets, unknown operating systems, open
incidents (isolation/snapshot **requests** only), explicit MFA/TLS
gaps, failed compliance checks and low posture components. Each
recommendation carries expected impact, confidence with basis,
evidence, a rollback plan and a recovery plan. Approval must come
from a different person than the requester, execution is
manual/recorded only, and post-remediation evaluation compares
posture/coverage before and after. Nothing executes automatically
and no offensive operation is supported.

```mermaid
sequenceDiagram
    participant A as Analyst
    participant S as Platform
    participant B as Approver (different person)
    A->>S: Record generated recommendations
    S-->>A: Pending records with evidence
    B->>S: Approve or reject
    A->>S: Record manual remediation note
    S->>S: Compare posture/coverage before and after
    S-->>A: Evaluation (improved / not / unknown)
```

## Replay

Replay rebuilds ordered frames (events, alerts, incidents,
evidence, audit, blue-team responses) with the state after each
frame and the observed network edges active so far. Playback
controls (play, pause, step, seek, speed) run in the browser over
recorded frames. Replay executes nothing and modifies nothing.
The same input always produces the same consistency hash. Faculty
can annotate frames; students can replay only exercises assigned
to them or recorded in their results.

```mermaid
flowchart LR
    H[Stored history] --> F[Ordered frames]
    F --> P[Playback controls<br/>play pause step seek speed]
    F --> BA[Before / after state]
    F --> AN[Faculty annotations]
    AN --> AS[Student assessment]
```

## Console and API

New pages: Digital Twin, Reconstruction, Coverage, Posture,
Adaptive Defense, Replay (26 pages then; the Validation page
added later makes 27 — see continuous-validation.md). Main endpoints:
`GET /api/twin`, `POST|GET /api/twin/snapshots`,
`GET /api/twin/snapshots/diff`, `GET /api/reconstruction`,
`GET /api/coverage`, `POST /api/coverage/compare`,
`POST /api/detection/validate`,
`GET /api/detection/validation-runs`, `GET /api/posture`,
`GET|POST /api/adaptive/recommendations`,
`POST /api/adaptive/recommendations/{id}/approve|reject|remediate|evaluate`,
`GET /api/replay`, `POST /api/replay/annotations`,
`GET /api/research/evaluate`.

CLI: `twin show|snapshot|snapshots|diff`, `coverage`, `posture`,
`reconstruction`, `replay`, `recommendations`, `rule-validate`,
`research-eval` (all take `--db` except `research-eval`).

## Safety boundaries kept

Laboratory mode stays fail-closed: unavailable infrastructure is
down/unknown in the twin, never replaced by mock or synthetic
state. Rule validation and research evaluation use synthetic data
only inside isolated temporary stores and are labelled synthetic;
no synthetic record enters the platform database. Instance and
exercise separation, role-based access, evidence integrity,
incremental processing and backup/recovery are unchanged.
