# Enterprise Cyber Digital Twin

The digital twin is a core operational subsystem. It represents
the cyber range from recorded evidence only. Every entity and
relationship carries provenance: observed, configured, inferred,
stale or unknown. Inferred state is never presented as confirmed.
No alert received never means healthy.

## Architecture

```mermaid
flowchart LR
  P[Proxmox inventory] --> S[Sync engine]
  W[Wazuh agents] --> S
  I[Ingestion event stream] --> S
  C[Configured assets and policy] --> S
  S --> E[(Entity store)]
  E --> G[Knowledge graph]
  G --> X[Exposure analysis]
  G --> Q[What-if simulation]
  G --> U[Twin workspace]
  V[Validation results] --> G
  A[Optional local AI] -. evidence-grounded .-> G
```

## Entities and identity

Entities are hosts, hypervisors, virtual machines, endpoints,
services, applications, agents, identities, segments, switches,
firewalls and controls. Identity is stable and derived from type
plus natural key (VMID, agent ID, MAC address or hostname).
Each field records source, timestamp and confidence. Deleted
entities are tombstoned and do not reappear as placeholders.
Events are attributed to an asset only by agent, hostname, VMID
or MAC mapping; unmapped events stay explicitly unknown. Role
level information is labelled role-scoped, never copied to every
asset sharing the role. Configured relationships exist at role
and segment level only, so graph size does not grow with the
square of the asset count.

## Synchronization

```mermaid
sequenceDiagram
  participant T as Telemetry
  participant S as Sync engine
  participant E as Entity store
  T->>S: event batch with IDs
  S->>S: drop applied IDs, order by parsed time
  S->>E: upsert fields with provenance
  E-->>S: conflicts recorded, never silent
  S->>S: advance cursor only on success
```

Synchronization is incremental and idempotent: replaying a batch
produces identical state. Duplicate and out-of-order events are
handled by applied-ID set and parsed timestamps. Conflicting
telemetry creates a conflict record. Stale and disconnected
entities are detected per entity. Snapshots are versioned with
parent links and retention. After an unexpected shutdown the
cursor resumes without duplicate application.

## Knowledge graph

Typed relationships connect hosts to virtual machines, users to
permissions, applications to services, segments, controls,
alerts, incidents, evidence and dependencies. Queries support
neighbours, subgraphs, paths, blast radius and dependencies,
with provenance filters and bounded pagination.

## Exposure and what-if

Exposure findings cover missing controls, unmonitored assets,
unexpected services, configuration drift against a baseline,
excessive permissions, segmentation violations, stale state and
imported vulnerability inventory. Each finding carries source,
evidence, confidence and remediation.

```mermaid
flowchart LR
  B[Baseline twin state] --> Q[What-if simulation]
  D[Proposed change set] --> Q
  Q --> R[Predicted delta: posture, coverage, exposure, dependencies]
  R --> H[Human approval]
  H --> M[Manual recorded change]
  M --> V[Post-change validation]
```

What-if simulation clones the model and applies a change set:
remove a connection, change firewall policy, disable a service,
isolate a virtual machine, restore a configuration, add
monitoring or improve detection coverage. Output is labelled
prediction, with operational risks and recovery requirements.
Simulation never modifies infrastructure.

## Validation and AI

Validation results link to twin snapshot, evidence and dataset
hash. Configured coverage and validated coverage stay separate;
validated requires a clean labelled validation run. The optional
local AI layer receives a graph neighbourhood and evidence IDs,
ranks recommendations with explanation and confidence, and has
no execution privileges. The twin works fully without AI.

## Workspace

The twin workspace follows docs/ui-standards.md: left hierarchy
and filters, centre topology, right inspector, bottom timeline,
top toolbar. Symbols distinguish infrastructure types; edge
styles distinguish observed, configured, inferred, stale and
incident relationships, with a legend.

## Limits

Twin accuracy against real infrastructure is established only in
the laboratory. Synthetic evaluation does not prove real-world
effectiveness. No industrial certification is claimed.

## Measured scale (synthetic, shared VM, 2027-01-01)

| Assets | Build ms | Incremental 1k events ms | Query p95 ms | State KB | RSS MB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 50 | 6.88 | 18.89 | 0.133 | 123 | 23 |
| 100 | 14.49 | 20.11 | 0.102 | 242 | 25 |
| 500 | 50.91 | 28.98 | 0.364 | 1,201 | 35 |
| 1,000 | 127.93 | 44.68 | 0.668 | 2,400 | 47 |

Criteria met in this run: incremental 1k under 100 ms at 1,000
assets, state under 5 MB at 500 assets, query p95 under 50 ms.
Under CPU contention the incremental figure has ranged higher;
treat as synthetic-machine measurement, not lab performance.
