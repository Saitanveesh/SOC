# Research metric definitions

Every metric is calculated from traceable experimental records.
Missing measurements are unavailable, never zero and never
estimated. Time-based metrics record clock synchronization and
uncertainty; the uncertainty is propagated into the result.

## cpu_percent

- Formula: mean/median/p95 of supplied cpu_percent samples
- Boundary: only the sampled process/host the caller measured; sampling interval is the caller's and should be recorded in metadata
- Unit: percent
- Direction: lower_is_better
- Required records: resource_samples with cpu_percent
- Missing policy: unavailable (value None + reason), never zero

## defensive_effectiveness

- Formula: effective control tests / total control tests
- Boundary: only controls actually tested; an untested control is undefined, not 0% effective
- Unit: ratio
- Direction: higher_is_better
- Required records: control_records with tested/effective or tests/effective_count
- Missing policy: unavailable (value None + reason), never zero

## evidence_traceability

- Formula: claims with at least one resolvable evidence reference / total claims
- Boundary: a reference counts only when it resolves against the supplied known evidence ids (when those are supplied); without a known-id set, presence of a reference is counted and that weaker boundary is stated in the result
- Unit: ratio
- Direction: higher_is_better
- Required records: evidence_records (claims) with evidence_refs, optionally known_evidence_ids
- Missing policy: unavailable (value None + reason), never zero

## f1

- Formula: 2 * precision * recall / (precision + recall)
- Boundary: undefined when precision or recall is undefined; 0 only when both are measured and at least one is 0
- Unit: ratio
- Direction: higher_is_better
- Required records: detection_records with label + detected outcome
- Missing policy: unavailable (value None + reason), never zero

## false_negative_rate

- Formula: fn / (fn + tp)
- Boundary: labelled actual positives only
- Unit: ratio
- Direction: lower_is_better
- Required records: detection_records with label + detected outcome
- Missing policy: unavailable (value None + reason), never zero

## false_positive_rate

- Formula: fp / (fp + tn)
- Boundary: labelled actual negatives only
- Unit: ratio
- Direction: lower_is_better
- Required records: detection_records with label + detected outcome
- Missing policy: unavailable (value None + reason), never zero

## mean_time_to_investigate

- Formula: mean(investigated_at - detected_at) over usable records
- Boundary: from first detection to investigation completion (investigated_at / investigation_complete_at); analyst queue time before acknowledgement is inside the boundary unless the caller records a separate start
- Unit: seconds
- Direction: lower_is_better
- Required records: records with detected_at + investigated_at, or investigation_seconds
- Missing policy: unavailable (value None + reason), never zero

## memory_mb

- Formula: mean/median/p95 of supplied memory_mb (or rss_mb) samples
- Boundary: resident memory as sampled; shared pages counted as the sampler reported them
- Unit: MB
- Direction: lower_is_better
- Required records: resource_samples with memory_mb or rss_mb
- Missing policy: unavailable (value None + reason), never zero

## mttd

- Formula: mean(detected_at - event_at) over usable records
- Boundary: from event occurrence (as recorded by the source) to the first detection/alert timestamp; source clock error is inside the boundary and reported as clock uncertainty
- Unit: seconds
- Direction: lower_is_better
- Required records: records with event_at + detected_at, or detection_seconds
- Missing policy: unavailable (value None + reason), never zero

## mttr

- Formula: mean(responded_at - detected_at) over usable records
- Boundary: mean time to respond: first detection to first recorded response/acknowledgement; full recovery is the separate recovery_time metric
- Unit: seconds
- Direction: lower_is_better
- Required records: records with detected_at + responded_at, or response_seconds
- Missing policy: unavailable (value None + reason), never zero

## precision

- Formula: tp / (tp + fp)
- Boundary: labelled detection records only; unlabelled alerts are outside the boundary and cannot enter either count
- Unit: ratio
- Direction: higher_is_better
- Required records: detection_records with label + detected outcome
- Missing policy: unavailable (value None + reason), never zero

## recall

- Formula: tp / (tp + fn)
- Boundary: labelled actual positives only
- Unit: ratio
- Direction: higher_is_better
- Required records: detection_records with label + detected outcome
- Missing policy: unavailable (value None + reason), never zero

## reconstruction_accuracy

- Formula: F1 of reconstructed edges vs ground-truth edges (precision over every edge returned, duplicates included)
- Boundary: only edges in the supplied reconstruction and ground truth; nodes/roles are not scored here
- Unit: ratio
- Direction: higher_is_better
- Required records: reconstruction edges + reconstruction_truth edges
- Missing policy: unavailable (value None + reason), never zero

## recovery_time

- Formula: mean(recovered_at - incident_at/detected_at)
- Boundary: incident start (or detection when no incident start is recorded) to restored/resolved timestamp
- Unit: seconds
- Direction: lower_is_better
- Required records: records with incident_at/detected_at + recovered_at, or recovery_seconds
- Missing policy: unavailable (value None + reason), never zero

## storage_bytes

- Formula: sum of storage_bytes over supplied storage records (per-record mean and bytes/record reported alongside)
- Boundary: a snapshot sum of what the caller measured (e.g. evidence store, twin snapshots); growth rate needs repeated snapshots and is not claimed from one
- Unit: bytes
- Direction: lower_is_better
- Required records: storage_records with storage_bytes (or bytes_used)
- Missing policy: unavailable (value None + reason), never zero

## throughput

- Formula: total records_processed / total duration_seconds across runs (per-run rates reported alongside)
- Boundary: wall-clock duration of each supplied run, including any startup the caller included in duration_seconds
- Unit: records/second
- Direction: higher_is_better
- Required records: throughput_runs with records_processed + duration_seconds
- Missing policy: unavailable (value None + reason), never zero

## time_to_correct_verified_resolution

- Formula: mean(verified_at - incident start) over incidents whose resolution conclusion was correct and independently verified; verified_at is the verification time when recorded, else the correct conclusion time. Median, p95 and clock uncertainty are reported as for the other time metrics
- Boundary: the clock starts at the recorded incident start (incident_started_at / started_at / detected_at / incident_at) and stops only at a conclusion that is correct against the independent reference conclusion, or judged correct and independently verified by someone other than its author. An incorrect conclusion does not stop the clock, and neither does an unjudged or unverified one; time spent acting on a wrong conclusion is inside the boundary. A recorded correct flag that contradicts the reference is a conflict and never stops the clock. An incident with no correct, independently verified conclusion is unresolved: excluded from the mean and listed, never counted as zero and never as resolved at its first attempt. No precomputed duration is accepted, so the verification semantics cannot be bypassed. This is distinct from mttr (first response) and recovery_time (restored/resolved timestamp, right or wrong)
- Unit: seconds
- Direction: lower_is_better
- Required records: resolution_records with incident start, reference_conclusion, and resolution_attempts (concluded_at, conclusion and/or correct, verification fields)
- Missing policy: unavailable (value None + reason), never zero

## twin_state_accuracy

- Formula: F1 of twin roles vs ground-truth roles (edge F1 reported alongside when edges are supplied). When entity states are supplied, precision/recall/F1 are also reported separately per level under `levels`: asset (non-service entity ids), service ((owning asset, service name) pairs), configuration ((entity, field, value) attribute claims) and relationship ((source, type, target) triples), each against the independent reference
- Boundary: roles present in twin state vs ground truth at the same snapshot; per-level scores compare twin claims with the independent reference at the same snapshot and are never folded into one number. A level the reference does not assert (for example relationships when the reference is an entity/field mapping), or where both sides claim nothing, is unavailable with precision/recall None, never 0 or 1; where exactly one side is empty, the defined rate is a measured 0 and the undefined rate stays None with its reason. Extra twin configuration claims count against configuration precision. Staleness is twin_sync_latency, not this metric
- Unit: ratio
- Direction: higher_is_better
- Required records: twin_state + twin_truth
- Missing policy: unavailable (value None + reason), never zero

## twin_sync_latency

- Formula: mean(twin_updated_at - source_changed_at) over usable records
- Boundary: from the source change timestamp to the twin state reflecting it; polling/queue delay is inside the boundary
- Unit: seconds
- Direction: lower_is_better
- Required records: twin_records with source_changed_at + twin_updated_at, or sync_latency_seconds
- Missing policy: unavailable (value None + reason), never zero

## Methodology metrics (2027-01-02)

Defined in `src/soc/methodology_metrics.py` with formula,
boundary, unit, direction and unavailable-when for each:
false alerts per legitimate-activity window and per benign hour,
investigation correctness, evidence completeness, analyst
decision consistency (agreement rate and Cohen's kappa),
response effectiveness, resource overhead, and defensive
response impact on legitimate service availability
(before/during/after probes, degradation, observed downtime).
Decision labels match case-insensitively; a repeated case
counts once and a conflicting repeat is refused rather than
overwritten. Downtime is unavailable when excluded probes
could hide or bound an outage; all probes succeeding is a
measured zero downtime. Degradation is during minus before
availability, so higher (closer to zero) is better.
Missing input is unavailable with a reason, never zero; a
measured zero stays available. Sample size from pilot variance
is a labelled estimate with stated assumptions. Collector
overhead (append latency, throughput, process CPU and memory)
is reported by the evidence collector and labelled synthetic
until measured in the laboratory.
