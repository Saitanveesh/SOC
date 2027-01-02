"""Traceable research measurements from supplied records only.

This is the measurement layer above ``research_metrics``: it reuses
that module's confusion / reconstruction / control-effectiveness
arithmetic (so the two cannot drift apart) and adds the metrics it
does not cover -- investigation time, evidence traceability, twin
sync latency, throughput, storage -- plus, for every metric:

* a definition in :data:`METRIC_DEFINITIONS` (formula, boundary,
  unit, direction, required records, missing-data policy),
* traceability: the record ids the value was computed from
  (``evidence_refs``), counts used/excluded, numerator/denominator,
* ``status``: ``"available"`` or ``"unavailable"``. Missing input is
  ``value: None`` + ``undefined_reason`` -- **never zero**. A measured
  zero (e.g. precision 0 with false positives present) stays zero
  and available; the two must never be confused,
* for time metrics, clock uncertainty: recorded per record when
  supplied, propagated into the mean, and reported as an interval.
  When nobody supplied an uncertainty it is reported as unknown
  (``None`` + warning), not silently treated as a perfect clock.

``data_kind`` (``"lab"`` / ``"synthetic"``) is mandatory, as in
``research_metrics``, and stamped on every result. Standard library
only, offline. All example data in tests is fictional.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any

from . import research_metrics as _rm
from .research_metrics import require_data_kind
from .statistics_engine import describe

# -- metric definitions -------------------------------------------------------
# boundary = exactly what is inside/outside the measurement, so two
# runs quoting the same metric name mean the same thing.

def _definition(formula, boundary, unit, direction, required):
    return {
        "formula": formula,
        "boundary": boundary,
        "unit": unit,
        "direction": direction,  # "higher_is_better" | "lower_is_better"
        "required_records": required,
        "missing_policy": "unavailable (value None + reason), never zero",
    }


METRIC_DEFINITIONS: dict[str, dict] = {
    "precision": _definition(
        "tp / (tp + fp)",
        "labelled detection records only; unlabelled alerts are "
        "outside the boundary and cannot enter either count",
        "ratio", "higher_is_better",
        "detection_records with label + detected outcome"),
    "recall": _definition(
        "tp / (tp + fn)",
        "labelled actual positives only",
        "ratio", "higher_is_better",
        "detection_records with label + detected outcome"),
    "f1": _definition(
        "2 * precision * recall / (precision + recall)",
        "undefined when precision or recall is undefined; 0 only "
        "when both are measured and at least one is 0",
        "ratio", "higher_is_better",
        "detection_records with label + detected outcome"),
    "false_positive_rate": _definition(
        "fp / (fp + tn)",
        "labelled actual negatives only",
        "ratio", "lower_is_better",
        "detection_records with label + detected outcome"),
    "false_negative_rate": _definition(
        "fn / (fn + tp)",
        "labelled actual positives only",
        "ratio", "lower_is_better",
        "detection_records with label + detected outcome"),
    "mttd": _definition(
        "mean(detected_at - event_at) over usable records",
        "from event occurrence (as recorded by the source) to the "
        "first detection/alert timestamp; source clock error is "
        "inside the boundary and reported as clock uncertainty",
        "seconds", "lower_is_better",
        "records with event_at + detected_at, or detection_seconds"),
    "mean_time_to_investigate": _definition(
        "mean(investigated_at - detected_at) over usable records",
        "from first detection to investigation completion "
        "(investigated_at / investigation_complete_at); analyst "
        "queue time before acknowledgement is inside the boundary "
        "unless the caller records a separate start",
        "seconds", "lower_is_better",
        "records with detected_at + investigated_at, or "
        "investigation_seconds"),
    "mttr": _definition(
        "mean(responded_at - detected_at) over usable records",
        "mean time to respond: first detection to first recorded "
        "response/acknowledgement; full recovery is the separate "
        "recovery_time metric",
        "seconds", "lower_is_better",
        "records with detected_at + responded_at, or response_seconds"),
    "recovery_time": _definition(
        "mean(recovered_at - incident_at/detected_at)",
        "incident start (or detection when no incident start is "
        "recorded) to restored/resolved timestamp",
        "seconds", "lower_is_better",
        "records with incident_at/detected_at + recovered_at, or "
        "recovery_seconds"),
    "reconstruction_accuracy": _definition(
        "F1 of reconstructed edges vs ground-truth edges "
        "(precision over every edge returned, duplicates included)",
        "only edges in the supplied reconstruction and ground truth; "
        "nodes/roles are not scored here",
        "ratio", "higher_is_better",
        "reconstruction edges + reconstruction_truth edges"),
    "evidence_traceability": _definition(
        "claims with at least one resolvable evidence reference / "
        "total claims",
        "a reference counts only when it resolves against the "
        "supplied known evidence ids (when those are supplied); "
        "without a known-id set, presence of a reference is counted "
        "and that weaker boundary is stated in the result",
        "ratio", "higher_is_better",
        "evidence_records (claims) with evidence_refs, optionally "
        "known_evidence_ids"),
    "twin_sync_latency": _definition(
        "mean(twin_updated_at - source_changed_at) over usable records",
        "from the source change timestamp to the twin state "
        "reflecting it; polling/queue delay is inside the boundary",
        "seconds", "lower_is_better",
        "twin_records with source_changed_at + twin_updated_at, or "
        "sync_latency_seconds"),
    "twin_state_accuracy": _definition(
        "F1 of twin roles vs ground-truth roles (edge F1 reported "
        "alongside when edges are supplied)",
        "roles present in twin state vs ground truth at the same "
        "snapshot; staleness is twin_sync_latency, not this metric",
        "ratio", "higher_is_better",
        "twin_state + twin_truth"),
    "defensive_effectiveness": _definition(
        "effective control tests / total control tests",
        "only controls actually tested; an untested control is "
        "undefined, not 0% effective",
        "ratio", "higher_is_better",
        "control_records with tested/effective or tests/"
        "effective_count"),
    "cpu_percent": _definition(
        "mean/median/p95 of supplied cpu_percent samples",
        "only the sampled process/host the caller measured; sampling "
        "interval is the caller's and should be recorded in metadata",
        "percent", "lower_is_better",
        "resource_samples with cpu_percent"),
    "memory_mb": _definition(
        "mean/median/p95 of supplied memory_mb (or rss_mb) samples",
        "resident memory as sampled; shared pages counted as the "
        "sampler reported them",
        "MB", "lower_is_better",
        "resource_samples with memory_mb or rss_mb"),
    "throughput": _definition(
        "total records_processed / total duration_seconds across runs "
        "(per-run rates reported alongside)",
        "wall-clock duration of each supplied run, including any "
        "startup the caller included in duration_seconds",
        "records/second", "higher_is_better",
        "throughput_runs with records_processed + duration_seconds"),
    "storage_bytes": _definition(
        "sum of storage_bytes over supplied storage records "
        "(per-record mean and bytes/record reported alongside)",
        "a snapshot sum of what the caller measured (e.g. evidence "
        "store, twin snapshots); growth rate needs repeated "
        "snapshots and is not claimed from one",
        "bytes", "lower_is_better",
        "storage_records with storage_bytes (or bytes_used)"),
}

TIME_METRICS = ("mttd", "mean_time_to_investigate", "mttr",
                "recovery_time", "twin_sync_latency")


# -- shared helpers -----------------------------------------------------------


def _records(value: Any, field: str) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{field} must be a list of record objects")
    rows = list(value)
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"{field}[{index}] must be an object")
    return rows


def _ref(record: dict, index: int) -> str:
    for key in ("record_id", "id", "evidence_id", "claim_id",
                "incident_id", "run_id"):
        value = record.get(key)
        if isinstance(value, (str, int)) and str(value).strip():
            return str(value)
    return f"record[{index}]"


def _metric(name: str, *, data_kind: str, value: Any,
            undefined_reason: str | None = None,
            numerator: Any = None, denominator: Any = None,
            sample_count: int | None = None, excluded_count: int = 0,
            evidence_refs: list[str] | None = None,
            warnings: list[str] | None = None,
            **extra: Any) -> dict:
    definition = METRIC_DEFINITIONS[name]
    available = value is not None
    if not available and not undefined_reason:
        undefined_reason = "not measurable from the supplied records"
    return {
        "metric": name,
        "value": value,
        "unit": definition["unit"],
        "status": "available" if available else "unavailable",
        "undefined_reason": None if available else undefined_reason,
        "definition": definition,
        "numerator": numerator,
        "denominator": denominator,
        "sample_count": sample_count,
        "excluded_count": excluded_count,
        "evidence_refs": evidence_refs or [],
        "warnings": warnings or [],
        "data_kind": data_kind,
        **extra,
    }


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str) and value.strip():
        try:
            moment = datetime.fromisoformat(
                value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _finite_nonnegative(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return float(value)


# -- detection quality (delegates arithmetic to research_metrics) -------------


def detection_quality(records: Any, *, data_kind: str) -> dict[str, dict]:
    """precision/recall/f1/FP-rate/FN-rate as measurement results."""
    kind = require_data_kind(data_kind)
    rows = _records(records, "detection_records")
    refs = [_ref(row, i) for i, row in enumerate(rows)]
    if not rows:
        return {
            name: _metric(name, data_kind=kind, value=None,
                          undefined_reason="no detection records supplied",
                          sample_count=0)
            for name in ("precision", "recall", "f1",
                         "false_positive_rate", "false_negative_rate")
        }
    confusion = _rm.confusion_metrics(
        **_rm.confusion_counts(rows), data_kind=kind)
    result = {}
    for name in ("precision", "recall", "f1", "false_positive_rate",
                 "false_negative_rate"):
        sub = confusion[name]
        result[name] = _metric(
            name, data_kind=kind, value=sub["value"],
            undefined_reason=sub["undefined_reason"],
            numerator=sub["numerator"], denominator=sub["denominator"],
            sample_count=len(rows), evidence_refs=refs,
            counts=confusion["counts"])
    return result


# -- time metrics with clock uncertainty ---------------------------------------


def _time_metric(name: str, records: Any, *, data_kind: str,
                 seconds_field: str, start_fields: tuple[str, ...],
                 end_fields: tuple[str, ...],
                 clock_uncertainty_seconds: float | None = None) -> dict:
    """Mean duration + distribution + propagated clock uncertainty.

    Per-record uncertainty comes from ``clock_uncertainty_seconds``
    on the record, or ``start_clock_uncertainty_seconds`` /
    ``end_clock_uncertainty_seconds`` combined in quadrature for a
    two-clock duration, or the call-level default. The uncertainty
    of the mean assumes independent record errors:
    ``sqrt(sum(u_i^2)) / n``; a worst-case (fully correlated) bound
    ``mean(u_i)`` is reported alongside. Records with no uncertainty
    information make the propagated value unknown, not zero.
    """
    kind = require_data_kind(data_kind)
    if clock_uncertainty_seconds is not None and \
            _finite_nonnegative(clock_uncertainty_seconds) is None:
        raise ValueError("clock_uncertainty_seconds must be a number >= 0")
    rows = _records(records, "records")
    durations: list[float] = []
    uncertainties: list[float | None] = []
    refs: list[str] = []
    excluded = 0
    for index, record in enumerate(rows):
        direct = _finite_nonnegative(record.get(seconds_field))
        if direct is not None:
            duration = direct
        elif seconds_field in record and record.get(seconds_field) is not None:
            excluded += 1  # present but negative/non-numeric: unusable
            continue
        else:
            start = next((t for f in start_fields
                          if (t := _parse_time(record.get(f))) is not None),
                         None)
            end = next((t for f in end_fields
                        if (t := _parse_time(record.get(f))) is not None),
                       None)
            if start is None or end is None:
                excluded += 1
                continue
            duration = (end - start).total_seconds()
            if duration < 0:
                excluded += 1
                continue
        durations.append(duration)
        refs.append(_ref(record, index))
        u_start = _finite_nonnegative(
            record.get("start_clock_uncertainty_seconds"))
        u_end = _finite_nonnegative(
            record.get("end_clock_uncertainty_seconds"))
        u_record = _finite_nonnegative(
            record.get("clock_uncertainty_seconds"))
        if u_start is not None and u_end is not None:
            uncertainties.append(math.hypot(u_start, u_end))
        elif u_record is not None:
            uncertainties.append(u_record)
        elif clock_uncertainty_seconds is not None:
            uncertainties.append(float(clock_uncertainty_seconds))
        else:
            uncertainties.append(None)

    warnings: list[str] = []
    if not durations:
        return _metric(
            name, data_kind=kind, value=None,
            undefined_reason=f"no usable {name} durations in the "
                             "supplied records (missing, unparseable "
                             "or negative values are excluded, not "
                             "estimated)",
            sample_count=0, excluded_count=excluded,
            clock_uncertainty={"status": "unknown",
                               "mean_uncertainty_seconds": None,
                               "reason": "no usable durations"})
    summary = describe(durations)
    known = [u for u in uncertainties if u is not None]
    if len(known) == len(uncertainties):
        mean_uncertainty = math.sqrt(
            math.fsum(u * u for u in known)) / len(known)
        worst_case = math.fsum(known) / len(known)
        clock = {
            "status": "recorded",
            "per_record_seconds": uncertainties,
            "mean_uncertainty_seconds": mean_uncertainty,
            "mean_uncertainty_worst_case_seconds": worst_case,
            "propagation": "sqrt(sum(u_i^2))/n assuming independent "
                           "record clock errors; worst case mean(u_i) "
                           "if fully correlated",
            "value_interval_seconds": [
                summary["mean"] - mean_uncertainty,
                summary["mean"] + mean_uncertainty],
        }
        if mean_uncertainty > 0 and summary["mean"] > 0 and \
                mean_uncertainty / summary["mean"] > 0.25:
            warnings.append(
                "clock uncertainty exceeds 25% of the measured mean; "
                "the value should not be quoted without its interval")
    else:
        clock = {
            "status": "unknown" if not known else "partial",
            "per_record_seconds": uncertainties,
            "mean_uncertainty_seconds": None,
            "reason": "clock uncertainty was not recorded for "
                      f"{len(uncertainties) - len(known)} of "
                      f"{len(uncertainties)} usable records; unknown "
                      "is reported, not treated as a perfect clock",
        }
        warnings.append(clock["reason"])
    return _metric(
        name, data_kind=kind, value=summary["mean"],
        sample_count=len(durations), excluded_count=excluded,
        evidence_refs=refs, warnings=warnings,
        median=summary["median"], p95=summary["percentiles"]["95"],
        min=summary["min"], max=summary["max"],
        sample_sd=summary["sample_sd"],
        mean_ci=summary["mean_ci"],
        outliers=summary["outliers"]["outliers"],
        clock_uncertainty=clock)


def mttd(records: Any, *, data_kind: str,
         clock_uncertainty_seconds: float | None = None) -> dict:
    return _time_metric(
        "mttd", records, data_kind=data_kind,
        seconds_field="detection_seconds",
        start_fields=("event_at", "occurred_at", "started_at"),
        end_fields=("detected_at", "alert_at", "first_alert_at"),
        clock_uncertainty_seconds=clock_uncertainty_seconds)


def mean_time_to_investigate(records: Any, *, data_kind: str,
                             clock_uncertainty_seconds: float | None = None
                             ) -> dict:
    return _time_metric(
        "mean_time_to_investigate", records, data_kind=data_kind,
        seconds_field="investigation_seconds",
        start_fields=("detected_at", "alert_at", "investigation_started_at"),
        end_fields=("investigated_at", "investigation_complete_at",
                    "investigation_completed_at"),
        clock_uncertainty_seconds=clock_uncertainty_seconds)


def mttr(records: Any, *, data_kind: str,
         clock_uncertainty_seconds: float | None = None) -> dict:
    return _time_metric(
        "mttr", records, data_kind=data_kind,
        seconds_field="response_seconds",
        start_fields=("detected_at", "alert_at", "first_alert_at"),
        end_fields=("responded_at", "response_at", "acknowledged_at"),
        clock_uncertainty_seconds=clock_uncertainty_seconds)


def recovery_time(records: Any, *, data_kind: str,
                  clock_uncertainty_seconds: float | None = None) -> dict:
    return _time_metric(
        "recovery_time", records, data_kind=data_kind,
        seconds_field="recovery_seconds",
        start_fields=("incident_at", "detected_at", "started_at"),
        end_fields=("recovered_at", "restored_at", "resolved_at"),
        clock_uncertainty_seconds=clock_uncertainty_seconds)


def twin_sync_latency(records: Any, *, data_kind: str,
                      clock_uncertainty_seconds: float | None = None
                      ) -> dict:
    return _time_metric(
        "twin_sync_latency", records, data_kind=data_kind,
        seconds_field="sync_latency_seconds",
        start_fields=("source_changed_at", "changed_at", "event_at"),
        end_fields=("twin_updated_at", "synced_at", "reflected_at"),
        clock_uncertainty_seconds=clock_uncertainty_seconds)


# -- reconstruction / twin / evidence / controls --------------------------------


def reconstruction_accuracy(found_edges: Any, truth_edges: Any, *,
                            data_kind: str) -> dict:
    kind = require_data_kind(data_kind)
    if found_edges is None or truth_edges is None:
        return _metric(
            "reconstruction_accuracy", data_kind=kind, value=None,
            undefined_reason="reconstruction and ground-truth edges "
                             "are both required",
            sample_count=0)
    raw = _rm.reconstruction_accuracy(found_edges, truth_edges,
                                      data_kind=kind)
    return _metric(
        "reconstruction_accuracy", data_kind=kind,
        value=raw["accuracy"]["value"],
        undefined_reason=raw["accuracy"]["undefined_reason"],
        numerator=len(raw["matched"]),
        denominator=None,
        sample_count=len(raw["matched"]) + len(raw["missing"]),
        precision=raw["precision"]["value"],
        recall=raw["recall"]["value"],
        matched=raw["matched"], missing=raw["missing"],
        extra=raw["extra"])


def twin_state_accuracy(twin_state: Any, ground_truth: Any, *,
                        data_kind: str) -> dict:
    kind = require_data_kind(data_kind)
    if twin_state is None or ground_truth is None:
        return _metric(
            "twin_state_accuracy", data_kind=kind, value=None,
            undefined_reason="twin state and ground truth are both "
                             "required",
            sample_count=0)
    raw = _rm.twin_sync_accuracy(twin_state, ground_truth, data_kind=kind)
    edges = raw["edges"]
    edge_value = (edges["accuracy"]["value"]
                  if isinstance(edges, dict) and "accuracy" in edges
                  else None)
    return _metric(
        "twin_state_accuracy", data_kind=kind,
        value=raw["accuracy"]["value"],
        undefined_reason=raw["accuracy"]["undefined_reason"],
        numerator=len(raw["matched"]),
        sample_count=len(raw["matched"]) + len(raw["missing"]),
        precision=raw["precision"]["value"],
        recall=raw["recall"]["value"],
        matched_roles=raw["matched"], missing_roles=raw["missing"],
        extra_roles=raw["extra"],
        edge_accuracy=edge_value,
        edge_undefined_reason=(edges.get("undefined_reason")
                               if edge_value is None else None))


def evidence_traceability(records: Any, *, data_kind: str,
                          known_evidence_ids: Any = None) -> dict:
    """Fraction of claims carrying a (resolvable) evidence reference."""
    kind = require_data_kind(data_kind)
    rows = _records(records, "evidence_records")
    known = None
    if known_evidence_ids is not None:
        known = {str(v) for v in known_evidence_ids}
    traceable, untraceable, broken = [], [], []
    for index, record in enumerate(rows):
        refs = record.get("evidence_refs", record.get("evidence_ids"))
        if isinstance(refs, (str, int)):
            refs = [refs]
        if not isinstance(refs, (list, tuple)):
            refs = []
        ref_strs = [str(r) for r in refs if str(r).strip()]
        claim_ref = _ref(record, index)
        if not ref_strs:
            untraceable.append(claim_ref)
        elif known is not None and not any(r in known for r in ref_strs):
            untraceable.append(claim_ref)
            broken.append({"claim": claim_ref, "unresolved_refs": ref_strs})
        else:
            traceable.append(claim_ref)
    warnings = []
    if known is None and rows:
        warnings.append(
            "no known_evidence_ids supplied: a claim counted as "
            "traceable merely for carrying a reference; resolvability "
            "was not checked")
    if not rows:
        return _metric(
            "evidence_traceability", data_kind=kind, value=None,
            undefined_reason="no evidence/claim records supplied",
            numerator=0, denominator=0, sample_count=0)
    return _metric(
        "evidence_traceability", data_kind=kind,
        value=len(traceable) / len(rows),
        numerator=len(traceable), denominator=len(rows),
        sample_count=len(rows), evidence_refs=traceable,
        warnings=warnings,
        untraceable_claims=untraceable, broken_references=broken,
        resolvability_checked=known is not None)


def defensive_effectiveness(records: Any, *, data_kind: str) -> dict:
    kind = require_data_kind(data_kind)
    rows = _records(records, "control_records")
    if not rows:
        return _metric(
            "defensive_effectiveness", data_kind=kind, value=None,
            undefined_reason="no control test records supplied",
            numerator=0, denominator=0, sample_count=0)
    raw = _rm.control_effectiveness(rows, data_kind=kind)
    refs = [str(r.get("control_id") or r.get("id") or _ref(r, i))
            for i, r in enumerate(rows)]
    return _metric(
        "defensive_effectiveness", data_kind=kind,
        value=raw["effectiveness"]["value"],
        undefined_reason=raw["effectiveness"]["undefined_reason"],
        numerator=raw["effective"], denominator=raw["tested"],
        sample_count=len(rows), evidence_refs=refs,
        per_control={name: sub["value"]
                     for name, sub in raw["per_control"].items()})


# -- resources / throughput / storage -------------------------------------------


def _resource_metric(name: str, samples: Any, *, data_kind: str,
                     fields: tuple[str, ...]) -> dict:
    kind = require_data_kind(data_kind)
    rows = _records(samples, "resource_samples")
    values, refs, excluded = [], [], 0
    for index, row in enumerate(rows):
        value = next((row[f] for f in fields if f in row), None)
        usable = _finite_nonnegative(value)
        if usable is None:
            excluded += 1
        else:
            values.append(usable)
            refs.append(_ref(row, index))
    if not values:
        return _metric(
            name, data_kind=kind, value=None,
            undefined_reason=f"no usable {fields[0]} values in the "
                             "supplied resource samples",
            sample_count=0, excluded_count=excluded)
    summary = describe(values)
    return _metric(
        name, data_kind=kind, value=summary["mean"],
        sample_count=len(values), excluded_count=excluded,
        evidence_refs=refs, median=summary["median"],
        p95=summary["percentiles"]["95"], max=summary["max"],
        sample_sd=summary["sample_sd"], mean_ci=summary["mean_ci"])


def cpu_use(samples: Any, *, data_kind: str) -> dict:
    return _resource_metric("cpu_percent", samples, data_kind=data_kind,
                            fields=("cpu_percent",))


def memory_use(samples: Any, *, data_kind: str) -> dict:
    return _resource_metric("memory_mb", samples, data_kind=data_kind,
                            fields=("memory_mb", "rss_mb"))


def throughput(runs: Any, *, data_kind: str) -> dict:
    kind = require_data_kind(data_kind)
    rows = _records(runs, "throughput_runs")
    per_run, refs, excluded = [], [], 0
    total_records = 0.0
    total_duration = 0.0
    for index, row in enumerate(rows):
        size = next((row[k] for k in ("records_processed",
                                       "dataset_size", "record_count")
                     if k in row), None)
        duration = _finite_nonnegative(row.get("duration_seconds"))
        if isinstance(size, bool) or not isinstance(size, (int, float)) \
                or not math.isfinite(size) or size < 0 \
                or duration is None or duration == 0:
            excluded += 1
            per_run.append({"run": _ref(row, index), "value": None,
                            "undefined_reason":
                                "needs records_processed >= 0 and "
                                "duration_seconds > 0"})
            continue
        per_run.append({"run": _ref(row, index),
                        "value": size / duration,
                        "records_processed": size,
                        "duration_seconds": duration})
        refs.append(_ref(row, index))
        total_records += size
        total_duration += duration
    if total_duration == 0:
        return _metric(
            "throughput", data_kind=kind, value=None,
            undefined_reason="no usable throughput runs (each needs "
                             "records_processed and duration_seconds "
                             "> 0)",
            sample_count=0, excluded_count=excluded, per_run=per_run)
    return _metric(
        "throughput", data_kind=kind,
        value=total_records / total_duration,
        numerator=total_records, denominator=total_duration,
        sample_count=len(refs), excluded_count=excluded,
        evidence_refs=refs, per_run=per_run,
        aggregation="total records / total duration (duration-"
                    "weighted), not the mean of per-run rates")


def storage_use(records: Any, *, data_kind: str) -> dict:
    kind = require_data_kind(data_kind)
    rows = _records(records, "storage_records")
    values, refs, excluded = [], [], 0
    total_records = 0
    have_record_counts = False
    for index, row in enumerate(rows):
        value = next((row[f] for f in ("storage_bytes", "bytes_used",
                                        "size_bytes") if f in row), None)
        usable = _finite_nonnegative(value)
        if usable is None:
            excluded += 1
            continue
        values.append(usable)
        refs.append(_ref(row, index))
        count = row.get("record_count")
        if isinstance(count, int) and not isinstance(count, bool) \
                and count > 0:
            total_records += count
            have_record_counts = True
    if not values:
        return _metric(
            "storage_bytes", data_kind=kind, value=None,
            undefined_reason="no usable storage_bytes values in the "
                             "supplied storage records",
            sample_count=0, excluded_count=excluded)
    total = math.fsum(values)
    return _metric(
        "storage_bytes", data_kind=kind, value=total,
        sample_count=len(values), excluded_count=excluded,
        evidence_refs=refs,
        mean_bytes_per_record_set=total / len(values),
        total_mb=total / (1024 * 1024),
        bytes_per_stored_record=(total / total_records
                                 if have_record_counts else None),
        bytes_per_stored_record_undefined_reason=(
            None if have_record_counts else
            "no record_count supplied, so bytes per stored record "
            "is undefined"))


# -- one-call bundle --------------------------------------------------------------


def measure_all(bundle: Any, *, data_kind: str,
                clock_uncertainty_seconds: float | None = None) -> dict:
    """Compute every defined metric the bundle supports.

    Bundle keys (all optional; absent ones yield unavailable metrics
    with reasons, never zeros): ``detection_records``,
    ``incident_records`` (time metrics; falls back to
    detection_records), ``reconstruction`` + ``reconstruction_truth``,
    ``evidence_records`` (+ ``known_evidence_ids``), ``twin_records``,
    ``twin_state`` + ``twin_truth``, ``control_records``,
    ``resource_samples``, ``throughput_runs``, ``storage_records``.
    """
    kind = require_data_kind(data_kind)
    if not isinstance(bundle, dict):
        raise ValueError("bundle must be an object of supplied records")
    detection = bundle.get("detection_records")
    incidents = bundle.get("incident_records", detection)
    metrics: dict[str, dict] = {}
    metrics.update(detection_quality(detection, data_kind=kind))
    for name, func in (("mttd", mttd),
                       ("mean_time_to_investigate",
                        mean_time_to_investigate),
                       ("mttr", mttr),
                       ("recovery_time", recovery_time)):
        metrics[name] = func(
            incidents, data_kind=kind,
            clock_uncertainty_seconds=clock_uncertainty_seconds)
    metrics["reconstruction_accuracy"] = reconstruction_accuracy(
        bundle.get("reconstruction"), bundle.get("reconstruction_truth"),
        data_kind=kind)
    metrics["evidence_traceability"] = evidence_traceability(
        bundle.get("evidence_records"), data_kind=kind,
        known_evidence_ids=bundle.get("known_evidence_ids"))
    metrics["twin_sync_latency"] = twin_sync_latency(
        bundle.get("twin_records"), data_kind=kind,
        clock_uncertainty_seconds=clock_uncertainty_seconds)
    metrics["twin_state_accuracy"] = twin_state_accuracy(
        bundle.get("twin_state"), bundle.get("twin_truth"),
        data_kind=kind)
    metrics["defensive_effectiveness"] = defensive_effectiveness(
        bundle.get("control_records"), data_kind=kind)
    metrics["cpu_percent"] = cpu_use(bundle.get("resource_samples"),
                                     data_kind=kind)
    metrics["memory_mb"] = memory_use(bundle.get("resource_samples"),
                                      data_kind=kind)
    metrics["throughput"] = throughput(bundle.get("throughput_runs"),
                                       data_kind=kind)
    metrics["storage_bytes"] = storage_use(
        bundle.get("storage_records"), data_kind=kind)
    unavailable = [name for name, m in metrics.items()
                   if m["status"] == "unavailable"]
    return {
        "data_kind": kind,
        "metrics": metrics,
        "definitions": METRIC_DEFINITIONS,
        "available_count": len(metrics) - len(unavailable),
        "unavailable": unavailable,
        "note": "unavailable metrics are None with a reason; they "
                "must not be read or plotted as zero",
    }


__all__ = [
    "METRIC_DEFINITIONS", "TIME_METRICS",
    "detection_quality", "mttd", "mean_time_to_investigate", "mttr",
    "recovery_time", "twin_sync_latency", "reconstruction_accuracy",
    "twin_state_accuracy", "evidence_traceability",
    "defensive_effectiveness", "cpu_use", "memory_use", "throughput",
    "storage_use", "measure_all",
]
