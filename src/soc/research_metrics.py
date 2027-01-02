"""Research metrics computed only from supplied records.

Every public function requires ``data_kind`` (``"lab"`` or
``"synthetic"``) and stamps it on the result, so a synthetic number
can never be quoted as a lab measurement. Nothing here generates
data, runs rules, or fills in a missing value: a rate whose
denominator is zero, and a mean with no usable samples, come back
as ``value: None`` with an explicit ``undefined_reason``. That is
deliberately unlike older helpers that reported an undefined rate
as ``0.0``, which reads as "measured and bad" instead of "not
measurable from what was supplied".

Metric shape (rates and means alike)::

    {"value": float | None, "unit": str,
     "numerator": ..., "denominator": ...,
     "undefined_reason": str | None, "data_kind": "lab"|"synthetic"}

Standard library only, offline. All example data is fictional.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import statistics
from datetime import datetime, timezone
from typing import Any, Iterable

DATA_KINDS = ("lab", "synthetic")
_DATA_LABELS = {
    "lab": "lab data (measured in the physical lab)",
    "synthetic": "synthetic data (not a lab measurement)",
}
_HEX64 = set("0123456789abcdef")


# -- labelling and metric primitives ---------------------------------------


def require_data_kind(data_kind: Any) -> str:
    """Validate the mandatory lab/synthetic label; return it."""
    if data_kind not in DATA_KINDS:
        raise ValueError(
            "data_kind is mandatory and must be 'lab' or 'synthetic', "
            f"got {data_kind!r}; unlabelled results are not produced"
        )
    return data_kind


def _labelled(data_kind: str, **fields: Any) -> dict:
    return {
        "data_kind": data_kind,
        "data_label": _DATA_LABELS[data_kind],
        **fields,
    }


def rate_metric(
    numerator: float,
    denominator: float,
    *,
    data_kind: str,
    unit: str = "ratio",
    undefined_reason: str | None = None,
) -> dict:
    """One rate; zero denominator is None + reason, never 0.0."""
    kind = require_data_kind(data_kind)
    for name, value in (("numerator", numerator),
                        ("denominator", denominator)):
        if isinstance(value, bool) or not isinstance(value, (int, float)) \
                or not math.isfinite(value) or value < 0:
            raise ValueError(f"{name} must be a finite number >= 0")
    if denominator == 0:
        return _labelled(
            kind, value=None, unit=unit,
            numerator=numerator, denominator=denominator,
            undefined_reason=undefined_reason or (
                "denominator is zero: no supplied records could "
                "produce this rate"),
        )
    return _labelled(
        kind, value=round(numerator / denominator, 4), unit=unit,
        numerator=numerator, denominator=denominator,
        undefined_reason=None,
    )


def _count(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field} must be an integer >= 0")
    return value


def _records(value: Any, field: str = "records") -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{field} must be a list of record objects")
    records = list(value)
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"{field}[{index}] must be an object")
    return records


def _p95(values: list[float]) -> float:
    rank = max(1, math.ceil(0.95 * len(values)))  # nearest-rank
    return values[rank - 1]


def _summary(values: list[float], *, data_kind: str, unit: str,
             excluded: int = 0, empty_reason: str) -> dict:
    """Mean/median/p95 summary; empty input is None + reason."""
    kind = require_data_kind(data_kind)
    clean = sorted(values)
    if not clean:
        return _labelled(
            kind, value=None, unit=unit, median=None, p95=None,
            min=None, max=None, sample_count=0,
            excluded_count=excluded, undefined_reason=empty_reason,
        )
    return _labelled(
        kind,
        value=round(statistics.fmean(clean), 4),
        unit=unit,
        median=round(statistics.median(clean), 4),
        p95=round(_p95(clean), 4),
        min=round(clean[0], 4),
        max=round(clean[-1], 4),
        sample_count=len(clean),
        excluded_count=excluded,
        undefined_reason=None,
    )


# -- detection quality -------------------------------------------------------


def confusion_metrics(tp: int, fp: int, fn: int, tn: int,
                      *, data_kind: str) -> dict:
    """Precision/recall/FP/FN rates etc. from confusion counts."""
    kind = require_data_kind(data_kind)
    tp, fp, fn, tn = (_count(tp, "tp"), _count(fp, "fp"),
                      _count(fn, "fn"), _count(tn, "tn"))

    def rate(num: int, den: int, reason: str) -> dict:
        return rate_metric(num, den, data_kind=kind,
                           undefined_reason=reason)

    precision = rate(tp, tp + fp,
                     "no positive detections supplied (tp + fp = 0), "
                     "so precision is undefined")
    recall = rate(tp, tp + fn,
                  "no actual positives supplied (tp + fn = 0), "
                  "so recall is undefined")
    if precision["value"] is None or recall["value"] is None:
        f1 = _labelled(
            kind, value=None, unit="ratio",
            numerator=None, denominator=None,
            undefined_reason="F1 needs both precision and recall; "
                             "at least one is undefined (see above)",
        )
    elif precision["value"] + recall["value"] == 0:
        f1 = _labelled(kind, value=0.0, unit="ratio", numerator=0,
                       denominator=2, undefined_reason=None)
    else:
        p, r = precision["value"], recall["value"]
        f1 = _labelled(kind, value=round(2 * p * r / (p + r), 4),
                       unit="ratio", numerator=None, denominator=None,
                       undefined_reason=None)
    return _labelled(
        kind,
        counts={"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "total": tp + fp + fn + tn},
        precision=precision,
        recall=recall,
        false_positive_rate=rate(
            fp, fp + tn,
            "no actual negatives supplied (fp + tn = 0), so the "
            "false-positive rate is undefined"),
        false_negative_rate=rate(
            fn, fn + tp,
            "no actual positives supplied (fn + tp = 0), so the "
            "false-negative rate is undefined"),
        specificity=rate(
            tn, tn + fp,
            "no actual negatives supplied (tn + fp = 0), so "
            "specificity is undefined"),
        accuracy=rate(
            tp + tn, tp + fp + fn + tn,
            "no labelled records supplied, so accuracy is undefined"),
        f1=f1,
    )


def _bool_field(record: dict, names: tuple[str, ...]) -> bool | None:
    for name in names:
        value = record.get(name)
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in (
                "positive", "negative", "detected", "missed",
                "true", "false", "yes", "no"):
            return value.strip().lower() in (
                "positive", "detected", "true", "yes")
    return None


def confusion_counts(records: Any) -> dict:
    """TP/FP/FN/TN from labelled records.

    Each record needs an actual label (``label``/``actual``/
    ``expected``: bool or "positive"/"negative") and a detection
    outcome (``detected``/``predicted``/``fired``), or an explicit
    ``outcome`` of "tp"/"fp"/"fn"/"tn". Unusable records raise:
    silently dropping them would flatter the metrics.
    """
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for index, record in enumerate(_records(records)):
        outcome = record.get("outcome")
        if isinstance(outcome, str) and outcome.lower() in counts:
            counts[outcome.lower()] += 1
            continue
        actual = _bool_field(record, ("label", "actual", "expected",
                                      "is_positive"))
        detected = _bool_field(record, ("detected", "predicted",
                                        "fired", "alerted"))
        if actual is None or detected is None:
            raise ValueError(
                f"records[{index}] needs a label/actual and a "
                "detected/predicted outcome, or outcome tp/fp/fn/tn"
            )
        counts["tp" if actual and detected else
               "fn" if actual else
               "fp" if detected else "tn"] += 1
    return counts


# -- times: MTTD, MTTR, recovery ----------------------------------------------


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
    return moment if moment.tzinfo else moment.replace(
        tzinfo=timezone.utc)


def _durations(records: list[dict], seconds_field: str,
               start_fields: tuple[str, ...],
               end_fields: tuple[str, ...]) -> tuple[list[float], int]:
    """(usable durations in seconds, excluded count).

    A duration comes from ``seconds_field`` when present, else from
    an end-minus-start timestamp pair. Missing, unparseable or
    negative values are excluded and counted, never guessed.
    """
    values: list[float] = []
    excluded = 0
    for record in records:
        direct = record.get(seconds_field)
        if isinstance(direct, (int, float)) \
                and not isinstance(direct, bool) \
                and math.isfinite(direct):
            if direct >= 0:
                values.append(float(direct))
            else:
                excluded += 1
            continue
        start = next((_parse_time(record.get(f)) for f in start_fields
                      if _parse_time(record.get(f)) is not None), None)
        end = next((_parse_time(record.get(f)) for f in end_fields
                    if _parse_time(record.get(f)) is not None), None)
        if start is None or end is None:
            excluded += 1
            continue
        delta = (end - start).total_seconds()
        if delta < 0:
            excluded += 1
        else:
            values.append(delta)
    return values, excluded


def _time_metric(records: Any, *, data_kind: str, seconds_field: str,
                 start_fields: tuple[str, ...],
                 end_fields: tuple[str, ...], what: str) -> dict:
    kind = require_data_kind(data_kind)
    if isinstance(records, (list, tuple)) and records and all(
            isinstance(v, (int, float)) and not isinstance(v, bool)
            for v in records):
        values = [float(v) for v in records if math.isfinite(v) and v >= 0]
        excluded = len(records) - len(values)
    else:
        values, excluded = _durations(
            _records(records), seconds_field, start_fields, end_fields)
    result = _summary(
        values, data_kind=kind, unit="seconds", excluded=excluded,
        empty_reason=f"no usable {what} durations in the supplied "
                     "records (missing, unparseable or negative "
                     "values are excluded, not estimated)")
    result["mean_seconds"] = result["value"]
    result["median_seconds"] = result["median"]
    result["p95_seconds"] = result["p95"]
    return result


def mttd(records: Any, *, data_kind: str) -> dict:
    """Mean time to detect: event_at -> detected_at (or
    ``detection_seconds``), from supplied records only."""
    return _time_metric(
        records, data_kind=data_kind, seconds_field="detection_seconds",
        start_fields=("event_at", "occurred_at", "started_at"),
        end_fields=("detected_at", "alert_at", "first_alert_at"),
        what="time-to-detect")


def mttr(records: Any, *, data_kind: str) -> dict:
    """Mean time to respond: detected_at -> responded_at (or
    ``response_seconds``)."""
    return _time_metric(
        records, data_kind=data_kind, seconds_field="response_seconds",
        start_fields=("detected_at", "alert_at", "first_alert_at"),
        end_fields=("responded_at", "response_at", "acknowledged_at"),
        what="time-to-respond")


def recovery_time(records: Any, *, data_kind: str) -> dict:
    """Mean recovery time: detected_at/incident_at -> recovered_at
    (or ``recovery_seconds``)."""
    return _time_metric(
        records, data_kind=data_kind, seconds_field="recovery_seconds",
        start_fields=("incident_at", "detected_at", "started_at"),
        end_fields=("recovered_at", "restored_at", "resolved_at"),
        what="recovery")


def detection_metrics(records: Any, *, data_kind: str) -> dict:
    """Confusion rates + MTTD + MTTR + recovery for labelled records."""
    kind = require_data_kind(data_kind)
    rows = _records(records)
    counts = confusion_counts(rows)
    return _labelled(
        kind,
        record_count=len(rows),
        **{k: v for k, v in
           confusion_metrics(**counts, data_kind=kind).items()
           if k not in ("data_kind", "data_label")},
        mttd=mttd(rows, data_kind=kind),
        mttr=mttr(rows, data_kind=kind),
        recovery_time=recovery_time(rows, data_kind=kind),
    )


# -- coverage, reconstruction, twin sync, controls ----------------------------


def coverage_metrics(records: Any = None, *, data_kind: str,
                     covered: int | None = None,
                     total: int | None = None) -> dict:
    """Coverage overall and per technique/group.

    Either pass records with ``covered`` (bool) and optional
    ``technique``/``group``, or explicit ``covered=``/``total=``.
    """
    kind = require_data_kind(data_kind)
    per_group: dict[str, dict] = {}
    if records is not None:
        rows = _records(records)
        covered_count = 0
        groups: dict[str, list[int]] = {}
        for index, record in enumerate(rows):
            flag = record.get("covered", record.get("detected"))
            if not isinstance(flag, bool):
                raise ValueError(
                    f"records[{index}] needs a boolean 'covered'")
            covered_count += int(flag)
            group = record.get("technique") or record.get("group")
            if isinstance(group, str) and group.strip():
                bucket = groups.setdefault(group.strip(), [0, 0])
                bucket[0] += int(flag)
                bucket[1] += 1
        total_count = len(rows)
        per_group = {
            name: rate_metric(
                c, t, data_kind=kind,
                undefined_reason=f"no supplied records for {name!r}")
            for name, (c, t) in sorted(groups.items())
        }
    elif covered is not None and total is not None:
        covered_count, total_count = _count(covered, "covered"), \
            _count(total, "total")
        if covered_count > total_count:
            raise ValueError("covered cannot exceed total")
    else:
        raise ValueError(
            "coverage_metrics needs records or covered= and total=")
    return _labelled(
        kind,
        coverage=rate_metric(
            covered_count, total_count, data_kind=kind,
            undefined_reason="no coverage records supplied (total "
                             "is zero), so coverage is undefined"),
        covered=covered_count,
        total=total_count,
        per_technique=per_group,
    )


def _edge_set(edges: Any) -> tuple[set[tuple[str, str]], int]:
    """(unique (source, target) edges, raw count incl. duplicates)."""
    if edges is None:
        return set(), 0
    if isinstance(edges, dict):
        for key in ("edges", "active_edges", "links", "connections"):
            if isinstance(edges.get(key), (list, tuple)):
                edges = edges[key]
                break
        else:
            edges = []
    if not isinstance(edges, (list, tuple)):
        raise ValueError("edges must be a list of [source, target] "
                         "pairs or {source, target} objects")
    found: set[tuple[str, str]] = set()
    for edge in edges:
        if isinstance(edge, (list, tuple)) and len(edge) == 2:
            source, target = edge
        elif isinstance(edge, dict):
            source = edge.get("source_role") or edge.get("source") \
                or edge.get("from_role") or edge.get("from")
            target = edge.get("target_role") or edge.get("target") \
                or edge.get("destination_role") or edge.get("to")
        else:
            continue
        if isinstance(source, str) and isinstance(target, str):
            found.add((source, target))
    return found, len(edges)


def _set_accuracy(found: set, truth: set, raw_found: int,
                  *, data_kind: str, noun: str) -> dict:
    kind = require_data_kind(data_kind)
    matched = found & truth
    precision = rate_metric(
        len(matched), raw_found, data_kind=kind,
        undefined_reason=f"no {noun} were reported, so precision "
                         "is undefined (not reported is not the "
                         "same as reported wrong)")
    recall = rate_metric(
        len(matched), len(truth), data_kind=kind,
        undefined_reason=f"ground truth contains no {noun}, so "
                         "recall is undefined")
    if precision["value"] is None or recall["value"] is None:
        accuracy = _labelled(
            kind, value=None, unit="ratio", numerator=None,
            denominator=None,
            undefined_reason="accuracy (F1) needs precision and "
                             "recall; at least one is undefined")
    elif precision["value"] + recall["value"] == 0:
        accuracy = _labelled(kind, value=0.0, unit="ratio",
                             numerator=0, denominator=2,
                             undefined_reason=None)
    else:
        p, r = precision["value"], recall["value"]
        accuracy = _labelled(
            kind, value=round(2 * p * r / (p + r), 4), unit="ratio",
            numerator=None, denominator=None, undefined_reason=None)
    return _labelled(
        kind, accuracy=accuracy, precision=precision, recall=recall,
        matched=sorted(list(item) if isinstance(item, tuple) else item
                       for item in matched),
        missing=sorted(list(item) if isinstance(item, tuple) else item
                       for item in truth - found),
        extra=sorted(list(item) if isinstance(item, tuple) else item
                     for item in found - truth),
    )


def reconstruction_accuracy(found_edges: Any, truth_edges: Any,
                            *, data_kind: str) -> dict:
    """Edge precision/recall/F1 of a reconstruction vs ground truth.

    Precision is over every edge returned, duplicates included, so
    repeating an edge cannot flatter the score.
    """
    kind = require_data_kind(data_kind)
    found, raw = _edge_set(found_edges)
    truth, _ = _edge_set(truth_edges)
    return _set_accuracy(found, truth, raw, data_kind=kind,
                         noun="reconstruction edges")


def _role_set(value: Any) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, (list, tuple, set)):
        return {str(item) for item in value
                if isinstance(item, str) and item.strip()}
    if isinstance(value, dict):
        roles: set[str] = set()
        for key in ("roles", "asset_roles", "affected_roles"):
            item = value.get(key)
            if isinstance(item, dict):
                roles.update(str(k) for k in item)
            elif isinstance(item, (list, tuple, set)):
                roles.update(_role_set(list(item)))
        for key in ("assets", "nodes", "machines", "hosts"):
            for item in value.get(key) or []:
                if isinstance(item, dict) and isinstance(
                        item.get("role"), str):
                    roles.add(item["role"])
        return roles
    raise ValueError("roles must be a list of names or a state object")


def twin_sync_accuracy(twin_state: Any, ground_truth: Any,
                       *, data_kind: str) -> dict:
    """How well a twin state matches known roles (and edges if given)."""
    kind = require_data_kind(data_kind)
    found_roles, truth_roles = _role_set(twin_state), _role_set(ground_truth)
    result = _set_accuracy(found_roles, truth_roles, len(found_roles),
                           data_kind=kind, noun="twin roles")
    truth_edges = ground_truth.get("edges") \
        if isinstance(ground_truth, dict) else None
    found_edges = twin_state.get("edges") \
        if isinstance(twin_state, dict) else None
    if found_edges is None and truth_edges is None:
        result["edges"] = _labelled(
            kind, value=None, undefined_reason=(
                "neither twin state nor ground truth supplied "
                "edges, so edge sync accuracy is undefined"))
    else:
        result["edges"] = reconstruction_accuracy(
            found_edges or [], truth_edges or [], data_kind=kind)
    return result


def control_effectiveness(records: Any, *, data_kind: str) -> dict:
    """Effective/tested controls, overall and per control.

    Records: ``{control_id, tested: bool, effective: bool}`` or
    counts ``{control_id, tests, effective_count}``. An untested
    control is undefined, not 0% effective.
    """
    kind = require_data_kind(data_kind)
    per_control: dict[str, dict] = {}
    effective_total = tested_total = 0
    for index, record in enumerate(_records(records)):
        control_id = record.get("control_id") or record.get("id") \
            or record.get("name")
        if not isinstance(control_id, str) or not control_id.strip():
            raise ValueError(f"records[{index}] needs a control_id")
        if "tests" in record or "effective_count" in record:
            tested = _count(record.get("tests", 0), "tests")
            effective = _count(record.get("effective_count", 0),
                               "effective_count")
            if effective > tested:
                raise ValueError(
                    f"records[{index}]: effective_count exceeds tests")
        else:
            tested = 1 if record.get("tested") is True else 0
            effective = 1 if tested and record.get("effective") is True \
                else 0
            if record.get("effective") is True and not tested:
                raise ValueError(
                    f"records[{index}]: a control cannot be "
                    "effective without being tested")
        bucket = per_control.setdefault(
            control_id.strip(), {"effective": 0, "tested": 0})
        bucket["effective"] += effective
        bucket["tested"] += tested
        effective_total += effective
        tested_total += tested
    return _labelled(
        kind,
        effectiveness=rate_metric(
            effective_total, tested_total, data_kind=kind,
            undefined_reason="no controls were tested in the "
                             "supplied records, so effectiveness "
                             "is undefined"),
        effective=effective_total,
        tested=tested_total,
        per_control={
            name: rate_metric(
                bucket["effective"], bucket["tested"], data_kind=kind,
                undefined_reason=f"control {name!r} was not tested, "
                                 "so its effectiveness is undefined")
            for name, bucket in sorted(per_control.items())
        },
    )


# -- resources and scalability ------------------------------------------------


def resource_use_summary(samples: Any, *, data_kind: str) -> dict:
    """CPU/memory/duration summaries from supplied samples only.

    Sample fields read when present: ``cpu_percent``,
    ``memory_mb`` (or ``rss_mb``), ``duration_seconds`` (or
    ``latency_ms``). A field nobody supplied is None + reason.
    """
    kind = require_data_kind(data_kind)
    rows = _records(samples, "samples")
    fields = {
        "cpu_percent": ("cpu_percent", "%"),
        "memory_mb": ("memory_mb", "MB"),
        "duration_seconds": ("duration_seconds", "seconds"),
    }
    result: dict[str, Any] = _labelled(kind, sample_count=len(rows))
    for name, (field, unit) in fields.items():
        aliases = {"memory_mb": ("memory_mb", "rss_mb"),
                   "duration_seconds": ("duration_seconds",)}.get(
                       name, (field,))
        values, excluded = [], 0
        for row in rows:
            value = next((row[a] for a in aliases if a in row), None)
            if name == "duration_seconds" and value is None \
                    and isinstance(row.get("latency_ms"), (int, float)):
                value = row["latency_ms"] / 1000.0
            if isinstance(value, (int, float)) \
                    and not isinstance(value, bool) \
                    and math.isfinite(value) and value >= 0:
                values.append(float(value))
            else:
                excluded += 1
        result[name] = _summary(
            values, data_kind=kind, unit=unit, excluded=excluded,
            empty_reason=f"no usable {name} values in the supplied "
                         "samples")
    return result


def scalability_summary(runs: Any, *, data_kind: str) -> dict:
    """Throughput/scaling across supplied runs of different sizes.

    Runs: ``{records_processed|dataset_size|size, duration_seconds,
    memory_mb?}``. Throughput is computed only when duration > 0;
    scaling ratios compare each run with the smallest supplied run.
    With fewer than two distinct sizes, scaling is undefined.
    """
    kind = require_data_kind(data_kind)
    rows = []
    for index, record in enumerate(_records(runs, "runs")):
        size = next((record[k] for k in
                     ("records_processed", "dataset_size", "size",
                      "record_count") if k in record), None)
        if isinstance(size, bool) or not isinstance(size, (int, float)) \
                or not math.isfinite(size) or size <= 0:
            raise ValueError(
                f"runs[{index}] needs a positive records_processed/"
                "dataset_size")
        duration = record.get("duration_seconds")
        if duration is not None and (
                isinstance(duration, bool)
                or not isinstance(duration, (int, float))
                or not math.isfinite(duration) or duration < 0):
            raise ValueError(
                f"runs[{index}].duration_seconds must be a number >= 0")
        throughput = (
            _labelled(kind, value=round(size / duration, 4),
                      unit="records/second", numerator=size,
                      denominator=duration, undefined_reason=None)
            if duration else
            _labelled(kind, value=None, unit="records/second",
                      numerator=size, denominator=duration,
                      undefined_reason="duration is zero or not "
                                       "supplied, so throughput is "
                                       "undefined"))
        memory = record.get("memory_mb", record.get("rss_mb"))
        rows.append({
            "size": size,
            "duration_seconds": duration,
            "throughput": throughput,
            "memory_mb": memory if isinstance(memory, (int, float))
            and not isinstance(memory, bool) else None,
            "data_kind": kind,
        })
    rows.sort(key=lambda row: row["size"])
    distinct = {row["size"] for row in rows}
    if len(distinct) < 2:
        scaling = _labelled(
            kind, value=None, unit="ratio",
            undefined_reason="scaling needs supplied runs at two or "
                             "more distinct sizes")
        ratios: list[dict] = []
    else:
        base = rows[0]
        ratios = []
        for row in rows:
            size_ratio = row["size"] / base["size"]
            if base["duration_seconds"] and row["duration_seconds"]:
                time_ratio = row["duration_seconds"] / \
                    base["duration_seconds"]
                efficiency = round(size_ratio / time_ratio, 4) \
                    if time_ratio else None
            else:
                time_ratio, efficiency = None, None
            ratios.append({
                "size": row["size"],
                "size_ratio_vs_smallest": round(size_ratio, 4),
                "duration_ratio_vs_smallest": (
                    round(time_ratio, 4) if time_ratio is not None
                    else None),
                "scaling_efficiency": efficiency,
                "undefined_reason": None if efficiency is not None
                else "duration missing or zero for this run or the "
                     "smallest run",
                "data_kind": kind,
            })
        scaling = _labelled(
            kind, value=ratios[-1]["scaling_efficiency"], unit="ratio",
            undefined_reason=ratios[-1]["undefined_reason"],
            note="scaling_efficiency of the largest run vs the "
                 "smallest: 1.0 is linear, below 1.0 is sub-linear")
    return _labelled(kind, runs=rows, run_count=len(rows),
                     scaling=scaling, ratios=ratios)


# -- reproducible experiment record and export --------------------------------


def dataset_hash(records: Any) -> str:
    """SHA-256 of the canonical JSON of the supplied records."""
    rows = _records(records)
    canonical = json.dumps(rows, sort_keys=True,
                           separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _check_hash(value: Any, field: str) -> str:
    if not isinstance(value, str) or len(value) != 64 \
            or any(ch not in _HEX64 for ch in value.lower()):
        raise ValueError(f"{field} must be a 64-character hex SHA-256")
    return value.lower()


def experiment_config(
    *,
    data_kind: str,
    rules: Any,
    dataset: Any = None,
    dataset_hash_value: str | None = None,
    parameters: dict | None = None,
    name: str = "",
    seed: int | None = None,
    recorded_at: str | None = None,
) -> dict:
    """A reproducible experiment record.

    ``rules`` is a non-empty list of versioned references
    ``{"rule_id": ..., "version": ...}`` (a bare rule id is refused:
    an unversioned reference cannot reproduce a run). The dataset
    is pinned by hash: computed from ``dataset`` when supplied,
    else ``dataset_hash_value`` must be given, and the two must
    agree when both are. ``config_id`` hashes the whole record, so
    identical inputs give an identical id; no timestamp is invented
    (``recorded_at`` is stored only when the caller supplies it).
    """
    kind = require_data_kind(data_kind)
    if not isinstance(rules, (list, tuple)) or not rules:
        raise ValueError(
            "rules must be a non-empty list of versioned references "
            "{rule_id, version}")
    rule_refs = []
    seen: set[str] = set()
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ValueError(
                f"rules[{index}] must be {{rule_id, version}}; a bare "
                "rule id is not a reproducible reference")
        rule_id = rule.get("rule_id") or rule.get("id")
        version = rule.get("version")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError(f"rules[{index}] needs a rule_id")
        if version is None or (isinstance(version, str)
                               and not version.strip()):
            raise ValueError(
                f"rules[{index}] ({rule_id!r}) needs a version")
        if rule_id in seen:
            raise ValueError(f"rule {rule_id!r} is referenced twice")
        seen.add(rule_id)
        rule_refs.append({"rule_id": rule_id.strip(),
                          "version": version})
    computed = dataset_hash(dataset) if dataset is not None else None
    supplied = _check_hash(dataset_hash_value, "dataset_hash_value") \
        if dataset_hash_value is not None else None
    if computed is None and supplied is None:
        raise ValueError(
            "pin the dataset: supply dataset (hashed here) or "
            "dataset_hash_value")
    if computed and supplied and computed != supplied:
        raise ValueError(
            "dataset_hash_value does not match the supplied dataset")
    if parameters is not None and not isinstance(parameters, dict):
        raise ValueError("parameters must be an object")
    try:
        json.dumps(parameters or {}, sort_keys=True)
    except (TypeError, ValueError):
        raise ValueError(
            "parameters must be JSON-serializable to be reproducible"
        ) from None
    if seed is not None and (isinstance(seed, bool)
                             or not isinstance(seed, int)):
        raise ValueError("seed must be an integer or None")
    record = _labelled(
        kind,
        name=name.strip() if isinstance(name, str) else "",
        rules=sorted(rule_refs, key=lambda r: r["rule_id"]),
        dataset_hash=computed or supplied,
        dataset_record_count=(len(_records(dataset))
                              if dataset is not None else None),
        parameters=parameters or {},
        seed=seed,
        recorded_at=recorded_at,
    )
    canonical = json.dumps(
        {k: v for k, v in record.items() if k != "recorded_at"},
        sort_keys=True, separators=(",", ":"))
    record["config_id"] = hashlib.sha256(
        canonical.encode("utf-8")).hexdigest()
    return record


def _csv_safe(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        text = json.dumps(value, sort_keys=True, default=str)
    elif isinstance(value, bool):
        text = "true" if value else "false"
    else:
        text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def export_dataset(records: Any, *, data_kind: str,
                   format: str = "json") -> str:
    """Export supplied records as JSON or CSV text.

    The lab/synthetic label travels with the data: a JSON envelope
    field, and a leading ``data_kind`` column in CSV, so an exported
    file cannot lose its provenance.
    """
    kind = require_data_kind(data_kind)
    rows = _records(records)
    fmt = format.lower() if isinstance(format, str) else ""
    if fmt == "json":
        return json.dumps(
            _labelled(kind, record_count=len(rows),
                      dataset_hash=dataset_hash(rows), records=rows),
            indent=2, sort_keys=True, default=str) + "\n"
    if fmt == "csv":
        keys: list[str] = []
        for row in rows:
            for key in row:
                if key not in keys and key != "data_kind":
                    keys.append(key)
        output = io.StringIO()
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow(["data_kind"] + keys)
        for row in rows:
            writer.writerow([kind] + [_csv_safe(row.get(k))
                                       for k in keys])
        return output.getvalue()
    raise ValueError("format must be 'json' or 'csv'")


# -- one-call bundle ----------------------------------------------------------


def compute_research_metrics(bundle: Any, *, data_kind: str,
                             config: dict | None = None) -> dict:
    """Compute every metric the supplied bundle supports.

    Bundle keys (all optional, absent ones are reported as not
    supplied with a reason, never as zero): ``detection_records``,
    ``coverage_records``, ``reconstruction`` + ``reconstruction_truth``,
    ``twin_state`` + ``twin_truth``, ``controls``,
    ``resource_samples``, ``scalability_runs``.
    """
    kind = require_data_kind(data_kind)
    if not isinstance(bundle, dict):
        raise ValueError("bundle must be an object of supplied records")
    if config is not None:
        if not isinstance(config, dict) or "config_id" not in config:
            raise ValueError(
                "config must come from experiment_config()")
        if config.get("data_kind") != kind:
            raise ValueError(
                "config data_kind does not match the metrics "
                "data_kind; lab and synthetic must not be mixed")

    def absent(what: str) -> dict:
        return _labelled(
            kind, value=None,
            undefined_reason=f"no {what} supplied in the bundle")

    result = _labelled(kind, config=config)
    result["detection"] = (
        detection_metrics(bundle["detection_records"], data_kind=kind)
        if bundle.get("detection_records") is not None
        else absent("detection_records"))
    result["coverage"] = (
        coverage_metrics(bundle["coverage_records"], data_kind=kind)
        if bundle.get("coverage_records") is not None
        else absent("coverage_records"))
    result["reconstruction"] = (
        reconstruction_accuracy(bundle["reconstruction"],
                                bundle.get("reconstruction_truth"),
                                data_kind=kind)
        if bundle.get("reconstruction") is not None
        else absent("reconstruction"))
    result["twin_sync"] = (
        twin_sync_accuracy(bundle["twin_state"],
                           bundle.get("twin_truth"), data_kind=kind)
        if bundle.get("twin_state") is not None
        else absent("twin_state"))
    result["controls"] = (
        control_effectiveness(bundle["controls"], data_kind=kind)
        if bundle.get("controls") is not None else absent("controls"))
    result["resources"] = (
        resource_use_summary(bundle["resource_samples"],
                             data_kind=kind)
        if bundle.get("resource_samples") is not None
        else absent("resource_samples"))
    result["scalability"] = (
        scalability_summary(bundle["scalability_runs"], data_kind=kind)
        if bundle.get("scalability_runs") is not None
        else absent("scalability_runs"))
    # Recovery is also surfaced at top level from detection records.
    detection = result["detection"]
    result["recovery_time"] = (
        detection["recovery_time"]
        if isinstance(detection, dict) and "recovery_time" in detection
        else absent("detection_records with recovery times"))
    return result


__all__ = [
    "DATA_KINDS", "require_data_kind", "rate_metric",
    "confusion_metrics", "confusion_counts", "detection_metrics",
    "mttd", "mttr", "recovery_time", "coverage_metrics",
    "reconstruction_accuracy", "twin_sync_accuracy",
    "control_effectiveness", "resource_use_summary",
    "scalability_summary", "dataset_hash", "experiment_config",
    "export_dataset", "compute_research_metrics",
]
