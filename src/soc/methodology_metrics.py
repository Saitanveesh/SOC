"""Methodology metrics: benign activity, investigation quality,
analyst consistency, response effect, resource and availability
cost, and pilot-based sample-size estimation.

Conventions follow ``research_metrics`` and
``statistics_engine``: standard library only, offline, plain
JSON-serializable dicts, and nothing invented. Every metric
requires ``data_kind`` (``"lab"`` or ``"synthetic"``, stamped on
the result) except the sample-size estimate, where it is
optional. A record carrying its own ``data_kind`` that differs
from the declared kind is refused, so lab and synthetic records
are never pooled or restamped as the other kind; unlabelled
records take the declared kind. A metric whose inputs were not
supplied comes back ``value: None`` with ``available: False``
and an explicit
``undefined_reason`` -- missing is unavailable, never zero.
A measured zero (for example no false alerts in recorded benign
windows) is reported as ``0`` with ``available: True``; the two
must never be confused.

Each metric is defined in :data:`METRIC_DEFINITIONS` with its
formula, boundary (what counts in and out), and unit, and each
result carries its definition so a quoted number keeps its
meaning.
"""

from __future__ import annotations

import copy
import math
import statistics
from datetime import datetime, timezone
from typing import Any

from .research_metrics import require_data_kind

__all__ = [
    "METRIC_DEFINITIONS",
    "metric_definitions",
    "benign_activity_record",
    "validate_benign_activity_records",
    "false_alert_metrics",
    "investigation_correctness",
    "evidence_completeness",
    "analyst_decision_consistency",
    "response_effectiveness",
    "resource_overhead",
    "availability_impact",
    "estimate_sample_size",
]

_DATA_LABELS = {
    "lab": "lab data (measured in the physical lab)",
    "synthetic": "synthetic data (not a lab measurement)",
}

METRIC_DEFINITIONS = {
    "false_alerts_per_benign_window": {
        "label": "False alerts per benign activity window",
        "formula": "false alerts raised during legitimate "
                   "activity / legitimate activity windows",
        "boundary": "Only recorded legitimate (benign) activity "
                    "windows count in the denominator and only "
                    "alerts raised inside those windows in the "
                    "numerator. Attack or unlabelled windows are "
                    "excluded, so this measures alert burden "
                    "during normal work, not detection quality.",
        "unit": "false alerts/window",
        "direction": "lower is better",
        "unavailable_when": "no benign windows with a recorded "
                            "false-alert count were supplied",
    },
    "investigation_correctness": {
        "label": "Investigation correctness",
        "formula": "investigations judged correct / "
                   "investigations judged correct or incorrect",
        "boundary": "One judged investigation is one unit. "
                    "Undecided or unjudged investigations are "
                    "excluded and counted, never scored as "
                    "incorrect. The judgement must come from "
                    "ground truth or a scoring rubric recorded "
                    "before outcomes are compared.",
        "unit": "ratio",
        "direction": "higher is better",
        "unavailable_when": "no investigation was judged correct "
                            "or incorrect",
    },
    "evidence_completeness": {
        "label": "Evidence completeness",
        "formula": "required evidence items present / required "
                   "evidence items, summed over investigations",
        "boundary": "Required items are those the investigation "
                    "procedure demands for that case, defined "
                    "before scoring. Extra evidence beyond the "
                    "requirement does not raise the score above "
                    "the required set. Investigations with no "
                    "recorded requirement are excluded and "
                    "counted.",
        "unit": "ratio",
        "direction": "higher is better",
        "unavailable_when": "no investigation recorded a "
                            "required-evidence count above zero",
    },
    "analyst_decision_consistency": {
        "label": "Analyst decision consistency",
        "formula": "agreement rate = cases with identical "
                   "decisions / cases decided by both analysts; "
                   "Cohen kappa = (agreement - chance agreement) "
                   "/ (1 - chance agreement) from the two "
                   "analysts' decision marginals",
        "boundary": "Two analysts deciding the same cases "
                    "independently. Cases missing either decision "
                    "are excluded and counted; decision labels "
                    "match case-insensitively, an identical repeat "
                    "of a case counts once, and a conflicting "
                    "repeat is refused rather than overwritten. "
                    "Kappa corrects for "
                    "agreement expected from each analyst's "
                    "overall decision rates; it is undefined when "
                    "chance agreement is 1 (both analysts always "
                    "chose one category).",
        "unit": "ratio (agreement) and kappa",
        "direction": "higher is better",
        "unavailable_when": "no case has both analysts' "
                            "decisions recorded",
    },
    "response_effectiveness": {
        "label": "Response effectiveness",
        "formula": "responses judged effective / responses "
                   "judged effective or ineffective",
        "boundary": "One authorized defensive response is one "
                    "unit, judged by its recorded objective or "
                    "retest outcome. Responses with no recorded "
                    "outcome are excluded and counted, never "
                    "scored as ineffective. Availability harm "
                    "from the response is measured separately "
                    "(availability_impact), not folded in here.",
        "unit": "ratio",
        "direction": "higher is better",
        "unavailable_when": "no response has a recorded "
                            "effective/ineffective outcome",
    },
    "resource_overhead": {
        "label": "Resource overhead",
        "formula": "mean treatment resource use - mean baseline "
                   "resource use; percent overhead = 100 * "
                   "absolute overhead / mean baseline use",
        "boundary": "Same workload, dataset, and measurement "
                    "method on both sides; only the configuration "
                    "differs. Percent overhead is undefined when "
                    "the baseline mean is zero or unrecorded, "
                    "even when the absolute overhead is known.",
        "unit": "resource unit (absolute) and percent",
        "direction": "lower is better",
        "unavailable_when": "either side supplied no usable "
                            "resource samples for that resource",
    },
    "availability_impact": {
        "label": "Defensive response availability impact",
        "formula": "availability per phase = successful probes "
                   "/ probes in that phase (before, during, "
                   "after the response); degradation = during "
                   "availability - before availability; observed "
                   "downtime = sum over failed probes of the gap "
                   "to the next probe",
        "boundary": "Probes measure the protected service from "
                    "a recorded vantage point. Latency means use "
                    "successful probes only. Downtime needs probe "
                    "timestamps, a later probe after the last "
                    "failure, and no excluded probes that could "
                    "hide or bound an outage; without them "
                    "downtime is unavailable, never zero (all "
                    "probes succeeding is a measured zero).",
        "unit": "ratio (availability), seconds (downtime), "
                "milliseconds (latency)",
        "direction": "degradation higher (closer to zero) is "
                     "better; downtime and latency lower is better",
        "unavailable_when": "a phase has no probes, or downtime "
                            "cannot be bounded from timestamps",
    },
    "sample_size_estimate": {
        "label": "Sample-size estimate from pilot variance",
        "formula": "paired: n = ((z(1-alpha/2) + z(power)) * "
                   "pilot SD of differences / target effect)^2; "
                   "two-sample per group: n = 2 * ((z(1-alpha/2) "
                   "+ z(power)) * pilot SD / target effect)^2; "
                   "rounded up",
        "boundary": "Normal approximation using pilot variance. "
                    "An estimate for planning, not a guarantee: "
                    "the pilot variance is itself uncertain and "
                    "the true effect may differ from the target.",
        "unit": "pairs (paired) or observations per group "
                "(two-sample)",
        "direction": "not applicable",
        "unavailable_when": "no pilot variance, pilot values, "
                            "or standardized effect was supplied",
    },
}


def metric_definitions() -> dict:
    """Metric definitions: formula, boundary, and unit per metric."""
    return copy.deepcopy(METRIC_DEFINITIONS)


# -- shared helpers -----------------------------------------------------------


def _result(metric_id: str, data_kind: str, *, value: Any,
            numerator: Any = None, denominator: Any = None,
            undefined_reason: str | None = None,
            **fields: Any) -> dict:
    definition = METRIC_DEFINITIONS[metric_id]
    return {
        "metric_id": metric_id,
        "label": definition["label"],
        "value": value,
        "unit": definition["unit"],
        "numerator": numerator,
        "denominator": denominator,
        "available": value is not None,
        "undefined_reason": undefined_reason,
        "definition": copy.deepcopy(definition),
        "data_kind": data_kind,
        "data_label": _DATA_LABELS[data_kind],
        **fields,
    }


def _check_record_data_kinds(records: Any, data_kind: str,
                             field: str = "records") -> None:
    """Refuse records labelled with a kind other than declared.

    Records without a ``data_kind`` label take the declared
    kind; a present label that differs (including a mixed
    lab/synthetic pool) is an error, never silently restamped.
    """
    labelled = [(index, record["data_kind"])
                for index, record in enumerate(records)
                if isinstance(record, dict)
                and record.get("data_kind") is not None]
    mismatched = [(index, kind) for index, kind in labelled
                  if kind != data_kind]
    if not mismatched:
        return
    detail = ", ".join(
        f"{field}[{index}] is labelled {kind!r}"
        for index, kind in mismatched)
    present = sorted({str(kind) for _index, kind in labelled})
    if len(present) > 1:
        raise ValueError(
            f"{field} mix data kinds ({', '.join(present)}); "
            "lab and synthetic records must never be pooled in "
            f"one metric (declared data_kind={data_kind!r}; "
            f"{detail})")
    raise ValueError(
        f"{detail}, but data_kind={data_kind!r} was declared; "
        "refusing to compute and stamp the result as "
        f"{data_kind!r}")


def _records(value: Any, field: str = "records",
             data_kind: str | None = None) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{field} must be a list of record objects")
    records = list(value)
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"{field}[{index}] must be an object")
    if data_kind is not None:
        _check_record_data_kinds(records, data_kind, field)
    return records


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be non-empty text")
    return value.strip()


def _count(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) \
            or value < 0:
        raise ValueError(f"{field} must be an integer >= 0")
    return value


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value):
        return None
    return float(value)


def _parse_time(value: Any) -> float | None:
    """Epoch seconds from a number or ISO timestamp, else None."""
    number = _number(value)
    if number is not None:
        return number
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
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp()


def _round(value: float) -> float:
    return round(value, 4)


def _ratio(metric_id: str, numerator: int, denominator: int, *,
           data_kind: str, unavailable_reason: str,
           **fields: Any) -> dict:
    if denominator == 0:
        return _result(metric_id, data_kind, value=None,
                       numerator=numerator, denominator=denominator,
                       undefined_reason=unavailable_reason, **fields)
    return _result(metric_id, data_kind,
                   value=_round(numerator / denominator),
                   numerator=numerator, denominator=denominator,
                   **fields)


# -- legitimate / benign activity and false alerts ----------------------------


def benign_activity_record(*, activity_id: str, activity_type: str,
                           data_kind: str,
                           actor_role: str | None = None,
                           started_at: Any = None,
                           ended_at: Any = None,
                           duration_seconds: float | None = None,
                           false_alert_count: int | None = None,
                           alert_ids: Any = None,
                           description: str = "") -> dict:
    """One legitimate-activity window, as a validated record.

    The window is activity known to be legitimate (for example a
    scheduled backup or an approved software update by a named
    role), so any alert raised inside it is a false alert by
    construction. ``false_alert_count`` (or ``alert_ids``) is
    recorded after the window runs; leaving both unset means
    "not measured yet", which the metrics treat as unavailable,
    never as zero alerts.
    """
    kind = require_data_kind(data_kind)
    record: dict[str, Any] = {
        "record_type": "legitimate_activity",
        "activity_id": _text(activity_id, "activity_id"),
        "activity_type": _text(activity_type, "activity_type"),
        "actor_role": (_text(actor_role, "actor_role")
                       if actor_role is not None else None),
        "description": description.strip()
        if isinstance(description, str) else "",
        "is_benign": True,
        "expected_alert": False,
        "data_kind": kind,
        "data_label": _DATA_LABELS[kind],
    }
    start = _parse_time(started_at) if started_at is not None else None
    end = _parse_time(ended_at) if ended_at is not None else None
    if started_at is not None and start is None:
        raise ValueError("started_at must be an ISO timestamp or "
                         "epoch seconds")
    if ended_at is not None and end is None:
        raise ValueError("ended_at must be an ISO timestamp or "
                         "epoch seconds")
    if start is not None and end is not None and end < start:
        raise ValueError("ended_at is before started_at")
    duration = _number(duration_seconds) \
        if duration_seconds is not None else None
    if duration_seconds is not None and (duration is None
                                         or duration < 0):
        raise ValueError("duration_seconds must be a number >= 0")
    if duration is None and start is not None and end is not None:
        duration = end - start
    record["started_at"] = started_at
    record["ended_at"] = ended_at
    record["duration_seconds"] = duration
    if alert_ids is not None:
        if not isinstance(alert_ids, (list, tuple)):
            raise ValueError("alert_ids must be a list")
        ids = [_text(alert_id, "alert_id") for alert_id in alert_ids]
        if false_alert_count is not None \
                and _count(false_alert_count,
                           "false_alert_count") != len(ids):
            raise ValueError(
                "false_alert_count disagrees with alert_ids")
        record["alert_ids"] = ids
        record["false_alert_count"] = len(ids)
    else:
        record["alert_ids"] = None
        record["false_alert_count"] = (
            _count(false_alert_count, "false_alert_count")
            if false_alert_count is not None else None)
    return record


def _benign_window(record: dict, index: int) -> dict:
    """Normalised benign window, or ValueError if not benign."""
    if record.get("record_type") not in (None, "legitimate_activity",
                                         "benign_activity"):
        raise ValueError(
            f"records[{index}] is not a legitimate-activity record")
    if record.get("is_benign") is False \
            or record.get("expected_alert") is True:
        raise ValueError(
            f"records[{index}] is marked as expected to alert; it "
            "cannot count as benign activity")
    alerts = record.get("false_alert_count",
                        record.get("alerts_raised"))
    if alerts is None and isinstance(record.get("alert_ids"),
                                     (list, tuple)):
        alerts = len(record["alert_ids"])
    if alerts is not None:
        alerts = _count(alerts, f"records[{index}].false_alert_count")
    duration = _number(record.get("duration_seconds"))
    if duration is None:
        start = _parse_time(record.get("started_at"))
        end = _parse_time(record.get("ended_at"))
        if start is not None and end is not None and end >= start:
            duration = end - start
    if duration is not None and duration < 0:
        raise ValueError(
            f"records[{index}].duration_seconds must be >= 0")
    return {
        "activity_id": record.get("activity_id"),
        "false_alert_count": alerts,
        "duration_seconds": duration,
    }


def validate_benign_activity_records(records: Any, *,
                                     data_kind: str) -> dict:
    """Check benign-activity records without computing a rate."""
    kind = require_data_kind(data_kind)
    windows = [_benign_window(record, index)
               for index, record in enumerate(
                   _records(records, data_kind=kind))]
    unmeasured = [w["activity_id"] for w in windows
                  if w["false_alert_count"] is None]
    return {
        "data_kind": kind,
        "data_label": _DATA_LABELS[kind],
        "record_count": len(windows),
        "measured_window_count": len(windows) - len(unmeasured),
        "unmeasured_activity_ids": unmeasured,
        "valid": True,
        "note": "Windows without a recorded false-alert count "
                "are unmeasured, not zero-alert windows.",
    }


def false_alert_metrics(records: Any, *, data_kind: str,
                        true_positive_alerts: int | None = None
                        ) -> dict:
    """False-alert burden over legitimate activity windows.

    Reports false alerts per benign window and per benign hour,
    the share of windows that raised at least one false alert,
    and precision context when the true-positive alert count for
    the same period is supplied (precision is otherwise
    explicitly unavailable: benign windows alone cannot give it).
    """
    kind = require_data_kind(data_kind)
    windows = [_benign_window(record, index)
               for index, record in enumerate(
                   _records(records, data_kind=kind))]
    measured = [w for w in windows
                if w["false_alert_count"] is not None]
    excluded = len(windows) - len(measured)
    false_alerts = sum(w["false_alert_count"] for w in measured)
    per_window = _ratio(
        "false_alerts_per_benign_window", false_alerts,
        len(measured), data_kind=kind,
        unavailable_reason="no benign activity windows with a "
                           "recorded false-alert count were "
                           "supplied, so the false-alert rate is "
                           "unavailable (not zero)",
        benign_window_count=len(windows),
        measured_window_count=len(measured),
        excluded_unmeasured_count=excluded,
        false_alert_count=false_alerts if measured else None)
    timed = [w for w in measured
             if w["duration_seconds"] is not None]
    total_seconds = sum(w["duration_seconds"] for w in timed)
    if timed and total_seconds > 0:
        per_hour: dict[str, Any] = {
            "value": _round(
                sum(w["false_alert_count"] for w in timed)
                / (total_seconds / 3600.0)),
            "unit": "false alerts/hour",
            "available": True,
            "undefined_reason": None,
            "benign_hours": _round(total_seconds / 3600.0),
            "timed_window_count": len(timed),
        }
    else:
        per_hour = {
            "value": None, "unit": "false alerts/hour",
            "available": False,
            "undefined_reason": "no measured benign windows with "
                                "a positive recorded duration, so "
                                "false alerts per hour is "
                                "unavailable",
            "benign_hours": None,
            "timed_window_count": len(timed),
        }
    windows_with_alert = sum(
        1 for w in measured if w["false_alert_count"] > 0)
    share = {
        "value": (_round(windows_with_alert / len(measured))
                  if measured else None),
        "unit": "ratio",
        "available": bool(measured),
        "undefined_reason": (None if measured else
                             "no measured benign windows supplied"),
        "windows_with_false_alert": windows_with_alert,
        "measured_window_count": len(measured),
    }
    if true_positive_alerts is None:
        precision: dict[str, Any] = {
            "value": None, "unit": "ratio", "available": False,
            "undefined_reason": "true-positive alert count not "
                                "supplied; benign windows alone "
                                "cannot give precision",
            "true_positive_alerts": None,
            "false_alerts": false_alerts if measured else None,
        }
    else:
        tp = _count(true_positive_alerts, "true_positive_alerts")
        if not measured:
            precision = {
                "value": None, "unit": "ratio", "available": False,
                "undefined_reason": "no measured benign windows, "
                                    "so the false-alert count is "
                                    "unavailable and precision "
                                    "cannot be computed",
                "true_positive_alerts": tp, "false_alerts": None,
            }
        elif tp + false_alerts == 0:
            precision = {
                "value": None, "unit": "ratio", "available": False,
                "undefined_reason": "no alerts at all (true "
                                    "positives + false alerts = "
                                    "0), so precision is undefined",
                "true_positive_alerts": tp,
                "false_alerts": false_alerts,
            }
        else:
            precision = {
                "value": _round(tp / (tp + false_alerts)),
                "unit": "ratio", "available": True,
                "undefined_reason": None,
                "true_positive_alerts": tp,
                "false_alerts": false_alerts,
                "note": "precision context only: false alerts "
                        "here are those inside benign windows",
            }
    per_window.update(
        false_alerts_per_benign_hour=per_hour,
        windows_with_false_alert_share=share,
        precision_context=precision)
    return per_window


# -- investigation, evidence, response -----------------------------------------


def _judged(records: Any, positive_fields: tuple[str, ...],
            positive_words: set[str], negative_words: set[str],
            outcome_fields: tuple[str, ...],
            data_kind: str) -> tuple[int, int, int]:
    """(positive, negative, excluded) from judged records."""
    positive = negative = excluded = 0
    for record in _records(records, data_kind=data_kind):
        judged: bool | None = None
        for field in positive_fields:
            if isinstance(record.get(field), bool):
                judged = record[field]
                break
        if judged is None:
            for field in outcome_fields:
                value = record.get(field)
                if isinstance(value, str) and value.strip():
                    word = value.strip().lower()
                    if word in positive_words:
                        judged = True
                    elif word in negative_words:
                        judged = False
                    break
        if judged is None:
            excluded += 1
        elif judged:
            positive += 1
        else:
            negative += 1
    return positive, negative, excluded


def investigation_correctness(records: Any, *,
                              data_kind: str) -> dict:
    """Correct / (correct + incorrect) judged investigations."""
    kind = require_data_kind(data_kind)
    correct, incorrect, excluded = _judged(
        records, ("correct", "is_correct"),
        {"correct", "right"}, {"incorrect", "wrong"},
        ("outcome", "judgement", "judgment", "verdict"), kind)
    return _ratio(
        "investigation_correctness", correct, correct + incorrect,
        data_kind=kind,
        unavailable_reason="no investigation was judged correct "
                           "or incorrect in the supplied records, "
                           "so correctness is unavailable (not "
                           "zero)",
        correct_count=correct, incorrect_count=incorrect,
        excluded_unjudged_count=excluded)


def response_effectiveness(records: Any, *,
                           data_kind: str) -> dict:
    """Effective / (effective + ineffective) judged responses."""
    kind = require_data_kind(data_kind)
    effective, ineffective, excluded = _judged(
        records, ("effective", "objective_met", "retest_passed"),
        {"effective", "passed", "success", "successful"},
        {"ineffective", "failed", "failure", "unsuccessful"},
        ("outcome", "retest_outcome", "result"), kind)
    return _ratio(
        "response_effectiveness", effective,
        effective + ineffective, data_kind=kind,
        unavailable_reason="no response has a recorded effective "
                           "or ineffective outcome, so response "
                           "effectiveness is unavailable (not "
                           "zero)",
        effective_count=effective, ineffective_count=ineffective,
        excluded_unjudged_count=excluded)


def _evidence_count(record: dict, count_fields: tuple[str, ...],
                    list_fields: tuple[str, ...]) -> int | None:
    for field in count_fields:
        if field in record and record[field] is not None:
            return _count(record[field], field)
    for field in list_fields:
        if isinstance(record.get(field), (list, tuple, set)):
            return len(record[field])
    return None


def evidence_completeness(records: Any, *, data_kind: str) -> dict:
    """Present / required evidence items over investigations.

    Each record gives ``required_evidence_count`` /
    ``present_evidence_count`` or ``required_evidence`` /
    ``present_evidence`` lists. Present above required is an
    error in the record, not a bonus.
    """
    kind = require_data_kind(data_kind)
    present_total = required_total = excluded = 0
    per_record: list[float] = []
    for index, record in enumerate(
            _records(records, data_kind=kind)):
        required = _evidence_count(
            record, ("required_evidence_count", "required_count"),
            ("required_evidence", "required_items"))
        present = _evidence_count(
            record, ("present_evidence_count", "present_count",
                     "collected_evidence_count"),
            ("present_evidence", "collected_evidence",
             "evidence_present"))
        if required is None or present is None or required == 0:
            excluded += 1
            continue
        if present > required:
            raise ValueError(
                f"records[{index}]: present evidence ({present}) "
                f"exceeds required evidence ({required})")
        present_total += present
        required_total += required
        per_record.append(present / required)
    result = _ratio(
        "evidence_completeness", present_total, required_total,
        data_kind=kind,
        unavailable_reason="no investigation recorded required "
                           "and present evidence counts, so "
                           "evidence completeness is unavailable "
                           "(not zero)",
        present_evidence_count=present_total,
        required_evidence_count=required_total,
        investigation_count=len(per_record),
        excluded_count=excluded)
    result["mean_per_investigation"] = (
        _round(statistics.fmean(per_record)) if per_record else None)
    return result


# -- analyst decision consistency ----------------------------------------------


def _decision_pairs(records: Any,
                    data_kind: str) -> tuple[list[tuple[str, str]], int]:
    """((decision_a, decision_b) pairs, excluded count).

    Accepts paired records (``analyst_a_decision`` /
    ``analyst_b_decision``, or ``decision_a`` / ``decision_b``,
    or a ``decisions`` pair) and long records grouped by
    ``case_id`` with ``analyst_id`` + ``decision`` from exactly
    two analysts.
    """
    rows = _records(records, data_kind=data_kind)
    pairs: list[tuple[str, str]] = []
    excluded = 0
    grouped: dict[str, dict[str, str]] = {}
    paired_cases: dict[str, tuple[str, str]] = {}

    def normalised(decision: Any) -> str | None:
        # Decision labels are categories; case/whitespace variants
        # of one label are the same decision, not a disagreement.
        if isinstance(decision, str) and decision.strip():
            return decision.strip().casefold()
        return None

    for record in rows:
        decision_a = record.get("analyst_a_decision",
                                record.get("decision_a"))
        decision_b = record.get("analyst_b_decision",
                                record.get("decision_b"))
        if decision_a is None and decision_b is None \
                and isinstance(record.get("decisions"),
                               (list, tuple)) \
                and len(record["decisions"]) == 2:
            decision_a, decision_b = record["decisions"]
        if decision_a is not None or decision_b is not None:
            pair_a, pair_b = normalised(decision_a), \
                normalised(decision_b)
            if pair_a is not None and pair_b is not None:
                pair = (pair_a, pair_b)
                case_id = record.get("case_id")
                if isinstance(case_id, str) and case_id.strip():
                    # One case is one unit: an identical repeat is
                    # a duplicate, a conflicting repeat is a data
                    # error -- neither may silently inflate or
                    # overwrite the sample.
                    if case_id.strip() in paired_cases:
                        if paired_cases[case_id.strip()] != pair:
                            raise ValueError(
                                f"case {case_id.strip()!r} has "
                                "conflicting paired decisions: "
                                f"{paired_cases[case_id.strip()]} "
                                f"and {pair}")
                        excluded += 1
                        continue
                    paired_cases[case_id.strip()] = pair
                pairs.append(pair)
            else:
                excluded += 1
            continue
        case_id = record.get("case_id")
        analyst_id = record.get("analyst_id")
        decision = normalised(record.get("decision"))
        if isinstance(case_id, str) and case_id.strip() \
                and isinstance(analyst_id, str) \
                and analyst_id.strip() and decision is not None:
            case_decisions = grouped.setdefault(case_id.strip(), {})
            previous = case_decisions.setdefault(
                analyst_id.strip(), decision)
            if previous != decision:
                raise ValueError(
                    f"analyst {analyst_id.strip()!r} has "
                    f"conflicting decisions for case "
                    f"{case_id.strip()!r}: {previous!r} and "
                    f"{decision!r}; refusing to keep only the last")
        else:
            excluded += 1
    if grouped:
        analysts = sorted({analyst for decisions in grouped.values()
                           for analyst in decisions})
        if len(analysts) != 2:
            raise ValueError(
                "grouped decisions need exactly two analysts for "
                f"Cohen kappa, got {len(analysts)}: {analysts}")
        first, second = analysts
        for decisions in grouped.values():
            if first in decisions and second in decisions:
                pairs.append((decisions[first], decisions[second]))
            else:
                excluded += 1
    return pairs, excluded


def analyst_decision_consistency(records: Any, *,
                                 data_kind: str) -> dict:
    """Agreement rate and Cohen kappa for two analysts.

    ``value`` is the agreement rate; ``cohen_kappa`` corrects it
    for chance agreement from the analysts' marginals and is
    unavailable (None, with reason) when chance agreement is 1.
    """
    kind = require_data_kind(data_kind)
    pairs, excluded = _decision_pairs(records, kind)
    agreements = sum(1 for a, b in pairs if a == b)
    result = _ratio(
        "analyst_decision_consistency", agreements, len(pairs),
        data_kind=kind,
        unavailable_reason="no case has both analysts' decisions "
                           "recorded, so decision consistency is "
                           "unavailable (not zero)",
        agreement_count=agreements, case_count=len(pairs),
        excluded_count=excluded)
    if not pairs:
        result.update(cohen_kappa=None, kappa_available=False,
                      kappa_undefined_reason=result[
                          "undefined_reason"],
                      chance_agreement=None, categories=[])
        return result
    categories = sorted({decision for pair in pairs
                         for decision in pair})
    chance = 0.0
    marginals: dict[str, dict[str, float]] = {}
    for side, index in (("analyst_a", 0), ("analyst_b", 1)):
        counts = {category: sum(1 for pair in pairs
                                 if pair[index] == category)
                  for category in categories}
        marginals[side] = {category: _round(count / len(pairs))
                           for category, count in counts.items()}
    for category in categories:
        chance += (sum(1 for pair in pairs if pair[0] == category)
                   / len(pairs)) * \
            (sum(1 for pair in pairs if pair[1] == category)
             / len(pairs))
    agreement = agreements / len(pairs)
    if chance >= 1.0:
        result.update(
            cohen_kappa=None, kappa_available=False,
            kappa_undefined_reason="chance agreement is 1 (both "
                                   "analysts always chose one "
                                   "category), so kappa is "
                                   "undefined; the agreement rate "
                                   "above still stands",
            chance_agreement=_round(chance),
            categories=categories, marginals=marginals)
    else:
        result.update(
            cohen_kappa=_round((agreement - chance)
                               / (1.0 - chance)),
            kappa_available=True, kappa_undefined_reason=None,
            chance_agreement=_round(chance),
            categories=categories, marginals=marginals)
    return result


# -- resource overhead ----------------------------------------------------------


_RESOURCE_FIELDS = {
    "cpu_percent": ("cpu_percent", "%"),
    "memory_mb": ("memory_mb", "MB"),
    "duration_seconds": ("duration_seconds", "seconds"),
    "latency_ms": ("latency_ms", "milliseconds"),
}


def _resource_values(samples: Any, field: str) -> list[float]:
    values = []
    for sample in samples:
        if isinstance(sample, dict):
            aliases = (field, "rss_mb") if field == "memory_mb" \
                else (field,)
            raw = next((sample[a] for a in aliases if a in sample),
                       None)
        else:
            raw = sample
        number = _number(raw)
        if number is not None and number >= 0:
            values.append(number)
    return values


def _overhead_for(baseline_values: list[float],
                  treatment_values: list[float], *, unit: str,
                  data_kind: str) -> dict:
    if not baseline_values or not treatment_values:
        missing = [side for side, values in
                   (("baseline", baseline_values),
                    ("treatment", treatment_values)) if not values]
        return {
            "value": None, "unit": unit, "available": False,
            "undefined_reason": "no usable resource samples for "
                                f"the {' and '.join(missing)} side, "
                                "so overhead is unavailable (not "
                                "zero)",
            "baseline_mean": None, "treatment_mean": None,
            "absolute_overhead": None, "percent_overhead": None,
            "percent_undefined_reason": "overhead unavailable",
            "baseline_sample_count": len(baseline_values),
            "treatment_sample_count": len(treatment_values),
            "data_kind": data_kind,
        }
    baseline_mean = statistics.fmean(baseline_values)
    treatment_mean = statistics.fmean(treatment_values)
    absolute = treatment_mean - baseline_mean
    if baseline_mean == 0:
        percent, percent_reason = None, (
            "baseline mean is zero, so percent overhead is "
            "undefined; the absolute overhead still stands")
    else:
        percent = _round(100.0 * absolute / baseline_mean)
        percent_reason = None
    return {
        "value": _round(absolute), "unit": unit, "available": True,
        "undefined_reason": None,
        "baseline_mean": _round(baseline_mean),
        "treatment_mean": _round(treatment_mean),
        "absolute_overhead": _round(absolute),
        "percent_overhead": percent,
        "percent_undefined_reason": percent_reason,
        "baseline_sample_count": len(baseline_values),
        "treatment_sample_count": len(treatment_values),
        "data_kind": data_kind,
    }


def resource_overhead(baseline_samples: Any, treatment_samples: Any,
                      *, data_kind: str,
                      unit: str = "resource units") -> dict:
    """Resource overhead of a treatment configuration vs baseline.

    Samples are plain numbers (one resource, ``unit`` names it)
    or sample dicts with ``cpu_percent`` / ``memory_mb`` /
    ``duration_seconds`` / ``latency_ms`` fields, reported per
    resource under ``per_resource`` with the headline ``value``
    left unavailable rather than mixing units.
    """
    kind = require_data_kind(data_kind)
    for name, samples in (("baseline_samples", baseline_samples),
                          ("treatment_samples", treatment_samples)):
        if samples is not None and not isinstance(
                samples, (list, tuple)):
            raise ValueError(f"{name} must be a list of samples")
    baseline = list(baseline_samples or [])
    treatment = list(treatment_samples or [])
    _check_record_data_kinds(baseline, kind, "baseline_samples")
    _check_record_data_kinds(treatment, kind, "treatment_samples")
    dict_samples = any(isinstance(sample, dict)
                       for sample in (*baseline, *treatment))
    if not dict_samples:
        overhead = _overhead_for(
            _resource_values(baseline, ""),
            _resource_values(treatment, ""),
            unit=unit, data_kind=kind)
        result = _result(
            "resource_overhead", kind, value=overhead["value"],
            undefined_reason=overhead["undefined_reason"])
        result["unit"] = unit
        result.update({key: value for key, value in overhead.items()
                       if key not in ("value", "unit", "available",
                                      "undefined_reason",
                                      "data_kind")})
        result["available"] = overhead["available"]
        return result
    per_resource = {
        field: _overhead_for(_resource_values(baseline, field),
                             _resource_values(treatment, field),
                             unit=field_unit, data_kind=kind)
        for field, (_, field_unit) in _RESOURCE_FIELDS.items()
        if any(isinstance(sample, dict) and field in sample
               for sample in (*baseline, *treatment))
        or (field == "memory_mb" and any(
            isinstance(sample, dict) and "rss_mb" in sample
            for sample in (*baseline, *treatment)))
    }
    result = _result(
        "resource_overhead", kind, value=None,
        undefined_reason="overhead is reported per resource under "
                         "per_resource; a single headline value "
                         "would mix units")
    result["available"] = any(entry["available"]
                              for entry in per_resource.values())
    result["per_resource"] = per_resource
    return result


# -- defensive response availability impact -------------------------------------


def _probe(record: dict, index: int, response_start: float | None,
           response_end: float | None) -> dict:
    available = None
    for field in ("available", "success", "succeeded", "reachable"):
        if isinstance(record.get(field), bool):
            available = record[field]
            break
    if available is None and isinstance(record.get("status"), str):
        word = record["status"].strip().lower()
        if word in ("up", "available", "success", "ok"):
            available = True
        elif word in ("down", "unavailable", "failure", "failed"):
            available = False
    timestamp = _parse_time(record.get(
        "timestamp", record.get("timestamp_seconds",
                                record.get("probed_at"))))
    phase = record.get("phase")
    if isinstance(phase, str) and phase.strip():
        phase = phase.strip().lower()
        if phase not in ("before", "during", "after"):
            raise ValueError(
                f"records[{index}].phase must be before, during, "
                "or after")
    elif timestamp is not None and response_start is not None \
            and response_end is not None:
        phase = ("before" if timestamp < response_start else
                 "after" if timestamp > response_end else "during")
    else:
        phase = None
    latency = _number(record.get("latency_ms"))
    if latency is not None and latency < 0:
        raise ValueError(f"records[{index}].latency_ms must be >= 0")
    return {"probe_id": record.get("probe_id"),
            "phase": phase, "available": available,
            "timestamp": timestamp, "latency_ms": latency}


def availability_impact(probes: Any, *, data_kind: str,
                        response_started_at: Any = None,
                        response_ended_at: Any = None) -> dict:
    """Availability before/during/after a defensive response.

    Probes are ``{phase, available, latency_ms?, timestamp?}``;
    the phase may instead be derived from probe timestamps and
    ``response_started_at`` / ``response_ended_at``. Headline
    ``value`` is the degradation (during minus before
    availability). Downtime is the observed sum of gaps after
    failed probes and is unavailable when timestamps cannot
    bound it -- never reported as zero by default.
    """
    kind = require_data_kind(data_kind)
    start = _parse_time(response_started_at) \
        if response_started_at is not None else None
    end = _parse_time(response_ended_at) \
        if response_ended_at is not None else None
    if (response_started_at is not None and start is None) \
            or (response_ended_at is not None and end is None):
        raise ValueError("response window bounds must be ISO "
                         "timestamps or epoch seconds")
    if start is not None and end is not None and end < start:
        raise ValueError("response_ended_at is before "
                         "response_started_at")
    rows = [_probe(record, index, start, end)
            for index, record in enumerate(
                _records(probes, "probes", data_kind=kind))]
    seen_probes: dict[str, tuple] = {}
    deduplicated = []
    for row in rows:
        probe_id = row["probe_id"]
        if isinstance(probe_id, str) and probe_id.strip():
            fingerprint = (row["phase"], row["available"],
                           row["timestamp"], row["latency_ms"])
            if probe_id.strip() in seen_probes:
                if seen_probes[probe_id.strip()] != fingerprint:
                    raise ValueError(
                        f"probe {probe_id.strip()!r} is recorded "
                        "twice with conflicting results; refusing "
                        "to count both")
                continue  # identical repeat: one probe, one unit
            seen_probes[probe_id.strip()] = fingerprint
        deduplicated.append(row)
    rows = deduplicated
    usable = [row for row in rows
              if row["phase"] is not None
              and row["available"] is not None]
    excluded = len(rows) - len(usable)

    phases: dict[str, dict] = {}
    for phase in ("before", "during", "after"):
        phase_rows = [row for row in usable if row["phase"] == phase]
        successes = [row for row in phase_rows if row["available"]]
        latencies = [row["latency_ms"] for row in successes
                     if row["latency_ms"] is not None]
        phases[phase] = {
            "probe_count": len(phase_rows),
            "successful_probe_count": len(successes),
            "failed_probe_count": len(phase_rows) - len(successes),
            "availability": (_round(len(successes) / len(phase_rows))
                             if phase_rows else None),
            "available": bool(phase_rows),
            "undefined_reason": (None if phase_rows else
                                 f"no usable {phase} probes "
                                 "supplied, so availability for "
                                 "that phase is unavailable"),
            "mean_latency_ms": (_round(statistics.fmean(latencies))
                                if latencies else None),
            "latency_sample_count": len(latencies),
            "unit": "ratio",
        }

    def phase_availability(phase: str) -> float | None:
        rows_for_phase = [row for row in usable
                          if row["phase"] == phase]
        if not rows_for_phase:
            return None
        return (sum(1 for row in rows_for_phase if row["available"])
                / len(rows_for_phase))

    before, during, after = (phase_availability("before"),
                             phase_availability("during"),
                             phase_availability("after"))
    if before is None or during is None:
        degradation = None
        degradation_reason = (
            "degradation needs both before and during probes; "
            "at least one phase is unavailable")
    else:
        degradation = _round(during - before)
        degradation_reason = None
    recovery = (_round(after - before)
                if before is not None and after is not None
                else None)

    # Observed downtime from timestamped probes in time order.
    timed = sorted((row for row in usable
                    if row["timestamp"] is not None),
                   key=lambda row: row["timestamp"])
    failed = [row for row in timed if not row["available"]]
    observed_minimum = 0.0
    unbounded = False
    for position, row in enumerate(timed):
        if row["available"]:
            continue
        if position + 1 < len(timed):
            observed_minimum += (timed[position + 1]["timestamp"]
                                 - row["timestamp"])
        else:
            unbounded = True
    if not usable:
        downtime, downtime_reason = None, (
            "no usable probes supplied, so downtime is "
            "unavailable (not zero)")
    elif excluded:
        # An excluded probe (unknown phase or result) may itself
        # be a failure, or may bound an outage earlier than the
        # next usable probe; either way the gap sum is not the
        # observed downtime. The lower bound still stands.
        downtime, downtime_reason = None, (
            f"{excluded} probe(s) were excluded as unusable, so "
            "downtime cannot be bounded from the usable probes "
            "alone; observed_minimum_downtime_seconds is a "
            "lower bound")
    elif not any(not row["available"] for row in usable):
        # Every usable probe succeeded: observed downtime is a
        # measured zero whether or not probes were timestamped.
        downtime, downtime_reason = 0.0, None
    elif not timed or len(timed) < len(usable):
        downtime, downtime_reason = None, (
            "probe timestamps are missing, so downtime cannot be "
            "bounded; availability rates above still stand")
    elif unbounded:
        downtime, downtime_reason = None, (
            "the last probe failed and no later probe bounds the "
            "outage, so total downtime is unavailable; "
            "observed_minimum_downtime_seconds is a lower bound")
    else:
        downtime, downtime_reason = _round(observed_minimum), None

    before_latency = phases["before"]["mean_latency_ms"]
    during_latency = phases["during"]["mean_latency_ms"]
    if before_latency is None or during_latency is None:
        latency_change = {
            "value": None, "unit": "milliseconds",
            "available": False,
            "undefined_reason": "mean successful-probe latency "
                                "is unavailable for the before "
                                "or during phase",
            "percent_change": None,
        }
    else:
        difference = during_latency - before_latency
        latency_change = {
            "value": _round(difference), "unit": "milliseconds",
            "available": True, "undefined_reason": None,
            "percent_change": (_round(100.0 * difference
                                      / before_latency)
                               if before_latency else None),
            "percent_undefined_reason": (
                None if before_latency else
                "before-phase mean latency is zero"),
        }

    result = _result(
        "availability_impact", kind, value=degradation,
        undefined_reason=degradation_reason,
        phases=phases,
        degradation=degradation,
        recovery_difference=recovery,
        downtime_seconds=downtime,
        downtime_available=downtime is not None,
        downtime_undefined_reason=downtime_reason,
        observed_minimum_downtime_seconds=(
            _round(observed_minimum) if timed else None),
        latency_change=latency_change,
        probe_count=len(rows), usable_probe_count=len(usable),
        excluded_probe_count=excluded)
    result["unit"] = "ratio (during minus before availability)"
    return result


# -- sample-size estimation ------------------------------------------------------


def estimate_sample_size(pilot_values: Any = None, *,
                         pilot_variance: float | None = None,
                         pilot_sd: float | None = None,
                         effect_size: float | None = None,
                         standardized_effect: float | None = None,
                         alpha: float = 0.05,
                         power: float = 0.80,
                         design: str = "paired",
                         two_sided: bool = True,
                         data_kind: str | None = None) -> dict:
    """Estimate required sample size from pilot variance.

    Normal approximation for a mean difference: paired design
    sizes pairs from the SD of paired differences; two-sample
    sizes each group (equal groups) from the per-group SD.
    Supply pilot values, a pilot variance/SD, or a standardized
    effect (effect / SD) instead. The result is labelled an
    estimate with its assumptions; with no pilot information it
    is unavailable, never a guessed number.
    """
    if design not in ("paired", "two_sample"):
        raise ValueError("design must be 'paired' or 'two_sample'")
    for name, value in (("alpha", alpha), ("power", power)):
        if _number(value) is None or not 0.0 < value < 1.0:
            raise ValueError(f"{name} must be in (0, 1)")
    kind = require_data_kind(data_kind) \
        if data_kind is not None else None
    definition = copy.deepcopy(METRIC_DEFINITIONS[
        "sample_size_estimate"])

    def unavailable(reason: str) -> dict:
        result = {
            "metric_id": "sample_size_estimate",
            "label": definition["label"],
            "value": None, "available": False,
            "undefined_reason": reason,
            "estimate": True,
            "estimate_label": "Estimate only (normal "
                              "approximation from pilot variance)",
            "design": design, "alpha": alpha, "power": power,
            "two_sided": bool(two_sided),
            "definition": definition,
        }
        if kind is not None:
            result["data_kind"] = kind
            result["data_label"] = _DATA_LABELS[kind]
        return result

    pilot_n = None
    variance = None
    if pilot_values is not None:
        if isinstance(pilot_values, (str, bytes, dict)):
            raise ValueError("pilot_values must be a list of numbers")
        values = [_number(value) for value in pilot_values]
        if any(value is None for value in values):
            raise ValueError(
                "pilot_values must all be finite numbers; remove "
                "or explain unusable pilot observations first")
        pilot_n = len(values)
        if pilot_n >= 2:
            variance = statistics.variance(values)
    supplied = [name for name, value in
                (("pilot_variance", pilot_variance),
                 ("pilot_sd", pilot_sd)) if value is not None]
    if len(supplied) > 1:
        raise ValueError("supply pilot_variance or pilot_sd, not both")
    if pilot_variance is not None:
        if _number(pilot_variance) is None or pilot_variance < 0:
            raise ValueError("pilot_variance must be a number >= 0")
        variance = float(pilot_variance)
    if pilot_sd is not None:
        if _number(pilot_sd) is None or pilot_sd < 0:
            raise ValueError("pilot_sd must be a number >= 0")
        variance = float(pilot_sd) ** 2
    if effect_size is not None and standardized_effect is not None:
        raise ValueError(
            "supply effect_size or standardized_effect, not both")
    if effect_size is not None and (_number(effect_size) is None
                                    or effect_size == 0):
        raise ValueError("effect_size must be a non-zero number")
    if standardized_effect is not None and (
            _number(standardized_effect) is None
            or standardized_effect == 0):
        raise ValueError(
            "standardized_effect must be a non-zero number")
    if effect_size is None and standardized_effect is None:
        return unavailable(
            "no target effect supplied (effect_size or "
            "standardized_effect), so no sample size can be "
            "estimated")
    if standardized_effect is not None:
        ratio = abs(float(standardized_effect))
        sd = None
    else:
        if variance is None:
            return unavailable(
                "no pilot variance available (supply at least two "
                "pilot values, pilot_variance, or pilot_sd), so "
                "no sample size can be estimated")
        if variance == 0:
            return unavailable(
                "pilot variance is zero, so the formula would "
                "claim any sample size suffices; collect pilot "
                "data with real variation first")
        sd = math.sqrt(variance)
        ratio = abs(float(effect_size)) / sd

    normal = statistics.NormalDist()
    z_alpha = normal.inv_cdf(1.0 - alpha / 2.0) if two_sided \
        else normal.inv_cdf(1.0 - alpha)
    z_power = normal.inv_cdf(power)
    unrounded = ((z_alpha + z_power) / ratio) ** 2
    if design == "two_sample":
        unrounded *= 2.0
    required = max(2, math.ceil(unrounded))
    warnings = [
        "estimate only: pilot variance is uncertain and the "
        "true effect may be smaller than the target, either of "
        "which raises the required size",
        "normal approximation; exact t-based sizing at small n "
        "needs slightly more observations",
    ]
    if pilot_n is not None and pilot_n < 10:
        warnings.append(
            f"pilot sample is small (n={pilot_n}); its variance "
            "estimate is fragile")
    if power <= alpha:
        warnings.append(
            "target power is not above alpha; check the design "
            "inputs")
    result = {
        "metric_id": "sample_size_estimate",
        "label": definition["label"],
        "value": required,
        "unit": ("pairs" if design == "paired"
                 else "observations per group"),
        "available": True,
        "undefined_reason": None,
        "estimate": True,
        "estimate_label": "Estimate only (normal approximation "
                          "from pilot variance)",
        "design": design,
        "required_pairs": required if design == "paired" else None,
        "required_per_group": (required if design == "two_sample"
                               else None),
        "required_total": (required if design == "paired"
                           else 2 * required),
        "unrounded_n": _round(unrounded),
        "alpha": alpha, "power": power,
        "two_sided": bool(two_sided),
        "z_alpha": _round(z_alpha), "z_power": _round(z_power),
        "effect_size": effect_size,
        "standardized_effect": _round(ratio),
        "pilot_sd": _round(sd) if sd is not None else None,
        "pilot_variance": (_round(variance)
                           if variance is not None else None),
        "pilot_n": pilot_n,
        "assumptions": [
            "paired differences (paired design) or per-group "
            "observations (two-sample) are independent with "
            "approximately normal means",
            "pilot variance carries over to the main study",
            "equal group sizes for the two-sample design",
        ],
        "warnings": warnings,
        "definition": definition,
    }
    if kind is not None:
        result["data_kind"] = kind
        result["data_label"] = _DATA_LABELS[kind]
    return result
