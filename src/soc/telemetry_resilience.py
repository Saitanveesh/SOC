"""Controlled telemetry-degradation experiments on dataset copies.

This module answers one question: if the telemetry arriving at the
range is damaged in a specific, controlled way, how much do
detection and reconstruction degrade compared with the undegraded
dataset?

Safety boundary, stated plainly:

- Every function here is pure. Nothing opens a socket, reads or
  writes a file or database, contacts a service, or touches a
  running monitor. There is no operational disruption to cause:
  the only thing degraded is an in-memory copy of records the
  caller already holds.
- The caller's list is never mutated. Work happens on a deep copy,
  and :func:`run_experiment` hashes the original dataset before and
  after the experiment and asserts the two hashes are identical.
- Selection of affected records is deterministic for a given seed,
  so an experiment can be repeated exactly.

Degradations modelled (``config["type"]``):

- ``missing_endpoint_records`` / ``missing_network_records``:
  a seeded fraction (or count) of records of that kind is dropped
  from the copy.
- ``delayed_telemetry``: selected records have their ``timestamp``
  shifted by ``shift_seconds`` (clock/reporting skew) and gain
  ``arrival_timestamp`` / ``arrival_delay_seconds`` fields modelling
  late arrival. Those two fields are experiment metadata; a copy
  carrying them is not a store-ready monitoring record.
- ``duplicates``: selected records are delivered twice, byte for
  byte, immediately after the first copy.
- ``out_of_order``: selected records are deterministically shuffled
  among their own positions, so arrival order no longer matches
  event order.
- ``conflicting_observations``: selected records gain a second
  observation with the same event ID but a flipped severity and a
  conflicting summary.
- ``monitoring_disconnect_window``: every record whose timestamp
  falls in a window is dropped, as if the monitor was disconnected
  for that window.
- ``recovery``: the same window, but the withheld records are
  re-delivered when the window ends (arrival delay recorded,
  optional duplicate replay via ``replay_duplicate_fraction``), so
  completeness can recover while timeliness does not.

Effect is measured against the undegraded baseline computed from
the same records: detection alert count (built-in rules by
default, evaluated with the pure ``rule_matches_event`` matcher and
the same greedy count/window threshold shape as
:mod:`soc.detection`, without writing alerts anywhere),
precision/recall/accuracy when ground-truth labels are supplied,
reconstruction completeness and confidence from
:func:`soc.reconstruction.reconstruct` run on the copy, and
agreement with the baseline detection set. When labels are not
supplied, label-based metrics are reported as ``unavailable`` with
a reason -- never as zero.
"""

from __future__ import annotations

import hashlib
import json
import random
from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping

from .detection import BUILTIN_RULES, rule_matches_event
from .reconstruction import reconstruct

DEGRADATION_TYPES = (
    "missing_endpoint_records",
    "missing_network_records",
    "delayed_telemetry",
    "duplicates",
    "out_of_order",
    "conflicting_observations",
    "monitoring_disconnect_window",
    "recovery",
)

_DEFAULT_LIMITATIONS = (
    "Pure in-memory experiment on a copy: no service, monitor or "
    "stored dataset was touched, so this measures sensitivity to "
    "the modelled damage, not behaviour of a live pipeline.",
    "Detection is evaluated with the rule matcher and threshold "
    "shape only; alerts are counted, not stored, and correlation, "
    "ingestion de-duplication and store validation are not modelled.",
    "Reconstruction confidence is a transparent proxy (mean of "
    "timeline confidence, high=1, medium=0.5, low=0), not a "
    "calibrated probability.",
)


# ------------------------------------------------------------------
# Hashing and small helpers
# ------------------------------------------------------------------

def dataset_hash(records: Iterable[Mapping[str, Any]]) -> str:
    """Order-sensitive SHA-256 of a record list, canonical JSON."""
    canonical = json.dumps(
        list(records), sort_keys=True, separators=(",", ":"), default=str
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(
                value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _record_id(record: Mapping[str, Any]) -> str | None:
    value = record.get("event_id") or record.get("alert_id") \
        or record.get("id")
    return str(value) if value is not None else None


def _rng(seed: int, degradation_type: str) -> random.Random:
    # Derive the stream from a hash so the same (seed, type) pair is
    # stable across processes and Python versions.
    digest = hashlib.sha256(f"{seed}:{degradation_type}".encode()).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def _validate_records(records: Any) -> list[dict]:
    if isinstance(records, (str, bytes)) or not isinstance(
            records, (list, tuple)):
        raise ValueError("records must be a list of record dicts")
    for index, record in enumerate(records):
        if not isinstance(record, Mapping):
            raise ValueError(f"records[{index}] must be a dict")
    return list(records)


def _fraction(config: Mapping[str, Any], name: str = "fraction",
              default: float = 0.5) -> float:
    value = config.get(name, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number from 0 to 1")
    if not 0.0 <= float(value) <= 1.0:
        raise ValueError(f"{name} must be from 0 to 1 (got {value!r})")
    return float(value)


def _select(config: Mapping[str, Any], eligible: list[int],
            rng: random.Random) -> list[int]:
    """Deterministic seeded selection of positions from ``eligible``."""
    if "count" in config and config["count"] is not None:
        count = config["count"]
        if isinstance(count, bool) or not isinstance(count, int) \
                or count < 0:
            raise ValueError("count must be a whole number of 0 or more")
        wanted = min(count, len(eligible))
    else:
        fraction = _fraction(config)
        # Round half up so fraction=0.5 of 5 records selects 3, and
        # any positive fraction of a non-empty set selects at least 1.
        wanted = int(len(eligible) * fraction + 0.5)
        if fraction > 0 and eligible:
            wanted = max(1, wanted)
        wanted = min(wanted, len(eligible))
    if wanted == 0:
        return []
    return sorted(rng.sample(eligible, wanted))


def _seconds(config: Mapping[str, Any], name: str,
             default: float) -> float:
    value = config.get(name, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number of seconds")
    return float(value)


# ------------------------------------------------------------------
# Degradation of a copy
# ------------------------------------------------------------------

def _window(config: Mapping[str, Any],
            records: list[dict]) -> tuple[datetime, datetime]:
    """Resolve the disconnect/recovery window deterministically."""
    duration = _seconds(
        config, "window_seconds",
        _seconds(config, "duration_seconds", 3600.0))
    if duration < 0:
        raise ValueError("window_seconds must not be negative")
    start = _parse_time(config.get("window_start"))
    if config.get("window_start") is not None and start is None:
        raise ValueError("window_start must be an ISO 8601 timestamp")
    if start is None:
        stamps = sorted(
            moment for moment in
            (_parse_time(r.get("timestamp")) for r in records)
            if moment is not None)
        if not stamps:
            raise ValueError(
                "window_start is required when no record has a "
                "readable timestamp")
        # Start 40% into the observed span so records exist on both
        # sides of the window in a typical dataset.
        start = stamps[int(len(stamps) * 0.4)]
    return start, start + timedelta(seconds=duration)


def degrade(records: Iterable[Mapping[str, Any]],
            config: Mapping[str, Any]) -> tuple[list[dict], dict]:
    """Return ``(degraded_copy, affected_counts)``; input untouched.

    ``config`` needs ``type`` (one of :data:`DEGRADATION_TYPES`) and
    accepts ``seed`` (default 0), ``fraction`` (default 0.5) or
    ``count`` for the selective degradations, plus the per-type
    parameters described in the module docstring.
    """
    original = _validate_records(records)
    if not isinstance(config, Mapping):
        raise ValueError("config must be a dict")
    degradation_type = config.get("type")
    if degradation_type not in DEGRADATION_TYPES:
        raise ValueError(
            "config type must be one of "
            + ", ".join(DEGRADATION_TYPES)
            + f" (got {degradation_type!r})")
    seed = config.get("seed", 0)
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError("seed must be a whole number")
    rng = _rng(seed, degradation_type)
    work = deepcopy(original)
    affected: dict[str, Any] = {
        "eligible": 0, "selected": 0, "removed": 0, "added": 0,
        "modified": 0, "reordered": 0, "selected_ids": [],
    }

    def note_selected(positions: list[int]) -> None:
        affected["selected"] = len(positions)
        affected["selected_ids"] = [
            _record_id(work[p]) for p in positions]

    if degradation_type in ("missing_endpoint_records",
                            "missing_network_records"):
        kind = ("endpoint_event" if degradation_type.startswith("missing_e")
                else "network_event")
        eligible = [i for i, r in enumerate(work)
                    if r.get("kind") == kind]
        chosen = _select(config, eligible, rng)
        affected["eligible"] = len(eligible)
        note_selected(chosen)
        drop = set(chosen)
        work = [r for i, r in enumerate(work) if i not in drop]
        affected["removed"] = len(chosen)

    elif degradation_type == "delayed_telemetry":
        eligible = list(range(len(work)))
        chosen = _select(config, eligible, rng)
        shift = _seconds(config, "shift_seconds", 3600.0)
        arrival_delay = _seconds(
            config, "arrival_delay_seconds", shift)
        affected["eligible"] = len(eligible)
        note_selected(chosen)
        unreadable = 0
        for position in chosen:
            record = work[position]
            moment = _parse_time(record.get("timestamp"))
            if moment is None:
                unreadable += 1
                continue
            record["timestamp"] = (
                moment + timedelta(seconds=shift)).isoformat()
            record["arrival_timestamp"] = (
                moment + timedelta(seconds=arrival_delay)).isoformat()
            record["arrival_delay_seconds"] = arrival_delay
            affected["modified"] += 1
        affected["unreadable_timestamps"] = unreadable
        affected["shift_seconds"] = shift
        affected["arrival_delay_seconds"] = arrival_delay

    elif degradation_type == "duplicates":
        eligible = list(range(len(work)))
        chosen = set(_select(config, eligible, rng))
        affected["eligible"] = len(eligible)
        note_selected(sorted(chosen))
        expanded: list[dict] = []
        for position, record in enumerate(work):
            expanded.append(record)
            if position in chosen:
                expanded.append(deepcopy(record))
                affected["added"] += 1
        work = expanded

    elif degradation_type == "out_of_order":
        eligible = list(range(len(work)))
        chosen = _select(config, eligible, rng)
        affected["eligible"] = len(eligible)
        note_selected(chosen)
        shuffled = chosen[:]
        rng.shuffle(shuffled)
        if len(chosen) > 1 and shuffled == chosen:
            # A shuffle that changes nothing would silently model no
            # damage; rotate once so the experiment stays honest.
            shuffled = shuffled[1:] + shuffled[:1]
        moved = [work[p] for p in shuffled]
        for position, record in zip(chosen, moved):
            if work[position] is not record:
                affected["reordered"] += 1
            work[position] = record

    elif degradation_type == "conflicting_observations":
        eligible = list(range(len(work)))
        chosen = set(_select(config, eligible, rng))
        affected["eligible"] = len(eligible)
        note_selected(sorted(chosen))
        flip = {"critical": "info", "high": "low", "medium": "info",
                "low": "high", "info": "high"}
        expanded = []
        for position, record in enumerate(work):
            expanded.append(record)
            if position in chosen:
                conflict = deepcopy(record)
                conflict["severity"] = flip.get(
                    str(record.get("severity") or "info").lower(),
                    "info")
                base = record.get("summary") or record.get("title") \
                    or "record"
                conflict["summary"] = (
                    f"{base} [conflicting observation: severity "
                    f"reported as {conflict['severity']}]")
                expanded.append(conflict)
                affected["added"] += 1
        work = expanded
        affected["conflicting_ids"] = affected["selected_ids"]

    elif degradation_type in ("monitoring_disconnect_window",
                              "recovery"):
        start, end = _window(config, work)
        in_window = [
            i for i, r in enumerate(work)
            if (moment := _parse_time(r.get("timestamp"))) is not None
            and start <= moment < end]
        affected["eligible"] = len(work)
        affected["window_start"] = start.isoformat()
        affected["window_end"] = end.isoformat()
        affected["window_seconds"] = (end - start).total_seconds()
        note_selected(in_window)
        withheld = set(in_window)
        if degradation_type == "monitoring_disconnect_window":
            work = [r for i, r in enumerate(work)
                    if i not in withheld]
            affected["removed"] = len(in_window)
        else:
            replay_fraction = _fraction(
                config, "replay_duplicate_fraction", 0.0)
            recovered: list[dict] = []
            delays: list[float] = []
            for position in in_window:
                record = work[position]
                moment = _parse_time(record.get("timestamp"))
                delay = (end - moment).total_seconds() \
                    if moment is not None else 0.0
                record["arrival_timestamp"] = end.isoformat()
                record["arrival_delay_seconds"] = delay
                delays.append(delay)
                recovered.append(record)
                affected["modified"] += 1
            # Duplicate replay: a seeded subset is delivered twice
            # when the backlog flushes.
            replay_rng = _rng(seed, "recovery_replay")
            replay_count = int(len(recovered) * replay_fraction + 0.5)
            replay_positions = sorted(replay_rng.sample(
                range(len(recovered)),
                min(replay_count, len(recovered)))) \
                if recovered and replay_count else []
            backlog: list[dict] = []
            for position, record in enumerate(recovered):
                backlog.append(record)
                if position in set(replay_positions):
                    backlog.append(deepcopy(record))
                    affected["added"] += 1
            rest = [r for i, r in enumerate(work)
                    if i not in withheld]
            # Backlog arrives at recovery time: after every record
            # that arrived before the window ended, before later ones.
            insert_at = next(
                (i for i, r in enumerate(rest)
                 if (m := _parse_time(r.get("timestamp"))) is not None
                 and m >= end),
                len(rest))
            work = rest[:insert_at] + backlog + rest[insert_at:]
            affected["recovered"] = len(recovered)
            affected["mean_arrival_delay_seconds"] = (
                sum(delays) / len(delays) if delays else None)
            affected["max_arrival_delay_seconds"] = (
                max(delays) if delays else None)

    affected["records_before"] = len(original)
    affected["records_after"] = len(work)
    return work, affected


# ------------------------------------------------------------------
# Measurement against the undegraded baseline
# ------------------------------------------------------------------

def _detection(records: list[dict],
               rules: list[dict]) -> dict[str, Any]:
    """Alert count and predicted-positive IDs, storing nothing.

    Mirrors the engine's greedy threshold: within each
    (exercise, instance, group) bucket, a window anchored at the
    first unused matched event collects events inside
    ``window_minutes``; reaching ``count`` yields one alert whose
    evidence is that window. Duplicate records therefore count
    towards thresholds, exactly as stored duplicates would.
    """
    alerts = 0
    predicted: set[str] = set()
    matched_events = 0
    per_rule: dict[str, int] = {}
    for rule in rules:
        if rule.get("enabled", True) is False:
            continue
        matched = [r for r in records if rule_matches_event(rule, r)]
        matched_events += len(matched)
        threshold = rule.get("threshold") or {}
        count = threshold.get("count", 1)
        window = timedelta(
            minutes=float(threshold.get("window_minutes", 60)))
        group_by = threshold.get("group_by")
        groups: dict[tuple, list[dict]] = {}
        for event in matched:
            key = (event.get("exercise_id"), event.get("instance_id"),
                   str(event.get(group_by) or "") if group_by else "")
            groups.setdefault(key, []).append(event)
        rule_alerts = 0
        for key in sorted(groups, key=lambda k: tuple(str(p) for p in k)):
            events = sorted(
                groups[key],
                key=lambda e: (str(e.get("timestamp") or ""),
                               str(_record_id(e) or "")))
            index = 0
            while index < len(events):
                anchor = _parse_time(events[index].get("timestamp"))
                cluster = [events[index]]
                following = index + 1
                while following < len(events):
                    moment = _parse_time(
                        events[following].get("timestamp"))
                    if anchor is not None and moment is not None \
                            and moment - anchor > window:
                        break
                    cluster.append(events[following])
                    following += 1
                if len(cluster) >= count:
                    rule_alerts += 1
                    for event in cluster:
                        rid = _record_id(event)
                        if rid is not None:
                            predicted.add(rid)
                    index = following
                else:
                    index += 1
        per_rule[str(rule.get("rule_id") or "rule")] = rule_alerts
        alerts += rule_alerts
    return {
        "alert_count": alerts,
        "matched_events": matched_events,
        "predicted_positive_ids": sorted(predicted),
        "alerts_by_rule": per_rule,
    }


def _label_sets(labels: Any) -> tuple[set[str], set[str]] | None:
    """(positive_ids, negative_ids) from caller labels, or None.

    Accepts a mapping of record ID -> bool, or an iterable of
    positive record IDs (every other baseline record ID is then
    treated as negative by the caller of this helper).
    """
    if labels is None:
        return None
    if isinstance(labels, Mapping):
        positives = {str(k) for k, v in labels.items() if v}
        negatives = {str(k) for k, v in labels.items() if not v}
        return positives, negatives
    if isinstance(labels, (str, bytes)):
        raise ValueError(
            "labels must be a mapping of record ID to bool, or an "
            "iterable of positive record IDs")
    return {str(item) for item in labels}, set()


def _label_metrics(predicted: set[str], positives: set[str],
                   negatives: set[str]) -> dict[str, Any]:
    tp = len(predicted & positives)
    fp = len(predicted & negatives)
    fn = len(positives - predicted)
    tn = len(negatives - predicted)

    def rate(numerator: int, denominator: int, reason: str):
        if denominator == 0:
            return {"value": None, "status": "unavailable",
                    "reason": reason}
        return {"value": numerator / denominator, "status": "ok"}

    return {
        "true_positives": tp, "false_positives": fp,
        "false_negatives": fn, "true_negatives": tn,
        "labelled_records": len(positives) + len(negatives),
        "precision": rate(tp, tp + fp,
                          "no predicted positives, so precision has "
                          "no denominator"),
        "recall": rate(tp, tp + fn,
                       "no labelled positives, so recall has no "
                       "denominator"),
        "accuracy": rate(tp + tn, tp + fp + fn + tn,
                         "no labelled records"),
    }


def _reconstruction_view(records: list[dict],
                         baseline_ids: set[str],
                         now: datetime) -> dict[str, Any]:
    instances = Counter(
        str(r["instance_id"]) for r in records if r.get("instance_id"))
    instance_id = instances.most_common(1)[0][0] if instances \
        else "PTI-01"
    report = reconstruct(
        deepcopy(records), instance_id=instance_id, now=now)
    timeline = report["timeline"]
    weights = {"high": 1.0, "medium": 0.5, "low": 0.0}
    confidence = (
        sum(weights.get(str(t.get("confidence")), 0.0)
            for t in timeline) / len(timeline)
        if timeline else None)
    present_ids = {str(t["id"]) for t in timeline if t.get("id")}
    summary = report["summary"]
    return {
        "timeline_count": len(timeline),
        "event_count": summary["event_count"],
        "alert_count": summary["alert_count"],
        "affected_roles": summary["affected_roles"],
        "confirmed_edge_count": summary["confirmed_edge_count"],
        "inferred_edge_count": summary["inferred_edge_count"],
        "missing_telemetry_count":
            summary["missing_telemetry_count"],
        "confidence_score": confidence,
        "id_completeness": (
            len(baseline_ids & present_ids) / len(baseline_ids)
            if baseline_ids else None),
    }


def _ratio(numerator: float | None, denominator: float | None):
    if numerator is None or not denominator:
        return {"value": None, "status": "unavailable",
                "reason": "baseline denominator is zero or absent"}
    return {"value": numerator / denominator, "status": "ok"}


def _delta(degraded: float | None, baseline: float | None):
    if degraded is None or baseline is None:
        return {"value": None, "status": "unavailable",
                "reason": "baseline or degraded value is absent"}
    return {"value": degraded - baseline, "status": "ok"}


# ------------------------------------------------------------------
# Experiments
# ------------------------------------------------------------------

def run_experiment(records: Iterable[Mapping[str, Any]],
                   config: Mapping[str, Any],
                   labels: Any = None,
                   rules: list[dict] | None = None) -> dict:
    """Run one degradation experiment and measure its effect.

    The original dataset is hashed before and after; the hashes are
    asserted identical and reported. Returns ``config``,
    ``affected`` counts, ``metrics`` (baseline, degraded, and the
    change), ``limitations`` and the ``degraded_records`` copy.
    """
    original = _validate_records(records)
    hash_before = dataset_hash(original)
    active_rules = deepcopy(rules) if rules is not None \
        else deepcopy(BUILTIN_RULES)

    degraded, affected = degrade(original, config)

    label_pair = _label_sets(labels)
    baseline_ids = {
        rid for r in original if (rid := _record_id(r)) is not None}
    if label_pair is not None:
        positives, negatives = label_pair
        if not isinstance(labels, Mapping):
            negatives = baseline_ids - positives
    stamps = [m for m in (_parse_time(r.get("timestamp"))
                          for r in original) if m is not None]
    # Fixed reconstruction "now" at the last baseline timestamp:
    # deterministic, and records shifted past it read as clock skew.
    now = max(stamps) if stamps else datetime(
        2100, 1, 1, tzinfo=timezone.utc)

    baseline_detection = _detection(deepcopy(original), active_rules)
    degraded_detection = _detection(deepcopy(degraded), active_rules)
    baseline_recon = _reconstruction_view(
        deepcopy(original), baseline_ids, now)
    degraded_recon = _reconstruction_view(
        deepcopy(degraded), baseline_ids, now)

    baseline_predicted = set(baseline_detection["predicted_positive_ids"])
    degraded_predicted = set(degraded_detection["predicted_positive_ids"])
    union = baseline_predicted | degraded_predicted
    agreement = (
        len(baseline_predicted & degraded_predicted) / len(union)
        if union else 1.0)

    if label_pair is None:
        unavailable = {
            "status": "unavailable",
            "reason": "no ground-truth labels were supplied, so "
                      "precision, recall and accuracy cannot be "
                      "computed; they are not zero",
            "precision": None, "recall": None, "accuracy": None,
        }
        label_block: dict[str, Any] = {
            "baseline": unavailable, "degraded": unavailable,
            "accuracy_change": {
                "value": None, "status": "unavailable",
                "reason": unavailable["reason"]},
        }
    else:
        base_labels = _label_metrics(
            baseline_predicted, positives, negatives)
        degraded_labels = _label_metrics(
            degraded_predicted, positives, negatives)
        label_block = {
            "status": "ok",
            "baseline": base_labels,
            "degraded": degraded_labels,
            "accuracy_change": _delta(
                degraded_labels["accuracy"]["value"],
                base_labels["accuracy"]["value"]),
            "precision_change": _delta(
                degraded_labels["precision"]["value"],
                base_labels["precision"]["value"]),
            "recall_change": _delta(
                degraded_labels["recall"]["value"],
                base_labels["recall"]["value"]),
        }

    metrics = {
        "detection": {
            "baseline_alert_count":
                baseline_detection["alert_count"],
            "degraded_alert_count":
                degraded_detection["alert_count"],
            "alert_count_change":
                degraded_detection["alert_count"]
                - baseline_detection["alert_count"],
            "baseline_matched_events":
                baseline_detection["matched_events"],
            "degraded_matched_events":
                degraded_detection["matched_events"],
            "baseline_alerts_by_rule":
                baseline_detection["alerts_by_rule"],
            "degraded_alerts_by_rule":
                degraded_detection["alerts_by_rule"],
            "predicted_positive_agreement_with_baseline": agreement,
            "labels": label_block,
        },
        "reconstruction": {
            "baseline": baseline_recon,
            "degraded": degraded_recon,
            "completeness": degraded_recon["id_completeness"],
            "timeline_ratio": _ratio(
                degraded_recon["timeline_count"],
                baseline_recon["timeline_count"]),
            "confirmed_edge_ratio": _ratio(
                degraded_recon["confirmed_edge_count"],
                baseline_recon["confirmed_edge_count"]),
            "confidence_change": _delta(
                degraded_recon["confidence_score"],
                baseline_recon["confidence_score"]),
            "missing_telemetry_change":
                degraded_recon["missing_telemetry_count"]
                - baseline_recon["missing_telemetry_count"],
        },
    }

    limitations = list(_DEFAULT_LIMITATIONS)
    if label_pair is None:
        limitations.append(
            "Without labels, only change versus the undegraded "
            "baseline is measured; a degraded run that agrees with "
            "the baseline is not thereby correct.")
    else:
        limitations.append(
            "Labelled records dropped by the degradation count as "
            "not predicted: missing positives lower recall, while "
            "missing negatives count as true negatives, which can "
            "flatter accuracy.")
    if config.get("type") == "delayed_telemetry":
        limitations.append(
            "Arrival fields are experiment metadata on the copy; "
            "detection thresholds use the shifted event timestamp, "
            "so pure arrival delay without timestamp shift would "
            "affect timeliness, not these counts.")
    if config.get("type") == "recovery":
        limitations.append(
            "Recovery restores the records themselves, so "
            "timestamp-based detection and completeness can return "
            "to baseline; the cost shows up as arrival delay, not "
            "as lost detections.")
    if config.get("type") == "duplicates":
        limitations.append(
            "Duplicates are byte-identical copies, so they count "
            "towards thresholds here; a store that de-duplicates on "
            "fingerprint at ingestion would absorb some of this.")

    hash_after = dataset_hash(original)
    assert hash_after == hash_before, (
        "original dataset changed during the experiment "
        f"({hash_before} -> {hash_after})")

    return {
        "config": deepcopy(dict(config)),
        "affected": affected,
        "metrics": metrics,
        "limitations": limitations,
        "original_hash_before": hash_before,
        "original_hash_after": hash_after,
        "original_preserved": hash_after == hash_before,
        "degraded_records": degraded,
        "operational_disruption": "none: pure functions on an "
                                  "in-memory copy; no I/O to any "
                                  "service",
    }


def default_experiments(seed: int = 0) -> list[dict]:
    """One config per degradation type, all sharing ``seed``."""
    return [
        {"type": "missing_endpoint_records", "fraction": 0.5,
         "seed": seed},
        {"type": "missing_network_records", "fraction": 0.5,
         "seed": seed},
        {"type": "delayed_telemetry", "fraction": 0.5, "seed": seed,
         "shift_seconds": 3600, "arrival_delay_seconds": 3600},
        {"type": "duplicates", "fraction": 0.5, "seed": seed},
        {"type": "out_of_order", "fraction": 0.5, "seed": seed},
        {"type": "conflicting_observations", "fraction": 0.5,
         "seed": seed},
        {"type": "monitoring_disconnect_window", "seed": seed,
         "window_seconds": 3600},
        {"type": "recovery", "seed": seed, "window_seconds": 3600},
    ]


def run_experiments(records: Iterable[Mapping[str, Any]],
                    configs: Iterable[Mapping[str, Any]] | None = None,
                    labels: Any = None,
                    rules: list[dict] | None = None,
                    seed: int = 0) -> list[dict]:
    """Run several experiments; defaults to :func:`default_experiments`.

    Each experiment starts from the same untouched original, whose
    hash is asserted unchanged after every run.
    """
    original = _validate_records(records)
    chosen = list(configs) if configs is not None \
        else default_experiments(seed)
    return [
        run_experiment(original, config, labels=labels, rules=rules)
        for config in chosen
    ]
