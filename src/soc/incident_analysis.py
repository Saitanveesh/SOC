"""Incident analysis over plain record dicts: correlate, explain, gate.

Pure functions. Records are the dicts the rest of the platform
already uses (events/alerts/incidents from storage, evidence and
analyst records from the blue-team workflow, or evidence-graph
nodes). Nothing is probed, executed or written; absence in the
supplied set is reported as absence, never as proof that nothing
happened.

Honesty rules, matching :mod:`soc.reconstruction` and
:mod:`soc.blueteam`:

- Direct telemetry is ``confirmed``; links or findings produced by
  correlation/detection rules or typed in by a person are
  ``inferred``; records without a usable source/timestamp are
  ``unknown``. Inferred is never relabelled confirmed.
- Root-cause output is ranked hypotheses with supporting *and*
  contradicting evidence named, plus alternative explanations.
- :func:`reconstruction_claim` is a completeness gate: while any
  essential evidence category is missing it returns ``incomplete``
  with the missing list. It only ever says the incident is fully
  reconstructed when every essential category is present.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Iterable

from .evidence_model import NODE_TYPES, parse_time, sha256_text

SEVERITIES = ("info", "low", "medium", "high", "critical")
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

# Sources that directly record an occurrence (see soc.monitoring).
DIRECT_SOURCES = (
    "wazuh", "suricata", "sysmon", "zeek", "linux",
    "firewall", "windows", "proxmox",
)
ENDPOINT_SOURCES = ("wazuh", "sysmon", "linux", "windows")
NETWORK_SOURCES = ("suricata", "zeek", "firewall")
# Local inference / human entry: useful, but not direct observation.
INFERRED_SOURCES = ("correlation", "detection", "threat_intel",
                    "manual", "synthetic")

_TECHNIQUE_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")

# Fields compared when hunting for contradictory evidence.
_CONFLICT_FIELDS = (
    "severity", "asset", "technique", "user", "status", "outcome",
    "result", "source_ip", "destination_ip", "destination_port",
    "timestamp", "sha256", "original_sha256",
)


# ------------------------------------------------------------------
# Record accessors (tolerant of the shapes already in the platform)
# ------------------------------------------------------------------

def _records(records: Any) -> list[dict]:
    if records is None:
        return []
    if isinstance(records, dict):
        # An evidence-graph dict: analyse its nodes.
        if isinstance(records.get("nodes"), list):
            return [r for r in records["nodes"] if isinstance(r, dict)]
        return [records]
    return [r for r in records if isinstance(r, dict)]


def record_id(record: dict) -> str | None:
    for field in ("id", "event_id", "alert_id", "incident_id",
                  "evidence_id", "node_id"):
        value = record.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def record_asset(record: dict) -> str | None:
    for field in ("asset_id", "asset", "host", "hostname", "role",
                  "destination_role", "system"):
        value = record.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    attrs = record.get("attributes")
    if isinstance(attrs, dict):
        return record_asset(attrs)
    return None


def record_technique(record: dict) -> str | None:
    for field in ("technique_id", "technique", "mitre_technique",
                  "mitre"):
        value = record.get(field)
        if isinstance(value, str):
            match = _TECHNIQUE_RE.search(value)
            if match:
                return match.group(1)
            if value.strip():
                return value.strip()
    for field in ("title", "summary", "event_type", "category"):
        value = record.get(field)
        if isinstance(value, str):
            match = _TECHNIQUE_RE.search(value)
            if match:
                return match.group(1)
    attrs = record.get("attributes")
    if isinstance(attrs, dict):
        return record_technique(attrs)
    return None


def record_source(record: dict) -> str | None:
    value = record.get("source")
    if isinstance(value, str) and value.strip():
        return value.strip().lower()
    attrs = record.get("attributes")
    if isinstance(attrs, dict):
        return record_source(attrs)
    return None


def record_time(record: dict) -> datetime | None:
    for field in ("timestamp", "created_at", "time", "observed_at"):
        parsed = parse_time(record.get(field))
        if parsed is not None:
            return parsed
    return None


def record_severity(record: dict) -> str | None:
    value = record.get("severity")
    if isinstance(value, str) and value.strip().lower() in _SEVERITY_RANK:
        return value.strip().lower()
    return None


def _summary(record: dict) -> str:
    for field in ("summary", "title", "human_description",
                  "event_type", "category", "type", "kind"):
        value = record.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "record"


def _check_window(window_seconds: Any) -> float:
    if isinstance(window_seconds, bool) \
            or not isinstance(window_seconds, (int, float)) \
            or window_seconds < 0:
        raise ValueError("window_seconds must be a number >= 0")
    return float(window_seconds)


def _iso(moment: datetime | None) -> str | None:
    return moment.isoformat() if moment is not None else None


# ------------------------------------------------------------------
# Classification: confirmed / inferred / unknown
# ------------------------------------------------------------------

def classify_record(record: dict) -> dict:
    """Classify one record, with the reason written down."""
    rid = record_id(record)
    source = record_source(record)
    moment = record_time(record)
    basis = str(record.get("basis") or record.get("classification")
                or "").strip().lower()
    if basis in ("confirmed", "observed"):
        classification, reason = "confirmed", \
            "record itself is marked confirmed/observed"
    elif basis in ("inferred", "suspected"):
        classification, reason = "inferred", \
            "record itself is marked inferred/suspected"
    elif source in DIRECT_SOURCES and moment is not None:
        classification, reason = "confirmed", \
            f"direct telemetry from {source} with a timestamp"
    elif source in INFERRED_SOURCES:
        classification, reason = "inferred", \
            f"{source} output is derived or human-entered, " \
            "not direct observation"
    elif source in DIRECT_SOURCES:
        classification, reason = "unknown", \
            f"{source} record without a usable timestamp; " \
            "it cannot be placed in the chronology"
    else:
        classification, reason = "unknown", \
            "no recognised source; provenance is not established"
    return {"record_id": rid, "classification": classification,
            "reason": reason, "source": source,
            "timestamp": _iso(moment)}


def classify_findings(records: Any) -> dict:
    """Group records into confirmed / inferred / unknown."""
    grouped: dict[str, list[dict]] = {
        "confirmed": [], "inferred": [], "unknown": []}
    for record in _records(records):
        entry = classify_record(record)
        grouped[entry["classification"]].append(entry)
    return {
        **grouped,
        "counts": {name: len(items) for name, items in grouped.items()},
        "detail": "confirmed = direct telemetry; inferred = derived "
                  "or human-entered; unknown = provenance or "
                  "timestamp not established. Inferred findings are "
                  "never counted as confirmed.",
    }


# ------------------------------------------------------------------
# Chronology and correlation
# ------------------------------------------------------------------

def chronology(records: Any) -> dict:
    """Multi-source timeline; untimestamped records go last, flagged."""
    entries = []
    for record in _records(records):
        moment = record_time(record)
        entries.append({
            "record_id": record_id(record),
            "timestamp": _iso(moment),
            "source": record_source(record),
            "kind": record.get("kind") or record.get("type"),
            "asset": record_asset(record),
            "technique": record_technique(record),
            "severity": record_severity(record),
            "summary": _summary(record),
            "classification":
                classify_record(record)["classification"],
            "_moment": moment,
        })
    entries.sort(key=lambda e: (e["_moment"] is None,
                                e["_moment"] or datetime.max.replace(
                                    tzinfo=timezone.utc),
                                e["record_id"] or ""))
    previous = None
    for entry in entries:
        moment = entry.pop("_moment")
        entry["gap_seconds"] = (
            None if moment is None or previous is None
            else (moment - previous).total_seconds())
        entry["timestamp_missing"] = moment is None
        if moment is not None:
            previous = moment
    stamped = [e for e in entries if not e["timestamp_missing"]]
    return {
        "entries": entries,
        "sources": sorted({e["source"] for e in entries if e["source"]}),
        "start": stamped[0]["timestamp"] if stamped else None,
        "end": stamped[-1]["timestamp"] if stamped else None,
        "duration_seconds": (
            (parse_time(stamped[-1]["timestamp"])
             - parse_time(stamped[0]["timestamp"])).total_seconds()
            if len(stamped) >= 2 else None),
        "untimestamped_count":
            sum(1 for e in entries if e["timestamp_missing"]),
        "detail": "sorted by recorded timestamp across all sources; "
                  "clock differences between sources are not "
                  "corrected, so close ordering is approximate",
    }


def correlate(records: Any, *, window_seconds: float = 600,
              include_singletons: bool = False) -> dict:
    """Group records that plausibly belong to one incident.

    Two records link when an alert cites the other as evidence, or
    when they share an asset, user or technique within the time
    window. Every link records its basis; time-proximity links are
    inference, evidence citations are confirmed.
    """
    window = _check_window(window_seconds)
    items = _records(records)
    parent = list(range(len(items)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    links: list[dict] = []

    def link(i: int, j: int, basis: str, classification: str) -> None:
        ri, rj = find(i), find(j)
        if ri != rj:
            parent[max(ri, rj)] = min(ri, rj)
        links.append({
            "record_ids": [record_id(items[i]), record_id(items[j])],
            "basis": basis,
            "classification": classification,
        })

    by_id = {record_id(r): i for i, r in enumerate(items)
             if record_id(r)}
    for i, record in enumerate(items):
        for evidence_id in record.get("evidence_event_ids") or []:
            j = by_id.get(evidence_id)
            if j is not None and j != i:
                link(i, j,
                     f"alert cites {evidence_id} as evidence",
                     "confirmed")
        incident_id = record.get("incident_id")
        if incident_id:
            for j, other in enumerate(items):
                if j > i and other.get("incident_id") == incident_id:
                    link(i, j, f"same incident {incident_id}",
                         "confirmed")

    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            a, b = items[i], items[j]
            ta, tb = record_time(a), record_time(b)
            if ta is None or tb is None:
                continue
            gap = abs((ta - tb).total_seconds())
            if gap > window:
                continue
            shared = []
            if record_asset(a) and record_asset(a) == record_asset(b):
                shared.append(f"same asset {record_asset(a)}")
            user_a = a.get("user") or a.get("username")
            user_b = b.get("user") or b.get("username")
            if user_a and user_a == user_b:
                shared.append(f"same user {user_a}")
            if record_technique(a) \
                    and record_technique(a) == record_technique(b):
                shared.append(f"same technique {record_technique(a)}")
            if shared:
                link(i, j,
                     "; ".join(shared)
                     + f"; {gap:.0f}s apart (window {window:.0f}s)",
                     "inferred")

    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(len(items)):
        groups[find(i)].append(i)
    result = []
    for number, (_, members) in enumerate(
            sorted(groups.items(), key=lambda kv: min(kv[1])), start=1):
        if len(members) == 1 and not include_singletons:
            continue
        member_records = [items[i] for i in members]
        member_ids = {record_id(r) for r in member_records}
        times = [t for t in (record_time(r) for r in member_records)
                 if t is not None]
        result.append({
            "group_id": f"group-{number}",
            "record_ids": [record_id(r) for r in member_records],
            "record_count": len(member_records),
            "sources": sorted({record_source(r)
                               for r in member_records
                               if record_source(r)}),
            "assets": sorted({record_asset(r)
                              for r in member_records
                              if record_asset(r)}),
            "techniques": sorted({record_technique(r)
                                  for r in member_records
                                  if record_technique(r)}),
            "start": _iso(min(times)) if times else None,
            "end": _iso(max(times)) if times else None,
            "cross_system": len({record_source(r)
                                 for r in member_records
                                 if record_source(r)}) > 1,
            "links": [entry for entry in links
                      if set(entry["record_ids"]) <= member_ids],
        })
    return {
        "groups": result,
        "group_count": len(result),
        "record_count": len(items),
        "window_seconds": window,
        "detail": "evidence-citation and same-incident links are "
                  "confirmed; shared asset/user/technique within "
                  "the window is inference and is labelled so",
    }


def consolidate_duplicate_alerts(alerts: Any, *,
                                 window_seconds: float = 900) -> dict:
    """Merge alerts with the same asset and technique in a window.

    Chaining applies: alerts each within the window of the previous
    one in the group consolidate together. Alerts missing an asset
    or technique are never merged with anything -- there is not
    enough to say they are duplicates -- and say why.
    """
    window = _check_window(window_seconds)
    items = [r for r in _records(alerts)
             if (r.get("kind") in (None, "security_alert", "alert")
                 or r.get("type") == "alert" or r.get("alert_id"))]
    buckets: dict[tuple[str, str], list[dict]] = defaultdict(list)
    ungroupable = []
    for alert in items:
        asset, technique = record_asset(alert), record_technique(alert)
        if not asset or not technique:
            ungroupable.append({
                "alert": deepcopy(alert),
                "reason": "missing " + " and ".join(
                    name for name, value in
                    (("asset", asset), ("technique", technique))
                    if not value)
                + "; cannot be shown to duplicate another alert",
            })
        else:
            buckets[(asset, technique)].append(alert)

    consolidated = []
    for (asset, technique), bucket in sorted(buckets.items()):
        bucket.sort(key=lambda r: (record_time(r) is None,
                                   record_time(r) or datetime.max
                                   .replace(tzinfo=timezone.utc),
                                   record_id(r) or ""))
        clusters: list[list[dict]] = [[bucket[0]]]
        for alert in bucket[1:]:
            previous = record_time(clusters[-1][-1])
            moment = record_time(alert)
            if previous is not None and moment is not None \
                    and (moment - previous).total_seconds() <= window:
                clusters[-1].append(alert)
            else:
                clusters.append([alert])
        for cluster in clusters:
            times = [t for t in (record_time(r) for r in cluster)
                     if t is not None]
            severities = [record_severity(r) for r in cluster
                          if record_severity(r)]
            consolidated.append({
                "representative_alert_id": record_id(cluster[0]),
                "alert_ids": [record_id(r) for r in cluster],
                "count": len(cluster),
                "duplicates_merged": len(cluster) - 1,
                "asset": asset,
                "technique": technique,
                "sources": sorted({record_source(r) for r in cluster
                                   if record_source(r)}),
                "max_severity": (
                    max(severities, key=_SEVERITY_RANK.get)
                    if severities else None),
                "first_seen": _iso(min(times)) if times else None,
                "last_seen": _iso(max(times)) if times else None,
                "basis": f"same asset {asset} and technique "
                         f"{technique}, each within "
                         f"{window:.0f}s of the previous alert",
            })
    consolidated.sort(key=lambda c: (c["first_seen"] is None,
                                     c["first_seen"] or "",
                                     c["asset"], c["technique"]))
    return {
        "consolidated": consolidated,
        "input_alert_count": len(items),
        "consolidated_count": len(consolidated),
        "duplicates_merged":
            sum(c["duplicates_merged"] for c in consolidated),
        "ungroupable": ungroupable,
        "window_seconds": window,
    }


# ------------------------------------------------------------------
# Conflicts, assets, impact
# ------------------------------------------------------------------

def _field_value(record: dict, field: str) -> Any:
    if field == "asset":
        return record_asset(record)
    if field == "technique":
        return record_technique(record)
    if field == "timestamp":
        moment = record_time(record)
        return _iso(moment)
    value = record.get(field)
    if value is None and isinstance(record.get("attributes"), dict):
        value = record["attributes"].get(field)
    return value


def find_conflicting_evidence(records: Any) -> dict:
    """Find records about the same subject that contradict each other.

    Subjects are matched by record id (the same event/alert/evidence
    reported twice) or by an explicit ``subject_id``/``entity_id``.
    Any compared field with two different non-empty values is a
    conflict; hash conflicts are flagged critical because they mean
    the preserved original may have been altered.
    """
    subjects: dict[str, list[dict]] = defaultdict(list)
    for record in _records(records):
        subject = record.get("subject_id") or record.get("entity_id") \
            or record_id(record)
        if subject:
            subjects[str(subject)].append(record)
    conflicts = []
    for subject, group in sorted(subjects.items()):
        if len(group) < 2:
            continue
        for field in _CONFLICT_FIELDS:
            values: dict[str, dict] = {}
            for record in group:
                value = _field_value(record, field)
                if value is None or value == "":
                    continue
                key = str(value).strip().lower() \
                    if field in ("sha256", "original_sha256",
                                 "severity", "status", "outcome",
                                 "result") else str(value)
                entry = values.setdefault(key, {
                    "value": value, "record_ids": [], "sources": []})
                entry["record_ids"].append(record_id(record))
                source = record_source(record)
                if source and source not in entry["sources"]:
                    entry["sources"].append(source)
            if len(values) > 1:
                conflicts.append({
                    "subject_id": subject,
                    "field": field,
                    "values": list(values.values()),
                    "severity": "critical" if field in (
                        "sha256", "original_sha256") else "medium",
                    "detail": (
                        "the same evidence carries two different "
                        "hashes; at most one preserved original can "
                        "be intact" if field in (
                            "sha256", "original_sha256") else
                        f"records about {subject} disagree on "
                        f"{field}; neither value is preferred here"),
                })
    return {
        "conflicts": conflicts,
        "conflict_count": len(conflicts),
        "subjects_checked": sum(1 for g in subjects.values()
                                if len(g) >= 2),
        "detail": "conflicts are reported, not resolved; resolving "
                  "one needs the original source records",
    }


def affected_assets(records: Any) -> dict:
    """Per-asset rollup: counts, sources, techniques, time span."""
    per_asset: dict[str, list[dict]] = defaultdict(list)
    unattributed = 0
    for record in _records(records):
        asset = record_asset(record)
        if asset:
            per_asset[asset].append(record)
        else:
            unattributed += 1
    assets = []
    for asset, group in sorted(per_asset.items()):
        times = [t for t in (record_time(r) for r in group)
                 if t is not None]
        severities = Counter(record_severity(r) for r in group
                             if record_severity(r))
        assets.append({
            "asset": asset,
            "record_count": len(group),
            "record_ids": [record_id(r) for r in group],
            "sources": sorted({record_source(r) for r in group
                               if record_source(r)}),
            "techniques": sorted({record_technique(r) for r in group
                                  if record_technique(r)}),
            "severities": dict(severities),
            "max_severity": (
                max(severities, key=_SEVERITY_RANK.get)
                if severities else None),
            "first_seen": _iso(min(times)) if times else None,
            "last_seen": _iso(max(times)) if times else None,
            "users": sorted({str(r.get("user") or r.get("username"))
                             for r in group
                             if r.get("user") or r.get("username")}),
        })
    assets.sort(key=lambda a: (-a["record_count"], a["asset"]))
    return {"assets": assets, "asset_count": len(assets),
            "unattributed_records": unattributed}


def impact_assessment(records: Any) -> dict:
    """Explained impact level from what the records actually show."""
    items = _records(records)
    if not items:
        return {"level": "unknown", "score": 0, "factors": [],
                "detail": "no records supplied; impact is unknown, "
                          "not zero"}
    assets = affected_assets(items)
    techniques = {record_technique(r) for r in items
                  if record_technique(r)}
    severities = Counter(record_severity(r) for r in items
                         if record_severity(r))
    classifications = classify_findings(items)["counts"]
    timeline = chronology(items)
    factors = []

    def add(factor: str, points: int, detail: str) -> None:
        if points:
            factors.append({"factor": factor, "points": points,
                            "detail": detail})

    add("affected_assets", min(assets["asset_count"], 5) * 4,
        f"{assets['asset_count']} asset(s) appear in the records")
    add("critical_alerts", severities.get("critical", 0) * 15,
        f"{severities.get('critical', 0)} critical-severity record(s)")
    add("high_alerts", severities.get("high", 0) * 8,
        f"{severities.get('high', 0)} high-severity record(s)")
    add("techniques", min(len(techniques), 6) * 3,
        f"{len(techniques)} distinct technique(s): "
        + ", ".join(sorted(techniques)))
    duration = timeline["duration_seconds"] or 0
    add("duration", 10 if duration >= 3600 else
        5 if duration >= 600 else 0,
        f"activity spans {duration:.0f}s of recorded time")
    add("confirmed_records", min(classifications["confirmed"], 10),
        f"{classifications['confirmed']} confirmed record(s) "
        "ground the assessment")
    score = min(100, sum(f["points"] for f in factors))
    level = ("critical" if score >= 70 else "high" if score >= 45
             else "medium" if score >= 25 else "low")
    return {
        "level": level,
        "score": score,
        "factors": factors,
        "asset_count": assets["asset_count"],
        "techniques": sorted(techniques),
        "classification_counts": classifications,
        "detail": "level is scored only from supplied records; "
                  + ("no confirmed records ground it, so treat it "
                     "as provisional" if not classifications["confirmed"]
                     else "confirmed records ground it"),
    }


# ------------------------------------------------------------------
# Confidence, hypotheses, alternatives
# ------------------------------------------------------------------

def evidence_confidence(record: dict,
                        corroborating: Any = None) -> dict:
    """Explained 0..1 confidence for one record.

    Factors: source directness, usable timestamp, preserved
    original with a matching hash, corroboration by other sources,
    and penalties for synthetic data or a hash mismatch. The score
    is a summary of the listed factors, never a bare number.
    """
    if not isinstance(record, dict):
        raise ValueError("record must be a dict")
    factors = []

    def add(factor: str, delta: float, detail: str) -> None:
        factors.append({"factor": factor, "delta": round(delta, 3),
                        "detail": detail})

    source = record_source(record)
    if source in DIRECT_SOURCES:
        add("direct_telemetry", 0.35,
            f"{source} directly records occurrences")
    elif source in INFERRED_SOURCES:
        add("derived_source", 0.10,
            f"{source} output is derived or human-entered")
    elif source:
        add("unrecognised_source", 0.05,
            f"source {source!r} is not a known telemetry source")
    else:
        add("no_source", 0.0, "no source recorded")

    if record_time(record) is not None:
        add("timestamp", 0.15, "usable timestamp recorded")
    else:
        add("no_timestamp", 0.0,
            "no usable timestamp; cannot be placed in time")

    original = record.get("original_text")
    digest = record.get("original_sha256") or record.get("sha256")
    if isinstance(original, str) and digest:
        if sha256_text(original) == str(digest).strip().lower():
            add("verified_original", 0.30,
                "original text preserved and matches its SHA-256")
        else:
            add("hash_mismatch", -0.40,
                "original text does NOT match its SHA-256; "
                "treat as altered")
    elif isinstance(original, str):
        add("original_without_hash", 0.10,
            "original text preserved but no hash to check it")
    elif digest:
        add("hash_without_original", 0.10,
            "hash registered but original text not supplied here, "
            "so it was not checked")

    others = [r for r in _records(corroborating)
              if record_id(r) != record_id(record)]
    asset, technique = record_asset(record), record_technique(record)
    corroborators = [
        r for r in others
        if (asset and record_asset(r) == asset)
        or (technique and record_technique(r) == technique)]
    distinct_sources = {record_source(r) for r in corroborators
                        if record_source(r) and record_source(r) != source}
    if distinct_sources:
        add("corroboration", min(0.20, 0.10 * len(distinct_sources)),
            "corroborated by other source(s): "
            + ", ".join(sorted(distinct_sources)))
    if record.get("synthetic") is True:
        add("synthetic", -0.15,
            "marked synthetic/training data, not live evidence")

    score = round(max(0.0, min(1.0,
                               sum(f["delta"] for f in factors))), 3)
    level = ("high" if score >= 0.7 else "medium" if score >= 0.45
             else "low" if score >= 0.2 else "very_low")
    return {"record_id": record_id(record), "score": score,
            "level": level, "factors": factors,
            "classification": classify_record(record)["classification"]}


def _pattern_hypotheses(items: list[dict]) -> list[dict]:
    """Candidate explanations generated from observable patterns."""
    hypotheses = []
    text_of = lambda r: " ".join(  # noqa: E731 - local shorthand
        str(r.get(f) or "") for f in
        ("event_type", "category", "summary", "title")).lower()
    failures = [r for r in items if "authentication_failure" in text_of(r)
                or "failed login" in text_of(r)
                or record_technique(r) == "T1110"]
    successes = [r for r in items
                 if "authentication_success" in text_of(r)
                 or "successful login" in text_of(r)
                 or record_technique(r) == "T1078"]
    if failures:
        supporting = [record_id(r) for r in failures + successes]
        contradicting = []
        if successes and failures:
            first_failure = min(
                (record_time(r) for r in failures
                 if record_time(r)), default=None)
            early = [r for r in successes if record_time(r)
                     and first_failure
                     and record_time(r) < first_failure]
            contradicting = [record_id(r) for r in early]
        hypotheses.append({
            "id": "hypothesis-credential-guessing",
            "statement": "Credential guessing (brute force) against "
                         "an account, possibly succeeding",
            "supporting_evidence_ids": supporting,
            "contradicting_evidence_ids": contradicting,
            "detail": f"{len(failures)} authentication failure(s) and "
                      f"{len(successes)} success(es) in the records"
                      + ("; a success before the failures weakens "
                         "the 'guessing led to access' reading"
                         if contradicting else ""),
        })
    users: dict[str, list[dict]] = defaultdict(list)
    for record in items:
        user = record.get("user") or record.get("username")
        if user:
            users[str(user)].append(record)
    for user, group in sorted(users.items()):
        assets = {record_asset(r) for r in group if record_asset(r)}
        if len(assets) >= 2:
            hypotheses.append({
                "id": f"hypothesis-lateral-{user}",
                "statement": f"Account {user} moved between assets "
                             f"({', '.join(sorted(assets))})",
                "supporting_evidence_ids":
                    [record_id(r) for r in group],
                "contradicting_evidence_ids": [],
                "detail": "same account on multiple assets; shared "
                          "service accounts and normal administration "
                          "look the same in these records",
            })
    scans = [r for r in items if record_technique(r) == "T1046"
             or "port_scan" in text_of(r) or "port scan" in text_of(r)]
    if scans:
        hypotheses.append({
            "id": "hypothesis-discovery-scan",
            "statement": "Network/service discovery scanning "
                         "preceded or accompanied the incident",
            "supporting_evidence_ids": [record_id(r) for r in scans],
            "contradicting_evidence_ids": [],
            "detail": f"{len(scans)} scanning record(s)",
        })
    return hypotheses


def root_cause_hypotheses(records: Any,
                          hypotheses: Any = None) -> dict:
    """Ranked root-cause hypotheses with evidence for and against.

    Caller-supplied hypotheses (``statement`` plus supporting /
    contradicting evidence ids) are scored against the records;
    without them, candidates are generated from observable patterns.
    Unknown evidence ids are named and score nothing. A hypothesis
    is ``confirmed`` only with at least two supporting confirmed
    records and no contradicting evidence; otherwise it stays
    ``inferred`` (or ``unknown`` with no support at all).
    """
    items = _records(records)
    by_id = {record_id(r): r for r in items if record_id(r)}
    if hypotheses is None:
        candidates = _pattern_hypotheses(items)
        generated = True
    else:
        candidates = []
        for hypothesis in _records(hypotheses):
            statement = hypothesis.get("statement") \
                or hypothesis.get("title")
            if not isinstance(statement, str) or not statement.strip():
                raise ValueError(
                    "each hypothesis needs a statement")
            candidates.append({
                "id": hypothesis.get("id"),
                "statement": statement.strip(),
                "supporting_evidence_ids": list(
                    hypothesis.get("supporting_evidence_ids") or []),
                "contradicting_evidence_ids": list(
                    hypothesis.get("contradicting_evidence_ids") or []),
                "detail": hypothesis.get("detail") or "",
            })
        generated = False

    ranked = []
    for index, candidate in enumerate(candidates, start=1):
        supporting = [i for i in candidate["supporting_evidence_ids"]
                      if i in by_id]
        contradicting = [
            i for i in candidate["contradicting_evidence_ids"]
            if i in by_id]
        unknown_ids = [i for i in
                       candidate["supporting_evidence_ids"]
                       + candidate["contradicting_evidence_ids"]
                       if i not in by_id]
        confirmed_support = [
            i for i in supporting
            if classify_record(by_id[i])["classification"]
            == "confirmed"]
        distinct_sources = {record_source(by_id[i]) for i in supporting
                            if record_source(by_id[i])}
        score = round(
            2.0 * len(confirmed_support)
            + 1.0 * (len(supporting) - len(confirmed_support))
            + 0.5 * max(0, len(distinct_sources) - 1)
            - 2.0 * len(contradicting), 2)
        if len(confirmed_support) >= 2 and not contradicting:
            classification = "confirmed"
        elif supporting:
            classification = "inferred"
        else:
            classification = "unknown"
        ranked.append({
            "id": candidate.get("id") or f"hypothesis-{index}",
            "statement": candidate["statement"],
            "score": score,
            "classification": classification,
            "supporting_evidence_ids": supporting,
            "contradicting_evidence_ids": contradicting,
            "unknown_evidence_ids": unknown_ids,
            "supporting_sources": sorted(distinct_sources),
            "detail": candidate.get("detail") or "",
            "scoring": "2 per supporting confirmed record, 1 per "
                       "other supporting record, +0.5 per extra "
                       "source, -2 per contradicting record",
        })
    ranked.sort(key=lambda h: (-h["score"], h["statement"]))
    for rank, hypothesis in enumerate(ranked, start=1):
        hypothesis["rank"] = rank
    return {
        "hypotheses": ranked,
        "generated_from_patterns": generated,
        "detail": "ranking orders explanations by the evidence "
                  "supplied; it does not prove the top one. "
                  "Contradicting evidence is listed, not hidden.",
    }


def alternative_explanations(records: Any) -> dict:
    """Non-incident explanations that must be ruled out, with checks."""
    items = _records(records)
    classifications = classify_findings(items)["counts"]
    conflicts = find_conflicting_evidence(items)["conflict_count"]
    alternatives = [
        {
            "id": "alternative-authorized-activity",
            "statement": "Authorized administration or an approved "
                         "exercise produced this activity",
            "plausibility": "must_rule_out",
            "check": "compare against the exercise plan, change "
                     "records and analyst decisions for the window",
        },
        {
            "id": "alternative-benign-account-use",
            "statement": "Normal account use (shared/service "
                         "accounts, mistyped passwords) explains "
                         "the authentication pattern",
            "plausibility": "must_rule_out",
            "check": "confirm account owners and expected logon "
                     "assets/times with the asset owners",
        },
        {
            "id": "alternative-sensor-or-clock-error",
            "statement": "Sensor mislabelling or clock differences "
                         "between sources created a false pattern",
            "plausibility": "elevated" if conflicts else "possible",
            "check": "verify source clocks and rule definitions; "
                     + (f"{conflicts} conflicting field(s) already "
                        "found" if conflicts else
                        "no conflicting fields found in the records"),
        },
        {
            "id": "alternative-duplicate-ingestion",
            "statement": "The same log was ingested more than once, "
                         "inflating counts",
            "plausibility": "possible",
            "check": "compare record fingerprints/hashes before "
                     "treating volume as significance",
        },
    ]
    if classifications["confirmed"] == 0 and items:
        alternatives.append({
            "id": "alternative-insufficient-evidence",
            "statement": "There is not enough confirmed evidence "
                         "to prefer any incident explanation yet",
            "plausibility": "elevated",
            "check": "collect direct endpoint/network telemetry "
                     "for the window before concluding",
        })
    return {"alternatives": alternatives,
            "detail": "each alternative stays open until its check "
                      "is recorded; listing them is not dismissing "
                      "the incident"}


# ------------------------------------------------------------------
# Completeness gate
# ------------------------------------------------------------------

# Essential evidence categories for claiming a reconstruction.
# (key, label, how presence is detected in the supplied records)
ESSENTIAL_EVIDENCE = (
    ("experiment_context", "experiment/exercise context",
     "an experiment node or a record naming its exercise"),
    ("identified_asset", "identified affected asset",
     "a record naming the asset/role involved"),
    ("timestamped_events", "timestamped events",
     "at least one event with a usable timestamp"),
    ("endpoint_telemetry", "endpoint telemetry",
     "a record from an endpoint source (wazuh/sysmon/linux/windows)"),
    ("network_telemetry", "network telemetry",
     "a record from a network source (suricata/zeek/firewall)"),
    ("security_alert", "security alert",
     "an alert record citing its evidence"),
    ("incident_record", "incident record",
     "an incident record opening the case"),
    ("hashed_evidence", "preserved evidence with SHA-256",
     "an evidence record whose original text matches its hash, "
     "or a registered hash"),
    ("analyst_decision", "analyst decision",
     "a recorded analyst decision/triage outcome"),
    ("response", "response action",
     "a recorded response/containment action"),
    ("recovery", "recovery record",
     "a recorded recovery outcome"),
    ("retest", "retest result",
     "a recorded retest after recovery"),
)


def _essential_presence(items: list[dict]) -> dict[str, list[str]]:
    """Map each essential category to the record ids satisfying it."""
    present: dict[str, list[str]] = {key: [] for key, _, _
                                      in ESSENTIAL_EVIDENCE}

    def add(key: str, record: dict) -> None:
        rid = record_id(record) or "(unnamed record)"
        if rid not in present[key]:
            present[key].append(rid)

    for record in items:
        kind = str(record.get("kind") or record.get("type") or "")
        source = record_source(record)
        if kind == "experiment" or record.get("exercise_id"):
            add("experiment_context", record)
        if record_asset(record) or kind == "asset":
            add("identified_asset", record)
        if kind in ("event", "endpoint_event", "network_event") \
                and record_time(record) is not None:
            add("timestamped_events", record)
        if source in ENDPOINT_SOURCES or kind == "endpoint_event":
            add("endpoint_telemetry", record)
        if source in NETWORK_SOURCES or kind == "network_event":
            add("network_telemetry", record)
        if kind in ("alert", "security_alert") or record.get("alert_id"):
            add("security_alert", record)
        if kind == "incident" or record.get("incident_id") \
                and kind not in ("endpoint_event", "network_event",
                                 "security_alert", "alert", "event"):
            add("incident_record", record)
        original = record.get("original_text")
        digest = record.get("original_sha256") or record.get("sha256")
        if kind == "evidence" or digest:
            if isinstance(original, str) and digest:
                if sha256_text(original) == str(digest).strip().lower():
                    add("hashed_evidence", record)
            elif digest:
                add("hashed_evidence", record)
        if kind in ("analyst_decision", "decision") \
                or record.get("decision"):
            add("analyst_decision", record)
        if kind in ("response", "recommendation") \
                or record.get("response_action"):
            add("response", record)
        if kind == "recovery" or record.get("recovery_status") in (
                "recovered", "failed"):
            add("recovery", record)
        if kind == "retest" or record.get("retest_result"):
            add("retest", record)
    return present


def reconstruction_claim(records: Any, *,
                         essential: Iterable[str] | None = None) -> dict:
    """Completeness gate for claiming an incident is reconstructed.

    Returns ``status: "incomplete"`` with every missing essential
    category named while any essential evidence is absent. Only
    when all essential categories are present does it return
    ``status: "fully_reconstructed"``. Accepts record dicts or an
    evidence-graph dict (its nodes are analysed).
    """
    items = _records(records)
    if essential is None:
        required = [key for key, _, _ in ESSENTIAL_EVIDENCE]
    else:
        required = list(essential)
        known = {key for key, _, _ in ESSENTIAL_EVIDENCE}
        unknown = [key for key in required if key not in known]
        if unknown:
            raise ValueError(
                "unknown essential evidence categories: "
                + ", ".join(unknown)
                + "; known: " + ", ".join(sorted(known)))
    labels = {key: (label, how) for key, label, how
              in ESSENTIAL_EVIDENCE}
    presence = _essential_presence(items)
    present = [{"key": key, "label": labels[key][0],
                "record_ids": presence[key]}
               for key in required if presence[key]]
    missing = [{"key": key, "label": labels[key][0],
                "needed": labels[key][1]}
               for key in required if not presence[key]]
    complete = not missing
    return {
        "status": "fully_reconstructed" if complete else "incomplete",
        "claim": ("fully reconstructed: every essential evidence "
                  "category is present in the supplied records"
                  if complete else
                  "incomplete reconstruction: essential evidence "
                  "is missing ("
                  + ", ".join(m["label"] for m in missing)
                  + "); no stronger claim is supported"),
        "present_essential_evidence": present,
        "missing_essential_evidence": missing,
        "completeness_ratio": round(
            len(present) / len(required), 3) if required else 1.0,
        "record_count": len(items),
        "detail": "presence means a supplied record satisfies the "
                  "category; it does not by itself prove the "
                  "records agree with each other -- see "
                  "find_conflicting_evidence",
    }


def analyze_incident(records: Any, *, hypotheses: Any = None,
                     window_seconds: float = 600) -> dict:
    """Run the full analysis bundle over one set of records."""
    items = _records(records)
    return {
        "record_count": len(items),
        "chronology": chronology(items),
        "correlation": correlate(items, window_seconds=window_seconds),
        "duplicate_alerts": consolidate_duplicate_alerts(items),
        "conflicting_evidence": find_conflicting_evidence(items),
        "affected_assets": affected_assets(items),
        "impact": impact_assessment(items),
        "classification": classify_findings(items),
        "confidence": [evidence_confidence(r, items) for r in items],
        "root_cause": root_cause_hypotheses(items, hypotheses),
        "alternative_explanations": alternative_explanations(items),
        "reconstruction": reconstruction_claim(items),
    }


# Re-exported so callers can sanity-check node types without
# importing both modules.
__all__ = [
    "NODE_TYPES", "ESSENTIAL_EVIDENCE", "analyze_incident",
    "alternative_explanations", "affected_assets", "chronology",
    "classify_findings", "classify_record",
    "consolidate_duplicate_alerts", "correlate",
    "evidence_confidence", "find_conflicting_evidence",
    "impact_assessment", "reconstruction_claim",
    "root_cause_hypotheses",
]
