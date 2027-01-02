"""Security posture score with honest confidence.

The score is a weighted average of seven components. The weights are
fixed and documented here so the number can always be explained:

- ``monitoring`` 25: are nodes, services and sensors actually seen?
- ``compliance`` 20: do the configuration safety checks pass?
- ``incidents`` 20: are incidents open, and how serious are they?
- ``controls`` 15: are agents and controls observed, or only planned?
- ``coverage`` 10: how much of the range is covered by detection?
- ``freshness`` 5: how recent is the newest evidence per node?
- ``recovery`` 5: is restore/recovery verified, or only hoped for?

Missing data never defaults to secure. A component with no evidence
has score ``None``, contributes nothing to the point score, lowers
the confidence, and widens ``score_range``: the low end treats every
unknown component as 0 and the high end treats it as 100, with a
further allowance for low-confidence components. Configured-only
evidence scores less than observed evidence, and inferred evidence
is never counted as confirmed.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any

WEIGHTS = {
    "monitoring": 25,
    "compliance": 20,
    "incidents": 20,
    "controls": 15,
    "coverage": 10,
    "freshness": 5,
    "recovery": 5,
}

_SEVERITY_PENALTY = {
    "critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1,
}
_PROVENANCE_POINTS = {
    "observed": 100.0, "stale": 40.0, "configured": 25.0,
    "inferred": 15.0, "unknown": 0.0,
}
_STATUS_POINTS = {
    "healthy": 100.0, "active": 100.0, "ok": 100.0, "up": 100.0,
    "degraded": 50.0, "planned": 25.0, "offline": 0.0, "down": 0.0,
    "not_connected": 0.0, "unavailable": 0.0, "retired": 0.0,
}


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _round(value: float | None) -> float | None:
    return None if value is None else round(float(value), 1)


_PROVENANCE_RANK = {"unknown": 0, "inferred": 1, "configured": 2,
                    "stale": 3, "observed": 4}


def _source_provenance(values) -> str:
    """Weakest provenance among the actual data sources used.

    Provenance describes where the evidence came from; it is never
    derived from the confidence number. A component built from a mix
    of observed and configured inputs is only as well provenanced as
    its weakest input.
    """
    labels = [v for v in values if v in _PROVENANCE_RANK]
    if not labels:
        return "unknown"
    return min(labels, key=lambda v: _PROVENANCE_RANK[v])


def _component(name: str, score: float | None, confidence: float,
               evidence: list[str], unknown_reason: str | None = None,
               provenance: str = "unknown") -> dict:
    if provenance not in _PROVENANCE_RANK:
        provenance = "unknown"
    # A non-finite or out-of-range rate is undefined, never clamped
    # into a perfect (or any) score: NaN/inf previously became 100.
    if score is not None and (
            isinstance(score, bool)
            or not isinstance(score, (int, float))
            or not math.isfinite(score) or not 0.0 <= score <= 100.0):
        score = None
        unknown_reason = unknown_reason or (
            "the supplied rate was not a finite number from 0 to 100, "
            "so this component is undefined")
    if (isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not math.isfinite(confidence)):
        confidence = 0.0
    return {
        "weight": WEIGHTS[name],
        "score": _round(score) if score is not None else None,
        # Explicit undefined-rate marker: consumers must not have to
        # infer "unknown" from a missing/None score alone.
        "rate_defined": score is not None,
        "undefined_reason": None if score is not None else (
            unknown_reason or "no evidence, so this rate is undefined"),
        "confidence": _round(max(0.0, min(100.0, confidence))),
        "evidence": evidence,
        "unknown_reason": unknown_reason,
        # Source-derived only: high confidence in a caller-supplied
        # or configured value never upgrades it to "observed".
        "provenance": "unknown" if score is None else provenance,
    }


def _aggregate(components: dict[str, dict]) -> dict:
    known = {n: c for n, c in components.items() if c["score"] is not None}
    known_weight = sum(c["weight"] for c in known.values())
    missing_weight = 100 - known_weight
    defined = sorted(known)
    undefined = sorted(set(components) - set(known))
    if not known:
        return {"score": None, "rate_defined": False,
                "undefined_reason": (
                    "no component has evidence, so the posture rate "
                    "is undefined"),
                "defined_components": defined,
                "undefined_components": undefined,
                "known_weight": 0, "missing_weight": 100,
                "confidence_percent": 0.0,
                "score_range": [0.0, 100.0]}
    points = sum(c["score"] * c["weight"] / 100.0 for c in known.values())
    score = points / known_weight * 100.0
    confidence = sum(
        c["weight"] * c["confidence"] / 100.0 for c in known.values())
    uncertainty = sum(
        c["weight"] * (1 - c["confidence"] / 100.0) * 0.25
        for c in known.values())
    low = max(0.0, points - uncertainty)
    high = min(100.0, points + missing_weight + uncertainty)
    return {
        "score": _round(score),
        "rate_defined": True,
        "undefined_reason": None,
        "defined_components": defined,
        "undefined_components": undefined,
        "known_weight": known_weight,
        "missing_weight": missing_weight,
        "confidence_percent": _round(confidence),
        "score_range": [_round(low), _round(high)],
    }


def _score_from_value(value: Any) -> float | None:
    """Read a 0-100 score out of the shapes callers may pass."""
    if isinstance(value, bool):
        return 100.0 if value else 0.0
    if isinstance(value, (int, float)):
        number = float(value)
        if not math.isfinite(number) or number < 0 or number > 100:
            return None
        return number * 100.0 if 0 <= number <= 1 else number
    if isinstance(value, dict):
        # Explicit passed/total rate: a zero denominator is an
        # undefined rate (None), never 0% or 100%.
        if "total" in value and (
                "passed" in value or "ok_count" in value
                or "numerator" in value):
            total = value.get("total")
            passed = value.get(
                "passed", value.get("ok_count", value.get("numerator")))
            if (isinstance(total, bool) or isinstance(passed, bool)
                    or not isinstance(total, (int, float))
                    or not isinstance(passed, (int, float))
                    or not math.isfinite(total)
                    or not math.isfinite(passed)
                    or total <= 0 or passed < 0 or passed > total):
                return None
            return 100.0 * passed / total
        for key in ("score", "percent", "percentage", "coverage_percent",
                    "coverage", "value", "ratio"):
            if key in value:
                return _score_from_value(value[key])
        passed = value.get("passed", value.get("ok"))
        if isinstance(passed, bool):
            return 100.0 if passed else 0.0
    return None


def _checks_component(name: str, value: Any, label: str) -> dict:
    """Component from a score, a check list, or a summary dict."""
    if value is None:
        return _component(name, None, 0, [],
                          f"no {label} information was supplied")
    if isinstance(value, (list, tuple)):
        if not value:
            return _component(name, None, 0, [],
                              f"the {label} list is empty, so nothing is known")
        scores, evidence = [], []
        for item in value:
            score = _score_from_value(item)
            if score is None:
                continue
            scores.append(score)
            if isinstance(item, dict):
                check_name = item.get("name") or item.get("check") or label
                evidence.append(f"{check_name}: {'passed' if score >= 100 else 'not passed' if score <= 0 else f'{score:.0f}/100'}")
        if not scores:
            return _component(name, None, 0, [],
                              f"no readable {label} results were supplied")
        confidence = 90.0 if len(scores) == len(value) else 60.0
        provenance = _source_provenance(
            item.get("provenance") for item in value
            if isinstance(item, dict))
        if provenance == "unknown":
            # Caller-supplied check results with no provenance of
            # their own are a declared/configured claim, not an
            # observation made here.
            provenance = "configured"
        return _component(name, sum(scores) / len(scores), confidence,
                          evidence[:20], provenance=provenance)
    if isinstance(value, dict):
        # Recovery-style flags: verified beats merely configured.
        flags = {k: v for k, v in value.items() if isinstance(v, bool)}
        score = _score_from_value(value)
        evidence = []
        if score is None and flags:
            score = 100.0 * sum(flags.values()) / len(flags)
            evidence = [f"{k}: {'yes' if v else 'no'}"
                        for k, v in sorted(flags.items())]
        if score is None:
            return _component(name, None, 0, [],
                              f"the {label} information has no readable score")
        confidence = value.get("confidence", value.get("confidence_percent", 80))
        if (isinstance(confidence, bool)
                or not isinstance(confidence, (int, float))
                or not math.isfinite(confidence)):
            confidence = 0.0
        elif confidence <= 1:
            confidence = confidence * 100
        if not evidence:
            evidence = [f"{label} score supplied by the caller: {score:.0f}/100"]
        provenance = value.get("provenance")
        return _component(
            name, score, float(confidence), evidence,
            provenance=provenance if provenance in _PROVENANCE_RANK
            else "configured")
    score = _score_from_value(value)
    if score is None:
        return _component(name, None, 0, [],
                          f"the {label} information could not be read")
    return _component(name, score, 70,
                      [f"{label} score supplied: {score:.0f}/100"],
                      provenance="configured")


def _incidents_component(incidents: Any, role: str | None = None,
                         asset_id: str | None = None) -> dict:
    if incidents is None:
        return _component("incidents", None, 0, [],
                          "no incident information was supplied")
    if isinstance(incidents, dict):
        score = _score_from_value(incidents)
        if score is not None:
            return _component("incidents", score, 70,
                              ["incident score supplied by the caller"],
                              provenance="configured")
        open_count = incidents.get("open", incidents.get("open_count"))
        if (isinstance(open_count, (int, float))
                and not isinstance(open_count, bool)
                and math.isfinite(open_count) and open_count >= 0):
            penalty = min(80.0, float(open_count) * 15.0)
            return _component(
                "incidents", 100.0 - penalty, 70,
                [f"{int(open_count)} open incident(s) reported"],
                provenance="configured")
        if open_count is not None:
            return _component(
                "incidents", None, 0, [],
                "the reported open-incident count is not a finite "
                "non-negative number, so the incident rate is undefined")
        incidents = incidents.get("incidents") or incidents.get("items") or []
    if not isinstance(incidents, (list, tuple)):
        return _component("incidents", None, 0, [],
                          "incident information could not be read")
    items = [i for i in incidents if isinstance(i, dict)]
    if role is not None or asset_id is not None:
        matched = [
            i for i in items
            if i.get("role") == role or i.get("asset_id") == asset_id
            or i.get("affected_role") == role
            or role in (i.get("affected_roles") or [])
        ]
        if not matched:
            return _component(
                "incidents", 100.0, 40,
                ["no supplied incident names this asset or role; "
                 "incidents may not record the affected role"],
                provenance="inferred")
        items = matched
    if not items:
        return _component(
            "incidents", 100.0, 60,
            ["the caller supplied an empty incident list; absence of "
             "incidents is only as good as the reporting behind it"],
            provenance="inferred")
    penalty = 0.0
    evidence = []
    for incident in items:
        status = str(incident.get("status") or "open").lower()
        severity = str(incident.get("severity") or "medium").lower()
        base = _SEVERITY_PENALTY.get(severity, 8)
        if status in ("open", "investigating", "acknowledged"):
            penalty += base
        elif status in ("resolved", "closed"):
            penalty += min(2.0, base * 0.1)
        else:
            penalty += base * 0.5
        evidence.append(
            f"incident {incident.get('incident_id') or incident.get('id') or '?'}: "
            f"{status}, severity {severity}")
    return _component("incidents", max(0.0, 100.0 - penalty), 85,
                      evidence[:20], provenance="observed")


def _nodes(twin: dict) -> list[dict]:
    return [n for n in twin.get("nodes", [])
            if isinstance(n, dict) and n.get("kind") != "segment"]


def _monitoring_component(twin: dict, node: dict | None = None) -> dict:
    if node is not None:
        provenance = node.get("provenance", "unknown")
        health = (node.get("health") or {}).get("status", "unknown")
        parts = [_PROVENANCE_POINTS.get(provenance, 0.0)]
        evidence = [f"node provenance is {provenance}"]
        if health in _STATUS_POINTS:
            parts.append(_STATUS_POINTS[health])
            evidence.append(f"health status is {health}")
        else:
            evidence.append("health is unknown")
        services = [s for s in (node.get("services") or [])
                    if isinstance(s, dict)]
        if services:
            parts.append(sum(
                _STATUS_POINTS.get(str(s.get("status", "")).lower(), 0.0)
                for s in services) / len(services))
            evidence.append(f"{len(services)} service(s) matched to this node")
        confidence = {"observed": 85, "stale": 55, "configured": 45,
                      "inferred": 30, "unknown": 20}.get(provenance, 20)
        return _component("monitoring", sum(parts) / len(parts),
                          confidence, evidence, provenance=provenance)
    nodes = _nodes(twin)
    services = [s for s in twin.get("services", []) if isinstance(s, dict)]
    controls = [c for c in twin.get("controls", []) if isinstance(c, dict)]
    if not nodes and not services and not controls:
        return _component("monitoring", None, 0, [],
                          "the twin has no nodes, services or controls, "
                          "so monitoring is unknown")
    parts, evidence = [], []
    source_labels: list[str] = []
    if nodes:
        source_labels.extend(n.get("provenance", "unknown") for n in nodes)
        parts.append(sum(_PROVENANCE_POINTS.get(n.get("provenance", "unknown"), 0.0)
                         for n in nodes) / len(nodes))
        observed = sum(1 for n in nodes if n.get("provenance") == "observed")
        evidence.append(f"{observed} of {len(nodes)} node(s) are observed")
    known_services = [s for s in services if s.get("provenance") != "unknown"]
    if known_services:
        source_labels.extend(s.get("provenance", "unknown")
                             for s in known_services)
        parts.append(sum(
            _STATUS_POINTS.get(str(s.get("status", "")).lower(), 0.0)
            for s in known_services) / len(known_services))
        evidence.append(
            f"{len(known_services)} of {len(services)} service(s) have a "
            "known state")
    elif services:
        evidence.append("every service state is unknown or not connected")
    if controls:
        source_labels.extend(c.get("provenance", "unknown") for c in controls)
        parts.append(sum(_PROVENANCE_POINTS.get(c.get("provenance", "unknown"), 0.0)
                         for c in controls) / len(controls))
        evidence.append(f"{len(controls)} control(s) are known")
    if not parts:
        return _component("monitoring", 0.0, 30, evidence,
                          "nothing is observed; monitoring may exist but "
                          "no evidence of it is stored")
    confidence = 85.0
    if nodes and not any(n.get("provenance") == "observed" for n in nodes):
        confidence = 50.0
    if services and not known_services:
        confidence = min(confidence, 45.0)
    return _component("monitoring", sum(parts) / len(parts), confidence,
                      evidence, provenance=_source_provenance(source_labels))


def _controls_component(twin: dict, node: dict | None = None) -> dict:
    if node is not None:
        controls = [c for c in (node.get("controls")
                                or node.get("agents") or [])
                    if isinstance(c, dict)]
        if not controls:
            return _component(
                "controls", None, 0, [],
                "no agent or control is known for this node; that does "
                "not prove none exists")
        score = sum(_PROVENANCE_POINTS.get(c.get("provenance", "unknown"), 0.0)
                    for c in controls) / len(controls)
        evidence = [f"{c.get('name')}: {c.get('provenance')}" for c in controls]
        confidence = 85 if any(c.get("provenance") == "observed" for c in controls) else 50
        return _component(
            "controls", score, confidence, evidence,
            provenance=_source_provenance(
                c.get("provenance", "unknown") for c in controls))
    nodes = _nodes(twin)
    controls = [c for c in twin.get("controls", []) if isinstance(c, dict)]
    if not controls:
        return _component(
            "controls", None, 0, [],
            "no controls are observed or configured in the twin; "
            "unknown controls are not counted as present or absent")
    score = sum(_PROVENANCE_POINTS.get(c.get("provenance", "unknown"), 0.0)
                for c in controls) / len(controls)
    evidence = [f"{c.get('name')}: {c.get('provenance')}" for c in controls[:20]]
    covered = {nid for c in controls for nid in c.get("node_ids", [])}
    confidence = 85.0
    if nodes:
        ratio = len([n for n in nodes if n.get("id") in covered]) / len(nodes)
        evidence.append(
            f"controls are attached to {len(covered)} of {len(nodes)} node(s)")
        confidence = 40.0 + 45.0 * ratio
    return _component(
        "controls", score, confidence, evidence,
        provenance=_source_provenance(
            c.get("provenance", "unknown") for c in controls))


def _freshness_component(twin: dict, now: datetime,
                         node: dict | None = None) -> dict:
    stale_after = twin.get("stale_after_seconds") or 900
    if (isinstance(stale_after, bool)
            or not isinstance(stale_after, (int, float))
            or not math.isfinite(stale_after) or stale_after <= 0):
        stale_after = 900
    nodes = [node] if node is not None else _nodes(twin)
    scores, evidence = [], []
    source_labels: list[str] = []
    clock_skew = 0
    for item in nodes:
        last = _parse_time(item.get("last_seen"))
        if last is None:
            continue
        if last > now:
            # Future-dated evidence cannot prove freshness now; it
            # indicates clock skew and is excluded, never scored as
            # age zero / observed.
            clock_skew += 1
            evidence.append(
                f"{item.get('id')}: last seen is in the future "
                f"({item.get('last_seen')}); clock skew suspected, "
                "freshness unknown for this node")
            continue
        source_labels.append(item.get("provenance", "unknown"))
        age = max(0.0, (now - last).total_seconds())
        if age <= stale_after:
            scores.append(100.0)
        else:
            # Decay to 0 at ten stale windows old.
            scores.append(max(0.0, 100.0 * (1 - (age - stale_after)
                                             / (9 * stale_after))))
        evidence.append(
            f"{item.get('id')}: last seen {int(age)} second(s) ago "
            f"({item.get('provenance')})")
    if not scores:
        return _component(
            "freshness", None, 0, evidence[:20],
            "no node has a usable past last-seen time, so freshness "
            "is unknown" + ("; future-dated records indicate clock "
                            "skew" if clock_skew else ""))
    confidence = 90.0 * len(scores) / len(nodes) if nodes else 0.0
    if clock_skew:
        confidence = min(confidence, 40.0)
    if len(scores) < len(nodes):
        evidence.append(
            f"{len(nodes) - len(scores)} node(s) have no usable "
            "last-seen time")
    component = _component(
        "freshness", sum(scores) / len(scores), confidence,
        evidence[:20], provenance=_source_provenance(source_labels))
    component["clock_skew"] = bool(clock_skew)
    return component


def _coverage_component(twin: dict, coverage: Any,
                        node: dict | None = None) -> dict:
    if coverage is not None:
        if node is not None and isinstance(coverage, dict):
            for key in ("by_asset", "assets", "by_role", "roles",
                        "by_segment", "segments"):
                table = coverage.get(key)
                if isinstance(table, dict):
                    for lookup in (node.get("id"), node.get("asset_id"),
                                   node.get("role"), node.get("segment")):
                        if lookup in table:
                            return _checks_component(
                                "coverage", table[lookup],
                                "detection coverage for this asset")
            return _component(
                "coverage", None, 0, [],
                "coverage was supplied for the range but not for this asset")
        if isinstance(coverage, dict) and isinstance(
                coverage.get("summary"), dict):
            # Shape from soc.coverage.analyze_coverage: technique
            # status counts. Validated counts fully, configured
            # partly, telemetry-missing weakly, blind not at all.
            summary = coverage["summary"]
            total = summary.get("total")
            counts = {
                key: summary.get(key, 0)
                for key in ("validated", "configured",
                            "telemetry_missing", "blind")
            }
            if (isinstance(total, (int, float))
                    and not isinstance(total, bool)
                    and math.isfinite(total) and total == 0):
                return _component(
                    "coverage", None, 0, [],
                    "coverage rate is undefined: the summary covers "
                    "0 techniques, so there is no denominator")
            if (isinstance(total, (int, float))
                    and not isinstance(total, bool)
                    and math.isfinite(total) and total > 0
                    and all(isinstance(v, (int, float))
                            and not isinstance(v, bool)
                            and math.isfinite(v) and v >= 0
                            for v in counts.values())
                    and sum(counts.values()) <= total):
                points = (
                    100.0 * counts["validated"]
                    + 50.0 * counts["configured"]
                    + 20.0 * counts["telemetry_missing"])
                return _component(
                    "coverage", points / total, 70,
                    [f"{summary.get('validated', 0)} validated, "
                     f"{summary.get('configured', 0)} configured, "
                     f"{summary.get('telemetry_missing', 0)} "
                     f"telemetry-missing, {summary.get('blind', 0)} "
                     f"blind of {int(total)} technique(s); configured "
                     "is not counted as validated"],
                    provenance=("observed" if summary.get("validated", 0)
                                else "configured"))
        return _checks_component("coverage", coverage, "detection coverage")
    # Derived fallback: share of known roles that are observed. This is
    # weak evidence about coverage, so confidence is capped low.
    nodes = [node] if node is not None else _nodes(twin)
    if not nodes:
        return _component("coverage", None, 0, [],
                          "no coverage information and no twin nodes")
    if node is not None:
        score = _PROVENANCE_POINTS.get(node.get("provenance", "unknown"), 0.0)
        return _component(
            "coverage", score, 30,
            ["derived from node provenance only; real detection "
             "coverage was not supplied"], provenance="inferred")
    roles = {}
    for item in nodes:
        role = item.get("role", "unknown")
        roles[role] = max(roles.get(role, 0.0),
                          _PROVENANCE_POINTS.get(item.get("provenance", "unknown"), 0.0))
    return _component(
        "coverage", sum(roles.values()) / len(roles), 35,
        [f"derived from observed roles ({', '.join(sorted(roles))}); "
         "real detection coverage was not supplied"],
        provenance="inferred")


def assess_posture(
    twin: dict,
    coverage: Any = None,
    incidents: Any = None,
    compliance: Any = None,
    recovery: Any = None,
    now: Any = None,
) -> dict:
    """Assess range, asset and segment posture from a twin state.

    ``coverage``, ``compliance`` and ``recovery`` accept a 0-100 score,
    a list of check dicts (``passed``/``ok``), or a summary dict.
    ``incidents`` accepts a list of incident dicts or a summary dict.
    Anything left as ``None`` is unknown: it lowers confidence and
    widens the score range instead of counting as secure.
    """
    if not isinstance(twin, dict):
        raise ValueError("twin must be a twin state object")
    moment = _parse_time(now) or _parse_time(twin.get("generated_at")) \
        or datetime.now(timezone.utc)

    def range_components() -> dict[str, dict]:
        return {
            "monitoring": _monitoring_component(twin),
            "compliance": _checks_component("compliance", compliance,
                                            "compliance"),
            "incidents": _incidents_component(incidents),
            "controls": _controls_component(twin),
            "coverage": _coverage_component(twin, coverage),
            "freshness": _freshness_component(twin, moment),
            "recovery": _checks_component("recovery", recovery, "recovery"),
        }

    components = range_components()
    range_result = {**_aggregate(components), "components": components}

    assets = []
    for node in _nodes(twin):
        asset_components = {
            "monitoring": _monitoring_component(twin, node),
            "compliance": (
                _component("compliance", None, 0, [],
                           "compliance checks are range-level; no "
                           "per-asset result was supplied")
                if compliance is not None else
                _checks_component("compliance", None, "compliance")),
            "incidents": _incidents_component(
                incidents, role=node.get("role"),
                asset_id=node.get("asset_id") or node.get("id")),
            "controls": _controls_component(twin, node),
            "coverage": _coverage_component(twin, coverage, node),
            "freshness": _freshness_component(twin, moment, node),
            "recovery": (
                _component("recovery", None, 0, [],
                           "recovery is range-level; no per-asset "
                           "result was supplied")
                if recovery is not None else
                _checks_component("recovery", None, "recovery")),
        }
        assets.append({
            "asset_id": node.get("asset_id") or node.get("id"),
            "id": node.get("id"),
            "label": node.get("label"),
            "role": node.get("role"),
            "segment": node.get("segment"),
            "provenance": node.get("provenance", "unknown"),
            **_aggregate(asset_components),
            "components": asset_components,
        })

    segments = []
    asset_by_id = {a["id"]: a for a in assets}
    segment_defs = [s for s in (twin.get("segments") or [])
                    if isinstance(s, dict)]
    if not segment_defs:
        grouped: dict[str, list[str]] = {}
        for asset in assets:
            grouped.setdefault(asset.get("segment") or "unknown", []).append(asset["id"])
        segment_defs = [{"id": name, "label": name, "node_ids": ids}
                        for name, ids in sorted(grouped.items())]
    for segment in segment_defs:
        members = [asset_by_id[i] for i in segment.get("node_ids", [])
                   if i in asset_by_id]
        seg_components = {}
        for name in WEIGHTS:
            known = [m["components"][name] for m in members
                     if m["components"][name]["score"] is not None]
            if known:
                seg_components[name] = _component(
                    name,
                    sum(c["score"] for c in known) / len(known),
                    sum(c["confidence"] for c in known) / len(known)
                    * len(known) / max(1, len(members)),
                    [f"average of {len(known)} asset(s) in this segment"],
                    provenance=_source_provenance(
                        c.get("provenance", "unknown") for c in known))
            else:
                seg_components[name] = _component(
                    name, None, 0, [],
                    "no asset in this segment has evidence for this component")
        segments.append({
            "id": segment.get("id"),
            "segment": segment.get("id"),
            "label": segment.get("label"),
            "node_ids": segment.get("node_ids", []),
            "provenance": segment.get("provenance", "unknown"),
            **_aggregate(seg_components),
            "components": seg_components,
        })

    method = {
        "weights": dict(WEIGHTS),
        "explanation": (
            "The score is the weighted average of the components that "
            "have evidence. Unknown components are left out of the "
            "point score, reduce confidence, and widen the range: the "
            "low end counts unknowns as 0, the high end counts them "
            "as 100. Observed evidence scores more than configured or "
            "inferred evidence."
        ),
        "missing_data_rule": "missing data is unknown, never secure",
        "provenance_rule": ("provenance comes from the data source, never "
                           "from confidence; inferred is never counted "
                           "as confirmed"),
    }
    return {
        "generated_at": moment.astimezone(timezone.utc).isoformat(),
        "instance_id": twin.get("instance_id"),
        "exercise_id": twin.get("exercise_id"),
        "range": range_result,
        "assets": assets,
        "networks": segments,
        "segments": segments,
        "method": method,
        "method_text": method["explanation"],
    }


def trend(points: Any) -> list[dict]:
    """Posture trend from snapshots, posture results, or twin states.

    Each point may be a TwinStore record (with ``state``), a dict with
    ``posture``, a posture result, or a plain twin state (assessed on
    the spot). Points keep the order given.
    """
    if not isinstance(points, (list, tuple)):
        raise ValueError("points must be a list")
    result = []
    previous_score = None
    for point in points:
        if not isinstance(point, dict):
            continue
        posture = point.get("posture") if isinstance(point.get("posture"), dict) else None
        if posture is None and isinstance(point.get("range"), dict):
            posture = point
        if posture is None:
            state = point.get("state") if isinstance(point.get("state"), dict) else point
            posture = assess_posture(state)
        range_result = posture.get("range", {})
        score = range_result.get("score")
        result.append({
            "timestamp": (point.get("created_at") or point.get("timestamp")
                          or posture.get("generated_at")),
            "created_at": point.get("created_at"),
            "snapshot_id": point.get("snapshot_id"),
            "score": score,
            "confidence_percent": range_result.get("confidence_percent"),
            "score_range": range_result.get("score_range"),
            "delta_from_previous": (
                _round(score - previous_score)
                if score is not None and previous_score is not None else None
            ),
        })
        if score is not None:
            previous_score = score
    return result


# Descriptive alias for callers that prefer the longer name.
posture_trend = trend
