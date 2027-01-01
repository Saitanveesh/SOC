"""Adaptive defensive recommendations, approval-gated and manual.

This module looks at plain dicts describing the twin, posture,
coverage, incidents, alerts, compliance checks and settings, and
proposes defensive next steps. It executes nothing:

- Every recommendation carries the evidence it came from. There
  is no recommendation without an evidence basis in the supplied
  input, and inferred input is labelled inferred, never confirmed.
- Every recommendation requires approval by a different person
  from the requester, and its execution is "manual/recorded
  only": a human does the work through the normal lab process and
  records the result, exactly like the SOAR playbooks. Isolation
  and snapshot items are requests to the lab operator/faculty,
  not actions this code can take.
- Every recommendation carries a rollback plan (undo the change)
  and a recovery plan (restore service if something goes wrong).

Inputs are plain dicts read defensively with ``.get``; this module
does not import the twin/posture modules, so it works whether or
not they exist yet. Posture is read in the shapes a posture dict
plausibly takes (``overall_score``/``score``, ``components`` as a
dict or list, scores on a 0-100 or 0-1 scale); anything unreadable
is treated as unknown, not as zero. Settings gaps are only
reported when a setting is explicitly present and off/empty: an
absent key is unknown, not a gap.

Everything is local, offline, standard library only, simple
English, role names only, no real addresses or credentials.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .coverage import compare_coverage

EXECUTION_NOTE = "manual/recorded only"
RECOMMENDATION_STATUSES = (
    "pending", "approved", "rejected", "remediated", "evaluated",
)
_PRIORITIES = ("critical", "high", "medium", "low")
_PRIORITY_RANK = {name: rank for rank, name in enumerate(_PRIORITIES)}
_SEVERITY_POINTS = {
    "critical": 50, "high": 35, "medium": 20, "low": 10, "info": 0,
}
# Role criticality base scores. The monitor holds the evidence and
# the blue-team machine runs the defence, so they matter most; the
# victim is the training target; the attacker machine is expected
# to be hostile and is the most replaceable.
_ROLE_SCORE = {
    "monitor": 90,
    "blue_team": 80,
    "victim": 65,
    "attacker": 25,
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS adaptive_recommendations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    recommendation_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    requested_by TEXT NOT NULL,
    approved_by TEXT NOT NULL DEFAULT '',
    decided_at TEXT,
    remediation_note TEXT NOT NULL DEFAULT '',
    evaluation_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_adaptive_recommendations_status
    ON adaptive_recommendations (status, id);
"""


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _dicts(value: Any) -> list[dict]:
    return [item for item in _as_list(value) if isinstance(item, dict)]


def _text(value: Any, field: str, *, required: bool = True) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    value = value.strip()
    if required and not value:
        raise ValueError(f"{field} must not be empty")
    if len(value) > 2000:
        raise ValueError(f"{field} is too long (over 2000 characters)")
    return value


# ----------------------------------------------------------------------
# Criticality and incident priority
# ----------------------------------------------------------------------

def assess_criticality(asset: dict) -> dict:
    """Rate how much an asset matters, from its role and state.

    This is a role-based assessment for triage and planning. It is
    inferred from the asset record, not a confirmed measurement,
    and the reasons list every factor that moved the score.
    """
    if not isinstance(asset, dict):
        raise ValueError("asset must be an object")
    role = str(asset.get("role") or "unknown").strip().lower()
    reasons: list[str] = []
    if role in _ROLE_SCORE:
        score = _ROLE_SCORE[role]
        reasons.append(
            {
                "monitor": "monitor role holds monitoring and "
                           "evidence for the whole instance",
                "blue_team": "blue_team role runs the defence and "
                             "the analyst view",
                "victim": "victim role is the training target; "
                          "medium-high because exercises depend on it",
                "attacker": "attacker role is expected to be "
                            "hostile and is the most replaceable",
            }[role]
        )
    else:
        score = 40
        reasons.append(
            f"role {role!r} is unknown, so a middle score is used "
            "until the asset is identified"
        )
    status = str(asset.get("status") or "unknown").strip().lower()
    if status == "active":
        score += 5
        reasons.append("asset is active in the instance (+5)")
    elif status == "offline":
        score -= 5
        reasons.append("asset is offline, so immediate impact is "
                       "lower (-5)")
    elif status == "retired":
        score -= 30
        reasons.append("asset is retired (-30)")
    elif status == "unknown":
        reasons.append("asset status is unknown; no adjustment, "
                       "but the state should be confirmed")
    operating_system = str(
        asset.get("operating_system") or asset.get("os") or "unknown"
    ).strip()
    if operating_system.lower() in ("", "unknown", "none"):
        score += 5
        reasons.append(
            "operating system is unknown, so handling needs extra "
            "care until inventoried (+5)"
        )
    name = str(asset.get("name") or "").lower()
    if any(word in name for word in ("evidence", "backup", "database")):
        score += 10
        reasons.append(
            "asset name suggests it holds evidence, backups or the "
            "database (+10)"
        )
    score = max(0, min(100, score))
    level = (
        "critical" if score >= 90
        else "high" if score >= 65
        else "medium" if score >= 40
        else "low"
    )
    return {
        "asset_id": asset.get("asset_id") or asset.get("id"),
        "role": role,
        "level": level,
        "score": score,
        "reasons": reasons,
        "basis": (
            "role-based assessment inferred from the asset record; "
            "not a confirmed measurement"
        ),
    }


def prioritize_incidents(
    incidents: list[dict],
    alerts: list[dict] | None = None,
    assets: list[dict] | None = None,
    now: Any = None,
) -> list[dict]:
    """Sort incidents most urgent first, with explainable factors.

    Severity comes from the incident, or from its linked alert
    when the incident carries none. Age is measured against
    ``now`` when given, otherwise against the newest timestamp in
    the input, so results are deterministic for a given input.
    Inputs are copied, never mutated.
    """
    if not isinstance(incidents, list):
        raise ValueError("incidents must be a list")
    alert_by_id = {
        str(alert.get("alert_id")): alert
        for alert in _dicts(alerts)
        if alert.get("alert_id")
    }
    asset_by_key: dict[str, dict] = {}
    for asset in _dicts(assets):
        for key in (asset.get("asset_id"), asset.get("id"),
                    asset.get("role")):
            if key:
                asset_by_key.setdefault(str(key), asset)
    reference = _parse_time(now)
    if reference is None:
        times = [
            _parse_time(item.get("created_at") or item.get("timestamp"))
            for item in incidents if isinstance(item, dict)
        ] + [
            _parse_time(alert.get("timestamp"))
            for alert in alert_by_id.values()
        ]
        times = [t for t in times if t is not None]
        reference = max(times) if times else None

    scored: list[dict] = []
    for incident in incidents:
        if not isinstance(incident, dict):
            raise ValueError("each incident must be an object")
        record = deepcopy(incident)
        details: list[dict] = []

        def add(points: int, label: str) -> None:
            details.append({"factor": label, "points": points})

        alert = alert_by_id.get(str(incident.get("alert_id") or ""))
        severity = str(
            incident.get("severity")
            or (alert or {}).get("severity")
            or "info"
        ).lower()
        add(
            _SEVERITY_POINTS.get(severity, 0),
            f"severity {severity}"
            + (" (from linked alert)" if alert and not incident.get("severity")
               else ""),
        )
        status = str(incident.get("status") or "open").lower()
        if status == "open":
            add(20, "still open and not yet being investigated")
        elif status == "investigating":
            add(10, "already being investigated")
        elif status == "resolved":
            add(-40, "already resolved")
        elif status == "closed":
            add(-60, "already closed")
        else:
            add(0, f"status {status!r} is not a known incident status")
        if status in ("open", "investigating"):
            if not str(incident.get("assigned_to") or "").strip():
                add(10, "nobody is assigned yet")
            moment = _parse_time(
                incident.get("created_at") or incident.get("timestamp")
            )
            if moment is not None and reference is not None:
                age_hours = (reference - moment).total_seconds() / 3600
                if age_hours > 24:
                    add(15, "open for over a day")
                elif age_hours > 4:
                    add(10, "open for over four hours")
                elif age_hours > 1:
                    add(5, "open for over an hour")
        evidence = (alert or {}).get("evidence_event_ids")
        if isinstance(evidence, list) and len(evidence) >= 10:
            add(10, f"{len(evidence)} evidence events linked")
        elif isinstance(evidence, list) and len(evidence) >= 3:
            add(5, f"{len(evidence)} evidence events linked")
        asset = None
        for key in (incident.get("asset_id"), incident.get("role"),
                    (alert or {}).get("role")):
            if key and str(key) in asset_by_key:
                asset = asset_by_key[str(key)]
                break
        if asset is not None:
            criticality = assess_criticality(asset)
            points = {"critical": 15, "high": 10, "medium": 5,
                      "low": 0}[criticality["level"]]
            add(
                points,
                f"linked asset role {criticality['role']} is "
                f"{criticality['level']} criticality",
            )
        score = sum(detail["points"] for detail in details)
        record["priority_score"] = score
        record["priority"] = (
            "critical" if score >= 70
            else "high" if score >= 50
            else "medium" if score >= 30
            else "low"
        )
        record["factors"] = [
            f"{d['factor']} ({d['points']:+d})" for d in details
        ]
        record["factor_details"] = details
        scored.append(record)
    scored.sort(
        key=lambda r: (
            -r["priority_score"],
            str(r.get("created_at") or r.get("timestamp") or ""),
            str(r.get("incident_id") or ""),
        )
    )
    return scored


# ----------------------------------------------------------------------
# Recommendation catalogue
# ----------------------------------------------------------------------

def _evidence_scope(evidence: list[str]) -> str:
    """Stable scope hash of the evidence basis.

    Timestamps are normalised out so the same evidence re-observed
    later keeps its scope, while different evidence gets a
    different scope (and therefore a different fingerprint).
    """
    normalised = [
        re.sub(r"\d{4}-\d{2}-\d{2}[T ][0-9:.+\-Zz]*", "<time>", str(item))
        for item in evidence
    ]
    return hashlib.sha256(
        json.dumps(sorted(normalised)).encode()).hexdigest()[:16]


def _fingerprint(category, target, title, instance_id, evidence) -> str:
    return hashlib.sha256(
        json.dumps(
            {"category": category, "target": target, "title": title,
             "instance_id": instance_id,
             "evidence_scope": _evidence_scope(evidence)},
            sort_keys=True, default=str,
        ).encode()
    ).hexdigest()


def _recommendation(
    *,
    title: str,
    category: str,
    priority: str,
    expected_impact: str,
    confidence: str,
    confidence_basis: str,
    evidence: list[str],
    rollback_plan: str,
    recovery_plan: str,
    target: dict | None,
    provenance: str,
    instance_id: str | None = None,
) -> dict:
    if not evidence:
        raise ValueError("a recommendation needs an evidence basis")
    # Fingerprint includes instance and evidence scope: the same
    # finding in another instance, or on different evidence, is a
    # different recommendation and must not dedupe away.
    fingerprint = _fingerprint(category, target, title, instance_id,
                               evidence)
    return {
        "recommendation_id": f"REC-{fingerprint[:12].upper()}",
        "instance_id": instance_id,
        "evidence_scope": _evidence_scope(evidence),
        "title": title,
        "category": category,
        "priority": priority,
        "expected_impact": expected_impact,
        "confidence": confidence,
        "confidence_basis": confidence_basis,
        "evidence": list(evidence),
        "approval_required": True,
        "execution": EXECUTION_NOTE,
        "rollback_plan": rollback_plan,
        "recovery_plan": recovery_plan,
        "target": target,
        "provenance": provenance,
    }


def _unwrap_posture(posture: Any) -> dict:
    """Accept a posture dict or one nesting the range result."""
    if not isinstance(posture, dict):
        return {}
    nested = posture.get("range")
    if isinstance(nested, dict) and (
        "components" in nested or "score" in nested
    ) and "components" not in posture:
        return nested
    return posture


def _posture_components(posture: Any) -> dict[str, float]:
    """Component name -> score on a 0-100 scale, defensively."""
    posture = _unwrap_posture(posture)
    if not posture:
        return {}
    components: dict[str, float] = {}

    def record(name: Any, value: Any) -> None:
        score = None
        if isinstance(value, dict):
            for key in ("score", "value", "percent", "overall_score"):
                if isinstance(value.get(key), (int, float)) and not isinstance(
                    value.get(key), bool
                ):
                    score = float(value[key])
                    break
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            score = float(value)
        if score is None or not str(name).strip():
            return
        if 0 <= score <= 1:
            score *= 100
        components[str(name)] = round(max(0.0, min(100.0, score)), 1)

    raw = posture.get("components")
    if isinstance(raw, dict):
        for name, value in raw.items():
            record(name, value)
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                record(
                    item.get("name") or item.get("component")
                    or item.get("id"),
                    item,
                )
    scores = posture.get("scores")
    if isinstance(scores, dict):
        for name, value in scores.items():
            record(name, value)
    return components


def _posture_score(posture: Any) -> float | None:
    posture = _unwrap_posture(posture)
    if not posture:
        return None
    for key in ("overall_score", "score", "posture_score", "value"):
        value = posture.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            score = float(value)
            if 0 <= score <= 1:
                score *= 100
            return round(max(0.0, min(100.0, score)), 1)
    components = _posture_components(posture)
    if components:
        return round(sum(components.values()) / len(components), 1)
    return None


def _setting_gap(settings: dict, keys: tuple[str, ...]) -> tuple[bool, str]:
    """(gap, evidence) for the first explicitly-present key.

    Only an explicit off/empty value is a gap. An absent key is
    unknown and produces no recommendation.
    """
    containers = [settings]
    for nested_key in ("security", "auth", "tls", "retention", "backup"):
        nested = settings.get(nested_key)
        if isinstance(nested, dict):
            containers.append(nested)
    for container in containers:
        for key in keys:
            if key not in container:
                continue
            value = container[key]
            if value is False or value == 0 or value == "" or value is None:
                return True, f"setting {key!r} is {value!r}"
            return False, ""
    return False, ""


def recommend(
    twin: dict | None = None,
    posture: dict | None = None,
    coverage: dict | None = None,
    incidents: list[dict] | None = None,
    alerts: list[dict] | None = None,
    compliance: list[dict] | None = None,
    settings: dict | None = None,
    instance_id: str | None = None,
) -> list[dict]:
    """Propose approval-gated manual defensive actions from evidence.

    Catalogue: add a rule for a blind technique; enable/check the
    agent or sensor behind missing telemetry; check a stale asset;
    inventory an unknown operating system; request isolation and
    a snapshot for an open high-severity incident (requests only);
    close explicit MFA/TLS/retention/backup setting gaps; fix a
    failed compliance check; improve a low posture component.
    Anything not evidenced in the input produces nothing.
    """
    twin = twin if isinstance(twin, dict) else {}
    if instance_id is None:
        for source in (twin, coverage, posture):
            if isinstance(source, dict) and source.get("instance_id"):
                instance_id = str(source["instance_id"])
                break
    if coverage is None and isinstance(twin.get("coverage"), dict):
        coverage = twin["coverage"]
    if posture is None and isinstance(twin.get("posture"), dict):
        posture = twin["posture"]
    if incidents is None:
        incidents = _dicts(twin.get("incidents"))
    if alerts is None:
        alerts = _dicts(twin.get("alerts"))
    if settings is None and isinstance(twin.get("settings"), dict):
        settings = twin["settings"]

    recommendations: list[dict] = []

    # Coverage-driven: blind techniques and missing telemetry.
    matrix = _dicts((coverage or {}).get("matrix")) \
        if isinstance(coverage, dict) else []
    for row in matrix:
        technique = row.get("technique")
        status = row.get("status")
        if not technique:
            continue
        label = f"{technique} {row.get('name') or ''}".strip()
        if status == "blind":
            recommendations.append(_recommendation(
                title=f"Add a detection rule for {label}",
                category="detection_coverage",
                priority="medium",
                expected_impact=(
                    "technique moves from blind to configured "
                    "coverage; it becomes validated only after "
                    "labelled validation or an observed alert"
                ),
                confidence="high",
                confidence_basis=(
                    "coverage matrix shows no enabled rule for "
                    "this technique"
                ),
                evidence=[
                    f"coverage status for {label} is blind",
                    str(row.get("evidence_basis") or
                        "no enabled rule was supplied for it"),
                ],
                rollback_plan=(
                    "disable or delete the new rule; rule changes "
                    "are versioned and reversible"
                ),
                recovery_plan=(
                    "if the rule is noisy, disable it and keep the "
                    "previous rule set running while it is tuned"
                ),
                target={"type": "technique", "technique": technique},
                provenance=(
                    "coverage analysis supplied to recommend(); "
                    "configured coverage is not validated coverage"
                ),
            ))
        elif status == "telemetry_missing" or (
            row.get("telemetry_missing") and status != "validated"
        ):
            missing = row.get("missing_telemetry") or \
                row.get("required_telemetry") or []
            recommendations.append(_recommendation(
                title=(
                    f"Enable or check telemetry for {label} "
                    f"({', '.join(missing) or 'required source'})"
                ),
                category="telemetry",
                priority="high",
                expected_impact=(
                    "the configured rule gains records to evaluate; "
                    "coverage can then be validated instead of "
                    "assumed"
                ),
                confidence="high",
                confidence_basis=(
                    "an enabled rule exists but none of its "
                    "acceptable telemetry sources was observed"
                ),
                evidence=[
                    f"coverage status for {label} is {status}",
                    "configured rule(s): "
                    + ", ".join(row.get("configured_rules") or ["none"]),
                    "no observed telemetry from: "
                    + (", ".join(missing) or "required source"),
                ],
                rollback_plan=(
                    "stop the agent/sensor again through the normal "
                    "lab process if it disturbs the exercise"
                ),
                recovery_plan=(
                    "restore the asset from its clean snapshot if "
                    "agent installation leaves it unhealthy"
                ),
                target={"type": "technique", "technique": technique},
                provenance=(
                    "coverage analysis supplied to recommend(); "
                    "missing means not observed in supplied "
                    "records, which a person should confirm"
                ),
            ))
    endpoint_rows = _dicts((coverage or {}).get("endpoint_coverage")) \
        if isinstance(coverage, dict) else []
    for row in endpoint_rows:
        if row.get("agent_status") in ("stale", "unknown", "configured"):
            role = row.get("role") or "unknown"
            recommendations.append(_recommendation(
                title=(
                    f"Check the monitoring agent on the {role} asset"
                ),
                category="telemetry",
                priority="high" if row.get("agent_status") == "stale"
                else "medium",
                expected_impact=(
                    "endpoint telemetry for this role becomes "
                    "observed instead of assumed"
                ),
                confidence="medium",
                confidence_basis=(
                    f"endpoint coverage reports agent_status "
                    f"{row.get('agent_status')!r} for role {role}"
                ),
                evidence=[
                    str(row.get("provenance") or
                        f"agent_status is {row.get('agent_status')}"),
                    "last seen: "
                    + str(row.get("last_seen")
                          or "never in supplied records"),
                ],
                rollback_plan=(
                    "no change is made by this recommendation; any "
                    "agent change is done by hand and can be undone "
                    "by hand"
                ),
                recovery_plan=(
                    "restore the asset from its clean snapshot if "
                    "agent work leaves it unhealthy"
                ),
                target={
                    "type": "asset",
                    "asset_id": row.get("asset_id"),
                    "role": role,
                },
                provenance="endpoint coverage supplied to recommend()",
            ))

    # Twin assets: stale state and unknown operating system.
    assets = []
    for key in ("assets", "nodes", "machines", "hosts"):
        assets = _dicts(twin.get(key))
        if assets:
            break
    for asset in assets:
        role = str(asset.get("role") or "unknown")
        asset_id = asset.get("asset_id") or asset.get("id")
        status = str(asset.get("status") or "").lower()
        freshness = str(
            asset.get("freshness") or asset.get("agent_status") or ""
        ).lower()
        if status in ("stale", "offline") or freshness == "stale":
            recommendations.append(_recommendation(
                title=f"Check the {role} asset, reported {status or freshness}",
                category="asset_health",
                priority="high" if role in ("monitor", "blue_team")
                else "medium",
                expected_impact=(
                    "the twin state for this asset becomes current "
                    "again, so coverage and posture stop resting "
                    "on stale data"
                ),
                confidence="medium",
                confidence_basis=(
                    "twin asset record reports the stale/offline "
                    "state; a person confirms the real machine"
                ),
                evidence=[
                    f"twin asset role {role} status "
                    f"{status or freshness!r}",
                    "last seen: "
                    + str(asset.get("last_seen")
                          or "not recorded in the twin"),
                ],
                rollback_plan=(
                    "checking changes nothing; any fix is manual "
                    "and recorded"
                ),
                recovery_plan=(
                    "restore the asset from its clean snapshot if "
                    "it does not return to a healthy state"
                ),
                target={"type": "asset", "asset_id": asset_id,
                        "role": role},
                provenance=(
                    "twin asset record supplied to recommend(); "
                    "twin state may be inferred and is not "
                    "confirmed until checked"
                ),
            ))
        operating_system = str(
            asset.get("operating_system") or asset.get("os") or "unknown"
        ).strip()
        if operating_system.lower() in ("", "unknown", "none"):
            recommendations.append(_recommendation(
                title=f"Inventory the operating system of the {role} asset",
                category="inventory",
                priority="low",
                expected_impact=(
                    "rules, agents and patching choices can be "
                    "matched to the real operating system"
                ),
                confidence="high",
                confidence_basis=(
                    "asset record operating_system is unknown"
                ),
                evidence=[
                    f"asset role {role} operating_system is "
                    f"{operating_system!r}",
                ],
                rollback_plan="recording the OS changes nothing else",
                recovery_plan="not applicable; inventory is read-only",
                target={"type": "asset", "asset_id": asset_id,
                        "role": role},
                provenance="twin asset record supplied to recommend()",
            ))

    # Open high-severity incidents: request isolation + snapshot.
    alert_by_id = {
        str(alert.get("alert_id")): alert
        for alert in _dicts(alerts)
        if alert.get("alert_id")
    }
    for incident in _dicts(incidents):
        status = str(incident.get("status") or "open").lower()
        if status not in ("open", "investigating"):
            continue
        alert = alert_by_id.get(str(incident.get("alert_id") or ""))
        severity = str(
            incident.get("severity")
            or (alert or {}).get("severity")
            or ""
        ).lower()
        if severity not in ("high", "critical"):
            continue
        incident_id = incident.get("incident_id") or "unknown incident"
        priority = "critical" if severity == "critical" else "high"
        shared_evidence = [
            f"incident {incident_id} is {status} with severity "
            f"{severity}",
            str(incident.get("summary") or "no summary recorded"),
        ]
        recommendations.append(_recommendation(
            title=(
                f"Request isolation review for incident {incident_id}"
            ),
            category="incident_response",
            priority=priority,
            expected_impact=(
                "a human decides whether to isolate the affected "
                "asset through the lab operator/faculty, limiting "
                "spread inside the exercise"
            ),
            confidence="medium",
            confidence_basis=(
                "open high-severity incident in supplied records; "
                "isolation itself is a human decision, not "
                "confirmed necessary by this data alone"
            ),
            evidence=shared_evidence,
            rollback_plan=(
                "request restore/reconnection through the same "
                "operator once the incident is understood"
            ),
            recovery_plan=(
                "restore the asset from its clean snapshot and "
                "rejoin it to the exercise only after review"
            ),
            target={"type": "incident", "incident_id": incident_id},
            provenance=(
                "incident records supplied to recommend(); this "
                "is a request only, nothing is isolated by code"
            ),
        ))
        recommendations.append(_recommendation(
            title=(
                f"Request a snapshot for incident {incident_id} "
                "before changes"
            ),
            category="incident_response",
            priority=priority,
            expected_impact=(
                "evidence and a recovery point exist before any "
                "manual response changes the asset"
            ),
            confidence="medium",
            confidence_basis=(
                "open high-severity incident; snapshot is the "
                "standard pre-change safeguard"
            ),
            evidence=shared_evidence,
            rollback_plan=(
                "delete the extra snapshot through the operator "
                "when the incident closes"
            ),
            recovery_plan=(
                "restore from the snapshot if manual response "
                "leaves the asset unhealthy"
            ),
            target={"type": "incident", "incident_id": incident_id},
            provenance=(
                "incident records supplied to recommend(); this "
                "is a request only, no snapshot is taken by code"
            ),
        ))

    # Explicit settings gaps.
    if isinstance(settings, dict) and settings:
        gap_specs = [
            (
                ("mfa_enabled", "mfa_required", "require_mfa"),
                "Enable multi-factor authentication",
                "account_security",
                "high",
                "stolen or guessed passwords alone stop being "
                "enough to sign in",
                "disable MFA again for the affected account "
                "through the admin process if enrolment fails",
                "use the recorded recovery process with faculty "
                "approval if an account is locked out",
            ),
            (
                ("tls_enabled", "require_tls", "tls_required"),
                "Enable TLS for the SOC interface",
                "transport_security",
                "high",
                "sign-in and session traffic stops crossing the "
                "network in plain text",
                "return to the previous listener configuration "
                "and restart the service by hand",
                "restore the previous configuration from backup "
                "if the service does not start with TLS",
            ),
            (
                ("retention_enabled", "retention_days"),
                "Set a data retention period",
                "data_management",
                "medium",
                "old records are kept for a stated period and "
                "then removed on purpose, not by accident",
                "set the retention period back to its previous "
                "value; already-archived records stay archived",
                "restore archived records from backup if removal "
                "was a mistake",
            ),
            (
                ("backup_enabled", "backups_enabled",
                 "scheduled_backup"),
                "Enable scheduled backups",
                "data_management",
                "high",
                "the database and configuration can be restored "
                "after a failure instead of rebuilt from memory",
                "turn the schedule off again; existing backups "
                "are kept",
                "restore from the most recent backup and verify "
                "integrity before reopening the lab",
            ),
        ]
        for keys, title, category, priority, impact, rollback, recovery \
                in gap_specs:
            gap, evidence = _setting_gap(settings, keys)
            if not gap:
                continue
            recommendations.append(_recommendation(
                title=title,
                category=category,
                priority=priority,
                expected_impact=impact,
                confidence="high",
                confidence_basis=(
                    "the setting is explicitly present and off "
                    "in the supplied settings"
                ),
                evidence=[evidence],
                rollback_plan=rollback,
                recovery_plan=recovery,
                target=None,
                provenance="settings supplied to recommend()",
            ))

    # Failed compliance checks.
    for check in _dicts(compliance):
        passed = check.get("passed", check.get("ok"))
        if passed is not False:
            continue
        name = str(check.get("name") or check.get("check") or "check")
        recommendations.append(_recommendation(
            title=f"Fix compliance check: {name}",
            category="compliance",
            priority="high",
            expected_impact=(
                "the stated safety/configuration invariant holds "
                "again; passing a check describes configuration, "
                "not the physical lab"
            ),
            confidence="high",
            confidence_basis=(
                "the supplied compliance check reports failed"
            ),
            evidence=[
                f"compliance check {name!r} failed",
                str(check.get("detail") or "no detail recorded"),
            ],
            rollback_plan=(
                "revert the configuration change and re-run the "
                "compliance checks"
            ),
            recovery_plan=(
                "restore the previous configuration from backup "
                "if the change breaks the service"
            ),
            target=None,
            provenance="compliance checks supplied to recommend()",
        ))

    # Low posture components.
    for name, score in sorted(_posture_components(posture).items()):
        if score >= 50:
            continue
        recommendations.append(_recommendation(
            title=f"Improve the {name} posture component",
            category="posture",
            priority="high" if score < 30 else "medium",
            expected_impact=(
                f"{name} component score rises from {score:g} "
                "toward the other components; re-measure posture "
                "after the manual change"
            ),
            confidence="medium",
            confidence_basis=(
                "posture component score is below 50 in the "
                "supplied posture dict; the score is only as "
                "good as its inputs"
            ),
            evidence=[f"posture component {name!r} scores {score:g}"],
            rollback_plan=(
                "undo the manual change for this component and "
                "re-measure posture"
            ),
            recovery_plan=(
                "restore affected assets from clean snapshots if "
                "the change leaves them unhealthy"
            ),
            target={"type": "posture_component", "component": name},
            provenance=(
                "posture dict supplied to recommend(); posture "
                "is an assessment, not a confirmed measurement"
            ),
        ))

    # Stamp instance/evidence scope and re-fingerprint, so identity
    # is scoped even though catalogue entries are built generically.
    for recommendation in recommendations:
        recommendation["instance_id"] = instance_id
        recommendation["evidence_scope"] = _evidence_scope(
            recommendation["evidence"])
        fingerprint = _fingerprint(
            recommendation["category"], recommendation["target"],
            recommendation["title"], instance_id,
            recommendation["evidence"])
        recommendation["recommendation_id"] = (
            f"REC-{fingerprint[:12].upper()}")
    # De-duplicate identical recommendations, then sort by
    # priority, category and title for a stable order.
    unique: dict[str, dict] = {}
    for recommendation in recommendations:
        unique.setdefault(
            recommendation["recommendation_id"], recommendation
        )
    return sorted(
        unique.values(),
        key=lambda r: (
            _PRIORITY_RANK[r["priority"]], r["category"], r["title"],
        ),
    )


# ----------------------------------------------------------------------
# Post-remediation evaluation
# ----------------------------------------------------------------------

def _coverage_summary(coverage: Any) -> dict | None:
    if isinstance(coverage, dict) and isinstance(
        coverage.get("summary"), dict
    ):
        return coverage["summary"]
    return None


def evaluate_remediation(before: Any, after: Any) -> dict:
    """Compare posture/coverage before and after a remediation.

    Each side may be a posture dict, or a bundle
    ``{"posture": ..., "coverage": ...}``. Missing scores stay
    unknown (delta None, improved None) instead of being read as
    zero or as failure.
    """
    def split(side: Any) -> tuple[Any, Any]:
        if isinstance(side, dict) and (
            "posture" in side or "coverage" in side
        ):
            return side.get("posture"), side.get("coverage")
        return side, None

    before_posture, before_coverage = split(before)
    after_posture, after_coverage = split(after)
    before_score = _posture_score(before_posture)
    after_score = _posture_score(after_posture)
    score_delta = (
        round(after_score - before_score, 1)
        if before_score is not None and after_score is not None
        else None
    )
    before_components = _posture_components(before_posture)
    after_components = _posture_components(after_posture)
    components = {}
    for name in sorted(set(before_components) | set(after_components)):
        old = before_components.get(name)
        new = after_components.get(name)
        components[name] = {
            "before": old,
            "after": new,
            "delta": (
                round(new - old, 1)
                if old is not None and new is not None
                else None
            ),
        }

    coverage_result = None
    if isinstance(before_coverage, dict) and isinstance(
        after_coverage, dict
    ) and before_coverage.get("matrix") and after_coverage.get("matrix"):
        comparison = compare_coverage(before_coverage, after_coverage)
        coverage_result = {
            "gained": comparison["gained"],
            "lost": comparison["lost"],
            "summary": comparison["summary"],
        }
    elif _coverage_summary(before_coverage) or _coverage_summary(
        after_coverage
    ):
        before_summary = _coverage_summary(before_coverage) or {}
        after_summary = _coverage_summary(after_coverage) or {}
        coverage_result = {
            "gained": [],
            "lost": [],
            "summary": {
                "validated_delta": (
                    after_summary.get("validated", 0)
                    - before_summary.get("validated", 0)
                    if "validated" in before_summary
                    and "validated" in after_summary
                    else None
                ),
                "configured_percent_delta": (
                    round(
                        after_summary.get("configured_percent", 0)
                        - before_summary.get("configured_percent", 0),
                        1,
                    )
                    if "configured_percent" in before_summary
                    and "configured_percent" in after_summary
                    else None
                ),
                "before": before_summary,
                "after": after_summary,
            },
        }

    signals: list[bool] = []
    if score_delta is not None and score_delta != 0:
        signals.append(score_delta > 0)
    if coverage_result is not None:
        gained = len(coverage_result.get("gained") or [])
        lost = len(coverage_result.get("lost") or [])
        if gained or lost:
            signals.append(gained > lost)
    improved = (
        all(signals) if signals and any(signals)
        else False if signals
        else None
    )
    if improved is True:
        summary = "posture/coverage improved after remediation"
    elif improved is False:
        summary = (
            "posture/coverage did not improve after remediation; "
            "review before closing"
        )
    else:
        summary = (
            "not enough comparable posture/coverage data to say "
            "whether remediation helped; unknown, not failure"
        )
    return {
        "generated_at": _now_text(),
        "posture": {
            "before": before_score,
            "after": after_score,
            "delta": score_delta,
            "components": components,
        },
        "coverage": coverage_result,
        "improved": improved,
        "summary": summary,
        "note": (
            "comparison of supplied posture/coverage dicts; "
            "posture is an assessment, so an improved score is "
            "evidence to review, not proof of live security"
        ),
    }


# ----------------------------------------------------------------------
# Stored recommendations with two-person approval
# ----------------------------------------------------------------------

class AdaptiveService:
    """Store recommendations and their approval lifecycle.

    Lifecycle: pending -> approved/rejected; approved ->
    remediated (a human did the work and recorded a note);
    remediated -> evaluated (post-remediation comparison stored).
    Approval requires a different person from the requester; role
    checks are left to the API layer, but the approver is always
    recorded. Nothing here executes a recommendation.
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" \
                and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = NORMAL")
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "AdaptiveService":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @staticmethod
    def _history_entry(actor: str, action: str, detail: str) -> dict:
        return {
            "timestamp": _now_text(),
            "actor": actor,
            "action": action,
            "result": action,
            "detail": detail,
        }

    def _record(self, row: sqlite3.Row) -> dict:
        stored = json.loads(row["recommendation_json"])
        history = stored.pop("history", [])
        evaluation = (
            json.loads(row["evaluation_json"])
            if row["evaluation_json"]
            else None
        )
        record = dict(stored)
        record.update(
            {
                "id": row["id"],
                "created_at": row["created_at"],
                "status": row["status"],
                "requested_by": row["requested_by"],
                "approved_by": row["approved_by"] or None,
                "decided_at": row["decided_at"],
                "remediation_note": row["remediation_note"],
                "evaluation": evaluation,
                "recommendation": stored,
                "history": history,
            }
        )
        if history:
            latest = history[-1]
            record["audit_entry"] = {
                "actor": latest["actor"],
                "action": f"adaptive_{latest['action']}",
                "target": str(row["id"]),
                "result": latest["result"],
                "detail": latest["detail"],
            }
        return record

    def _get_row(self, record_id: int) -> sqlite3.Row:
        if not isinstance(record_id, int) or isinstance(record_id, bool):
            raise ValueError("recommendation id must be a whole number")
        row = self._db.execute(
            "SELECT * FROM adaptive_recommendations WHERE id = ?",
            (record_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"recommendation {record_id} does not exist")
        return row

    def get(self, record_id: int) -> dict | None:
        with self._lock:
            try:
                row = self._get_row(record_id)
            except ValueError:
                return None
            return self._record(row)

    def create_from_recommendations(
        self, recommendations: list[dict], requested_by: str
    ) -> list[dict]:
        """Store recommendations as pending; return the new records.

        A recommendation whose ``recommendation_id`` already has
        an active record (pending, approved or remediated) is
        skipped, so re-running the catalogue does not duplicate
        open work. Recommendations without evidence, or claiming
        execution beyond manual/recorded, are rejected.
        """
        requester = _text(requested_by, "requested_by")
        if not isinstance(recommendations, list):
            raise ValueError("recommendations must be a list")
        created: list[dict] = []
        with self._lock:
            # Dedupe is scoped by instance and evidence: an active
            # record for one instance/evidence basis never suppresses
            # the same finding elsewhere or on new evidence.
            def dedupe_key(item: dict):
                return (item.get("instance_id"),
                        item.get("evidence_scope")
                        or _evidence_scope(item.get("evidence") or []),
                        item.get("recommendation_id"))

            active_ids = set()
            for row in self._db.execute(
                "SELECT recommendation_json FROM "
                "adaptive_recommendations WHERE status IN "
                "('pending', 'approved', 'remediated')"
            ).fetchall():
                stored = json.loads(row["recommendation_json"])
                if stored.get("recommendation_id"):
                    active_ids.add(dedupe_key(stored))
            for recommendation in recommendations:
                if not isinstance(recommendation, dict):
                    raise ValueError(
                        "each recommendation must be an object"
                    )
                _text(recommendation.get("title"), "title")
                evidence = recommendation.get("evidence")
                if not isinstance(evidence, list) or not evidence:
                    raise ValueError(
                        "each recommendation needs a non-empty "
                        "evidence list; no evidence, no record"
                    )
                if recommendation.get("approval_required") is not True:
                    raise ValueError(
                        "recommendations must require approval"
                    )
                if recommendation.get("execution") != EXECUTION_NOTE:
                    raise ValueError(
                        f"execution must be {EXECUTION_NOTE!r}; "
                        "autonomous execution is not supported"
                    )
                recommendation_id = recommendation.get(
                    "recommendation_id"
                )
                if recommendation_id and \
                        dedupe_key(recommendation) in active_ids:
                    continue
                stored = deepcopy(recommendation)
                stored["history"] = [
                    self._history_entry(
                        requester,
                        "created",
                        f"Recommendation recorded ({EXECUTION_NOTE}); "
                        "awaiting approval by a different person.",
                    )
                ]
                try:
                    encoded = json.dumps(stored, sort_keys=True)
                except (TypeError, ValueError):
                    raise ValueError(
                        "recommendation must be JSON data"
                    ) from None
                with self._db:
                    cursor = self._db.execute(
                        "INSERT INTO adaptive_recommendations "
                        "(created_at, recommendation_json, status, "
                        "requested_by) VALUES (?, ?, 'pending', ?)",
                        (_now_text(), encoded, requester),
                    )
                if recommendation_id:
                    active_ids.add(dedupe_key(recommendation))
                created.append(self._record(self._get_row(cursor.lastrowid)))
        return created

    def list(self, status: str | None = None) -> list[dict]:
        if status is not None and status not in RECOMMENDATION_STATUSES:
            raise ValueError(
                "status must be one of "
                + ", ".join(RECOMMENDATION_STATUSES)
            )
        query = "SELECT * FROM adaptive_recommendations"
        params: tuple = ()
        if status is not None:
            query += " WHERE status = ?"
            params = (status,)
        query += " ORDER BY id"
        with self._lock:
            rows = self._db.execute(query, params).fetchall()
        return [self._record(row) for row in rows]

    def _transition(
        self,
        record_id: int,
        *,
        actor: str,
        action: str,
        detail: str,
        allowed_from: tuple[str, ...],
        updates: dict[str, Any],
    ) -> dict:
        with self._lock:
            row = self._get_row(record_id)
            if row["status"] not in allowed_from:
                raise ValueError(
                    f"recommendation is {row['status']}; it cannot "
                    f"be {action} from that state"
                )
            stored = json.loads(row["recommendation_json"])
            history = stored.get("history") or []
            history.append(self._history_entry(actor, action, detail))
            stored["history"] = history
            assignments = ["recommendation_json = ?"]
            params: list[Any] = [json.dumps(stored, sort_keys=True)]
            for column, value in updates.items():
                assignments.append(f"{column} = ?")
                params.append(value)
            params.append(record_id)
            with self._db:
                self._db.execute(
                    "UPDATE adaptive_recommendations SET "
                    + ", ".join(assignments)
                    + " WHERE id = ?",
                    params,
                )
            return self._record(self._get_row(record_id))

    def _decide(self, record_id: int, approver: str, note: str,
                *, approve: bool) -> dict:
        approver = _text(approver, "approver")
        note = _text(note, "note", required=False)
        with self._lock:
            row = self._get_row(record_id)
            if approver.lower() == row["requested_by"].lower():
                raise ValueError(
                    "the approver must be a different person from "
                    "the requester; self-approval is not allowed"
                )
            status = "approved" if approve else "rejected"
            detail = (
                f"{status} by {approver} ({EXECUTION_NOTE})"
                + (f": {note}" if note else "")
            )
            return self._transition(
                record_id,
                actor=approver,
                action=status,
                detail=detail,
                allowed_from=("pending",),
                updates={
                    "status": status,
                    "approved_by": approver,
                    "decided_at": _now_text(),
                },
            )

    def approve(
        self, record_id: int, approver: str, note: str = ""
    ) -> dict:
        """Approve a pending recommendation (not the requester)."""
        return self._decide(record_id, approver, note, approve=True)

    def reject(
        self, record_id: int, approver: str, note: str = ""
    ) -> dict:
        """Reject a pending recommendation (not the requester)."""
        return self._decide(record_id, approver, note, approve=False)

    def mark_remediated(
        self, record_id: int, actor: str, note: str
    ) -> dict:
        """Record that a human did the approved work, with a note."""
        actor = _text(actor, "actor")
        note = _text(note, "note (what was done by hand)")
        return self._transition(
            record_id,
            actor=actor,
            action="remediated",
            detail=f"manual remediation recorded by {actor}: {note}",
            allowed_from=("approved",),
            updates={
                "status": "remediated",
                "remediation_note": note,
            },
        )

    def evaluate(
        self,
        record_id: int,
        before_posture: Any,
        after_posture: Any,
        before_coverage: dict | None = None,
        after_coverage: dict | None = None,
    ) -> dict:
        """Store the post-remediation posture/coverage comparison."""
        evaluation = evaluate_remediation(
            {"posture": before_posture, "coverage": before_coverage},
            {"posture": after_posture, "coverage": after_coverage},
        )
        with self._lock:
            row = self._get_row(record_id)
            actor = row["approved_by"] or row["requested_by"]
            return self._transition(
                record_id,
                actor=actor,
                action="evaluated",
                detail=(
                    "post-remediation comparison recorded: "
                    + evaluation["summary"]
                ),
                allowed_from=("remediated", "evaluated"),
                updates={
                    "status": "evaluated",
                    "evaluation_json": json.dumps(
                        evaluation, sort_keys=True
                    ),
                },
            )
