"""Adaptive defensive intelligence: ranked, explained alternatives.

This module is a recommendation engine only. Given plain dicts
describing an incident -- severity, affected infrastructure and
its dependencies, evidence strength, existing controls,
operational impact, recovery requirements, and the caller's
confidence/uncertainty -- it generates several defensive
alternatives (isolate the asset, restrict the account, review
firewall rules, snapshot and restore, monitor only, recover the
service), scores each one, and explains the ranking factor by
factor.

Safety boundary, matching :mod:`soc.adaptive` and
:mod:`soc.blueteam`: there is no execution capability here at
all. No function in this module performs, applies, or triggers
any action on infrastructure, accounts, or services. Privileged
alternatives are flagged ``authorization_required`` so a human
can decide and act through the normal lab process; the ranking
itself authorizes nothing.

Honesty rules:

- Every score is the exact sum of its listed factor
  contributions, so the ranking basis can be checked by hand.
- Missing input is unknown, not zero. Unknowns are named and
  they widen the stated uncertainty instead of being silently
  treated as favourable or unfavourable facts.
- Uncertainty from the caller, from missing fields, and from
  weak evidence propagates into a per-alternative uncertainty
  score, label, and score range. Disruptive, hard-to-reverse
  alternatives carry more of that uncertainty than cautious
  ones, because being wrong about them costs more.
- Predicted effects are estimates from the stated inputs, not
  measurements. :func:`compare_outcome` only rates
  effectiveness when an outcome from an authorized
  implementation has actually been recorded; otherwise the
  comparison is explicitly ``unavailable``.

Everything is deterministic (same input, same output, no clock,
no randomness), local, offline, standard library only, simple
English, role names only.
"""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from typing import Any

EXECUTION_NOTE = "recommend-only; no execution capability"

SEVERITIES = ("info", "low", "medium", "high", "critical")
_SEVERITY_VALUE = {
    "info": 0.1, "low": 0.3, "medium": 0.55, "high": 0.8,
    "critical": 1.0,
}

ALTERNATIVE_KINDS = (
    "isolate_asset",
    "restrict_account",
    "firewall_rule_review",
    "snapshot_and_restore",
    "monitor_only",
    "service_recovery",
)

# Alternatives a human may only carry out with explicit
# authorization through the normal lab process. Monitoring is
# read-only observation, so it is the one unprivileged option.
PRIVILEGED_ALTERNATIVES = (
    "isolate_asset",
    "restrict_account",
    "firewall_rule_review",
    "snapshot_and_restore",
    "service_recovery",
)

# Intrinsic profile per alternative, each value in 0..1.
# containment: how much it stops the threat spreading.
# recovery: how much it restores a known-good service.
# disruption: operational cost of doing it.
# reversibility: how easily it can be undone.
# evidence_preservation: how well evidence survives it.
# decisiveness: how much it commits before facts are certain;
#   high-decisiveness options need strong evidence to score well.
_PROFILES: dict[str, dict[str, Any]] = {
    "isolate_asset": {
        "title": "Isolate the affected asset",
        "description": (
            "Request isolation of the affected asset from the "
            "lab network so the incident cannot spread while it "
            "is investigated."
        ),
        "containment": 0.95, "recovery": 0.25, "disruption": 0.85,
        "reversibility": 0.8, "evidence_preservation": 0.9,
        "decisiveness": 0.9,
        "prerequisites": (
            "authorization from the exercise lead",
            "affected asset identified by role",
        ),
        "rollback_plan": (
            "Reconnect the asset to the isolated lab network "
            "once the exercise lead agrees it is clean."
        ),
    },
    "restrict_account": {
        "title": "Restrict the affected account",
        "description": (
            "Request restriction of the affected account "
            "(disable, lock, or force credential reset and "
            "session revocation) through the normal account "
            "process."
        ),
        "containment": 0.8, "recovery": 0.3, "disruption": 0.45,
        "reversibility": 0.85, "evidence_preservation": 0.85,
        "decisiveness": 0.75,
        "prerequisites": (
            "authorization from the exercise lead",
            "affected account identified",
        ),
        "rollback_plan": (
            "Restore the previous account state from the "
            "account record if the restriction was made in error."
        ),
    },
    "firewall_rule_review": {
        "title": "Review and tighten firewall rules",
        "description": (
            "Review the firewall rules on the suspicious path "
            "and request a rule change that blocks only that "
            "path inside the lab."
        ),
        "containment": 0.75, "recovery": 0.2, "disruption": 0.35,
        "reversibility": 0.9, "evidence_preservation": 0.95,
        "decisiveness": 0.6,
        "prerequisites": (
            "authorization for any rule change",
            "suspicious source/destination path identified",
        ),
        "rollback_plan": (
            "Remove the added rule to return to the previous "
            "lab network state."
        ),
    },
    "snapshot_and_restore": {
        "title": "Snapshot, then restore from a clean snapshot",
        "description": (
            "Preserve a snapshot for evidence, then request "
            "restore of the affected asset from a known-good "
            "clean snapshot."
        ),
        "containment": 0.85, "recovery": 0.95, "disruption": 0.7,
        "reversibility": 0.55, "evidence_preservation": 0.8,
        "decisiveness": 0.85,
        "prerequisites": (
            "authorization from the exercise lead",
            "known-good clean snapshot exists",
            "evidence preserved by hash before restore",
        ),
        "rollback_plan": (
            "Restore the pre-change snapshot if the clean "
            "restore leaves the asset unhealthy."
        ),
    },
    "monitor_only": {
        "title": "Monitor only and gather more evidence",
        "description": (
            "Make no change to the asset, account, or network; "
            "watch closely and collect more evidence until the "
            "picture is clear enough to decide."
        ),
        "containment": 0.1, "recovery": 0.05, "disruption": 0.05,
        "reversibility": 1.0, "evidence_preservation": 1.0,
        "decisiveness": 0.1,
        "prerequisites": (
            "monitoring coverage of the affected asset",
        ),
        "rollback_plan": (
            "Nothing to roll back; no system state was changed."
        ),
    },
    "service_recovery": {
        "title": "Recover the affected service",
        "description": (
            "Confirm the cause, preserve logs by hash, then "
            "request recovery/restart of the affected service "
            "through the lab operator and watch for recurrence."
        ),
        "containment": 0.35, "recovery": 0.85, "disruption": 0.4,
        "reversibility": 0.7, "evidence_preservation": 0.6,
        "decisiveness": 0.55,
        "prerequisites": (
            "authorization from the exercise lead",
            "cause understood well enough that recovery will "
            "not destroy evidence",
        ),
        "rollback_plan": (
            "Stop the recovered service if it behaves "
            "abnormally and restore from snapshot instead."
        ),
    },
}

# Optional category relevance: which alternatives fit which kind
# of incident. Unlisted pairs are neutral; no category at all is
# neutral for every alternative, never a hidden boost.
_CATEGORY_RELEVANCE: dict[str, dict[str, float]] = {
    "authentication": {"restrict_account": 1.0, "monitor_only": 0.8},
    "credential": {"restrict_account": 1.0},
    "malware": {
        "isolate_asset": 1.0, "snapshot_and_restore": 0.95,
        "monitor_only": 0.7,
    },
    "network": {
        "firewall_rule_review": 1.0, "isolate_asset": 0.95,
    },
    "availability": {
        "service_recovery": 1.0, "snapshot_and_restore": 0.9,
        "isolate_asset": 0.7,
    },
    "privilege": {"restrict_account": 1.0, "isolate_asset": 0.9},
    "persistence": {
        "snapshot_and_restore": 1.0, "isolate_asset": 0.9,
    },
}
_NEUTRAL_RELEVANCE = 0.85

# Factor weights; they sum to 100 so a score reads as points
# out of 100 and every contribution is directly comparable.
_WEIGHTS = {
    "threat_reduction": 28.0,
    "dependency_safety": 14.0,
    "operational_fit": 14.0,
    "control_gap_fit": 14.0,
    "recovery_fit": 14.0,
    "evidence_fit": 8.0,
    "reversibility_under_uncertainty": 8.0,
}

_LABEL_VALUES = {
    "none": 0.0, "very_low": 0.1, "low": 0.25, "weak": 0.3,
    "medium": 0.5, "moderate": 0.5, "high": 0.75, "strong": 0.85,
    "very_high": 0.9, "critical": 1.0, "complete": 1.0,
}

_CONTROL_STATUS_VALUES = {
    "effective": 0.85, "enabled": 0.8, "active": 0.8,
    "partial": 0.5, "degraded": 0.4, "unknown": 0.4,
    "missing": 0.05, "disabled": 0.05, "failed": 0.05,
    "ineffective": 0.1,
}

_CRITICALITY_VALUES = {
    "low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0,
}


# ----------------------------------------------------------------------
# Input normalisation. Missing means unknown, never zero.
# ----------------------------------------------------------------------

def _unit_value(value: Any, field: str) -> float | None:
    """Normalise a 0..1 score, a 0..100 percent, or a label.

    Returns ``None`` when the value is absent/unknown so callers
    can record an unknown instead of inventing a number.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{field} must be a number or label, not true/false")
    if isinstance(value, (int, float)):
        number = float(value)
        if 0.0 <= number <= 1.0:
            return number
        if 1.0 < number <= 100.0:
            return number / 100.0
        raise ValueError(f"{field} must be between 0 and 1 (or 0 and 100)")
    if isinstance(value, str):
        label = value.strip().lower().replace(" ", "_").replace("-", "_")
        if label in ("", "unknown", "not_recorded"):
            return None
        if label in _LABEL_VALUES:
            return _LABEL_VALUES[label]
        raise ValueError(
            f"{field} label {value!r} is not one of "
            f"{', '.join(sorted(_LABEL_VALUES))} or 'unknown'"
        )
    if isinstance(value, dict):
        for key in ("score", "value", "strength", "level", "rating"):
            if key in value:
                return _unit_value(value[key], field)
        return None
    raise ValueError(f"{field} must be a number, label, or object")


def _clamp(value: float) -> float:
    return max(0.0, min(1.0, value))


def _round(value: float) -> float:
    return round(value, 2)


def _affected_summary(context: dict, unknowns: list[str]) -> dict:
    raw = context.get("affected_infrastructure")
    if raw is None:
        raw = context.get("affected_assets")
    assets: list[dict] = []
    dependency_names: set[str] = set()
    dependencies_known = True
    if raw is None:
        unknowns.append("affected infrastructure not supplied")
        dependencies_known = False
    else:
        if not isinstance(raw, list):
            raise ValueError("affected_infrastructure must be a list")
        for item in raw:
            if isinstance(item, str):
                assets.append({"name": item, "criticality": None})
                dependencies_known = False
                continue
            if not isinstance(item, dict):
                raise ValueError(
                    "each affected infrastructure entry must be "
                    "an object or a role/name"
                )
            name = (
                item.get("role") or item.get("name")
                or item.get("asset_id") or item.get("id") or "unknown"
            )
            criticality = _unit_value(
                item.get("criticality"), "criticality"
            )
            if criticality is None and isinstance(
                item.get("criticality"), str
            ):
                criticality = _CRITICALITY_VALUES.get(
                    item["criticality"].strip().lower()
                )
            deps = item.get("dependencies")
            if deps is None:
                dependencies_known = False
                deps = []
            if not isinstance(deps, list):
                raise ValueError("dependencies must be a list")
            for dep in deps:
                dependency_names.add(str(dep))
            assets.append(
                {"name": str(name), "criticality": criticality,
                 "dependencies": [str(d) for d in deps]}
            )
    global_deps = context.get("dependencies")
    if global_deps is not None:
        if not isinstance(global_deps, list):
            raise ValueError("dependencies must be a list")
        for dep in global_deps:
            dependency_names.add(str(dep))
        dependencies_known = True
    if assets and not dependencies_known:
        unknowns.append(
            "dependencies of some affected assets not recorded"
        )
    criticalities = [
        a["criticality"] for a in assets if a["criticality"] is not None
    ]
    if assets and not criticalities:
        unknowns.append("criticality of affected assets not recorded")
    mean_criticality = (
        sum(criticalities) / len(criticalities)
        if criticalities else 0.5
    )
    # Dependency risk grows with how much is affected, how
    # critical it is, and how much depends on it. Bounded 0..1.
    dependency_risk = _clamp(
        0.35 * mean_criticality
        + 0.35 * min(1.0, len(dependency_names) / 6.0)
        + 0.30 * min(1.0, len(assets) / 4.0)
    )
    return {
        "assets": assets,
        "asset_count": len(assets),
        "dependencies": sorted(dependency_names),
        "dependency_count": len(dependency_names),
        "dependencies_known": dependencies_known,
        "mean_criticality": _round(mean_criticality),
        "dependency_risk": _round(dependency_risk),
    }


def _controls_summary(context: dict, unknowns: list[str]) -> dict:
    raw = context.get("existing_controls")
    if raw is None:
        unknowns.append("existing controls not supplied")
        return {
            "controls": [], "known": False,
            "effectiveness": 0.4, "gap": 0.6,
        }
    if not isinstance(raw, list):
        raise ValueError("existing_controls must be a list")
    if not raw:
        # An explicitly empty list is a known gap, not unknown.
        return {
            "controls": [], "known": True,
            "effectiveness": 0.0, "gap": 1.0,
        }
    controls: list[dict] = []
    values: list[float] = []
    for item in raw:
        if isinstance(item, str):
            name, value = item, 0.5
            unknowns.append(
                f"effectiveness of control {item!r} not recorded"
            )
        elif isinstance(item, dict):
            name = str(
                item.get("name") or item.get("control") or "control"
            )
            value = _unit_value(
                item.get("effectiveness", item.get("coverage")),
                "control effectiveness",
            )
            if value is None:
                status = str(item.get("status") or "unknown").lower()
                value = _CONTROL_STATUS_VALUES.get(status, 0.4)
                if status == "unknown":
                    unknowns.append(
                        f"status of control {name!r} not recorded"
                    )
        else:
            raise ValueError(
                "each existing control must be an object or a name"
            )
        values.append(value)
        controls.append({"name": name, "effectiveness": _round(value)})
    effectiveness = sum(values) / len(values)
    return {
        "controls": controls, "known": True,
        "effectiveness": _round(effectiveness),
        "gap": _round(1.0 - effectiveness),
    }


def _recovery_summary(context: dict, unknowns: list[str]) -> dict:
    raw = context.get("recovery_requirements")
    if raw is None:
        unknowns.append("recovery requirements not supplied")
        return {
            "urgency": 0.5, "snapshot_available": None,
            "requirements": None,
        }
    if isinstance(raw, dict):
        urgency = _unit_value(
            raw.get("urgency", raw.get("priority")),
            "recovery urgency",
        )
        if urgency is None:
            unknowns.append("recovery urgency not recorded")
            urgency = 0.5
        snapshot = raw.get("snapshot_available")
        if snapshot is not None and not isinstance(snapshot, bool):
            raise ValueError("snapshot_available must be true or false")
        if snapshot is None:
            unknowns.append("snapshot availability not recorded")
        return {
            "urgency": _round(urgency),
            "snapshot_available": snapshot,
            "requirements": deepcopy(raw),
        }
    urgency = _unit_value(raw, "recovery requirements")
    if urgency is None:
        unknowns.append("recovery requirements unknown")
        urgency = 0.5
    unknowns.append("snapshot availability not recorded")
    return {
        "urgency": _round(urgency), "snapshot_available": None,
        "requirements": raw,
    }


def _normalise_context(context: Any) -> dict:
    if not isinstance(context, dict):
        raise ValueError("context must be an object")
    unknowns: list[str] = []

    severity_raw = context.get("severity")
    if severity_raw is None:
        severity = "medium"
        unknowns.append("incident severity not supplied; medium assumed")
    else:
        severity = str(severity_raw).strip().lower()
        if severity not in SEVERITIES:
            raise ValueError(
                f"severity must be one of {', '.join(SEVERITIES)}"
            )

    evidence = _unit_value(
        context.get("evidence_strength"), "evidence_strength"
    )
    if evidence is None:
        unknowns.append("evidence strength not supplied")
        evidence = 0.4

    operational = _unit_value(
        context.get("operational_impact"), "operational_impact"
    )
    if operational is None:
        unknowns.append("operational impact not supplied")
        operational = 0.5

    affected = _affected_summary(context, unknowns)
    controls = _controls_summary(context, unknowns)
    recovery = _recovery_summary(context, unknowns)

    # Caller confidence/uncertainty. When both are given, take
    # the more cautious reading rather than averaging away doubt.
    stated: list[float] = []
    confidence = _unit_value(context.get("confidence"), "confidence")
    if confidence is not None:
        stated.append(1.0 - confidence)
    uncertainty = _unit_value(context.get("uncertainty"), "uncertainty")
    if uncertainty is not None:
        stated.append(uncertainty)
    extra_unknowns = context.get("unknowns")
    if extra_unknowns is not None:
        if not isinstance(extra_unknowns, list):
            raise ValueError("unknowns must be a list")
        unknowns.extend(str(item) for item in extra_unknowns)
    if not stated:
        unknowns.append("caller confidence/uncertainty not supplied")

    # Uncertainty propagation: stated doubt, plus a bounded
    # increment per unknown, plus weak evidence. Each source is
    # listed so the total can be audited.
    sources: list[dict] = []
    base = max(stated) if stated else 0.35
    sources.append({
        "source": (
            "caller-stated confidence/uncertainty"
            if stated else
            "no caller confidence stated; cautious default"
        ),
        "contribution": _round(base),
    })
    unknown_increment = min(0.3, 0.05 * len(unknowns))
    if unknown_increment:
        sources.append({
            "source": f"{len(unknowns)} unknown input(s) listed",
            "contribution": _round(unknown_increment),
        })
    evidence_increment = 0.2 * (1.0 - evidence)
    if evidence_increment >= 0.01:
        sources.append({
            "source": "evidence is not conclusive",
            "contribution": _round(evidence_increment),
        })
    total_uncertainty = _clamp(
        base + unknown_increment + evidence_increment
    )

    category = context.get("category")
    category = (
        str(category).strip().lower().replace(" ", "_")
        if category else None
    )
    return {
        "incident_id": context.get("incident_id"),
        "severity": severity,
        "severity_value": _SEVERITY_VALUE[severity],
        "category": category,
        "evidence_strength": _round(evidence),
        "operational_impact": _round(operational),
        "affected": affected,
        "controls": controls,
        "recovery": recovery,
        "confidence": (
            _round(confidence) if confidence is not None else None
        ),
        "uncertainty": _round(total_uncertainty),
        "uncertainty_sources": sources,
        "unknowns": unknowns,
    }


def _uncertainty_label(value: float) -> str:
    if value >= 0.65:
        return "high"
    if value >= 0.35:
        return "moderate"
    return "low"


def _relevance(kind: str, category: str | None) -> float:
    if not category:
        return _NEUTRAL_RELEVANCE
    for keyword, mapping in _CATEGORY_RELEVANCE.items():
        if keyword in category:
            return mapping.get(kind, _NEUTRAL_RELEVANCE)
    return _NEUTRAL_RELEVANCE


# ----------------------------------------------------------------------
# Recommendation engine (recommend-only)
# ----------------------------------------------------------------------

def recommend_alternatives(context: dict) -> dict:
    """Rank defensive alternatives for one incident context.

    ``context`` keys (all optional except that a useful ranking
    needs most of them; missing keys become named unknowns that
    widen uncertainty): ``incident_id``, ``severity``
    (info/low/medium/high/critical), ``category``,
    ``affected_infrastructure`` (list of role/name strings or
    objects with ``role``/``name``, ``criticality``, and
    ``dependencies``), ``dependencies``, ``evidence_strength``,
    ``existing_controls`` (names or objects with
    ``effectiveness``/``status``), ``operational_impact``,
    ``recovery_requirements`` (label/score or object with
    ``urgency`` and ``snapshot_available``), ``confidence``,
    ``uncertainty``, ``unknowns``. Scores accept 0..1, 0..100,
    or labels such as ``"strong"``/``"weak"``.

    Returns a dict with the normalised inputs, the overall
    uncertainty with its sources, and ``alternatives`` ranked
    best first. Each alternative carries its score, the factor
    contributions that sum to that score, a ranking explanation,
    its own uncertainty (score, label, score range, statement),
    predicted effects, prerequisites, a rollback plan, and
    ``authorization_required`` for privileged options.

    Nothing is executed, applied, or authorized by this call.
    The input is copied, never mutated, and identical input
    always produces identical output.
    """
    normalised = _normalise_context(deepcopy(context))
    severity_value = normalised["severity_value"]
    evidence = normalised["evidence_strength"]
    operational = normalised["operational_impact"]
    dependency_risk = normalised["affected"]["dependency_risk"]
    control_gap = normalised["controls"]["gap"]
    control_effectiveness = normalised["controls"]["effectiveness"]
    recovery_urgency = normalised["recovery"]["urgency"]
    snapshot_available = normalised["recovery"]["snapshot_available"]
    base_uncertainty = normalised["uncertainty"]

    alternatives: list[dict] = []
    for kind in ALTERNATIVE_KINDS:
        profile = _PROFILES[kind]
        relevance = _relevance(kind, normalised["category"])
        # Decisive options fit strong evidence; cautious options
        # fit weak evidence. Alignment is 1 at the matching end.
        evidence_alignment = (
            profile["decisiveness"] * evidence
            + (1.0 - profile["decisiveness"]) * (1.0 - evidence)
        )
        # Protective options gain when existing controls leave a
        # gap; monitoring gains when controls already cover a
        # lot, because watching a covered asset is safer.
        if kind == "monitor_only":
            control_fit = control_effectiveness
            control_note = (
                "existing controls already cover part of the "
                "risk, so watching is less exposed"
                if control_effectiveness >= 0.5 else
                "existing controls leave a gap, so watching "
                "alone leaves that gap open"
            )
        else:
            control_fit = control_gap * profile["containment"]
            control_note = (
                "existing controls leave a gap this option "
                "would close"
                if control_gap >= 0.5 else
                "existing controls already cover much of the "
                "risk, so this adds less"
            )
        recovery_fit = recovery_urgency * profile["recovery"]
        recovery_note = (
            f"recovery urgency {recovery_urgency:.2f} against "
            f"this option's recovery strength "
            f"{profile['recovery']:.2f}"
        )
        if kind == "snapshot_and_restore":
            if snapshot_available is True:
                recovery_fit = _clamp(recovery_fit + 0.25)
                recovery_note += "; a clean snapshot is available"
            elif snapshot_available is False:
                recovery_fit = _clamp(recovery_fit - 0.45)
                recovery_note += (
                    "; no clean snapshot is available, so this "
                    "option may not be possible at all"
                )
            else:
                recovery_fit = _clamp(recovery_fit - 0.15)
                recovery_note += (
                    "; snapshot availability is unknown, so "
                    "this option is discounted until confirmed"
                )
        factors = [
            {
                "factor": "threat_reduction",
                "weight": _WEIGHTS["threat_reduction"],
                "input_value": _round(
                    severity_value * profile["containment"]
                    * relevance
                ),
                "contribution": _round(
                    _WEIGHTS["threat_reduction"] * severity_value
                    * profile["containment"] * relevance
                ),
                "explanation": (
                    f"severity {normalised['severity']} "
                    f"({severity_value:.2f}) x containment "
                    f"{profile['containment']:.2f} x category "
                    f"relevance {relevance:.2f}"
                ),
            },
            {
                "factor": "dependency_safety",
                "weight": _WEIGHTS["dependency_safety"],
                "input_value": _round(
                    1.0 - dependency_risk * profile["disruption"]
                ),
                "contribution": _round(
                    _WEIGHTS["dependency_safety"]
                    * (1.0 - dependency_risk
                       * profile["disruption"])
                ),
                "explanation": (
                    f"dependency risk {dependency_risk:.2f} "
                    f"({normalised['affected']['asset_count']} "
                    f"affected, "
                    f"{normalised['affected']['dependency_count']}"
                    f" dependencies) against disruption "
                    f"{profile['disruption']:.2f}; disruptive "
                    "options score less when much depends on "
                    "the affected assets"
                ),
            },
            {
                "factor": "operational_fit",
                "weight": _WEIGHTS["operational_fit"],
                "input_value": _round(
                    1.0 - operational * profile["disruption"]
                ),
                "contribution": _round(
                    _WEIGHTS["operational_fit"]
                    * (1.0 - operational * profile["disruption"])
                ),
                "explanation": (
                    f"operational impact {operational:.2f} "
                    f"against disruption "
                    f"{profile['disruption']:.2f}; the more the "
                    "operation is already hurting, the less a "
                    "disruptive option fits"
                ),
            },
            {
                "factor": "control_gap_fit",
                "weight": _WEIGHTS["control_gap_fit"],
                "input_value": _round(control_fit),
                "contribution": _round(
                    _WEIGHTS["control_gap_fit"] * control_fit
                ),
                "explanation": (
                    f"existing control effectiveness "
                    f"{control_effectiveness:.2f} (gap "
                    f"{control_gap:.2f}); {control_note}"
                ),
            },
            {
                "factor": "recovery_fit",
                "weight": _WEIGHTS["recovery_fit"],
                "input_value": _round(recovery_fit),
                "contribution": _round(
                    _WEIGHTS["recovery_fit"] * recovery_fit
                ),
                "explanation": recovery_note,
            },
            {
                "factor": "evidence_fit",
                "weight": _WEIGHTS["evidence_fit"],
                "input_value": _round(evidence_alignment),
                "contribution": _round(
                    _WEIGHTS["evidence_fit"] * evidence_alignment
                ),
                "explanation": (
                    f"evidence strength {evidence:.2f} against "
                    f"this option's decisiveness "
                    f"{profile['decisiveness']:.2f}; decisive "
                    "options need strong evidence, cautious "
                    "options fit weak evidence"
                ),
            },
            {
                "factor": "reversibility_under_uncertainty",
                "weight": _WEIGHTS["reversibility_under_uncertainty"],
                "input_value": _round(
                    profile["reversibility"]
                    * (0.5 + 0.5 * base_uncertainty)
                ),
                "contribution": _round(
                    _WEIGHTS["reversibility_under_uncertainty"]
                    * profile["reversibility"]
                    * (0.5 + 0.5 * base_uncertainty)
                ),
                "explanation": (
                    f"reversibility {profile['reversibility']:.2f}"
                    f" valued more as uncertainty "
                    f"({base_uncertainty:.2f}) rises, because an "
                    "option that can be undone is safer to be "
                    "wrong about"
                ),
            },
        ]
        score = _round(sum(f["contribution"] for f in factors))
        # Uncertainty propagation per alternative: the shared
        # base doubt is amplified for disruptive options, whose
        # downside if the inputs are wrong is larger.
        alt_uncertainty = _clamp(
            base_uncertainty * (0.7 + 0.6 * profile["disruption"])
        )
        spread = score * alt_uncertainty * 0.5
        privileged = kind in PRIVILEGED_ALTERNATIVES
        alternatives.append({
            "kind": kind,
            "title": profile["title"],
            "description": profile["description"],
            "score": score,
            "factor_contributions": factors,
            "ranking_basis": [
                f"{f['factor']}: {f['contribution']:+.2f} of "
                f"{f['weight']:.0f} -- {f['explanation']}"
                for f in factors
            ],
            "uncertainty": {
                "score": _round(alt_uncertainty),
                "label": _uncertainty_label(alt_uncertainty),
                "score_range": [
                    _round(max(0.0, score - spread)),
                    _round(min(100.0, score + spread)),
                ],
                "statement": (
                    f"{_uncertainty_label(alt_uncertainty)} "
                    f"uncertainty ({alt_uncertainty:.2f}): the "
                    f"score could reasonably sit between "
                    f"{max(0.0, score - spread):.2f} and "
                    f"{min(100.0, score + spread):.2f} given "
                    f"{len(normalised['unknowns'])} unknown "
                    "input(s) and the stated confidence. "
                    "Predicted effects are estimates, not "
                    "measurements."
                ),
                "unknowns": list(normalised["unknowns"]),
            },
            "predicted_effect": {
                "threat_reduction_percent": _round(
                    100.0 * profile["containment"] * relevance
                    * (0.6 + 0.4 * evidence)
                ),
                "operational_disruption_percent": _round(
                    100.0 * profile["disruption"]
                    * (0.5 + 0.5 * dependency_risk)
                ),
                "recovery_support_percent": _round(
                    100.0 * profile["recovery"]
                ),
                "evidence_preservation_percent": _round(
                    100.0 * profile["evidence_preservation"]
                ),
            },
            "authorization_required": privileged,
            "approval_required": privileged,
            "authorization_note": (
                "Privileged action: a human must authorize it "
                "through the normal lab process before anyone "
                "acts. This ranking authorizes nothing."
                if privileged else
                "Read-only observation; no privileged "
                "authorization is needed to monitor, but the "
                "decision to wait should still be recorded."
            ),
            "execution": EXECUTION_NOTE,
            "executable": False,
            "prerequisites": list(profile["prerequisites"]),
            "rollback_plan": profile["rollback_plan"],
        })

    # Deterministic ranking: score first, kind name breaks ties.
    alternatives.sort(key=lambda a: (-a["score"], a["kind"]))
    for index, alternative in enumerate(alternatives, start=1):
        alternative["rank"] = index
        strongest = max(
            alternative["factor_contributions"],
            key=lambda f: f["contribution"] / f["weight"],
        )
        weakest = min(
            alternative["factor_contributions"],
            key=lambda f: f["contribution"] / f["weight"],
        )
        alternative["ranking_explanation"] = (
            f"Rank {index} of {len(alternatives)} with score "
            f"{alternative['score']:.2f}/100. Strongest factor: "
            f"{strongest['factor']} "
            f"({strongest['contribution']:+.2f} of "
            f"{strongest['weight']:.0f}). Weakest factor: "
            f"{weakest['factor']} "
            f"({weakest['contribution']:+.2f} of "
            f"{weakest['weight']:.0f}). Uncertainty is "
            f"{alternative['uncertainty']['label']} "
            f"({alternative['uncertainty']['score']:.2f})."
        )

    top, runner_up = alternatives[0], alternatives[1]
    deciding = sorted(
        (
            {
                "factor": mine["factor"],
                "difference": _round(
                    mine["contribution"] - theirs["contribution"]
                ),
            }
            for mine, theirs in zip(
                top["factor_contributions"],
                runner_up["factor_contributions"],
                strict=True,
            )
        ),
        key=lambda d: -abs(d["difference"]),
    )
    fingerprint = hashlib.sha256(
        json.dumps(normalised, sort_keys=True, default=str).encode()
    ).hexdigest()[:12].upper()
    return {
        "recommendation_id": f"ADI-{fingerprint}",
        "incident_id": normalised["incident_id"],
        "inputs": normalised,
        "uncertainty": {
            "score": normalised["uncertainty"],
            "label": _uncertainty_label(base_uncertainty),
            "sources": normalised["uncertainty_sources"],
            "unknowns": normalised["unknowns"],
            "statement": (
                f"Overall {_uncertainty_label(base_uncertainty)} "
                f"uncertainty ({base_uncertainty:.2f}) from "
                "caller confidence, unknown inputs, and "
                "evidence strength; it propagates into every "
                "alternative's uncertainty and score range."
            ),
        },
        "alternatives": alternatives,
        "recommended": top,
        "ranking_explanation": (
            f"{top['title']} ranks first "
            f"({top['score']:.2f}/100), ahead of "
            f"{runner_up['title']} ({runner_up['score']:.2f}/100) "
            f"by {_round(top['score'] - runner_up['score']):.2f} "
            "points. Largest deciding factors: "
            + ", ".join(
                f"{d['factor']} ({d['difference']:+.2f})"
                for d in deciding[:3]
            )
            + ". Every score is the sum of its listed factor "
            "contributions."
        ),
        "execution": EXECUTION_NOTE,
        "executable": False,
        "basis": (
            "deterministic rule-based scoring of the supplied "
            "inputs; predicted effects are estimates, and no "
            "alternative is executed or authorized by this module"
        ),
    }


# ----------------------------------------------------------------------
# Recommended vs actual outcome comparison
# ----------------------------------------------------------------------

_EFFECT_METRICS = (
    "threat_reduction_percent",
    "operational_disruption_percent",
    "recovery_support_percent",
    "evidence_preservation_percent",
)


def _percent_value(value: Any, field: str) -> float:
    number = _unit_value(value, field)
    if number is None:
        raise ValueError(f"{field} must be a number")
    return _round(100.0 * number)


def _predicted_effect(alternative: Any) -> tuple[dict, str | None]:
    if not isinstance(alternative, dict):
        raise ValueError("alternative must be an object")
    # Accept a whole recommend_alternatives() result, its
    # "recommended" entry, or any single alternative.
    candidate = alternative
    if isinstance(alternative.get("recommended"), dict):
        candidate = alternative["recommended"]
    predicted = candidate.get("predicted_effect")
    if not isinstance(predicted, dict) or not predicted:
        raise ValueError(
            "alternative carries no predicted_effect to compare "
            "against; pass an alternative from "
            "recommend_alternatives()"
        )
    cleaned = {}
    for metric in _EFFECT_METRICS:
        if metric in predicted:
            cleaned[metric] = _percent_value(
                predicted[metric], metric
            )
    if not cleaned:
        raise ValueError(
            "predicted_effect has no recognised metrics"
        )
    return cleaned, candidate.get("kind")


def compare_outcome(
    alternative: dict, outcome: dict | None = None
) -> dict:
    """Compare a predicted effect with the recorded actual outcome.

    ``alternative`` is one alternative from
    :func:`recommend_alternatives` (or the whole result, whose
    recommended alternative is used). ``outcome`` is the record
    made after an authorized implementation, for example::

        {
            "authorized_implementation": True,
            "implemented_kind": "isolate_asset",
            "measured_effect": {
                "threat_reduction_percent": 90,
                "operational_disruption_percent": 40,
            },
            "note": "spread stopped; exercise paused briefly",
        }

    Measured metrics may also be given flat on the outcome, as
    0..1 fractions or 0..100 percents. The result states the
    predicted effect, the measured effect, per-metric deltas,
    and an effectiveness rating (``exceeded`` / ``met`` /
    ``partially_met`` / ``not_met``) from how close the
    measured effect came to the prediction.

    When no outcome is recorded, when the implementation was
    not recorded as authorized, or when no measurable effect
    was recorded, the comparison is ``unavailable`` with the
    reason stated -- effectiveness is never guessed. Nothing
    is executed by this comparison; it only reads records.
    Inputs are copied, never mutated.
    """
    predicted, recommended_kind = _predicted_effect(
        deepcopy(alternative)
    )
    unavailable = {
        "status": "unavailable",
        "available": False,
        "recommended_kind": recommended_kind,
        "implemented_kind": None,
        "predicted_effect": predicted,
        "measured_effect": None,
        "metric_deltas": None,
        "effectiveness_score": None,
        "effectiveness_rating": "unavailable",
        "execution": EXECUTION_NOTE,
        "executable": False,
    }
    if outcome is None or outcome == {}:
        return {
            **unavailable,
            "reason": (
                "no outcome recorded yet; effectiveness cannot "
                "be rated until an authorized implementation "
                "and its measured effect are recorded"
            ),
        }
    if not isinstance(outcome, dict):
        raise ValueError("outcome must be an object")
    outcome = deepcopy(outcome)
    authorized = (
        outcome.get("authorized_implementation")
        if "authorized_implementation" in outcome
        else outcome.get("authorized",
                         outcome.get("authorization_confirmed"))
    )
    implemented_kind = (
        outcome.get("implemented_kind") or outcome.get("kind")
    )
    if authorized is not True:
        return {
            **unavailable,
            "implemented_kind": implemented_kind,
            "reason": (
                "the outcome does not record an authorized "
                "implementation, so it is not rated; record "
                "who authorized it through the normal lab "
                "process first"
            ),
        }
    measured_raw = outcome.get("measured_effect")
    if measured_raw is None:
        measured_raw = outcome
    if not isinstance(measured_raw, dict):
        raise ValueError("measured_effect must be an object")
    measured: dict[str, float] = {}
    for metric in _EFFECT_METRICS:
        if metric in measured_raw and measured_raw[metric] is not None:
            measured[metric] = _percent_value(
                measured_raw[metric], metric
            )
    comparable = [m for m in _EFFECT_METRICS
                  if m in predicted and m in measured]
    if not comparable:
        return {
            **unavailable,
            "implemented_kind": implemented_kind,
            "reason": (
                "an outcome was recorded but it carries no "
                "measured effect metrics comparable with the "
                "prediction, so effectiveness is unavailable "
                "rather than guessed"
            ),
        }
    deltas = {
        metric: _round(measured[metric] - predicted[metric])
        for metric in comparable
    }
    mean_absolute_error = (
        sum(abs(deltas[m]) for m in comparable) / len(comparable)
    )
    effectiveness_score = _round(
        max(0.0, min(100.0, 100.0 - mean_absolute_error))
    )
    # Disruption is the one metric where measuring lower than
    # predicted is good; the rating weighs closeness overall
    # plus whether threat reduction actually arrived.
    threat_delta = deltas.get("threat_reduction_percent", 0.0)
    if effectiveness_score >= 90 and threat_delta >= 0:
        rating = "exceeded"
    elif effectiveness_score >= 75 and threat_delta >= -15:
        rating = "met"
    elif effectiveness_score >= 50:
        rating = "partially_met"
    else:
        rating = "not_met"
    diverged = bool(
        implemented_kind and recommended_kind
        and implemented_kind != recommended_kind
    )
    return {
        "status": "compared",
        "available": True,
        "recommended_kind": recommended_kind,
        "implemented_kind": implemented_kind,
        "implemented_as_recommended": not diverged,
        "predicted_effect": predicted,
        "measured_effect": measured,
        "metric_deltas": deltas,
        "mean_absolute_error_percent": _round(mean_absolute_error),
        "effectiveness_score": effectiveness_score,
        "effectiveness_rating": rating,
        "summary": (
            f"Measured effect came within "
            f"{mean_absolute_error:.2f} points on average of "
            f"the prediction across {len(comparable)} "
            f"metric(s); effectiveness rating: {rating}."
            + (
                f" Note: {implemented_kind} was implemented "
                f"instead of the recommended "
                f"{recommended_kind}, so this rates the "
                "prediction against a different action."
                if diverged else ""
            )
        ),
        "note": outcome.get("note"),
        "execution": EXECUTION_NOTE,
        "executable": False,
        "basis": (
            "comparison of the recorded prediction with the "
            "recorded measured effect after authorized "
            "implementation; the measurement is only as good "
            "as the record supplied"
        ),
    }
