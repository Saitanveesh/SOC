"""Gap analysis: what is missing, stale, unproven or missed.

Gaps are read only from supplied evidence: a coverage analysis
(:mod:`soc.coverage`), control checks (:mod:`soc.controls`), a
twin state, stored records, a labelled validation run and
breach-and-attack-simulation style results supplied by the
caller. Nothing is invented: a category with no evidence in the
input produces no gap, and the notes say which inputs were
absent so silence is not read as "all good".

Severity is ``high``, ``medium`` or ``low`` and ordering is
deterministic: severity first, then category, then gap ID.
Recommendations are defensive, need human approval, and name the
matching adaptive recommendation kind (see :mod:`soc.adaptive`)
in text only; this module creates no recommendation records and
changes nothing. Standard library only, offline, role names only.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
_CATEGORY_ORDER = (
    "missed_alert",
    "telemetry_missing",
    "control_failure",
    "missing_rule",
    "unavailable_agent",
    "insufficient_evidence",
)
# Gap category -> adaptive recommendation kind (soc.adaptive
# categories), named in the recommendation text only.
_ADAPTIVE_KIND = {
    "missing_rule": "detection_coverage",
    "telemetry_missing": "telemetry",
    "unavailable_agent": "telemetry / asset_health",
    "insufficient_evidence": "incident_response",
    "missed_alert": "detection_coverage",
    "control_failure": "compliance / posture",
}
# Control categories whose failure is high severity by default.
_HIGH_CONTROL_CATEGORIES = ("authentication", "firewall")


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _as_list(value: Any) -> list:
    return list(value) if isinstance(value, (list, tuple)) else []


def _dicts(value: Any) -> list[dict]:
    return [item for item in _as_list(value) if isinstance(item, dict)]


def _get(container: Any, key: str) -> Any:
    if isinstance(container, dict):
        return container.get(key)
    return getattr(container, key, None)


def _slug(value: Any) -> str:
    text = re.sub(r"[^a-z0-9]+", "_", str(value or "unknown").lower())
    return text.strip("_") or "unknown"


def _gap(gap_id: str, category: str, severity: str, title: str,
         detail: str, evidence: list[str], recommendation: str,
         technique: str | None = None) -> dict:
    kind = _ADAPTIVE_KIND.get(category, "posture")
    gap = {
        "gap_id": gap_id,
        "category": category,
        "severity": severity,
        "title": title,
        "detail": detail,
        "evidence": list(evidence),
        "recommendation": (
            f"{recommendation} (Adaptive recommendation kind: "
            f"{kind}. A person must approve any change.)"
        ),
    }
    if technique:
        gap["technique"] = technique
    return gap


def _coverage_gaps(coverage: Any) -> list[dict]:
    gaps: list[dict] = []
    if not isinstance(coverage, dict):
        return gaps
    for row in _dicts(coverage.get("matrix")):
        technique = str(row.get("technique") or "")
        if not technique:
            continue
        label = f"{technique} {row.get('name') or ''}".strip()
        status = str(row.get("status") or "")
        gap_reason = row.get("gap_reason")
        if status == "blind":
            detail = (
                f"No enabled rule covers {label}, so this "
                "technique would not be detected by the current "
                "rule set.")
            evidence = [
                f"coverage status for {label} is blind",
                str(row.get("evidence_basis")
                    or "no enabled rule was supplied for it"),
            ]
            if gap_reason:
                detail += f" Reason recorded: {gap_reason}"
                evidence.append(f"gap_reason: {gap_reason}")
            if row.get("disabled_rules"):
                evidence.append(
                    "disabled rule(s) exist: "
                    + ", ".join(map(str, row["disabled_rules"])))
            gaps.append(_gap(
                f"missing_rule:{_slug(technique)}", "missing_rule",
                "medium",
                f"No detection rule for {label}",
                detail, evidence,
                "Add or enable a detection rule for this "
                "technique, then validate it on labelled data; "
                "a new rule is configured coverage, not "
                "validated coverage, until it is measured.",
                technique=technique))
        elif status == "telemetry_missing" or (
                row.get("telemetry_missing")
                and status != "validated"):
            missing = [str(s) for s in _as_list(
                row.get("missing_telemetry")
                or row.get("required_telemetry"))]
            detail = (
                f"A rule exists for {label} but none of the "
                "telemetry sources that could feed it was "
                "observed"
                + (f" (needs one of: {', '.join(missing)})"
                   if missing else "")
                + ", so the rule has nothing to see.")
            evidence = [
                f"coverage status for {label} is {status}",
                str(row.get("evidence_basis")
                    or "telemetry was not observed"),
            ]
            if gap_reason:
                detail += f" Reason recorded: {gap_reason}"
                evidence.append(f"gap_reason: {gap_reason}")
            if row.get("configured_telemetry"):
                evidence.append(
                    "configured but not observed: "
                    + ", ".join(map(
                        str, row["configured_telemetry"])))
            gaps.append(_gap(
                f"telemetry_missing:{_slug(technique)}",
                "telemetry_missing", "high",
                f"Telemetry missing for {label}",
                detail, evidence,
                "Enable or repair one of the telemetry sources "
                "for this technique and confirm records arrive; "
                "do not treat the configured rule as working "
                "detection until telemetry is observed.",
                technique=technique))

    for row in _dicts(coverage.get("endpoint_coverage")):
        role = str(row.get("role") or "unknown")
        agent_status = str(row.get("agent_status") or "unknown")
        if agent_status == "observed":
            continue
        if agent_status == "stale":
            severity = "high"
            detail = (
                f"The endpoint agent for role {role} was "
                "observed before but its records are stale; it "
                "may have stopped, so this role may be "
                "unmonitored now.")
        elif agent_status == "configured":
            severity = "low"
            detail = (
                f"The endpoint agent for role {role} is "
                "configured but no endpoint records were "
                "observed; configured is not proof it runs.")
        else:
            severity = "medium"
            detail = (
                f"The endpoint agent state for role {role} is "
                "unknown; no records prove this role is "
                "monitored.")
        evidence = [f"endpoint agent status for {role}: "
                    f"{agent_status}"]
        if row.get("provenance"):
            evidence.append(str(row["provenance"]))
        if row.get("last_seen"):
            evidence.append(f"last seen: {row['last_seen']}")
        gaps.append(_gap(
            f"unavailable_agent:endpoint_{_slug(role)}",
            "unavailable_agent", severity,
            f"Endpoint agent not observed for role {role}",
            detail, evidence,
            "Check the endpoint agent on the "
            f"{role} machine and confirm fresh endpoint "
            "records reach the store."))

    for row in _dicts(coverage.get("network_coverage")):
        segment = str(row.get("segment") or "unknown segment")
        sensor_status = str(row.get("sensor_status") or "unknown")
        if sensor_status == "observed":
            continue
        severity = "high" if sensor_status == "stale" else "medium"
        detail = (
            f"The network sensor for segment {segment} is "
            f"{sensor_status}, not observed, so traffic on this "
            "segment may not be seen.")
        evidence = [f"network sensor status for {segment}: "
                    f"{sensor_status}"]
        if row.get("provenance"):
            evidence.append(str(row["provenance"]))
        if row.get("last_seen"):
            evidence.append(f"last seen: {row['last_seen']}")
        gaps.append(_gap(
            f"unavailable_agent:network_{_slug(segment)}",
            "unavailable_agent", severity,
            f"Network sensor not observed for segment {segment}",
            detail, evidence,
            "Check the network sensor for the "
            f"{segment} segment and confirm fresh network "
            "records reach the store."))
    return gaps


def _twin_gaps(twin: Any, coverage: Any) -> list[dict]:
    """Stale/unknown twin nodes, only when coverage did not
    already report endpoint agents (avoids duplicate gaps)."""
    if isinstance(coverage, dict) and _dicts(
            coverage.get("endpoint_coverage")):
        return []
    gaps = []
    for node in _dicts(_get(twin, "nodes")):
        provenance = str(node.get("provenance") or "unknown")
        if provenance not in ("stale", "unknown"):
            continue
        role = str(node.get("role") or "unknown")
        gaps.append(_gap(
            f"unavailable_agent:twin_{_slug(role)}_"
            f"{_slug(node.get('id') or role)}",
            "unavailable_agent",
            "high" if provenance == "stale" else "medium",
            f"Role {role} is {provenance} in the twin",
            f"The twin marks role {role} as {provenance}; "
            "monitoring of this role is not confirmed by "
            "recent records.",
            [f"twin node provenance for {role}: {provenance}"]
            + ([f"last seen: {node['last_seen']}"]
               if node.get("last_seen") else []),
            "Check the agent or sensor for the "
            f"{role} role and confirm fresh records arrive."))
    return gaps


def _record_gaps(records: Any) -> list[dict]:
    rows = _dicts(records)
    if not rows:
        return []
    gaps = []
    alerts_without_evidence = []
    incidents_without_alert = []
    for record in rows:
        kind = str(record.get("kind") or "")
        is_alert = kind == "security_alert" or (
            record.get("alert_id") and kind in ("", "alert"))
        if is_alert:
            evidence_ids = _as_list(record.get("evidence_event_ids"))
            if not evidence_ids:
                alerts_without_evidence.append(str(
                    record.get("alert_id")
                    or record.get("event_id") or "unnamed alert"))
        is_incident = kind == "incident" or (
            record.get("incident_id")
            and ("alert_id" in record or kind == ""))
        if is_incident and not record.get("alert_id"):
            incidents_without_alert.append(str(
                record.get("incident_id") or "unnamed incident"))
    if alerts_without_evidence:
        listed = sorted(alerts_without_evidence)
        gaps.append(_gap(
            "insufficient_evidence:alerts_without_evidence",
            "insufficient_evidence", "medium",
            f"{len(listed)} alert(s) have no evidence events",
            "These alerts name no evidence events, so an "
            "analyst cannot check what caused them from the "
            "stored records.",
            ["alert(s) with empty evidence_event_ids: "
             + ", ".join(listed[:20])
             + (" ..." if len(listed) > 20 else "")],
            "Link each alert to its evidence events, or record "
            "why no evidence exists, before relying on the "
            "alert in an exercise report."))
    if incidents_without_alert:
        listed = sorted(incidents_without_alert)
        gaps.append(_gap(
            "insufficient_evidence:incidents_without_alert",
            "insufficient_evidence", "medium",
            f"{len(listed)} incident(s) have no linked alert",
            "These incidents name no alert, so the detection "
            "that started them cannot be traced from the "
            "stored records.",
            ["incident(s) with no alert_id: "
             + ", ".join(listed[:20])
             + (" ..." if len(listed) > 20 else "")],
            "Link each incident to the alert that raised it, "
            "or record that it was raised manually and why."))
    return gaps


def _validation_gaps(validation_run: Any,
                     bas_results: Any) -> list[dict]:
    gaps = []
    per_rule = None
    if isinstance(validation_run, dict):
        per_rule = validation_run.get("per_rule")
        if not isinstance(per_rule, dict) and isinstance(
                validation_run.get("run"), dict):
            per_rule = validation_run["run"].get("per_rule")
    if isinstance(per_rule, dict):
        for rule_id in sorted(per_rule):
            metrics = per_rule[rule_id]
            if not isinstance(metrics, dict):
                continue
            fn = metrics.get("fn")
            if not isinstance(fn, (int, float)) or fn <= 0:
                continue
            technique = metrics.get("technique")
            label = str(rule_id) + (
                f" ({technique})" if technique else "")
            gaps.append(_gap(
                f"missed_alert:validation_{_slug(rule_id)}",
                "missed_alert",
                "high" if fn >= 3 else "medium",
                f"Rule {label} missed {int(fn)} expected "
                "detection(s) in validation",
                "Labelled validation cases that should have "
                f"fired rule {rule_id} did not. This is "
                "synthetic validation evidence: it shows the "
                "rule logic missed those cases, not a live "
                "miss rate.",
                [f"validation per_rule[{rule_id}].fn = {int(fn)}",
                 f"true positives in the same run: "
                 f"{metrics.get('tp')}"],
                "Review the missed validation cases, tune the "
                "rule or its telemetry, and re-run labelled "
                "validation before claiming the rule works.",
                technique=str(technique) if technique else None))

    bas_items = _dicts(bas_results)
    if isinstance(bas_results, dict):
        # One result dict, or a wrapper holding a results list.
        bas_items = _dicts(bas_results.get("results")) \
            or [bas_results]
    for item in bas_items:
        status = str(item.get("status") or item.get("result")
                     or "").lower()
        missed_rules = [str(r) for r in _as_list(
            item.get("missed"))]
        missed = (
            item.get("missed") is True
            or bool(missed_rules)
            or status in ("missed", "not_generated", "failed",
                          "undetected")
            or (status == "fail"
                and bool(_as_list(item.get("expected_alerts"))))
            or (item.get("expected") is True
                and item.get("generated") is False)
            or (item.get("expected_alert") is True
                and item.get("alert_generated") is False))
        if not missed:
            continue
        name = str(item.get("name") or item.get("simulation_id")
                   or item.get("id")
                   or item.get("rule_id") or item.get("technique")
                   or "unnamed simulation")
        technique = item.get("technique")
        gaps.append(_gap(
            f"missed_alert:bas_{_slug(name)}",
            "missed_alert", "high",
            f"Expected alert was not generated: {name}",
            "A supplied simulation result expected an alert "
            f"for {name} and none was generated. This states "
            "the supplied result; it is not proof about live "
            "detection beyond that test.",
            [f"simulation result for {name}: "
             + ", ".join(
                 f"{key}={item[key]!r}"
                 for key in ("status", "result", "missed",
                             "expected_alerts",
                             "generated_alerts", "expected",
                             "generated", "expected_alert",
                             "alert_generated")
                 if key in item)],
            "Check the rule and telemetry behind this "
            "simulation, fix the gap, and repeat the same "
            "approved simulation to confirm the alert fires.",
            technique=str(technique) if technique else None))
    return gaps


def _control_gaps(controls: Any) -> list[dict]:
    gaps = []
    checks = _dicts(_get(controls, "checks"))
    for check in checks:
        if check.get("status") != "fail":
            continue
        category = str(check.get("category") or "unknown")
        check_id = str(check.get("check_id") or "unknown check")
        gaps.append(_gap(
            f"control_failure:{_slug(check_id)}",
            "control_failure",
            "high" if category in _HIGH_CONTROL_CATEGORIES
            else "medium",
            f"Control failed: {check.get('title') or check_id}",
            f"Expected: {check.get('expected') or 'not stated'}. "
            f"Observed: {check.get('observed') or 'not stated'}.",
            [str(e) for e in _as_list(check.get("evidence"))]
            or [f"control check {check_id} failed"],
            "Fix the failed control, then re-run the control "
            "checks; do not mark it fixed on configuration "
            "alone where observation is required."))
    return gaps


def analyze_gaps(
    *,
    coverage: Any = None,
    controls: Any = None,
    twin: Any = None,
    records: Any = None,
    validation_run: Any = None,
    bas_results: Any = None,
) -> dict:
    """Analyse gaps from the supplied evidence only.

    Categories: ``missing_rule``, ``telemetry_missing``,
    ``unavailable_agent``, ``insufficient_evidence``,
    ``missed_alert`` and ``control_failure``. Absent inputs are
    named in the notes; they produce no gaps and no clean bill
    of health.
    """
    gaps: list[dict] = []
    gaps.extend(_coverage_gaps(coverage))
    gaps.extend(_twin_gaps(twin, coverage))
    gaps.extend(_record_gaps(records))
    gaps.extend(_validation_gaps(validation_run, bas_results))
    gaps.extend(_control_gaps(controls))

    # De-duplicate by gap_id, keeping the first (most specific
    # source wins because of the order above).
    seen: set[str] = set()
    unique: list[dict] = []
    for gap in gaps:
        if gap["gap_id"] in seen:
            continue
        seen.add(gap["gap_id"])
        unique.append(gap)
    unique.sort(key=lambda g: (
        _SEVERITY_RANK.get(g["severity"], 3),
        _CATEGORY_ORDER.index(g["category"])
        if g["category"] in _CATEGORY_ORDER else 99,
        g["gap_id"],
    ))

    by_category: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for gap in unique:
        by_category[gap["category"]] = (
            by_category.get(gap["category"], 0) + 1)
        by_severity[gap["severity"]] = (
            by_severity.get(gap["severity"], 0) + 1)

    notes = [
        "gaps come only from the supplied inputs; a category "
        "with no gap may mean no evidence was supplied, not "
        "that the area is healthy",
        "configured is not validated: a configured rule or "
        "agent with missing telemetry is reported as a gap, "
        "not as working detection",
        "recommendations are defensive suggestions for a "
        "person to approve; nothing here changes the range",
    ]
    absent = [
        name for name, value in (
            ("coverage", coverage), ("controls", controls),
            ("twin", twin), ("records", records),
            ("validation_run", validation_run),
            ("bas_results", bas_results),
        ) if value is None
    ]
    if absent:
        notes.append(
            "input(s) not supplied, so related gaps are "
            "unknown: " + ", ".join(absent))
    return {
        "generated_at": _now_text(),
        "gaps": unique,
        "summary": {
            "total": len(unique),
            "by_category": dict(sorted(by_category.items())),
            "by_severity": {
                severity: by_severity.get(severity, 0)
                for severity in ("high", "medium", "low")
            },
        },
        "notes": notes,
    }
