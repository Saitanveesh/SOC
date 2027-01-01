"""Evidence-backed assessment reports for an asset, exercise or range.

The report only restates supplied evidence: coverage summary,
control summary and failed checks, posture score and confidence,
the top gaps, validation history and evidence integrity state.
Anything not supplied is stated as unknown. Evidence integrity
is never claimed verified here: an item is reported with the
integrity status supplied with it, or as unknown and not
verified in this report.

Scopes are ``asset`` (needs ``asset_id``), ``exercise`` (needs
``exercise_id``) and ``range``. For an asset, endpoint coverage
and gaps that mention the asset or its role are filtered in;
when nothing asset-specific is supplied the report says the
inputs are range-level instead of pretending otherwise.

Standard library only, offline, simple English, role names only.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

SCOPES = ("asset", "exercise", "range")
TOP_GAPS = 10
_NOT_VERIFIED = "unknown — not verified in this report"
_LIMITATIONS = [
    "Synthetic validation is not real-world proof: labelled "
    "synthetic cases measure rule logic on synthetic data, not "
    "live detection against a real attacker.",
    "Configured is not validated: a configured rule, agent or "
    "sensor is not proof it works until telemetry, validation "
    "or an observed alert backs it.",
    "Unknown means the input was not supplied. Unknown is "
    "never counted as secure, passing or verified.",
    "This report restates the supplied inputs only. It does "
    "not probe machines, verify evidence files, or prove the "
    "physical lab state.",
]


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


def _mentions(value: Any, needles: list[str]) -> bool:
    text = str(value or "").lower()
    return any(needle and needle.lower() in text
               for needle in needles)


def _coverage_section(coverage: Any, scope: str,
                      asset_id: str | None,
                      scope_notes: list[str]) -> dict:
    if not isinstance(coverage, dict):
        scope_notes.append(
            "No coverage analysis was supplied, so detection "
            "coverage is unknown in this report.")
        return {
            "status": "unknown",
            "summary": None,
            "endpoint_coverage": [],
            "network_coverage": [],
            "observed_telemetry": [],
            "blind_techniques": [],
            "telemetry_missing_techniques": [],
        }
    matrix = _dicts(coverage.get("matrix"))
    endpoint_rows = _dicts(coverage.get("endpoint_coverage"))
    if scope == "asset" and asset_id:
        matched = [
            row for row in endpoint_rows
            if str(row.get("asset_id") or "") == asset_id
            or str(row.get("role") or "") == asset_id
        ]
        if matched:
            endpoint_rows = matched
        else:
            scope_notes.append(
                "No endpoint coverage row names asset "
                f"{asset_id}; endpoint coverage below is "
                "range-level input, not asset-specific evidence.")
    return {
        "status": "supplied",
        "summary": coverage.get("summary"),
        "endpoint_coverage": endpoint_rows,
        "network_coverage": _dicts(
            coverage.get("network_coverage")),
        "observed_telemetry": [
            str(s) for s in _as_list(
                coverage.get("observed_telemetry"))],
        "configured_telemetry": [
            str(s) for s in _as_list(
                coverage.get("configured_telemetry"))],
        "blind_techniques": [
            str(row["technique"]) for row in matrix
            if row.get("status") == "blind"
            and row.get("technique")],
        "telemetry_missing_techniques": [
            str(row["technique"]) for row in matrix
            if row.get("status") == "telemetry_missing"
            and row.get("technique")],
        "detection_latency": coverage.get("detection_latency"),
        "false_positive": coverage.get("false_positive"),
        "false_negative": coverage.get("false_negative"),
    }


def _controls_section(controls: Any,
                      scope_notes: list[str]) -> dict:
    checks = _dicts(_get(controls, "checks"))
    if controls is None or not checks:
        scope_notes.append(
            "No control checks were supplied, so control "
            "effectiveness is unknown in this report.")
        return {
            "status": "unknown",
            "summary": None,
            "failed_checks": [],
            "unknown_checks": [],
        }
    return {
        "status": "supplied",
        "summary": _get(controls, "summary"),
        "mode": _get(controls, "mode"),
        "failed_checks": [
            check for check in checks
            if check.get("status") == "fail"],
        "unknown_checks": [
            check for check in checks
            if check.get("status") == "unknown"],
    }


def _posture_section(posture: Any, scope: str,
                     asset_id: str | None,
                     scope_notes: list[str]) -> dict:
    if not isinstance(posture, dict):
        scope_notes.append(
            "No posture assessment was supplied, so the "
            "posture score is unknown in this report.")
        return {
            "status": "unknown",
            "score": None,
            "confidence_percent": None,
            "score_range": None,
            "components": None,
        }
    chosen: dict | None = None
    basis = "range posture"
    if scope == "asset" and asset_id:
        for asset in _dicts(posture.get("assets")):
            if asset_id in (
                    str(asset.get("asset_id") or ""),
                    str(asset.get("id") or ""),
                    str(asset.get("role") or "")):
                chosen = asset
                basis = f"posture for asset {asset_id}"
                break
        if chosen is None:
            scope_notes.append(
                "No per-asset posture entry names asset "
                f"{asset_id}; the posture below is range-level.")
    if chosen is None:
        if isinstance(posture.get("range"), dict):
            chosen = posture["range"]
        elif "score" in posture or "confidence_percent" in posture \
                or "confidence" in posture:
            chosen = posture
            basis = "supplied posture summary"
        else:
            chosen = {}
    confidence = chosen.get("confidence_percent")
    if confidence is None:
        confidence = chosen.get("confidence")
    return {
        "status": "supplied",
        "basis": basis,
        "score": chosen.get("score"),
        "confidence_percent": confidence,
        "score_range": chosen.get("score_range"),
        "components": chosen.get("components"),
    }


def _gaps_section(gaps: Any, scope: str, asset_id: str | None,
                  asset_role: str | None,
                  scope_notes: list[str]) -> dict:
    rows = _dicts(_get(gaps, "gaps"))
    if gaps is None:
        scope_notes.append(
            "No gap analysis was supplied, so gaps are unknown "
            "in this report, not absent.")
        return {"status": "unknown", "summary": None,
                "top_gaps": [], "total": None}
    shown = rows
    if scope == "asset" and asset_id:
        needles = [asset_id] + (
            [asset_role] if asset_role else [])
        matched = [
            gap for gap in rows
            if _mentions(gap.get("gap_id"), needles)
            or _mentions(gap.get("title"), needles)
            or _mentions(gap.get("detail"), needles)
            or any(_mentions(e, needles)
                   for e in _as_list(gap.get("evidence")))
        ]
        if matched:
            shown = matched
            scope_notes.append(
                f"Gaps filtered to {len(matched)} of "
                f"{len(rows)} that mention asset {asset_id}"
                + (f" or role {asset_role}" if asset_role
                   else "")
                + "; other range gaps still exist.")
        else:
            scope_notes.append(
                "No gap mentions asset "
                f"{asset_id}; gaps below are range-level input, "
                "not asset-specific evidence.")
    return {
        "status": "supplied",
        "summary": _get(gaps, "summary"),
        "total": len(rows),
        "shown": len(shown),
        "top_gaps": shown[:TOP_GAPS],
    }


def _validation_section(validation_history: Any,
                        scope_notes: list[str]) -> dict:
    if validation_history is None:
        scope_notes.append(
            "No validation history was supplied, so rule "
            "validation is unknown in this report.")
        return {"status": "unknown", "runs": 0,
                "latest_totals": None, "latest_generated_at": None}
    runs = _dicts(validation_history)
    if isinstance(validation_history, dict) and not runs:
        runs = [validation_history]
    if not runs:
        return {"status": "unknown", "runs": 0,
                "latest_totals": None, "latest_generated_at": None}
    dated = [r for r in runs if r.get("generated_at")]
    latest = (
        max(dated, key=lambda r: str(r["generated_at"]))
        if dated else runs[-1])
    totals = latest.get("totals")
    if not isinstance(totals, dict) and isinstance(
            latest.get("run"), dict):
        totals = latest["run"].get("totals")
    return {
        "status": "supplied",
        "runs": len(runs),
        "latest_generated_at": latest.get("generated_at"),
        "latest_totals": totals if isinstance(totals, dict)
        else None,
        "note": (
            "validation totals come from labelled synthetic "
            "data; synthetic validation is not real-world proof"),
    }


def _evidence_section(evidence: Any,
                      scope_notes: list[str]) -> dict:
    if evidence is None:
        scope_notes.append(
            "No evidence list was supplied, so evidence "
            "integrity is unknown in this report.")
        return {"status": "unknown", "items": [],
                "summary": {"total": 0}}
    items = []
    counts: dict[str, int] = {}
    for record in _dicts(evidence):
        integrity = (
            record.get("integrity_status")
            or record.get("verification_status"))
        nested = record.get("integrity")
        if integrity is None and isinstance(nested, dict):
            integrity = nested.get("status")
        if integrity is None and record.get("status") in (
                "verified", "mismatch", "missing"):
            integrity = record["status"]
        if integrity is None:
            integrity = _NOT_VERIFIED
            detail = (
                "no integrity status was supplied with this "
                "item; it was not verified in this report")
        else:
            integrity = str(integrity)
            detail = (
                "integrity status as supplied with the item; "
                "this report did not re-verify it")
        counts[integrity] = counts.get(integrity, 0) + 1
        items.append({
            "evidence_id": (
                record.get("evidence_id") or record.get("id")),
            "name": record.get("name"),
            "integrity_status": integrity,
            "detail": detail,
        })
    return {
        "status": "supplied",
        "items": items,
        "summary": {"total": len(items), "by_integrity": counts},
    }


def _asset_role(asset_id: str | None, coverage_section: dict,
                twin: Any) -> str | None:
    if not asset_id:
        return None
    for row in coverage_section.get("endpoint_coverage", []):
        if str(row.get("asset_id") or "") == asset_id:
            return str(row.get("role") or "") or None
    for node in _dicts(_get(twin, "nodes")):
        if asset_id in (str(node.get("id") or ""),
                        str(node.get("asset_id") or "")):
            return str(node.get("role") or "") or None
    return None


def build_assessment(
    scope: str,
    *,
    asset_id: str | None = None,
    exercise_id: str | None = None,
    instance_id: str = "PTI-01",
    coverage: Any = None,
    controls: Any = None,
    posture: Any = None,
    gaps: Any = None,
    twin: Any = None,
    validation_history: Any = None,
    evidence: Any = None,
    mode: str = "development",
) -> dict:
    """Build an evidence-backed assessment report dict.

    ``scope`` is ``asset``, ``exercise`` or ``range``. Asset
    scope needs ``asset_id``; exercise scope needs
    ``exercise_id``. Every section states ``unknown`` when its
    input was not supplied.
    """
    if scope not in SCOPES:
        raise ValueError(
            f"scope must be one of {', '.join(SCOPES)}, "
            f"not {scope!r}")
    if scope == "asset" and not (asset_id or "").strip():
        raise ValueError("asset scope needs an asset_id")
    if scope == "exercise" and not (exercise_id or "").strip():
        raise ValueError("exercise scope needs an exercise_id")

    scope_notes: list[str] = []
    if scope == "exercise":
        scope_notes.append(
            f"Assessment scope is exercise {exercise_id} on "
            f"instance {instance_id}; sections restate the "
            "inputs supplied for that exercise.")
    elif scope == "range":
        scope_notes.append(
            f"Assessment scope is the whole range, instance "
            f"{instance_id}.")
    else:
        scope_notes.append(
            f"Assessment scope is asset {asset_id} on instance "
            f"{instance_id}.")

    coverage_section = _coverage_section(
        coverage, scope, asset_id, scope_notes)
    role = _asset_role(asset_id, coverage_section, twin)
    if scope == "asset" and role:
        scope_notes.append(
            f"Asset {asset_id} has role {role} in the "
            "supplied inputs.")
    controls_section = _controls_section(controls, scope_notes)
    posture_section = _posture_section(
        posture, scope, asset_id, scope_notes)
    gaps_section = _gaps_section(
        gaps, scope, asset_id, role, scope_notes)
    validation_section = _validation_section(
        validation_history, scope_notes)
    evidence_section = _evidence_section(evidence, scope_notes)

    twin_summary = _get(twin, "summary") if twin is not None \
        else None
    return {
        "generated_at": _now_text(),
        "scope": scope,
        "asset_id": asset_id,
        "asset_role": role,
        "exercise_id": exercise_id,
        "instance_id": instance_id,
        "mode": mode,
        "coverage": coverage_section,
        "controls": controls_section,
        "posture": posture_section,
        "gaps": gaps_section,
        "validation": validation_section,
        "evidence": evidence_section,
        "twin_summary": twin_summary,
        "scope_notes": scope_notes,
        "limitations": list(_LIMITATIONS),
        "notes": [
            "every number in this report comes from the "
            "supplied inputs; absent inputs are stated as "
            "unknown",
        ],
    }


def _cell(value: Any) -> str:
    if value is None:
        return "unknown"
    if isinstance(value, (list, tuple)):
        text = ", ".join(str(v) for v in value) or "none"
    elif isinstance(value, dict):
        text = ", ".join(
            f"{k}: {v}" for k, v in sorted(value.items())) \
            or "none"
    else:
        text = str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def assessment_markdown(report: dict) -> str:
    """Render an assessment report dict as simple Markdown."""
    if not isinstance(report, dict):
        raise ValueError("report must be an assessment dict")
    scope = report.get("scope") or "range"
    lines: list[str] = []
    lines.append(f"# Security assessment ({scope})")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("|---|---|")
    lines.append(f"| Generated at | "
                 f"{_cell(report.get('generated_at'))} |")
    lines.append(f"| Scope | {_cell(scope)} |")
    lines.append(f"| Instance | "
                 f"{_cell(report.get('instance_id'))} |")
    lines.append(f"| Mode | {_cell(report.get('mode'))} |")
    if report.get("asset_id"):
        lines.append(f"| Asset | {_cell(report['asset_id'])} |")
    if report.get("asset_role"):
        lines.append(f"| Asset role | "
                     f"{_cell(report['asset_role'])} |")
    if report.get("exercise_id"):
        lines.append(f"| Exercise | "
                     f"{_cell(report['exercise_id'])} |")
    lines.append("")
    for note in _as_list(report.get("scope_notes")):
        lines.append(f"- {note}")
    if report.get("scope_notes"):
        lines.append("")

    coverage = report.get("coverage") or {}
    lines.append("## Detection coverage")
    lines.append("")
    summary = coverage.get("summary")
    if isinstance(summary, dict) and summary:
        lines.append("| Measure | Value |")
        lines.append("|---|---|")
        for key in sorted(summary):
            lines.append(f"| {_cell(key)} | "
                         f"{_cell(summary[key])} |")
        lines.append("")
    else:
        lines.append("Coverage summary: unknown (not supplied).")
        lines.append("")
    lines.append(
        "Observed telemetry: "
        + _cell(coverage.get("observed_telemetry")))
    lines.append("")
    lines.append(
        "Blind techniques: "
        + _cell(coverage.get("blind_techniques")))
    lines.append("")
    lines.append(
        "Techniques with missing telemetry: "
        + _cell(coverage.get("telemetry_missing_techniques")))
    lines.append("")
    endpoint_rows = _dicts(coverage.get("endpoint_coverage"))
    if endpoint_rows:
        lines.append("| Role | Endpoint agent | Last seen |")
        lines.append("|---|---|---|")
        for row in endpoint_rows:
            lines.append(
                f"| {_cell(row.get('role'))} | "
                f"{_cell(row.get('agent_status'))} | "
                f"{_cell(row.get('last_seen'))} |")
        lines.append("")
    network_rows = _dicts(coverage.get("network_coverage"))
    if network_rows:
        lines.append("| Segment | Network sensor | Last seen |")
        lines.append("|---|---|---|")
        for row in network_rows:
            lines.append(
                f"| {_cell(row.get('segment'))} | "
                f"{_cell(row.get('sensor_status'))} | "
                f"{_cell(row.get('last_seen'))} |")
        lines.append("")

    controls = report.get("controls") or {}
    lines.append("## Controls")
    lines.append("")
    control_summary = controls.get("summary")
    if isinstance(control_summary, dict) and control_summary:
        lines.append("| Result | Count |")
        lines.append("|---|---|")
        for key in ("pass", "fail", "unknown", "total",
                    "effectiveness_percent"):
            if key in control_summary:
                lines.append(
                    f"| {key} | "
                    f"{_cell(control_summary[key])} |")
        lines.append("")
        lines.append(
            "Effectiveness is pass / (pass + fail). Unknown "
            "checks are excluded, so read it with the unknown "
            "count.")
        lines.append("")
    else:
        lines.append("Control summary: unknown (not supplied).")
        lines.append("")
    failed = _dicts(controls.get("failed_checks"))
    if failed:
        lines.append("### Failed checks")
        lines.append("")
        lines.append("| Check | Expected | Observed |")
        lines.append("|---|---|---|")
        for check in failed:
            lines.append(
                f"| {_cell(check.get('title') or check.get('check_id'))} "
                f"| {_cell(check.get('expected'))} | "
                f"{_cell(check.get('observed'))} |")
        lines.append("")
    unknown_checks = _dicts(controls.get("unknown_checks"))
    lines.append(
        f"Unknown checks: {len(unknown_checks)} "
        "(input not supplied or only configured; unknown is "
        "not a pass).")
    lines.append("")

    posture = report.get("posture") or {}
    lines.append("## Posture")
    lines.append("")
    lines.append("| Measure | Value |")
    lines.append("|---|---|")
    lines.append(f"| Basis | {_cell(posture.get('basis'))} |")
    lines.append(f"| Score | {_cell(posture.get('score'))} |")
    lines.append(
        "| Confidence percent | "
        f"{_cell(posture.get('confidence_percent'))} |")
    lines.append(
        f"| Score range | {_cell(posture.get('score_range'))} |")
    lines.append("")

    gaps = report.get("gaps") or {}
    lines.append("## Top gaps")
    lines.append("")
    top_gaps = _dicts(gaps.get("top_gaps"))
    if top_gaps:
        lines.append("| Severity | Category | Gap |")
        lines.append("|---|---|---|")
        for gap in top_gaps:
            lines.append(
                f"| {_cell(gap.get('severity'))} | "
                f"{_cell(gap.get('category'))} | "
                f"{_cell(gap.get('title'))} |")
        lines.append("")
    elif gaps.get("status") == "supplied":
        lines.append("No gaps were found in the supplied inputs.")
        lines.append("")
    else:
        lines.append(
            "Gaps: unknown (no gap analysis was supplied).")
        lines.append("")

    validation = report.get("validation") or {}
    lines.append("## Validation history")
    lines.append("")
    lines.append(
        f"Validation runs supplied: "
        f"{_cell(validation.get('runs'))}")
    lines.append("")
    lines.append(
        "Latest totals: "
        + _cell(validation.get("latest_totals")))
    lines.append("")
    lines.append(
        "Synthetic validation is not real-world proof.")
    lines.append("")

    evidence = report.get("evidence") or {}
    lines.append("## Evidence integrity")
    lines.append("")
    items = _dicts(evidence.get("items"))
    if items:
        lines.append("| Evidence | Name | Integrity status |")
        lines.append("|---|---|---|")
        for item in items:
            lines.append(
                f"| {_cell(item.get('evidence_id'))} | "
                f"{_cell(item.get('name'))} | "
                f"{_cell(item.get('integrity_status'))} |")
        lines.append("")
    else:
        lines.append(
            "Evidence integrity: unknown (no evidence list "
            "was supplied).")
        lines.append("")

    lines.append("## Limitations")
    lines.append("")
    for limitation in _as_list(report.get("limitations")):
        lines.append(f"- {limitation}")
    lines.append("")
    return "\n".join(lines)
