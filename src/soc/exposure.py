"""Exposure findings over the enterprise twin.

Pure analysis: entities + relationships (+ optional coverage-like
input, baseline snapshot, service baseline and a vulnerability
inventory import list) in, findings out. Nothing is probed and nothing
is modified. Every finding carries ``source``, ``evidence``,
``confidence``, ``remediation`` and ``severity``; a finding derived
from inferred data is labelled inferred and never confirmed.

Finding types: ``unmonitored_asset``, ``missing_control``,
``unexpected_service``, ``config_drift``, ``excessive_permission``,
``segmentation_violation``, ``stale_entity``, ``vulnerability`` and
``coverage_gap`` (from coverage-like input).
"""

from __future__ import annotations

import copy
import hashlib
from datetime import datetime, timezone
from typing import Any

from .knowledge_graph import KnowledgeGraph
from .twin_entities import (
    EntityStore, compare_states, effective_provenance, parse_time,
    provenance_display, state_parts,
)

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 8,
                   "low": 3, "info": 1}

_MONITORABLE = ("host", "vm", "endpoint", "hypervisor")
_DEFAULT_CONTROLS = {
    "endpoint": ("endpoint_agent",),
    "vm": ("endpoint_agent",),
    "host": ("endpoint_agent",),
    "hypervisor": ("monitoring",),
    "identity": ("mfa",),
}
_DISCONNECTED = ("disconnected", "down", "unavailable", "offline",
                 "never_connected", "not_connected")


def _entities_of(value: Any) -> tuple[list[dict], list[dict]]:
    if isinstance(value, EntityStore):
        state = value.state()
        return state["entities"], state["relationships"]
    if isinstance(value, KnowledgeGraph):
        return list(value.nodes.values()), list(value.edges)
    if isinstance(value, dict):
        state = value.get("state") if isinstance(
            value.get("state"), dict) else value
        return (list(state.get("entities") or []),
                list(state.get("relationships") or []))
    if isinstance(value, (list, tuple)):
        return [e for e in value if isinstance(e, dict)], []
    return [], []


def _finding(kind: str, entity_id: str | None, title: str,
             severity: str, source: str, evidence: Any,
             confidence: float, remediation: str,
             provenance: str = "observed") -> dict:
    digest = hashlib.sha256(
        f"{kind}|{entity_id}|{title}|{evidence!r}".encode()
    ).hexdigest()[:16]
    return {
        "finding_id": f"exposure:{digest}",
        "type": kind, "entity_id": entity_id, "title": title,
        "severity": severity if severity in SEVERITIES else "medium",
        "source": source, "evidence": evidence,
        "confidence": max(0.0, min(1.0, float(confidence))),
        "remediation": remediation, "provenance": provenance,
        # Inferred findings are never confirmed findings.
        "confirmed": provenance == "observed",
    }


def _segment_of(entity: dict | None,
                member_of: dict[str, str]) -> str | None:
    if entity is None:
        return None
    segment = (entity.get("attributes") or {}).get("segment")
    if segment:
        return str(segment)
    if entity.get("type") == "segment":
        return str((entity.get("attributes") or {}).get("name")
                   or entity["id"].split("=", 1)[-1])
    target = member_of.get(entity["id"])
    if target:
        return target.split("=", 1)[-1] if "=" in target else target
    return None


def analyze_exposure(
    entities: Any,
    relationships: Any = None,
    *,
    coverage: Any = None,
    baseline: Any = None,
    service_baseline: Any = None,
    expected_controls: dict | None = None,
    vulnerabilities: Any = None,
    now: Any = None,
    stale_after_seconds: float = 900,
) -> dict:
    """Compute exposure findings. See module docstring for types.

    ``baseline`` is a previous state/snapshot dict for config drift
    and configured segment paths. ``service_baseline`` is an iterable
    of expected service names (or ``{entity_id: [names]}``).
    ``vulnerabilities`` is an import list of dicts with any of
    ``entity_id``/``hostname``/``agent_id``/``vmid`` plus ``id``/``cve``,
    ``severity`` or ``cvss``. ``coverage`` accepts the
    ``analyze_coverage`` result shape (``matrix`` rows with
    ``status``) or ``{"blind": [...], "telemetry_missing": [...]}``.
    """
    entity_list, rel_list = _entities_of(entities)
    if relationships is not None:
        rel_list = [r for r in relationships if isinstance(r, dict)]
    entity_list = [e for e in entity_list if not e.get("deleted")]
    rel_list = [r for r in rel_list if not r.get("deleted")]
    by_id = {e["id"]: e for e in entity_list if e.get("id")}
    findings: list[dict] = []

    member_of: dict[str, str] = {}
    monitored: set[str] = set()
    controls_by_entity: dict[str, set[str]] = {}
    configured_pairs: set[tuple[str, str]] = set()
    _allowed_rels: list[tuple[str, str]] = []
    for rel in rel_list:
        source_id = str(rel.get("source_id") or rel.get("source") or "")
        target_id = str(rel.get("target_id") or rel.get("target") or "")
        rel_type = str(rel.get("type") or rel.get("rel_type") or "")
        if rel_type == "member_of":
            member_of[source_id] = target_id
        if rel_type in ("monitors", "monitored_by"):
            monitored.add(target_id if rel_type == "monitors"
                          else source_id)
            controls_by_entity.setdefault(
                target_id if rel_type == "monitors" else source_id,
                set()).add("endpoint_agent")
        if rel_type in ("has_control", "protected_by"):
            control = by_id.get(target_id) or {}
            name = str((control.get("attributes") or {}).get("name")
                       or (control.get("attributes") or {}).get("type")
                       or target_id)
            controls_by_entity.setdefault(source_id, set()).add(
                name.lower().replace(" ", "_"))
            monitored.add(source_id)
        if rel_type == "allowed_path" \
                and rel.get("provenance") == "configured":
            _allowed_rels.append((source_id, target_id))

    for _src, _dst in _allowed_rels:
        a = _segment_of(by_id.get(_src), member_of)
        b = _segment_of(by_id.get(_dst), member_of)
        if a and b:
            configured_pairs.add((a, b))
    baseline_entities, baseline_rels = _entities_of(baseline) \
        if baseline is not None else ([], [])
    baseline_by_id = {e["id"]: e for e in baseline_entities
                      if e.get("id")}
    for rel in baseline_rels:
        if str(rel.get("type") or rel.get("rel_type")) == "allowed_path" \
                and rel.get("provenance") == "configured":
            a = str(rel.get("source_id") or "").split("=", 1)[-1]
            b = str(rel.get("target_id") or "").split("=", 1)[-1]
            configured_pairs.add((a, b))

    expected = {**_DEFAULT_CONTROLS, **(expected_controls or {})}
    baseline_services: set[str] | None = None
    per_entity_services: dict[str, set[str]] = {}
    if isinstance(service_baseline, dict):
        per_entity_services = {
            str(k): {str(s).lower() for s in v}
            for k, v in service_baseline.items()}
    elif service_baseline is not None:
        baseline_services = {str(s).lower() for s in service_baseline}

    for entity in entity_list:
        eid = entity["id"]
        etype = str(entity.get("type") or entity.get("entity_type") or "")
        attrs = entity.get("attributes") or {}
        provenance = entity.get("provenance") or effective_provenance(
            entity, now, stale_after_seconds)
        name = attrs.get("name") or eid
        status = str(attrs.get("status") or "").lower()

        if etype in _MONITORABLE:
            agent_status = str(attrs.get("agent_status") or "").lower()
            is_monitored = (
                eid in monitored or attrs.get("monitored") is True
                or agent_status in ("active", "connected", "healthy"))
            if not is_monitored:
                findings.append(_finding(
                    "unmonitored_asset", eid,
                    f"{name} has no observed monitoring agent",
                    "high" if status in _DISCONNECTED else "medium",
                    "twin-entities",
                    {"status": status or "unknown",
                     "agent_status": agent_status or None,
                     "provenance": provenance},
                    0.85 if provenance == "observed" else 0.6,
                    "Install/activate the endpoint agent and verify "
                    "telemetry arrives; until then treat activity on "
                    "this asset as unknown, not absent.",
                    "observed" if provenance == "observed"
                    else "configured"))
        for control in expected.get(etype, ()):
            have = controls_by_entity.get(eid, set())
            declared = {str(c).lower().replace(" ", "_")
                        for c in (attrs.get("controls") or [])}
            if control not in have and control not in declared \
                    and not (control == "endpoint_agent"
                             and eid in monitored) \
                    and not (control == "mfa"
                             and attrs.get("mfa") is True):
                findings.append(_finding(
                    "missing_control", eid,
                    f"{name} is missing expected control {control}",
                    "medium", "twin-entities",
                    {"expected": control, "present": sorted(have | declared)},
                    0.7,
                    f"Enable {control} for this {etype} and record "
                    "observed evidence, not configuration alone.",
                    "configured"))
        if provenance == "stale" or (
                parse_time(entity.get("last_seen")) is not None
                and effective_provenance(entity, now,
                                         stale_after_seconds) == "stale"):
            findings.append(_finding(
                "stale_entity", eid,
                f"{name} was observed but is now stale",
                "low", "twin-entities",
                {"last_seen": entity.get("last_seen")},
                0.9,
                "Check whether the asset/agent is down; stale means "
                "unknown current state, not healthy.",
                "observed"))
        if etype == "identity":
            permissions = [str(p).lower() for p in
                           (attrs.get("permissions") or [])]
            privileged = [p for p in permissions if p in (
                "*", "admin", "administrator", "root", "superuser",
                "domain_admin", "full_access")]
            if privileged or attrs.get("privileged") is True \
                    or str(attrs.get("role") or "").lower() in (
                        "admin", "administrator", "root"):
                findings.append(_finding(
                    "excessive_permission", eid,
                    f"Identity {name} holds privileged permission",
                    "high", "twin-entities",
                    {"permissions": permissions,
                     "role": attrs.get("role"),
                     "mfa": attrs.get("mfa")},
                    0.8,
                    "Apply least privilege, require MFA for privileged "
                    "access, and review recent use.",
                    provenance if provenance in (
                        "observed", "configured", "inferred")
                    else "configured"))
        # Unexpected services (entity-level list or service entities).
        allowed = per_entity_services.get(eid, baseline_services)
        if allowed is not None:
            for service in attrs.get("services") or []:
                service_name = str(
                    service.get("name") if isinstance(service, dict)
                    else service)
                if service_name.lower() not in allowed:
                    findings.append(_finding(
                        "unexpected_service", eid,
                        f"Unexpected service {service_name} on {name}",
                        "medium", "twin-entities",
                        {"service": service_name,
                         "baseline": sorted(allowed)},
                        0.75,
                        "Confirm the service is authorised; if not, "
                        "disable it and investigate how it started.",
                        provenance if provenance in (
                            "observed", "configured", "inferred")
                        else "configured"))
        if etype == "service" and baseline_services is not None:
            service_name = str(attrs.get("name") or "")
            if service_name and \
                    service_name.lower() not in baseline_services \
                    and status not in ("disabled", "stopped"):
                findings.append(_finding(
                    "unexpected_service", eid,
                    f"Service {service_name} is not in the baseline",
                    "medium", "twin-entities",
                    {"service": service_name, "status": status},
                    0.75,
                    "Confirm the service is authorised or disable it.",
                    provenance if provenance in (
                        "observed", "configured", "inferred")
                    else "configured"))
        # Config drift vs baseline snapshot.
        if eid in baseline_by_id:
            before = baseline_by_id[eid].get("attributes") or {}
            drift = {}
            for field in sorted(set(before) | set(attrs)):
                if field in ("event_count", "last_event_kind"):
                    continue
                if before.get(field) != attrs.get(field):
                    drift[field] = {"from": before.get(field),
                                    "to": attrs.get(field)}
            if drift:
                findings.append(_finding(
                    "config_drift", eid,
                    f"{name} differs from the baseline snapshot",
                    "medium", "baseline-snapshot",
                    {"changed_fields": drift},
                    0.85,
                    "Review each change; approve it into a new "
                    "baseline or revert it.",
                    "observed" if provenance == "observed"
                    else "configured"))

    # Segmentation violations: observed edges crossing segments that
    # no configured allowed_path permits.
    for rel in rel_list:
        if rel.get("provenance") != "observed":
            continue
        if str(rel.get("type") or rel.get("rel_type")) in (
                "member_of", "monitors", "hosted_on", "has_control",
                "allowed_path"):
            continue
        source = by_id.get(str(rel.get("source_id")
                               or rel.get("source") or ""))
        target = by_id.get(str(rel.get("target_id")
                               or rel.get("target") or ""))
        a = _segment_of(source, member_of)
        b = _segment_of(target, member_of)
        if a and b and a != b and (a, b) not in configured_pairs:
            findings.append(_finding(
                "segmentation_violation",
                source["id"] if source else None,
                f"Observed {rel.get('type')} crosses {a} -> {b} "
                "with no configured allowed path",
                "high", "twin-relationships",
                {"source_id": rel.get("source_id"),
                 "target_id": rel.get("target_id"),
                 "source_segment": a, "target_segment": b,
                 "configured_pairs": sorted(configured_pairs)},
                0.9,
                "Block the path at the boundary or formally approve "
                "and configure the allowed path; investigate the "
                "traffic source.",
                "observed"))

    # Coverage-like input.
    if isinstance(coverage, dict):
        rows = coverage.get("matrix") or []
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            status = str(row.get("status") or "")
            if status in ("blind", "telemetry_missing"):
                findings.append(_finding(
                    "coverage_gap", None,
                    f"Technique {row.get('technique') or row.get('id')} "
                    f"is {status}",
                    "high" if status == "blind" else "medium",
                    "coverage",
                    {"technique": row.get("technique") or row.get("id"),
                     "status": status},
                    0.8,
                    "Add a detection rule and the telemetry it needs, "
                    "then validate it; configured is not validated.",
                    "configured"))
        for key, severity in (("blind", "high"),
                              ("telemetry_missing", "medium")):
            for technique in coverage.get(key) or []:
                findings.append(_finding(
                    "coverage_gap", None,
                    f"Technique {technique} is {key}",
                    severity, "coverage",
                    {"technique": technique, "status": key}, 0.8,
                    "Add a detection rule and required telemetry, "
                    "then validate it.", "configured"))

    # Vulnerability inventory import.
    for vuln in vulnerabilities or []:
        if not isinstance(vuln, dict):
            continue
        target_id = vuln.get("entity_id") or vuln.get("asset_id")
        if not target_id:
            for field in ("hostname", "agent_id", "vmid", "mac"):
                if vuln.get(field) is not None:
                    for entity in entity_list:
                        attrs = entity.get("attributes") or {}
                        if str(attrs.get(field)) == str(vuln[field]):
                            target_id = entity["id"]
                            break
                if target_id:
                    break
        cvss = vuln.get("cvss")
        severity = str(vuln.get("severity") or "").lower()
        if severity not in SEVERITIES:
            severity = ("critical" if isinstance(cvss, (int, float))
                        and cvss >= 9 else
                        "high" if isinstance(cvss, (int, float))
                        and cvss >= 7 else
                        "medium" if isinstance(cvss, (int, float))
                        and cvss >= 4 else "low")
        vuln_id = vuln.get("id") or vuln.get("cve") or "unknown-vuln"
        findings.append(_finding(
            "vulnerability", str(target_id) if target_id else None,
            f"{vuln_id} reported"
            + (f" on {target_id}" if target_id
               else " (asset not matched; attribution unknown)"),
            severity, "vulnerability-inventory",
            {"vulnerability": vuln_id, "cvss": cvss,
             "matched": bool(target_id)},
            0.85 if target_id else 0.4,
            "Patch or mitigate, then rescan to confirm closure.",
            "observed" if target_id else "unknown"))

    findings.sort(key=lambda f: (-SEVERITY_WEIGHT[f["severity"]],
                                 f["type"], f["entity_id"] or "",
                                 f["finding_id"]))
    by_severity = {s: 0 for s in SEVERITIES}
    by_type: dict[str, int] = {}
    for finding in findings:
        by_severity[finding["severity"]] += 1
        by_type[finding["type"]] = by_type.get(finding["type"], 0) + 1
    return {
        "findings": findings,
        "summary": {"total": len(findings), "by_severity": by_severity,
                    "by_type": by_type,
                    "weighted_score": sum(
                        SEVERITY_WEIGHT[f["severity"]]
                        for f in findings),
                    "entity_count": len(entity_list)},
        "provenance": "observed" if findings else "unknown",
        "basis": "findings derive only from supplied twin/coverage/"
                 "baseline/inventory records; nothing was probed",
    }


def configuration_drift(registered: Any, observed: Any, *,
                        now: Any = None,
                        stale_after_seconds: float = 900,
                        ignore_fields: Any = ("event_count",
                                              "last_event_kind")) -> dict:
    """Registered (configured) vs observed configuration drift.

    Both sides accept an EntityStore, state dict or entity list.
    Every difference carries both values with source, timestamp and
    provenance display for each side. Kinds:

    - ``value_mismatch``: fresh observed value differs from the
      registered value -- the only confirmed drift.
    - ``outdated_observed``: the observed side is stale, so the
      mismatch may already be gone; unconfirmed.
    - ``inferred_only``: the differing side is inferred; listed as
      inferred-unconfirmed, never confirmed drift.
    - ``future_dated``: a future timestamp (clock skew); unconfirmed.
    - ``missing_observed``: registered entity/field with no observed
      counterpart -- unavailable evidence, not proof of removal.
    - ``unregistered_observed``: observed entity/field/edge with no
      registered counterpart.
    - ``missing_observed_relationship`` /
      ``unregistered_observed_relationship``: same for edges.

    No relationship or entity is invented to complete either side.
    """
    moment = parse_time(now) or datetime.now(timezone.utc)
    ignore = set(ignore_fields or ())
    reg_entities, reg_rels = state_parts(registered)
    obs_entities, obs_rels = state_parts(observed)
    reg = {str(e["id"]): e for e in reg_entities
           if e.get("id") and not e.get("deleted")}
    obs = {str(e["id"]): e for e in obs_entities
           if e.get("id") and not e.get("deleted")}
    drift: list[dict] = []

    def field_prov(entity: dict, field: str) -> dict:
        return (entity.get("field_provenance") or {}).get(field) or {}

    def side(entity: dict | None, field: str | None) -> dict:
        if entity is None:
            return {"value": None, "provenance": "unknown",
                    "provenance_display": "unavailable",
                    "source": None, "timestamp": None}
        prov = field_prov(entity, field) if field else {}
        return {
            "value": (entity.get("attributes") or {}).get(field)
            if field else None,
            "provenance": prov.get("provenance")
            or entity.get("provenance") or "unknown",
            "provenance_display": provenance_display(
                entity, moment, stale_after_seconds),
            "source": prov.get("source"),
            "timestamp": prov.get("timestamp")
            or entity.get("last_seen"),
        }

    for eid in sorted(set(reg) | set(obs)):
        reg_e, obs_e = reg.get(eid), obs.get(eid)
        if reg_e is not None and obs_e is None:
            drift.append({
                "entity_id": eid, "field": None,
                "kind": "missing_observed", "confirmed": False,
                "registered": side(reg_e, None),
                "observed": side(None, None),
                "basis": "registered but never observed; current "
                         "state unavailable, not confirmed removed"})
            continue
        if obs_e is not None and reg_e is None:
            label = effective_provenance(obs_e, moment,
                                         stale_after_seconds)
            drift.append({
                "entity_id": eid, "field": None,
                "kind": "unregistered_observed",
                "confirmed": label == "observed",
                "registered": side(None, None),
                "observed": side(obs_e, None),
                "basis": "observed entity has no registered "
                         "counterpart"})
            continue
        assert reg_e is not None and obs_e is not None
        reg_attrs = reg_e.get("attributes") or {}
        obs_attrs = obs_e.get("attributes") or {}
        for field in sorted((set(reg_attrs) | set(obs_attrs)) - ignore):
            if reg_attrs.get(field) == obs_attrs.get(field):
                continue
            reg_side, obs_side = side(reg_e, field), side(obs_e, field)
            obs_stamp = parse_time(obs_side["timestamp"])
            future = obs_stamp is not None and (
                obs_stamp - moment).total_seconds() > 300
            obs_label = effective_provenance(
                obs_e, moment, stale_after_seconds)
            field_label = obs_side["provenance"]
            if field not in obs_attrs:
                kind, confirmed = "missing_observed", False
            elif field not in reg_attrs:
                kind = "unregistered_observed"
                confirmed = field_label == "observed" and not future
            elif future:
                kind, confirmed = "future_dated", False
            elif field_label == "inferred" or obs_label == "inferred":
                kind, confirmed = "inferred_only", False
            elif obs_label == "stale":
                kind, confirmed = "outdated_observed", False
            elif field_label == "observed":
                kind, confirmed = "value_mismatch", True
            else:
                # Registered-vs-registered (or unknown) difference:
                # a records disagreement, not observed drift.
                kind, confirmed = "records_mismatch", False
            drift.append({
                "entity_id": eid, "field": field, "kind": kind,
                "confirmed": confirmed,
                "registered": reg_side, "observed": obs_side,
                "clock_skew": future,
                "basis": {
                    "value_mismatch": "fresh observed value differs "
                                      "from the registered value",
                    "outdated_observed": "observed side is outdated "
                                         "(stale); mismatch may "
                                         "already be resolved",
                    "inferred_only": "differing value is inferred-"
                                     "unconfirmed, not observed",
                    "future_dated": "future-dated claim; clock skew",
                    "missing_observed": "registered field has no "
                                        "observed value",
                    "unregistered_observed": "observed field is not "
                                             "registered",
                    "records_mismatch": "neither side is a fresh "
                                        "observation",
                }[kind],
            })

    def rel_key(rel: dict) -> str:
        return str(rel.get("id") or
                   f"{rel.get('source_id')}|{rel.get('type')}"
                   f"|{rel.get('target_id')}")

    reg_rel = {rel_key(r): r for r in reg_rels if not r.get("deleted")}
    obs_rel = {rel_key(r): r for r in obs_rels if not r.get("deleted")}
    for rid in sorted(set(reg_rel) | set(obs_rel)):
        if rid in reg_rel and rid in obs_rel:
            continue
        if rid in reg_rel:
            drift.append({
                "entity_id": reg_rel[rid].get("source_id"),
                "relationship_id": rid, "field": None,
                "kind": "missing_observed_relationship",
                "confirmed": False,
                "registered": {"provenance":
                               reg_rel[rid].get("provenance"),
                               "provenance_display":
                               provenance_display(reg_rel[rid], moment)},
                "observed": {"provenance": "unknown",
                             "provenance_display": "unavailable"},
                "basis": "registered relationship not observed; "
                         "absence is not proof it is gone"})
        else:
            rel = obs_rel[rid]
            stamp = parse_time(rel.get("timestamp"))
            future = stamp is not None and (
                stamp - moment).total_seconds() > 300
            drift.append({
                "entity_id": rel.get("source_id"),
                "relationship_id": rid, "field": None,
                "kind": "future_dated" if future else
                        "unregistered_observed_relationship",
                "confirmed": rel.get("provenance") == "observed"
                and not future,
                "registered": {"provenance": "unknown",
                               "provenance_display": "unavailable"},
                "observed": {"provenance": rel.get("provenance"),
                             "provenance_display":
                             provenance_display(rel, moment)},
                "clock_skew": future,
                "basis": "observed relationship has no registered "
                         "counterpart" if not future else
                         "future-dated edge; clock skew, unconfirmed"})
    by_kind: dict[str, int] = {}
    for item in drift:
        by_kind[item["kind"]] = by_kind.get(item["kind"], 0) + 1
    return {
        "drift": drift,
        "summary": {
            "total": len(drift), "by_kind": by_kind,
            "confirmed_drift": sum(1 for d in drift if d["confirmed"]),
            "unconfirmed": sum(1 for d in drift if not d["confirmed"]),
            "registered_entities": len(reg),
            "observed_entities": len(obs),
        },
        "provenance": "observed" if any(d["confirmed"] for d in drift)
        else "unknown",
        "basis": "registered side compared with observed side only; "
                 "missing observation is unavailable evidence, "
                 "inferred and outdated differences are unconfirmed",
    }


_CONTROL_OPS = ("add_control", "remove_control", "disable_control",
                "enable_control")


def control_change_impact(state: Any, change: dict, *,
                          now: Any = None,
                          stale_after_seconds: float = 900,
                          expected_controls: dict | None = None) -> dict:
    """Defensive what-if for one control change. Prediction only.

    ``change``: ``{"op": add_control|remove_control|disable_control|
    enable_control, "entity_id": ... (or "entity_ids": [...]),
    "control": name (or "control_id": ...)}``. The state is cloned,
    the predicted control edge/attribute applied to the clone, and
    exposure recomputed. Output is labelled ``prediction`` with
    ``confirmed: False`` throughout; the input state is never
    modified and nothing is executed against infrastructure.
    Unknown entities are reported unavailable, never invented.
    """
    if not isinstance(change, dict):
        raise ValueError("change must be an object")
    op = str(change.get("op") or "").strip().lower()
    if op not in _CONTROL_OPS:
        raise ValueError(f"op must be one of {', '.join(_CONTROL_OPS)}")
    control_name = str(change.get("control")
                       or change.get("control_name") or "").strip()
    control_id = str(change.get("control_id") or "").strip()
    if not control_name and not control_id:
        raise ValueError("change needs control name or control_id")
    if not control_id:
        control_id = f"control:name={control_name.lower()}"
    if not control_name:
        control_name = control_id.split("=", 1)[-1]
    entity_ids = [str(x) for x in (change.get("entity_ids") or [])]
    if change.get("entity_id"):
        entity_ids.append(str(change["entity_id"]))
    if not entity_ids:
        raise ValueError("change needs entity_id or entity_ids")

    entities, relationships = state_parts(state)
    before_state = {"entities": copy.deepcopy(entities),
                    "relationships": copy.deepcopy(relationships)}
    after_state = copy.deepcopy(before_state)
    known = {str(e["id"]) for e in after_state["entities"] if e.get("id")}
    missing = [eid for eid in entity_ids if eid not in known]
    targets = [eid for eid in entity_ids if eid in known]

    adding = op in ("add_control", "enable_control")
    if adding and control_id not in known:
        after_state["entities"].append({
            "id": control_id, "entity_id": control_id,
            "type": "control", "entity_type": "control",
            "attributes": {"name": control_name, "status": "predicted"},
            "field_provenance": {},
            "provenance": "inferred", "confirmed": False,
            "predicted": True,
        })
    normalised = control_name.lower().replace(" ", "_")
    for entity in after_state["entities"]:
        if str(entity.get("id")) not in targets:
            continue
        attrs = entity.setdefault("attributes", {})
        declared = [str(c) for c in (attrs.get("controls") or [])]
        if adding and normalised not in {
                c.lower().replace(" ", "_") for c in declared}:
            declared.append(normalised)
        if not adding:
            declared = [c for c in declared
                        if c.lower().replace(" ", "_") != normalised]
        attrs["controls"] = declared
        if normalised == "mfa":
            attrs["mfa"] = adding
        if normalised == "endpoint_agent" and adding:
            attrs["monitored"] = True
    if adding:
        existing = {(r.get("source_id"), r.get("target_id"))
                    for r in after_state["relationships"]}
        for eid in targets:
            if (eid, control_id) not in existing:
                after_state["relationships"].append({
                    "id": f"{eid}|has_control|{control_id}",
                    "source_id": eid, "target_id": control_id,
                    "type": "has_control", "attributes": {},
                    "provenance": "inferred", "confirmed": False,
                    "predicted": True,
                })
    else:
        after_state["relationships"] = [
            r for r in after_state["relationships"]
            if not (str(r.get("type") or r.get("rel_type"))
                    in ("has_control", "protected_by")
                    and r.get("source_id") in targets
                    and (r.get("target_id") == control_id
                         or normalised in str(
                             r.get("target_id")).lower()))]

    before = analyze_exposure(
        before_state, now=now, stale_after_seconds=stale_after_seconds,
        expected_controls=expected_controls)
    after = analyze_exposure(
        after_state, now=now, stale_after_seconds=stale_after_seconds,
        expected_controls=expected_controls)
    before_ids = {f["finding_id"] for f in before["findings"]}
    after_ids = {f["finding_id"] for f in after["findings"]}
    resolved = [f for f in before["findings"]
                if f["finding_id"] not in after_ids]
    introduced = [f for f in after["findings"]
                  if f["finding_id"] not in before_ids]
    graph = KnowledgeGraph(before_state, now=now)
    affected: set[str] = set(targets)
    for seed in targets + ([control_id] if control_id in graph.nodes
                           else []):
        try:
            result = graph.neighbours(seed, depth=2, limit=1000)
            affected.update(result["node_ids"])
        except ValueError:
            continue
    comparison = compare_states(before_state, after_state, now=now,
                                stale_after_seconds=stale_after_seconds)
    return {
        "label": "prediction",
        "predicted": True,
        "confirmed": False,
        "provenance": "inferred",
        "provenance_display": "inferred-unconfirmed",
        "change": {"op": op, "entity_ids": entity_ids,
                   "control": control_name, "control_id": control_id},
        "missing_entities": missing,
        "affected_entity_ids": sorted(affected),
        "exposure_before": before["summary"],
        "exposure_after_predicted": after["summary"],
        "weighted_score_delta": (
            after["summary"]["weighted_score"]
            - before["summary"]["weighted_score"]),
        "findings_resolved_predicted": resolved,
        "findings_introduced_predicted": introduced,
        "state_comparison": comparison,
        "operational_risks": [
            "prediction assumes the control is actually deployed "
            "and observed afterwards; configuration alone does not "
            "close a finding",
            "removing/disabling a control may blind detection "
            "before any replacement is validated",
        ] if not adding else [
            "prediction assumes the control is actually deployed "
            "and observed afterwards; configuration alone does not "
            "close a finding",
            "new control may add load or false positives; validate "
            "in the lab before relying on it",
        ],
        "recovery": "revert the recorded configuration change and "
                    "re-observe; this simulation changed nothing",
        "basis": "cloned twin state with the predicted control "
                 "change; exposure recomputed on the clone only",
    }
