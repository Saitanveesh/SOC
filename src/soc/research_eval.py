"""Research evaluation for the SOC cyber digital twin (part C).

This module measures the twin against a known answer. It builds one
deterministic, clearly labelled synthetic scenario whose ground truth
is known by construction (which roles exist, which role talked to
which, which role was affected, which techniques were simulated),
then scores whatever the twin, reconstruction, coverage, adaptive,
posture and rule-validation modules produce from the same records.

Honesty rules:

- Every number in a report is measured in that run, on that machine,
  from synthetic records in a temporary database. Nothing here is a
  measurement of the college lab, of a real tool, or of a real
  attack, and no novelty is claimed for any method.
- A section whose module is not present in this checkout is reported
  as ``unavailable`` with the reason, never filled in with a guess.
  A section whose module raised is reported as ``error``.
- Edges are checked for honest labelling: any edge claimed as
  ``confirmed`` -- including ``observed`` provenance with
  ``confirmed: true`` -- fails the labelling check, because
  reconstruction from stored records cannot confirm anything by
  itself. Unlabelled edges also fail.
- Ground truth is never passed to a builder. Builders receive only
  the inputs a real deployment would have (store, platform,
  records, assets, rules and earlier builders' outputs); the known
  answer, its expected categories and the scenario seed stay in
  the scoring code.
- Replay executes nothing; this evaluation only reads stored
  synthetic records back. No host is contacted and no command runs.

The twin/coverage/adaptive/posture/rule-validation modules are
imported lazily inside :func:`run_evaluation`, so this module and its
tests work standalone. Callers may also pass builder callables
directly (``twin_builder=...`` and friends); a builder is called with
whichever of these keyword arguments it accepts: ``store``,
``platform``, ``instance_id``, ``exercise_id``, ``incident_id``,
``records``, ``assets``, ``twin_state``. Ground truth and the
scenario seed are deliberately not offered.
"""

from __future__ import annotations

import hashlib
import importlib
import inspect
import json
import random
import resource
import statistics
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from .monitoring import validate_record
from .replay import build_replay

_BASE_TIME = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)

# Recommendation categories the synthetic scenario should lead to,
# using the adaptive module's catalogue names: blind techniques and
# missing telemetry (detection_coverage, telemetry) and an open
# incident needing a response (incident_response). These are plain
# category names for scoring, not instructions.
EXPECTED_CATEGORIES = (
    "detection_coverage",
    "telemetry",
    "incident_response",
)


def _at(seconds: float) -> str:
    return (_BASE_TIME + timedelta(seconds=seconds)).isoformat()


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be non-empty text")
    return value.strip()


# -- synthetic ground truth ------------------------------------------------


def generate_ground_truth(
    seed: int = 7,
    instance_id: str = "PTI-01",
    exercise_id: str = "EX-RESEARCH",
) -> dict:
    """One deterministic synthetic scenario with a known answer.

    The story, in role names only: benign noise first (a normal
    victim logon, victim log forwarding to the monitor, blue-team
    access to the monitor), then attacker-to-victim network traffic,
    repeated victim authentication failures, a suspicious victim
    process, a high-severity alert over that evidence, and a monitor
    observation. The same seed always produces the same dict; a
    different seed changes only small timing/port details and the ID
    prefix, never the ground-truth shape.

    Returns ``assets`` (valid monitoring asset records), ``records``
    (valid monitoring records, all marked synthetic), ``incident``
    (a valid incident record for the alert), ``ground_truth`` (asset
    roles, observed edges, affected roles, simulated techniques,
    expected recommendation categories) and ``synthetic: True``.
    """
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValueError("seed must be a whole number")
    instance_id = _text(instance_id, "instance_id")
    exercise_id = _text(exercise_id, "exercise_id")
    rng = random.Random(seed)
    prefix = f"R{seed}"
    jitter = rng.randint(0, 30)
    service_port = rng.choice((22, 3389, 445))

    assets = [
        {
            "kind": "asset",
            "asset_id": f"ASSET-{prefix}-{role.upper().replace('_', '-')}",
            "instance_id": instance_id,
            "role": role,
            "name": f"fictional-{role.replace('_', '-')}-host",
            "operating_system": os_name,
            "synthetic": True,
        }
        for role, os_name in (
            ("attacker", "Linux (synthetic)"),
            ("victim", "Windows (synthetic)"),
            ("monitor", "Linux (synthetic)"),
            ("blue_team", "Linux (synthetic)"),
        )
    ]

    base = {
        "exercise_id": exercise_id,
        "instance_id": instance_id,
        "synthetic": True,
        "source": "synthetic",
    }
    records: list[dict] = []

    def endpoint(event_id: str, at: float, role: str, event_type: str,
                 summary: str, severity: str, **extra: Any) -> dict:
        record = {
            **base,
            "kind": "endpoint_event",
            "event_id": event_id,
            "timestamp": _at(at),
            "role": role,
            "event_type": event_type,
            "summary": summary,
            "severity": severity,
            **extra,
        }
        records.append(record)
        return record

    def network(event_id: str, at: float, source: str, target: str,
                summary: str, severity: str, port: int) -> dict:
        record = {
            **base,
            "kind": "network_event",
            "event_id": event_id,
            "timestamp": _at(at),
            "source_role": source,
            "destination_role": target,
            "protocol": "tcp",
            "destination_port": port,
            "summary": summary,
            "severity": severity,
        }
        records.append(record)
        return record

    # Benign noise: normal activity the twin should also represent.
    endpoint(f"EVT-{prefix}-BENIGN-LOGON", jitter, "victim",
             "authentication_success",
             "Synthetic normal logon for fictional employee account",
             "info", user="fictional-employee")
    network(f"EVT-{prefix}-BENIGN-LOGFWD", 20 + jitter, "victim",
            "monitor", "Synthetic log forwarding to monitor", "info", 514)
    network(f"EVT-{prefix}-BENIGN-BLUE", 40 + jitter, "blue_team",
            "monitor", "Synthetic blue-team access to monitor console",
            "info", 443)
    endpoint(f"EVT-{prefix}-BENIGN-HEALTH", 60 + jitter, "monitor",
             "monitoring_health_check",
             "Synthetic monitoring health check passed", "info")

    # Simulated attack path: network contact, credential guessing,
    # then a suspicious process on the victim.
    network(f"EVT-{prefix}-NET-1", 120 + jitter, "attacker", "victim",
            "Synthetic exercise traffic to victim service", "medium",
            service_port)
    auth_ids = []
    for index in range(5):
        event_id = f"EVT-{prefix}-AUTH-{index + 1}"
        auth_ids.append(event_id)
        endpoint(event_id, 140 + jitter + index * 15, "victim",
                 "authentication_failure",
                 "Synthetic failed logon for fictional employee account",
                 "low", user="fictional-employee")
    process_id = f"EVT-{prefix}-PROCESS-1"
    endpoint(process_id, 230 + jitter, "victim", "process_creation",
             "Synthetic suspicious process started on victim", "high",
             process_name="fictional-tool")
    network(f"EVT-{prefix}-NET-2", 250 + jitter, "attacker", "victim",
            "Synthetic further exercise traffic to victim service",
            "high", service_port)

    alert_id = f"ALERT-{prefix}-001"
    records.append({
        **base,
        "kind": "security_alert",
        "alert_id": alert_id,
        "timestamp": _at(270 + jitter),
        "title": "Synthetic repeated authentication failures then "
                 "suspicious process on victim",
        "severity": "high",
        "evidence_event_ids": [*auth_ids, process_id],
        "status": "open",
    })
    endpoint(f"EVT-{prefix}-MONITOR-OBS", 290 + jitter, "monitor",
             "alert_observed",
             "Synthetic monitor observation of victim alert", "medium")
    network(f"EVT-{prefix}-LOGFWD-2", 300 + jitter, "victim", "monitor",
            "Synthetic victim logs forwarded to monitor", "low", 514)

    incident = {
        "kind": "incident",
        "incident_id": f"INC-{prefix}-001",
        "exercise_id": exercise_id,
        "instance_id": instance_id,
        "alert_id": alert_id,
        "status": "open",
        "summary": "Synthetic incident: investigate victim "
                   "authentication failures",
        "synthetic": True,
    }

    for record in [*assets, *records, incident]:
        errors = validate_record(record)
        if errors:  # a bug in this generator, never caller data
            raise ValueError(
                "generated record is invalid: " + "; ".join(errors)
            )

    return {
        "seed": seed,
        "instance_id": instance_id,
        "exercise_id": exercise_id,
        "assets": assets,
        "records": records,
        "incident": incident,
        "ground_truth": {
            "asset_roles": {a["role"]: a["asset_id"] for a in assets},
            "edges": [
                {"source_role": "attacker", "target_role": "victim"},
                {"source_role": "victim", "target_role": "monitor"},
                {"source_role": "blue_team", "target_role": "monitor"},
            ],
            "affected_roles": ["victim"],
            "techniques": ["T1110", "T1059"],
            "expected_recommendation_categories": list(EXPECTED_CATEGORIES),
            "alert_id": alert_id,
            "incident_id": incident["incident_id"],
            "evidence_event_ids": [*auth_ids, process_id],
        },
        "synthetic": True,
    }


def generate_scale_records(count: int, seed: int = 7,
                           instance_id: str = "PTI-01",
                           exercise_id: str = "EX-RESEARCH-SCALE") -> list[dict]:
    """Deterministic synthetic records for scaling measurements.

    A fixed mix of endpoint events, network events and occasional
    alerts across the four roles, two simulated seconds apart. IDs
    are unique per (seed, index) so inserts never collide.
    """
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise ValueError("count must be a whole number, 0 or more")
    roles = ("attacker", "victim", "monitor", "blue_team")
    severities = ("info", "low", "medium", "high")
    records: list[dict] = []
    for index in range(count):
        base = {
            "exercise_id": exercise_id,
            "instance_id": instance_id,
            "timestamp": _at(index * 2),
            "synthetic": True,
            "source": "synthetic",
        }
        if index % 100 == 99:
            records.append({
                **base,
                "kind": "security_alert",
                "alert_id": f"ALERT-S{seed}-{index:07d}",
                "title": "Synthetic scale alert",
                "severity": "medium",
                "evidence_event_ids": [f"EVT-S{seed}-{index - 1:07d}"],
                "status": "open",
            })
        elif index % 3 == 0:
            records.append({
                **base,
                "kind": "network_event",
                "event_id": f"EVT-S{seed}-{index:07d}",
                "source_role": roles[index % 4],
                "destination_role": roles[(index + 1) % 4],
                "protocol": "tcp",
                "destination_port": 443,
                "summary": "Synthetic scale network event",
                "severity": severities[index % 4],
            })
        else:
            records.append({
                **base,
                "kind": "endpoint_event",
                "event_id": f"EVT-S{seed}-{index:07d}",
                "role": roles[index % 4],
                "event_type": "scale_event",
                "summary": "Synthetic scale endpoint event",
                "severity": severities[index % 4],
            })
    return records


# -- metric helpers ---------------------------------------------------------
#
# These are pure functions over plain dicts. They accept the shapes
# the parallel modules are expected to return, plus a few obvious
# variants, and they never guess a missing value into existence: a
# component that cannot be scored is reported as None with the counts
# that explain why.


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(numerator / denominator, 4)


def _f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None:
        return None
    if precision + recall == 0:
        return 0.0
    return round(2 * precision * recall / (precision + recall), 4)


def _edge_key(edge: Any) -> tuple[str, str] | None:
    if isinstance(edge, (list, tuple)) and len(edge) == 2:
        source, target = edge
    elif isinstance(edge, dict):
        if "source_role" in edge or "target_role" in edge:
            # Explicit role fields: a None role means this is not a
            # role-to-role edge (for example a role-to-alert evidence
            # link), so it is not scored against role ground truth.
            source = edge.get("source_role")
            target = edge.get("target_role")
        else:
            source = (edge.get("source") or edge.get("from_role")
                      or edge.get("from"))
            target = (edge.get("destination_role") or edge.get("target")
                      or edge.get("to_role") or edge.get("to"))
            if isinstance(source, str) and source.startswith("role:"):
                source = source[len("role:"):]
            if isinstance(target, str) and target.startswith("role:"):
                target = target[len("role:"):]
    else:
        return None
    if not isinstance(source, str) or not isinstance(target, str):
        return None
    return (source, target)


def _edges_of(value: Any) -> list[Any]:
    """Edge-like items from a dict/list result, [] when none present."""
    if isinstance(value, (list, tuple)):
        return list(value)
    if not isinstance(value, dict):
        return []
    for key in ("edges", "active_edges", "path", "steps", "links",
                "connections"):
        items = value.get(key)
        if isinstance(items, (list, tuple)):
            return list(items)
    for key in ("state", "twin_state", "reconstruction", "result"):
        nested = value.get(key)
        if isinstance(nested, dict):
            found = _edges_of(nested)
            if found:
                return found
    return []


def _edge_scores(found_edges: list[Any], truth_edges: list[Any]) -> dict:
    found = {key for key in (_edge_key(e) for e in found_edges) if key}
    truth = {key for key in (_edge_key(e) for e in truth_edges) if key}
    matched = found & truth
    # Precision is over every edge returned, duplicates and
    # unkeyable edges included -- deduplicating first would flatter
    # a builder that repeats itself.
    precision = _ratio(len(matched), len(found_edges))
    recall = _ratio(len(matched), len(truth))
    return {
        "precision": precision,
        "recall": recall,
        "f1": _f1(precision, recall),
        "matched_edges": [list(e) for e in sorted(matched)],
        "missing_edges": [list(e) for e in sorted(truth - found)],
        "extra_edges": [list(e) for e in sorted(found - truth)],
    }


def _roles_of(value: Any) -> set[str]:
    """Role names from a twin-state-like dict, in its common shapes."""
    roles: set[str] = set()
    if not isinstance(value, dict):
        return roles
    asset_roles = value.get("asset_roles")
    if isinstance(asset_roles, dict):
        roles.update(str(r) for r in asset_roles)
    elif isinstance(asset_roles, (list, tuple)):
        roles.update(str(r) for r in asset_roles)
    for key in ("assets", "nodes", "machines", "hosts"):
        items = value.get(key)
        if isinstance(items, (list, tuple)):
            for item in items:
                if isinstance(item, dict) and isinstance(
                    item.get("role"), str
                ):
                    roles.add(item["role"])
    plain = value.get("roles")
    if isinstance(plain, (list, tuple)):
        roles.update(str(r) for r in plain)
    elif isinstance(plain, dict):
        roles.update(str(r) for r in plain)
    for key in ("state", "twin_state", "result"):
        nested = value.get(key)
        if isinstance(nested, dict):
            roles.update(_roles_of(nested))
    return roles


def _truth_of(ground_truth: Any) -> dict:
    """Accept either the full generate_ground_truth dict or its inner
    ``ground_truth`` dict."""
    if isinstance(ground_truth, dict) and isinstance(
        ground_truth.get("ground_truth"), dict
    ):
        return ground_truth["ground_truth"]
    return ground_truth if isinstance(ground_truth, dict) else {}


def sync_accuracy(twin_state: Any, ground_truth: Any) -> dict:
    """How well a twin state matches the known roles and edges.

    ``accuracy`` is the F1 of asset roles (precision and recall are
    reported beside it). Edge scores are included when the twin state
    carries edges; when it carries none, edge fields are None rather
    than zero, because "not reported" is not "reported wrong".
    """
    truth = _truth_of(ground_truth)
    truth_roles = _roles_of(truth) or set(
        (truth.get("asset_roles") or {}).keys()
        if isinstance(truth.get("asset_roles"), dict) else []
    )
    found_roles = _roles_of(twin_state)
    matched = found_roles & truth_roles
    precision = _ratio(len(matched), len(found_roles))
    recall = _ratio(len(matched), len(truth_roles))
    result: dict[str, Any] = {
        "accuracy": _f1(precision, recall),
        "asset_role_precision": precision,
        "asset_role_recall": recall,
        "matched_roles": sorted(matched),
        "missing_roles": sorted(truth_roles - found_roles),
        "extra_roles": sorted(found_roles - truth_roles),
    }
    found_edges = _edges_of(twin_state)
    if found_edges:
        result["edges"] = _edge_scores(found_edges, truth.get("edges") or [])
    else:
        result["edges"] = None
    affected = None
    if isinstance(twin_state, dict):
        affected = twin_state.get("affected_roles")
    truth_affected = set(truth.get("affected_roles") or [])
    if isinstance(affected, (list, tuple)) and truth_affected:
        result["affected_role_recall"] = _ratio(
            len(set(affected) & truth_affected), len(truth_affected)
        )
    else:
        result["affected_role_recall"] = None
    return result


def reconstruction_accuracy(reconstruction: Any, ground_truth: Any) -> dict:
    """Edge precision/recall of a reconstruction, plus labelling check.

    The labelling check fails if any edge claims confirmation --
    ``confirmed: true`` with any provenance (including
    ``observed``), or a ``confirmed``/``confirmed-from-alert``
    provenance -- because reconstruction cannot confirm. It also
    fails on unlabelled edges. ``accuracy`` is the edge F1;
    labelling is reported separately so a high F1 cannot hide
    dishonest labels.
    """
    truth = _truth_of(ground_truth)
    edges = _edges_of(reconstruction)
    scores = _edge_scores(edges, truth.get("edges") or [])
    inferred = 0
    confirmed_claims = 0
    unlabelled = 0
    for edge in edges:
        provenance = edge.get("provenance") if isinstance(edge, dict) else None
        if provenance == "inferred":
            inferred += 1
        if isinstance(edge, dict) and edge.get("confirmed") is True:
            # Any confirmed claim over-claims, whatever the
            # provenance label beside it (observed included).
            confirmed_claims += 1
        elif provenance in ("confirmed", "confirmed-from-alert"):
            confirmed_claims += 1
        if provenance is None:
            unlabelled += 1
    result: dict[str, Any] = {
        "accuracy": scores["f1"],
        **scores,
        "labelling_ok": confirmed_claims == 0 and unlabelled == 0,
        "inferred_edges": inferred,
        "confirmed_claims": confirmed_claims,
        "unlabelled_edges": unlabelled,
    }
    if isinstance(reconstruction, dict):
        techniques = (reconstruction.get("techniques")
                      or reconstruction.get("mitre"))
        truth_techniques = set(truth.get("techniques") or [])
        if isinstance(techniques, (list, tuple)) and truth_techniques:
            found = {
                str(t.get("technique_id") or t.get("technique")
                    or t.get("id")) if isinstance(t, dict)
                else str(t)
                for t in techniques
            }
            result["technique_recall"] = _ratio(
                len(found & truth_techniques), len(truth_techniques)
            )
        affected = reconstruction.get("affected_roles")
        truth_affected = set(truth.get("affected_roles") or [])
        if isinstance(affected, (list, tuple)) and truth_affected:
            result["affected_role_recall"] = _ratio(
                len(set(affected) & truth_affected), len(truth_affected)
            )
    return result


def _category_of(item: Any) -> str | None:
    if isinstance(item, str):
        text = item
    elif isinstance(item, dict):
        text = ""
        for key in ("category", "kind", "type", "action", "title",
                    "recommendation", "name"):
            if isinstance(item.get(key), str) and item[key].strip():
                text = item[key]
                break
    else:
        return None
    cleaned = text.strip().lower().replace("-", "_").replace(" ", "_")
    return cleaned or None


def recommendation_accuracy(recommendations: Any,
                            expected_categories: Any) -> dict:
    """Category precision/recall of recommendations vs expectations.

    A recommendation matches an expected category when their cleaned
    names are equal or one contains the other. Precision is counted
    per distinct category found, so ten recommendations in one
    expected category (for example one per blind technique) are not
    penalised as duplicates; ``recommendation_count`` still reports
    the raw total. ``accuracy`` is the F1.
    """
    if isinstance(recommendations, dict):
        items = None
        for key in ("recommendations", "actions", "items", "next_steps"):
            if isinstance(recommendations.get(key), (list, tuple)):
                items = list(recommendations[key])
                break
        recommendations = items if items is not None else []
    found = [
        category for category in
        (_category_of(item) for item in recommendations or [])
        if category
    ]
    expected = [
        category for category in
        (_category_of(item) for item in expected_categories or [])
        if category
    ]
    matched_expected: set[str] = set()
    matched_found: set[str] = set()
    for category in set(found):
        hit = None
        for want in expected:
            if category == want or want in category or category in want:
                hit = want
                break
        if hit is not None:
            matched_found.add(category)
            matched_expected.add(hit)
    precision = _ratio(len(matched_found), len(set(found)))
    recall = _ratio(len(matched_expected), len(expected))
    return {
        "accuracy": _f1(precision, recall),
        "precision": precision,
        "recall": recall,
        "matched_categories": sorted(matched_expected),
        "missing_categories": sorted(set(expected) - matched_expected),
        "recommendation_count": len(found),
    }


def latency_stats(samples: Any, unit: str = "ms") -> dict:
    """Count/min/max/mean/median/p95 of latency samples.

    Empty input gives count 0 and None statistics; nothing is
    invented. p95 uses the nearest-rank method.
    """
    values = sorted(
        float(v) for v in (samples or [])
        if isinstance(v, (int, float)) and not isinstance(v, bool)
    )
    if not values:
        return {
            "count": 0, "unit": unit, "min": None, "max": None,
            "mean": None, "median": None, "p95": None,
        }
    rank = max(1, -(-95 * len(values) // 100))  # ceil(0.95 * n)
    return {
        "count": len(values),
        "unit": unit,
        "min": round(values[0], 3),
        "max": round(values[-1], 3),
        "mean": round(statistics.fmean(values), 3),
        "median": round(statistics.median(values), 3),
        "p95": round(values[rank - 1], 3),
    }


# -- lazy module probing -----------------------------------------------------
#
# The parallel parts may land under slightly different names. Probing
# is deliberately narrow: a fixed list of module names and function
# names, called once with keyword arguments it declares. Anything not
# found is reported unavailable, never simulated.

_BUILDERS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "twin": (
        ("soc.twin", "soc.digital_twin"),
        ("build_twin", "build_twin_state", "build_digital_twin",
         "twin_state", "get_twin_state", "sync_twin", "build_state",
         "build"),
    ),
    "reconstruction": (
        ("soc.reconstruction", "soc.attack_reconstruction"),
        ("reconstruct", "build_reconstruction", "reconstruct_incident",
         "reconstruct_attack", "build_attack_path", "build"),
    ),
    "coverage": (
        ("soc.coverage", "soc.detection_coverage"),
        ("build_coverage", "coverage_report", "assess_coverage",
         "detection_coverage", "analyse_coverage", "analyze_coverage",
         "build", "report"),
    ),
    "adaptive": (
        ("soc.adaptive", "soc.recommendations"),
        ("recommend", "build_recommendations", "adaptive_recommendations",
         "recommend_actions", "generate_recommendations", "next_steps",
         "build"),
    ),
    "posture": (
        ("soc.posture", "soc.security_posture"),
        ("build_posture", "posture_report", "assess_posture",
         "security_posture", "build", "report"),
    ),
    "rule_validation": (
        ("soc.rule_validation", "soc.rules_validation"),
        ("validate_rules", "validate_rule_pack", "check_rules",
         "rule_validation_report", "validate", "build", "report"),
    ),
}


def _load_builder(section: str) -> tuple[Callable | None, str]:
    module_names, function_names = _BUILDERS[section]
    import_problem = ""
    for module_name in module_names:
        try:
            module = importlib.import_module(module_name)
        except ImportError:
            continue
        except Exception as exc:  # present but broken: say so honestly
            import_problem = (
                f"{module_name} is present but failed to import: "
                f"{type(exc).__name__}: {exc}"
            )
            continue
        for function_name in function_names:
            candidate = getattr(module, function_name, None)
            if callable(candidate):
                return candidate, f"{module_name}.{function_name}"
        return None, (
            f"{module_name} is present but none of the expected "
            f"functions ({', '.join(function_names)}) was found"
        )
    if import_problem:
        return None, import_problem
    return None, (
        "module not present in this checkout (looked for "
        + ", ".join(module_names) + ")"
    )


_LEAKAGE_KEYS = frozenset({
    "ground_truth", "truth", "expected", "expected_categories",
    "expected_recommendation_categories", "seed", "scenario",
})


def _call_builder(builder: Callable, context: dict) -> Any:
    """Call a builder with only the keyword arguments it declares.

    Ground-truth-shaped keys are stripped even if a caller put them
    in the context: a builder that declares ``ground_truth`` (or
    ``**kwargs``) must never receive the known answer.
    """
    context = {k: v for k, v in context.items() if k not in _LEAKAGE_KEYS}
    try:
        signature = inspect.signature(builder)
    except (TypeError, ValueError):
        return builder()
    parameters = signature.parameters
    if any(p.kind is inspect.Parameter.VAR_KEYWORD
           for p in parameters.values()):
        return builder(**context)
    kwargs = {
        name: context[name]
        for name, parameter in parameters.items()
        if name in context
        and parameter.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                               inspect.Parameter.KEYWORD_ONLY)
    }
    missing = [
        name for name, parameter in parameters.items()
        if parameter.default is inspect.Parameter.empty
        and parameter.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                               inspect.Parameter.KEYWORD_ONLY)
        and name not in kwargs
    ]
    if missing:
        raise TypeError(
            "builder needs argument(s) this evaluation does not "
            "supply: " + ", ".join(missing)
        )
    return builder(**kwargs)


def _summarize_result(result: Any) -> dict:
    """Small honest summary of a builder result (never the full dump)."""
    if isinstance(result, dict):
        summary: dict[str, Any] = {"type": "object",
                                   "keys": sorted(str(k) for k in result)}
        for key, value in result.items():
            if isinstance(value, (str, int, float, bool)) or value is None:
                summary[str(key)] = value
            elif isinstance(value, (list, tuple)):
                summary[f"{key}_count"] = len(value)
            elif isinstance(value, dict) and str(key) in (
                "totals", "metrics", "summary", "scores",
            ):
                summary[str(key)] = {
                    str(k): v for k, v in value.items()
                    if isinstance(v, (str, int, float, bool)) or v is None
                }
        return summary
    if isinstance(result, (list, tuple)):
        return {"type": "list", "count": len(result)}
    return {"type": type(result).__name__}


def _builtin_rules() -> list[dict]:
    """The built-in detection rules, for rule validation probing."""
    try:
        from .detection import BUILTIN_RULES
    except ImportError:
        return []
    import copy

    return copy.deepcopy(BUILTIN_RULES)


def _rss_mb() -> float | None:
    """Peak resident memory of this process, in megabytes.

    ``ru_maxrss`` is kilobytes on Linux and bytes on macOS; this
    project runs on Linux, and the unit assumption is stated in the
    report limits.
    """
    try:
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    except (ValueError, OSError, AttributeError):
        return None
    return round(peak / 1024.0, 2)


def _timed(call: Callable[[], Any]) -> tuple[Any, float]:
    start = time.perf_counter()
    result = call()
    return result, round((time.perf_counter() - start) * 1000.0, 3)


# -- the evaluation run -------------------------------------------------------


def run_evaluation(
    seed: int = 7,
    scales: tuple[int, ...] = (1000, 10000),
    twin_builder: Callable | None = None,
    reconstruction_builder: Callable | None = None,
    coverage_builder: Callable | None = None,
    adaptive_builder: Callable | None = None,
    posture_builder: Callable | None = None,
    rule_validator: Callable | None = None,
) -> dict:
    """Measure the twin parts against synthetic ground truth.

    Builds the ground-truth scenario into a temporary store and
    platform, then measures: twin synchronisation accuracy,
    reconstruction accuracy and labelling, recommendation accuracy,
    coverage/posture/rule-validation summaries, replay consistency
    (built twice, hashes must match), event-to-state latency (insert
    one record, rebuild state), processing latency, peak memory, and
    scaling of insert + twin build + replay at each size in
    ``scales``. Builders not passed are probed lazily from their
    modules; a missing module is an ``unavailable`` section, not a
    fabricated score.

    All records are synthetic and labelled as such. Timings are from
    this run on this machine only.
    """
    from .platform import Platform
    from .storage import EventStore

    for scale in scales:
        if not isinstance(scale, int) or isinstance(scale, bool) \
                or scale < 0:
            raise ValueError("scales must be whole numbers, 0 or more")

    scenario = generate_ground_truth(seed=seed)
    truth = scenario["ground_truth"]
    instance_id = scenario["instance_id"]
    exercise_id = scenario["exercise_id"]
    sections: dict[str, Any] = {}

    supplied = {
        "twin": twin_builder,
        "reconstruction": reconstruction_builder,
        "coverage": coverage_builder,
        "adaptive": adaptive_builder,
        "posture": posture_builder,
        "rule_validation": rule_validator,
    }
    builders: dict[str, tuple[Callable | None, str]] = {}
    for section, builder in supplied.items():
        if builder is not None:
            builders[section] = (builder, "supplied by caller")
        else:
            builders[section] = _load_builder(section)

    with tempfile.TemporaryDirectory(prefix="soc-twin-eval-") as tmp:
        tmp_path = Path(tmp)
        store = EventStore(tmp_path / "events.db")
        platform = Platform(tmp_path / "platform.db")
        try:
            for asset in scenario["assets"]:
                platform.create_asset({**asset, "status": "planned"})
            insert_result, insert_ms = _timed(
                lambda: store.insert_many(scenario["records"])
            )
            incident = scenario["incident"]
            store.create_incident(
                incident_id=incident["incident_id"],
                exercise_id=exercise_id,
                instance_id=instance_id,
                alert_id=incident["alert_id"],
                summary=incident["summary"],
                synthetic=True,
            )
            context: dict[str, Any] = {
                "store": store,
                "event_store": store,
                "platform": platform,
                "instance_id": instance_id,
                "exercise_id": exercise_id,
                "incident_id": incident["incident_id"],
                "records": scenario["records"],
                "events": scenario["records"],
                "assets": scenario["assets"],
                "rules": _builtin_rules(),
            }

            def run_section(section: str) -> tuple[Any, dict]:
                builder, origin = builders[section]
                if builder is None:
                    return None, {
                        "status": "unavailable",
                        "reason": origin,
                    }
                try:
                    result, elapsed = _timed(
                        lambda: _call_builder(builder, context)
                    )
                except Exception as exc:  # reported, never hidden
                    return None, {
                        "status": "error",
                        "source": origin,
                        "error": f"{type(exc).__name__}: {exc}"[:500],
                    }
                return result, {
                    "status": "measured",
                    "source": origin,
                    "latency_ms": elapsed,
                    "result_summary": _summarize_result(result),
                }

            # Order matters: later parts may consume earlier results
            # (coverage takes the twin and a validation run, posture
            # takes the twin and coverage, adaptive may take all of
            # them). Each measured result is added to the context
            # under the names builders are expected to declare.
            context["incidents"] = [dict(incident)]
            context["alerts"] = [
                dict(r) for r in scenario["records"]
                if r.get("kind") == "security_alert"
            ]

            twin_state, twin_section = run_section("twin")
            if twin_section["status"] == "measured":
                twin_section["sync"] = sync_accuracy(twin_state, truth)
                context["twin_state"] = twin_state
                context["state"] = twin_state
                context["twin"] = twin_state
            sections["twin_sync"] = twin_section

            reconstruction, section = run_section("reconstruction")
            if section["status"] == "measured":
                section["reconstruction"] = reconstruction_accuracy(
                    reconstruction, truth
                )
                context["reconstruction"] = reconstruction
            sections["reconstruction"] = section

            validation, section = run_section("rule_validation")
            if section["status"] == "measured":
                context["validation_run"] = validation
                context["validation"] = validation
            sections["rule_validation"] = section

            coverage, section = run_section("coverage")
            if section["status"] == "measured":
                context["coverage"] = coverage
            sections["coverage"] = section

            posture, section = run_section("posture")
            if section["status"] == "measured":
                context["posture"] = posture
            sections["posture"] = section

            recommendations, section = run_section("adaptive")
            if section["status"] == "measured":
                section["recommendations"] = recommendation_accuracy(
                    recommendations,
                    truth["expected_recommendation_categories"],
                )
            sections["adaptive_recommendations"] = section

            # Replay consistency: same stored input, built twice.
            replay_one, replay_ms_one = _timed(lambda: build_replay(
                store=store, platform=platform,
                instance_id=instance_id, exercise_id=exercise_id,
            ))
            replay_two, replay_ms_two = _timed(lambda: build_replay(
                store=store, platform=platform,
                instance_id=instance_id, exercise_id=exercise_id,
            ))
            sections["replay"] = {
                "status": "measured",
                "frame_count": replay_one["frame_count"],
                "consistency_hash": replay_one["consistency_hash"],
                "hash_equal_on_rebuild": (
                    replay_one["consistency_hash"]
                    == replay_two["consistency_hash"]
                    and replay_one["replay_id"] == replay_two["replay_id"]
                ),
                "build_latency_ms": latency_stats(
                    [replay_ms_one, replay_ms_two]
                ),
                "executes": replay_one["executes"],
            }

            # Event-to-state latency: insert one new synthetic record,
            # then rebuild the state a reader would see. The twin is
            # the state when available; otherwise replay is the honest
            # labelled proxy.
            twin_builder_fn, _origin = builders["twin"]
            twin_ok = (
                twin_builder_fn is not None
                and sections["twin_sync"]["status"] == "measured"
            )
            samples: list[float] = []
            for index in range(5):
                probe = {
                    "kind": "endpoint_event",
                    "event_id": f"EVT-R{seed}-PROBE-{index}",
                    "exercise_id": exercise_id,
                    "instance_id": instance_id,
                    "timestamp": _at(400 + index * 10),
                    "role": "victim",
                    "event_type": "latency_probe",
                    "summary": "Synthetic latency probe event",
                    "severity": "info",
                    "synthetic": True,
                    "source": "synthetic",
                }
                start = time.perf_counter()
                store.insert_many([probe])
                if twin_ok:
                    _call_builder(twin_builder_fn, context)
                else:
                    build_replay(
                        store=store, platform=platform,
                        instance_id=instance_id, exercise_id=exercise_id,
                    )
                samples.append(
                    round((time.perf_counter() - start) * 1000.0, 3)
                )
            sections["event_to_state_latency"] = {
                "status": "measured",
                "method": (
                    "insert one synthetic record, then rebuild twin state"
                    if twin_ok else
                    "insert one synthetic record, then rebuild replay "
                    "(twin unavailable or errored; replay is the "
                    "proxy state)"
                ),
                "samples_ms": samples,
                "stats": latency_stats(samples),
            }
            sections["processing"] = {
                "status": "measured",
                "ground_truth_insert": insert_result,
                "ground_truth_insert_ms": insert_ms,
                "record_count": len(scenario["records"]),
                "peak_rss_mb": _rss_mb(),
            }
        finally:
            store.close()
            platform.close()

        # Scaling: fresh temporary store per size.
        scaling: list[dict] = []
        twin_builder_fn, twin_origin = builders["twin"]
        for scale in scales:
            records = generate_scale_records(scale, seed=seed)
            scale_store = EventStore(tmp_path / f"scale-{scale}.db")
            try:
                _inserted, scale_insert_ms = _timed(
                    lambda: scale_store.insert_many(records)
                )
                entry: dict[str, Any] = {
                    "records": scale,
                    "insert_ms": scale_insert_ms,
                    "insert_records_per_second": (
                        round(scale / (scale_insert_ms / 1000.0), 1)
                        if scale and scale_insert_ms > 0 else None
                    ),
                }
                if twin_builder_fn is not None:
                    scale_context = {
                        "store": scale_store,
                        "event_store": scale_store,
                        "platform": None,
                        "instance_id": instance_id,
                        "exercise_id": "EX-RESEARCH-SCALE",
                        "incident_id": None,
                        "records": records,
                        "events": records,
                        "assets": scenario["assets"],
                    }
                    try:
                        _state, twin_ms = _timed(
                            lambda: _call_builder(
                                twin_builder_fn, scale_context
                            )
                        )
                        entry["twin_build_ms"] = twin_ms
                        entry["twin_source"] = twin_origin
                    except Exception as exc:
                        entry["twin_build_ms"] = None
                        entry["twin_error"] = (
                            f"{type(exc).__name__}: {exc}"[:300]
                        )
                else:
                    entry["twin_build_ms"] = None
                    entry["twin_unavailable_reason"] = twin_origin
                replay, scale_replay_ms = _timed(lambda: build_replay(
                    store=scale_store, instance_id=instance_id,
                    exercise_id="EX-RESEARCH-SCALE",
                ))
                entry["replay_build_ms"] = scale_replay_ms
                entry["replay_frame_count"] = replay["frame_count"]
                entry["replay_consistency_hash"] = (
                    replay["consistency_hash"]
                )
                entry["peak_rss_mb"] = _rss_mb()
                scaling.append(entry)
            finally:
                scale_store.close()
        sections["scaling"] = scaling

    report = {
        "kind": "twin_research_evaluation",
        "synthetic": True,
        "seed": seed,
        "instance_id": instance_id,
        "exercise_id": exercise_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ground_truth": {
            **truth,
            "asset_count": len(scenario["assets"]),
            "record_count": len(scenario["records"]),
        },
        "sections": sections,
        "peak_rss_mb": _rss_mb(),
        "methodology": [
            "One deterministic synthetic scenario (seeded) with known "
            "ground truth: benign noise, attacker-to-victim traffic, "
            "victim authentication failures, a suspicious victim "
            "process, an alert, and a monitor observation.",
            "Records are inserted into a temporary SQLite store; "
            "assets into a temporary platform. No lab machine, real "
            "tool or network is contacted, and replay executes "
            "nothing.",
            "Accuracy scores compare module output with the known "
            "ground truth (role/edge/category precision, recall, F1). "
            "Ground truth and the scenario seed are never passed to "
            "builders; they only score the outputs.",
            "Latencies are wall-clock measurements from this run on "
            "this machine (time.perf_counter). Event-to-state latency "
            "inserts one record and rebuilds the state, five times.",
            "Scaling inserts N synthetic records into a fresh "
            "temporary store and times insert, twin build (when the "
            "module is present) and replay build.",
            "Peak memory is the process ru_maxrss, read as kilobytes "
            "(Linux) and reported in megabytes.",
            "Modules not present in this checkout are reported as "
            "unavailable with the reason; no score is invented for "
            "them.",
        ],
        "limits": [
            "Synthetic scenario only: one small story, four roles. "
            "Scores say how the code handles this story, not how it "
            "handles the real lab or a real attack.",
            "Timings and memory are single-machine, single-run "
            "measurements and will differ on college hardware.",
            "Ground truth is known by construction, so accuracy here "
            "cannot prove detection quality against unknown activity.",
            "Inferred reconstruction edges are never confirmed by "
            "this evaluation; only their labelling is checked.",
            "No physical lab validation has been done by this module.",
        ],
    }
    # A stable fingerprint of the scenario itself, so two reports can
    # be checked for using the same synthetic input.
    report["scenario_hash"] = hashlib.sha256(
        json.dumps(scenario, sort_keys=True, separators=(',', ':'), default=str).encode()
    ).hexdigest()
    return report

