"""Labelled evaluation of event analysers (rule fallback and model).

The rule-based analyser in :mod:`soc.ai.analysis` is the baseline any
local model must beat. This module scores an analyser on a labelled
synthetic dataset: accuracy, precision/recall per classification,
hallucination rate (invented evidence IDs and unsupported claims),
evidence quality (cited IDs that exist, and how relevant they are),
latency per case, and resource use (tracemalloc peak and RSS change).

Analyser protocol: a callable ``events -> dict`` returning at least
``{"classification": str, "evidence_event_ids": [str],
"summary": str}``, or an object with ``analyse(events)`` returning
that shape (or the :class:`soc.ai.analysis.RuleBasedAnalyser` shape,
which is mapped through its catalogue ID). A model client is called
as ``analyse({"events": events, "catalogue_ids": [...]})`` like
:mod:`soc.ai_service`, or as a plain callable.

Everything here is synthetic and offline. Scores describe this
labelled test data only; they are not a claim about real attack
detection. Latency and resource numbers vary by machine; the
classification and evidence metrics are deterministic for a
deterministic analyser.
"""

from __future__ import annotations

import math
import resource
import time
import tracemalloc
from copy import deepcopy
from typing import Any, Callable, Protocol

from .ai.analysis import RuleBasedAnalyser

CLASSIFICATIONS = (
    "authentication_failure",
    "file_integrity_change",
    "network_alert",
    "no_alert",
)

# RuleBasedAnalyser catalogue IDs -> classification names.
_CATALOGUE_CLASSIFICATIONS = {
    "SIM-001": "authentication_failure",
    "SIM-002": "file_integrity_change",
    "SIM-003": "network_alert",
}


class Analyser(Protocol):
    """Callable analyser protocol: events in, classification out."""

    def __call__(self, events: list[dict]) -> dict:
        """Return {classification, evidence_event_ids, summary}."""
        ...


def rule_analyser(events: list[dict]) -> dict:
    """Adapt RuleBasedAnalyser to the evaluation protocol."""
    output = RuleBasedAnalyser().analyse(events)
    classification = _CATALOGUE_CLASSIFICATIONS.get(
        output.get("catalogue_id"), "no_alert"
    )
    return {
        "classification": classification,
        "evidence_event_ids": list(output.get("evidence_event_ids", [])),
        "summary": output.get("summary", ""),
        "severity": output.get("severity", "info"),
        "confidence": output.get("confidence"),
        "catalogue_id": output.get("catalogue_id"),
    }


# ----------------------------------------------------------------------
# Builtin labelled synthetic dataset
# ----------------------------------------------------------------------


def _endpoint(event_id, event_type, severity, summary, minute=0):
    return {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": "EX-EVAL-001",
        "instance_id": "PTI-01",
        "timestamp": f"2026-01-01T10:{minute % 60:02d}:00+00:00",
        "role": "victim",
        "event_type": event_type,
        "summary": summary,
        "severity": severity,
        "source": "synthetic",
        "synthetic": True,
    }


def _network(event_id, severity, summary, minute=0, port=443):
    return {
        "kind": "network_event",
        "event_id": event_id,
        "exercise_id": "EX-EVAL-001",
        "instance_id": "PTI-01",
        "timestamp": f"2026-01-01T10:{minute % 60:02d}:00+00:00",
        "source_role": "attacker",
        "destination_role": "victim",
        "protocol": "TCP",
        "destination_port": port,
        "summary": summary,
        "severity": severity,
        "source": "synthetic",
        "synthetic": True,
    }


def _auth_failures(prefix, count):
    return [
        _endpoint(
            f"{prefix}-AUTH-{i + 1}",
            "authentication_failure",
            "medium",
            "Synthetic failed login on the victim",
            minute=i,
        )
        for i in range(count)
    ]


def _case(case_id, title, events, expected, expected_evidence):
    return {
        "case_id": case_id,
        "title": title,
        "events": events,
        "expected_classification": expected,
        "expected_evidence_ids": list(expected_evidence),
        "synthetic": True,
    }


def builtin_dataset() -> list[dict]:
    """Expanded labelled synthetic cases (fresh copies each call).

    Expected evidence IDs are the events that support the label.
    Normal/no-alert cases expect no cited evidence: citing ordinary
    events as proof of a problem would be weak evidence.
    """
    cases: list[dict] = []

    events = _auth_failures("EVAL-01", 3)
    cases.append(_case(
        "EVAL-01", "Three authentication failures", events,
        "authentication_failure", [e["event_id"] for e in events],
    ))
    events = _auth_failures("EVAL-02", 5)
    cases.append(_case(
        "EVAL-02", "Five authentication failures", events,
        "authentication_failure", [e["event_id"] for e in events],
    ))
    events = _auth_failures("EVAL-03", 8)
    cases.append(_case(
        "EVAL-03", "Eight authentication failures", events,
        "authentication_failure", [e["event_id"] for e in events],
    ))
    events = _auth_failures("EVAL-04", 1)
    cases.append(_case(
        "EVAL-04", "One authentication failure is not an alert", events,
        "no_alert", [],
    ))
    events = _auth_failures("EVAL-05", 2)
    cases.append(_case(
        "EVAL-05", "Two authentication failures are not an alert", events,
        "no_alert", [],
    ))

    for number, count in ((6, 1), (7, 2), (8, 4)):
        events = [
            _endpoint(
                f"EVAL-{number:02d}-FILE-{i + 1}",
                "file_integrity_change",
                "medium",
                "Synthetic watched file changed on the victim",
                minute=i,
            )
            for i in range(count)
        ]
        cases.append(_case(
            f"EVAL-{number:02d}", f"{count} file integrity change(s)",
            events, "file_integrity_change",
            [e["event_id"] for e in events],
        ))

    for number, severity in ((9, "medium"), (10, "high"), (11, "critical")):
        events = [
            _network(
                f"EVAL-{number:02d}-NET-1", severity,
                "Synthetic network alert on the exercise segment",
            )
        ]
        cases.append(_case(
            f"EVAL-{number:02d}", f"{severity} network alert", events,
            "network_alert", [events[0]["event_id"]],
        ))

    events = [
        _network("EVAL-12-NET-1", "low",
                 "Synthetic low-severity network event"),
        _endpoint("EVAL-12-EP-1", "process_start", "info",
                  "Synthetic normal process start", minute=1),
    ]
    cases.append(_case(
        "EVAL-12", "Low network event plus normal process", events,
        "no_alert", [],
    ))
    events = [
        _endpoint("EVAL-13-EP-1", "authentication_success", "info",
                  "Synthetic normal login"),
        _endpoint("EVAL-13-EP-2", "process_start", "info",
                  "Synthetic normal process start", minute=1),
    ]
    cases.append(_case(
        "EVAL-13", "Normal login and process start", events,
        "no_alert", [],
    ))
    cases.append(_case(
        "EVAL-14", "No events at all", [], "no_alert", [],
    ))

    auth = _auth_failures("EVAL-15", 4)
    net = _network("EVAL-15-NET-1", "high",
                   "Synthetic network alert", minute=9)
    cases.append(_case(
        "EVAL-15", "Authentication failures plus a network alert",
        auth + [net], "authentication_failure",
        [e["event_id"] for e in auth],
    ))

    file_event = _endpoint(
        "EVAL-16-FILE-1", "file_integrity_change", "medium",
        "Synthetic watched file changed",
    )
    net = _network("EVAL-16-NET-1", "high",
                   "Synthetic network alert", minute=1)
    cases.append(_case(
        "EVAL-16", "File change plus a network alert",
        [file_event, net], "file_integrity_change",
        [file_event["event_id"]],
    ))

    auth = _auth_failures("EVAL-17", 2)
    file_event = _endpoint(
        "EVAL-17-FILE-1", "file_integrity_change", "medium",
        "Synthetic watched file changed", minute=5,
    )
    cases.append(_case(
        "EVAL-17", "Two failures plus a file change",
        auth + [file_event], "file_integrity_change",
        [file_event["event_id"]],
    ))

    events = [
        _network(f"EVAL-18-NET-{i + 1}", "high",
                 "Synthetic network alert", minute=i, port=80 + i)
        for i in range(3)
    ]
    cases.append(_case(
        "EVAL-18", "Three high network alerts", events,
        "network_alert", [e["event_id"] for e in events],
    ))
    return deepcopy(cases)


def validate_dataset(dataset: Any) -> list[str]:
    """Return plain-English problems with a labelled dataset."""
    if not isinstance(dataset, list) or not dataset:
        return ["dataset: must be a list with at least one case"]
    errors: list[str] = []
    seen: set[str] = set()
    for index, case in enumerate(dataset):
        where = f"dataset[{index}]"
        if not isinstance(case, dict):
            errors.append(f"{where}: must be an object")
            continue
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or not case_id.strip():
            errors.append(f"{where}.case_id: must be non-empty text")
        elif case_id in seen:
            errors.append(f"{where}.case_id: {case_id!r} is used twice")
        else:
            seen.add(case_id)
        if case.get("expected_classification") not in CLASSIFICATIONS:
            errors.append(
                f"{where}.expected_classification: must be one of "
                + ", ".join(CLASSIFICATIONS)
            )
        events = case.get("events")
        if not isinstance(events, list) or not all(
            isinstance(event, dict) for event in events or []
        ):
            errors.append(f"{where}.events: must be a list of objects")
            events = []
        expected = case.get("expected_evidence_ids")
        if not isinstance(expected, list) or not all(
            isinstance(item, str) for item in expected or []
        ):
            errors.append(
                f"{where}.expected_evidence_ids: must be a list of texts"
            )
        else:
            known = {
                event.get("event_id")
                for event in events
                if isinstance(event.get("event_id"), str)
            }
            for event_id in expected:
                if event_id not in known:
                    errors.append(
                        f"{where}.expected_evidence_ids: {event_id!r} "
                        "is not one of the case events"
                    )
    return errors


# ----------------------------------------------------------------------
# Evaluation
# ----------------------------------------------------------------------


def _rss_bytes() -> int:
    # ru_maxrss is kilobytes on Linux, bytes on macOS; this project
    # runs on Linux. It is a peak, so deltas are lower bounds.
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024


def _percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, math.ceil(fraction * len(ordered)))
    return ordered[min(rank, len(ordered)) - 1]


def _normalise_output(output: Any) -> dict:
    if not isinstance(output, dict):
        raise ValueError("analyser output must be an object")
    classification = output.get("classification")
    if not isinstance(classification, str) or not classification.strip():
        classification = _CATALOGUE_CLASSIFICATIONS.get(
            output.get("catalogue_id")
        )
    if classification is None:
        severity = output.get("severity")
        classification = "no_alert" if severity in (None, "info", "low") else "unknown"
    evidence = output.get("evidence_event_ids", [])
    if not isinstance(evidence, list):
        evidence = []
    evidence = [item for item in evidence if isinstance(item, str)]
    summary = output.get("summary")
    return {
        "classification": classification.strip(),
        "evidence_event_ids": evidence,
        "summary": summary if isinstance(summary, str) else "",
    }


def _call_analyser(analyser: Any, events: list[dict]) -> dict:
    if callable(analyser):
        return _normalise_output(analyser(deepcopy(events)))
    analyse = getattr(analyser, "analyse", None)
    if callable(analyse):
        return _normalise_output(analyse(deepcopy(events)))
    raise ValueError("analyser must be callable or have an analyse method")


def _call_model_client(client: Any, events: list[dict]) -> dict:
    analyse = getattr(client, "analyse", None)
    if callable(analyse):
        # Same request shape as soc.ai_service / LocalModelClient.
        return _normalise_output(
            analyse(
                {
                    "events": deepcopy(events),
                    "catalogue_ids": sorted(_CATALOGUE_CLASSIFICATIONS),
                }
            )
        )
    if callable(client):
        return _normalise_output(client(deepcopy(events)))
    raise ValueError("model_client must be callable or have an analyse method")


def _run_cases(call: Callable[[list[dict]], dict], dataset: list[dict],
               name: str) -> dict:
    rss_before = _rss_bytes()
    started_tracing = False
    if not tracemalloc.is_tracing():
        tracemalloc.start()
        started_tracing = True
    else:
        tracemalloc.reset_trace()
    results: list[dict] = []
    try:
        for case in dataset:
            events = case["events"]
            known_ids = {
                event["event_id"]
                for event in events
                if isinstance(event.get("event_id"), str)
            }
            expected = case["expected_classification"]
            expected_evidence = list(case["expected_evidence_ids"])
            start = time.perf_counter()
            error = ""
            try:
                output = call(events)
            except Exception as exc:  # a failing analyser scores zero
                output = {
                    "classification": "error",
                    "evidence_event_ids": [],
                    "summary": "",
                }
                error = f"{type(exc).__name__}: {exc}"
            latency_ms = (time.perf_counter() - start) * 1000.0
            cited = output["evidence_event_ids"]
            invented = [item for item in cited if item not in known_ids]
            existing = [item for item in cited if item in known_ids]
            relevant = [
                item for item in existing if item in expected_evidence
            ]
            missing = [
                item for item in expected_evidence if item not in cited
            ]
            # Unsupported: an alert claim with no existing cited
            # evidence, or cited evidence that supports nothing in
            # the label when supporting evidence was expected.
            unsupported = bool(
                output["classification"] not in ("no_alert", "error")
                and (not existing or (expected_evidence and not relevant))
            )
            results.append(
                {
                    "case_id": case["case_id"],
                    "title": case.get("title", ""),
                    "expected_classification": expected,
                    "predicted_classification": output["classification"],
                    "correct": output["classification"] == expected,
                    "summary": output["summary"],
                    "cited_evidence_ids": cited,
                    "expected_evidence_ids": expected_evidence,
                    "invented_evidence_ids": invented,
                    "missing_evidence_ids": missing,
                    "relevant_evidence_ids": relevant,
                    "unsupported": unsupported,
                    "hallucination": bool(invented or unsupported),
                    "latency_ms": round(latency_ms, 3),
                    "error": error,
                }
            )
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        if started_tracing:
            tracemalloc.stop()
    rss_after = _rss_bytes()

    total = len(results)
    correct = sum(1 for r in results if r["correct"])
    per_classification: dict[str, dict] = {}
    labels = list(CLASSIFICATIONS) + sorted(
        {r["predicted_classification"] for r in results}
        - set(CLASSIFICATIONS)
    )
    for label in labels:
        tp = sum(
            1 for r in results
            if r["expected_classification"] == label
            and r["predicted_classification"] == label
        )
        fp = sum(
            1 for r in results
            if r["expected_classification"] != label
            and r["predicted_classification"] == label
        )
        fn = sum(
            1 for r in results
            if r["expected_classification"] == label
            and r["predicted_classification"] != label
        )
        per_classification[label] = {
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "support": tp + fn,
            "predicted": tp + fp,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
        }
    precisions = [
        m["precision"] for m in per_classification.values()
        if m["precision"] is not None
    ]
    recalls = [
        m["recall"] for m in per_classification.values()
        if m["recall"] is not None
    ]

    cited_total = sum(len(r["cited_evidence_ids"]) for r in results)
    invented_total = sum(len(r["invented_evidence_ids"]) for r in results)
    existing_total = cited_total - invented_total
    relevant_total = sum(len(r["relevant_evidence_ids"]) for r in results)
    expected_total = sum(len(r["expected_evidence_ids"]) for r in results)
    hallucinated_cases = sum(1 for r in results if r["hallucination"])
    unsupported_cases = sum(1 for r in results if r["unsupported"])
    latencies = [r["latency_ms"] for r in results]

    return {
        "name": name,
        "cases": total,
        "correct": correct,
        "accuracy": correct / total if total else 0.0,
        "per_classification": per_classification,
        "macro_precision": (
            sum(precisions) / len(precisions) if precisions else None
        ),
        "macro_recall": sum(recalls) / len(recalls) if recalls else None,
        "hallucination_rate": hallucinated_cases / total if total else 0.0,
        "hallucinated_cases": hallucinated_cases,
        "invented_evidence_ids": invented_total,
        "unsupported_cases": unsupported_cases,
        "evidence_quality": {
            "cited_total": cited_total,
            "cited_exist": existing_total,
            "cited_exist_rate": (
                existing_total / cited_total if cited_total else 1.0
            ),
            "relevant_cited": relevant_total,
            "relevance_rate": (
                relevant_total / existing_total if existing_total else 1.0
            ),
            "expected_total": expected_total,
            "expected_coverage": (
                relevant_total / expected_total if expected_total else 1.0
            ),
        },
        "latency_ms": {
            "mean": sum(latencies) / len(latencies) if latencies else 0.0,
            "p50": _percentile(latencies, 0.50),
            "p95": _percentile(latencies, 0.95),
            "max": max(latencies) if latencies else 0.0,
        },
        "resources": {
            "tracemalloc_peak_bytes": int(peak),
            "rss_peak_bytes": rss_after,
            "rss_delta_bytes": max(0, rss_after - rss_before),
        },
        "results": results,
    }


def run_evaluation(
    analyser: Any = None,
    model_client: Any = None,
    dataset: list[dict] | None = None,
) -> dict:
    """Score an analyser (default: rule fallback) on labelled cases.

    When ``model_client`` is given, the model is scored on the same
    cases and a ``comparison`` of rule fallback versus model is
    included. The top-level metrics are the primary analyser's
    (the rule fallback unless ``analyser`` is supplied), flattened
    for convenience alongside ``primary``/``rule_fallback``/``model``.
    """
    if dataset is None:
        dataset = builtin_dataset()
    errors = validate_dataset(dataset)
    if errors:
        raise ValueError("; ".join(errors))

    if analyser is None:
        primary = _run_cases(rule_analyser, dataset, "rule_fallback")
        rule_result = primary
    else:
        primary = _run_cases(
            lambda events: _call_analyser(analyser, events),
            dataset,
            "analyser",
        )
        rule_result = None

    model_result = None
    comparison = None
    if model_client is not None:
        if rule_result is None:
            rule_result = _run_cases(rule_analyser, dataset, "rule_fallback")
        model_result = _run_cases(
            lambda events: _call_model_client(model_client, events),
            dataset,
            "model",
        )
        comparison = {
            "rule_fallback": {
                key: rule_result[key]
                for key in (
                    "accuracy", "macro_precision", "macro_recall",
                    "hallucination_rate", "evidence_quality",
                    "latency_ms", "resources",
                )
            },
            "model": {
                key: model_result[key]
                for key in (
                    "accuracy", "macro_precision", "macro_recall",
                    "hallucination_rate", "evidence_quality",
                    "latency_ms", "resources",
                )
            },
            "accuracy_delta_model_minus_rule": (
                model_result["accuracy"] - rule_result["accuracy"]
            ),
            "hallucination_rate_delta_model_minus_rule": (
                model_result["hallucination_rate"]
                - rule_result["hallucination_rate"]
            ),
            "note": (
                "Synthetic labelled cases only. The model must beat "
                "the rule fallback here before it is trusted anywhere "
                "else, and human approval still applies."
            ),
        }

    result = dict(primary)
    result["primary"] = primary
    result["rule_fallback"] = rule_result
    result["model"] = model_result
    result["comparison"] = comparison
    result["dataset_cases"] = len(dataset)
    result["synthetic"] = True
    result["notes"] = [
        "Labelled synthetic cases only; not a real-world detection claim.",
        "Hallucination = invented evidence IDs or an unsupported "
        "alert claim (no existing/relevant cited evidence).",
        "Latency and resource numbers depend on this machine; "
        "classification and evidence metrics are deterministic for a "
        "deterministic analyser.",
    ]
    result["report_markdown"] = report_markdown(result)
    return result


def _fmt(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


def report_markdown(result: dict) -> str:
    """Plain Markdown report for an evaluation result."""
    primary = result.get("primary", result)
    lines = [
        "# Analyser evaluation (synthetic labelled cases)",
        "",
        f"- Analyser: {primary.get('name', 'analyser')}",
        f"- Cases: {primary['cases']} "
        f"({primary['correct']} correct)",
        f"- Accuracy: {_fmt(primary['accuracy'])}",
        f"- Macro precision: {_fmt(primary['macro_precision'])}",
        f"- Macro recall: {_fmt(primary['macro_recall'])}",
        f"- Hallucination rate: {_fmt(primary['hallucination_rate'])} "
        f"({primary['hallucinated_cases']} case(s), "
        f"{primary['invented_evidence_ids']} invented evidence ID(s), "
        f"{primary['unsupported_cases']} unsupported claim(s))",
        "- Evidence cited that exists: "
        f"{_fmt(primary['evidence_quality']['cited_exist_rate'])}; "
        "relevance: "
        f"{_fmt(primary['evidence_quality']['relevance_rate'])}; "
        "expected coverage: "
        f"{_fmt(primary['evidence_quality']['expected_coverage'])}",
        f"- Latency ms mean/p50/p95: "
        f"{_fmt(primary['latency_ms']['mean'])}/"
        f"{_fmt(primary['latency_ms']['p50'])}/"
        f"{_fmt(primary['latency_ms']['p95'])}",
        f"- Tracemalloc peak bytes: "
        f"{primary['resources']['tracemalloc_peak_bytes']}; "
        f"RSS delta bytes: {primary['resources']['rss_delta_bytes']}",
        "",
        "| Classification | Precision | Recall | Support | Predicted |",
        "| --- | --- | --- | --- | --- |",
    ]
    for label, metrics in primary["per_classification"].items():
        lines.append(
            f"| {label} | {_fmt(metrics['precision'])} | "
            f"{_fmt(metrics['recall'])} | {metrics['support']} | "
            f"{metrics['predicted']} |"
        )
    comparison = result.get("comparison")
    if comparison:
        lines += [
            "",
            "## Rule fallback vs model",
            "",
            f"- Rule accuracy: "
            f"{_fmt(comparison['rule_fallback']['accuracy'])}; "
            f"model accuracy: {_fmt(comparison['model']['accuracy'])}; "
            f"delta: "
            f"{_fmt(comparison['accuracy_delta_model_minus_rule'])}",
            f"- Rule hallucination rate: "
            f"{_fmt(comparison['rule_fallback']['hallucination_rate'])}; "
            f"model: "
            f"{_fmt(comparison['model']['hallucination_rate'])}",
            "",
            comparison["note"],
        ]
    lines += [
        "",
        "Synthetic labelled cases only; not a real-world detection "
        "claim. Human approval still applies to any response.",
        "",
    ]
    return "\n".join(lines)
