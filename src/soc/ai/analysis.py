"""Synthetic event analysis: rule-based fallback plus a model interface.

The rule-based analyser always works, needs no model and no network,
and is the baseline any future local model must beat. A local model
can be plugged in through ``LocalModelClient`` later, once hardware is
assessed; no model is selected yet and this package makes no network
calls. Model output is untrusted: ``validate_ai_output`` rejects
unknown fields, unknown catalogue IDs, invented evidence IDs and any
command-like field before the output may be shown as a suggestion.
When a model is absent, fails or produces invalid output,
``analyse_with_fallback`` quietly uses the rule-based result instead.
"""

from __future__ import annotations

from typing import Any, Protocol

from ..monitoring import SEVERITIES
from .catalogue import Catalogue

OUTPUT_FIELDS = {
    "summary",
    "severity",
    "confidence",
    "evidence_event_ids",
    "catalogue_id",
    "recommended_next_steps",
    "uncertainty",
}
# Field names that must never appear in AI output. The AI suggests;
# it never issues commands, picks targets or supplies payloads.
FORBIDDEN_FIELDS = {
    "command",
    "commands",
    "shell",
    "script",
    "payload",
    "target",
    "target_address",
    "exploit",
    "credentials",
    "password",
}


class LocalModelClient(Protocol):
    """Interface for a future local (offline) model. No implementation yet.

    Implementations must run entirely on local hardware, must not make
    network calls, and must return the structured output shape checked
    by ``validate_ai_output``.
    """

    def analyse(self, request: dict) -> dict:
        """Return a structured analysis for synthetic events."""
        ...


def validate_ai_output(
    output: Any,
    *,
    catalogue: Catalogue,
    known_event_ids: set[str],
) -> list[str]:
    """Return plain-English problems with one structured AI output."""
    if not isinstance(output, dict):
        return ["output: must be a JSON object"]
    errors: list[str] = []
    for key in sorted(set(output) & FORBIDDEN_FIELDS):
        errors.append(
            f"{key}: forbidden field; AI output may not contain commands, "
            "targets or payloads"
        )
    for key in sorted(set(output) - OUTPUT_FIELDS - FORBIDDEN_FIELDS):
        errors.append(f"{key}: unknown field")
    for key in sorted(OUTPUT_FIELDS - set(output)):
        errors.append(f"{key}: field is missing")

    summary = output.get("summary")
    if "summary" in output and (
        not isinstance(summary, str) or not summary.strip()
    ):
        errors.append("summary: must be non-empty text")
    if "severity" in output and output["severity"] not in SEVERITIES:
        errors.append(f"severity: must be one of {', '.join(SEVERITIES)}")
    confidence = output.get("confidence")
    if "confidence" in output and (
        not isinstance(confidence, (int, float))
        or isinstance(confidence, bool)
        or not 0.0 <= confidence <= 1.0
    ):
        errors.append("confidence: must be a number from 0 to 1")
    evidence = output.get("evidence_event_ids")
    if "evidence_event_ids" in output:
        if not isinstance(evidence, list) or not all(
            isinstance(item, str) for item in evidence
        ):
            errors.append("evidence_event_ids: must be a list of event ID texts")
        else:
            for event_id in evidence:
                if event_id not in known_event_ids:
                    errors.append(
                        f"evidence_event_ids: {event_id!r} is not a known "
                        "event; summaries may only cite real evidence"
                    )
    catalogue_id = output.get("catalogue_id")
    if "catalogue_id" in output and catalogue_id is not None:
        if catalogue_id not in catalogue:
            errors.append(
                f"catalogue_id: {catalogue_id!r} is not in the approved "
                f"catalogue; known IDs: {', '.join(catalogue.ids())}"
            )
    steps = output.get("recommended_next_steps")
    if "recommended_next_steps" in output and (
        not isinstance(steps, list)
        or not all(isinstance(step, str) and step.strip() for step in steps)
    ):
        errors.append("recommended_next_steps: must be a list of text steps")
    uncertainty = output.get("uncertainty")
    if "uncertainty" in output and not isinstance(uncertainty, str):
        errors.append("uncertainty: must be text (empty only if fully certain)")
    return errors


def _event_ids(events: list[dict]) -> list[str]:
    return [e["event_id"] for e in events if isinstance(e.get("event_id"), str)]


class RuleBasedAnalyser:
    """Deterministic baseline analyser for synthetic events.

    Simple, explainable rules over the monitoring record shapes. This
    is the fallback that keeps working with no AI model at all.
    """

    def analyse(self, events: list[dict]) -> dict:
        auth_failures = [
            e for e in events if e.get("event_type") == "authentication_failure"
        ]
        file_changes = [
            e for e in events if e.get("event_type") == "file_integrity_change"
        ]
        network_alerts = [
            e
            for e in events
            if e.get("kind") == "network_event"
            and e.get("severity") in ("medium", "high", "critical")
        ]

        if len(auth_failures) >= 3:
            return {
                "summary": (
                    f"{len(auth_failures)} authentication failures in the "
                    "synthetic events; this matches the labelled "
                    "authentication-failure replay."
                ),
                "severity": "high",
                "confidence": 0.9,
                "evidence_event_ids": _event_ids(auth_failures),
                "catalogue_id": "SIM-001",
                "recommended_next_steps": [
                    "Confirm the failures belong to the approved exercise.",
                    "Check whether any login succeeded afterwards.",
                    "Ask a human to approve any response before acting.",
                ],
                "uncertainty": "",
            }
        if file_changes:
            return {
                "summary": (
                    f"{len(file_changes)} file integrity change(s) in the "
                    "synthetic events."
                ),
                "severity": "medium",
                "confidence": 0.8,
                "evidence_event_ids": _event_ids(file_changes),
                "catalogue_id": "SIM-002",
                "recommended_next_steps": [
                    "Compare the changed file with the clean snapshot.",
                    "Ask a human to approve any response before acting.",
                ],
                "uncertainty": "",
            }
        if network_alerts:
            return {
                "summary": (
                    f"{len(network_alerts)} network event(s) at medium "
                    "severity or above in the synthetic events."
                ),
                "severity": "medium",
                "confidence": 0.75,
                "evidence_event_ids": _event_ids(network_alerts),
                "catalogue_id": "SIM-003",
                "recommended_next_steps": [
                    "Compare network events with victim endpoint events.",
                    "Ask a human to approve any response before acting.",
                ],
                "uncertainty": "",
            }
        if not events:
            return {
                "summary": "No events were provided, so nothing can be concluded.",
                "severity": "info",
                "confidence": 0.0,
                "evidence_event_ids": [],
                "catalogue_id": None,
                "recommended_next_steps": [
                    "Check monitoring health before drawing conclusions."
                ],
                "uncertainty": "Evidence is missing: the event list is empty.",
            }
        return {
            "summary": "No rule matched the synthetic events.",
            "severity": "info",
            "confidence": 0.6,
            "evidence_event_ids": _event_ids(events),
            "catalogue_id": None,
            "recommended_next_steps": ["Continue manual investigation."],
            "uncertainty": "Rules only cover the labelled synthetic patterns.",
        }


def analyse_with_fallback(
    events: list[dict],
    *,
    catalogue: Catalogue,
    model_client: LocalModelClient | None = None,
) -> dict:
    """Analyse synthetic events, preferring a valid model result.

    Returns {"source": "model"|"rule_based", "analysis": {...},
    "model_errors": [...]}. Any model failure or invalid output falls
    back to the rule-based analyser; the core never depends on AI.
    """
    fallback = RuleBasedAnalyser().analyse(events)
    if model_client is None:
        return {"source": "rule_based", "analysis": fallback, "model_errors": []}
    known_ids = set(_event_ids(events))
    try:
        output = model_client.analyse(
            {"events": events, "catalogue_ids": catalogue.ids()}
        )
    except Exception as exc:  # model failure must not break the core
        return {
            "source": "rule_based",
            "analysis": fallback,
            "model_errors": [f"model failed: {exc}"],
        }
    errors = validate_ai_output(
        output, catalogue=catalogue, known_event_ids=known_ids
    )
    if errors:
        return {
            "source": "rule_based",
            "analysis": fallback,
            "model_errors": errors,
        }
    return {"source": "model", "analysis": output, "model_errors": []}
