"""AI service layer: local model client plus safe analysis helpers.

This is the only module allowed to import ``http.client``, and it may
only talk to a model running on this machine or the private lab
network. The allowlist is explicit -- loopback, RFC 1918 private
and IPv6 unique-local addresses only. ``ipaddress``'s ``is_private``
is NOT used: it also admits 0.0.0.0, link-local and the TEST-NET /
documentation ranges, none of which is a lab model host. Public
endpoints and ordinary hostnames are refused at construction time,
before any connection is attempted, so lab data cannot be sent to
an external AI service by misconfiguration. Plain HTTP is allowed
only on loopback; a private-network endpoint must use HTTPS, so
lab data is not sent in clear text across the lab LAN.

Everything degrades to the deterministic rule-based analyser from
:mod:`soc.ai.analysis`: no model, a failed model, invalid model
output or AI switched off all still produce a checked result, with a
note saying which path was taken. Model output is untrusted input.
"""

from __future__ import annotations

import http.client
import math
import ipaddress
import ssl
import json
import re
from pathlib import Path
from typing import Any

from .ai.analysis import RuleBasedAnalyser, analyse_with_fallback
from .ai.catalogue import Catalogue, CatalogueError, load_catalogue
from .ai.evaluation import evaluate_predictions

_REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATALOGUE_PATH = _REPO_ROOT / "ai" / "catalogue.example.json"
DEFAULT_CASES_PATH = _REPO_ROOT / "ai" / "labelled-synthetic-cases.json"

# Built-in copy of the approved catalogue shape, used only when the
# catalogue file is not present (for example a packaged install).
_BUILTIN_CATALOGUE = {
    "version": "0.1",
    "mode": "synthetic_only",
    "entries": [
        {
            "id": "SIM-001",
            "name": "Labeled authentication failure event replay",
            "kind": "synthetic_event_replay",
            "expected_signal": "Authentication failure",
            "live_allowed": False,
        },
        {
            "id": "SIM-002",
            "name": "Labeled file change event replay",
            "kind": "synthetic_event_replay",
            "expected_signal": "File integrity event",
            "live_allowed": False,
        },
        {
            "id": "SIM-003",
            "name": "Labeled network alert replay",
            "kind": "synthetic_event_replay",
            "expected_signal": "Network IDS event",
            "live_allowed": False,
        },
    ],
}

_BUILTIN_CASES = [
    {
        "case_id": "CASE-SYN-01",
        "event_types": ["authentication_failure"] * 3,
        "label": "alert",
    },
    {
        "case_id": "CASE-SYN-02",
        "event_types": ["file_integrity_change"],
        "label": "alert",
    },
    {
        "case_id": "CASE-SYN-03",
        "event_types": ["authentication_success", "application_started"],
        "label": "no_alert",
    },
    {
        "case_id": "CASE-SYN-04",
        "event_types": ["authentication_failure", "authentication_success"],
        "label": "no_alert",
    },
    {
        "case_id": "CASE-SYN-05",
        "event_types": ["authentication_failure"] * 4,
        "label": "alert",
    },
    {"case_id": "CASE-SYN-06", "event_types": [], "label": "no_alert"},
]

_ENDPOINT_RE = re.compile(
    r"^(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*)://"
    r"(?P<host>\[[0-9a-fA-F:]+\]|[^/:@?#]+)"
    r"(?::(?P<port>[0-9]{1,5}))?"
    r"(?P<path>/[^?#]*)?$"
)


class ModelEndpointError(ValueError):
    """The configured model endpoint is not a local/private address."""


# Explicit allowlist. Deliberately narrower than is_private:
# 0.0.0.0/:: (unspecified), link-local (169.254.0.0/16, fe80::/10),
# TEST-NET/documentation (192.0.2.0/24, 198.51.100.0/24,
# 203.0.113.0/24, 2001:db8::/32), CGNAT, multicast and reserved
# space are all refused.
_LOOPBACK_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "::1/128"))
_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = 1024 * 1024
MAX_TIMEOUT_SECONDS = 60.0
MAX_ANALYSE_EVENTS = 5000
MAX_EVAL_CASES = 10_000
MAX_EVAL_EVENTS_PER_CASE = 1000


def _check_local_host(host: str) -> tuple[str, bool]:
    """Return (host, is_loopback), or refuse non-local endpoints."""
    if host.lower() == "localhost":
        return "127.0.0.1", True
    text = host[1:-1] if host.startswith("[") else host
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise ModelEndpointError(
            f"model endpoint host {host!r} is a hostname; only "
            "'localhost' or a loopback/private IP address is allowed, "
            "so lab data cannot leave the range"
        ) from None
    if isinstance(address, ipaddress.IPv6Address) \
            and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
        text = str(address)
    if any(address in net for net in _LOOPBACK_NETWORKS
           if address.version == net.version):
        return text, True
    if any(address in net for net in _PRIVATE_NETWORKS
           if address.version == net.version):
        return text, False
    raise ModelEndpointError(
        f"model endpoint {host!r} is not a loopback or RFC 1918 / "
        "unique-local private address; public, unspecified, "
        "link-local and documentation-range addresses are refused"
    )


class LocalHTTPModelClient:
    """POST JSON to a local model server; parse its JSON reply.

    Implements the ``LocalModelClient`` protocol from
    :mod:`soc.ai.analysis`. Construction refuses any endpoint that is
    not loopback/private (explicit allowlist), plain HTTP off
    loopback, and timeouts outside (0, 60] seconds. ``analyse``
    caps the response size and raises on transport errors,
    timeouts, oversized/non-200 replies and non-JSON replies;
    callers are expected to fall back to the rule-based analyser.
    """

    def __init__(self, endpoint: str, timeout: float = 5) -> None:
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise ModelEndpointError("model endpoint must be non-empty text")
        match = _ENDPOINT_RE.match(endpoint.strip())
        if match is None:
            raise ModelEndpointError(
                f"model endpoint {endpoint!r} is not a valid http URL"
            )
        scheme = match.group("scheme").lower()
        if scheme not in ("http", "https"):
            raise ModelEndpointError(
                "model endpoint scheme must be http (loopback only) "
                "or https (private lab network); other schemes are "
                "refused"
            )
        self.host, self.is_loopback = _check_local_host(match.group("host"))
        if scheme == "http" and not self.is_loopback:
            raise ModelEndpointError(
                "plain http is allowed only on loopback; a private "
                "lab-network model endpoint must use https so lab "
                "data is not sent in clear text"
            )
        self.scheme = scheme
        port_text = match.group("port")
        self.port = int(port_text) if port_text else (
            443 if scheme == "https" else 80)
        if not 1 <= self.port <= 65535:
            raise ModelEndpointError(f"model endpoint port {self.port} is invalid")
        self.path = match.group("path") or "/analyse"
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool):
            raise ModelEndpointError("timeout must be a number of seconds")
        if timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
            raise ModelEndpointError(
                "timeout must be more than zero and at most "
                f"{MAX_TIMEOUT_SECONDS:g} seconds")
        self.timeout = float(timeout)
        self.endpoint = endpoint.strip()

    def analyse(self, request: dict) -> dict:
        if not isinstance(request, dict):
            raise RuntimeError("local model request must be an object")
        body = json.dumps(request).encode("utf-8")
        if len(body) > MAX_REQUEST_BYTES:
            raise RuntimeError(
                "local model request exceeded the "
                f"{MAX_REQUEST_BYTES}-byte request cap; refusing to "
                "send an unbounded event dump to the model")
        if self.scheme == "https":
            connection = http.client.HTTPSConnection(
                self.host, self.port, timeout=self.timeout,
                context=ssl.create_default_context(),
            )
        else:
            connection = http.client.HTTPConnection(
                self.host, self.port, timeout=self.timeout
            )
        try:
            connection.request(
                "POST",
                self.path,
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            response = connection.getresponse()
            status = response.status
            getheader = getattr(response, "getheader", None)
            content_type = (getheader("Content-Type") or ""
                            if callable(getheader) else "")
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise RuntimeError(
                    "local model reply exceeded the "
                    f"{MAX_RESPONSE_BYTES}-byte response cap")
        except RuntimeError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            # Includes TLS failures and malformed HTTP replies
            # (BadStatusLine etc. are not OSError subclasses).
            raise RuntimeError(f"local model request failed: {exc}") from None
        finally:
            connection.close()
        if status != 200:
            # Redirects are refused, never followed: a redirect
            # could point lab data at a non-allowlisted host.
            raise RuntimeError(
                f"local model returned HTTP {status}, not 200"
            )
        if content_type and "json" not in content_type.lower():
            raise RuntimeError(
                "local model reply Content-Type "
                f"{content_type!r} is not JSON; refusing to parse it"
            )
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RuntimeError("local model reply was not valid JSON") from None
        if isinstance(data, dict) and isinstance(data.get("analysis"), dict):
            return data["analysis"]
        if not isinstance(data, dict):
            raise RuntimeError("local model reply was not a JSON object")
        return data


def _load_catalogue(catalogue_path: str | Path | None) -> Catalogue:
    path = Path(catalogue_path) if catalogue_path else DEFAULT_CATALOGUE_PATH
    if path.exists():
        return load_catalogue(path)
    if catalogue_path:
        raise CatalogueError([f"catalogue file not found: {path}"])
    return Catalogue(_BUILTIN_CATALOGUE)


def analyse_events(
    store: Any,
    *,
    instance_id: str,
    exercise_id: str,
    model_client: Any = None,
    ai_enabled: bool = True,
    catalogue_path: str | Path | None = None,
    limit: int = 1000,
) -> dict:
    """Analyse stored events for one exercise, safely.

    Evidence IDs in any model output are validated against the event
    store; output citing unknown evidence (or failing any other
    validation) is discarded and the rule-based result is used, with
    the reason recorded in ``notes``/``model_errors``.
    """
    if (isinstance(limit, bool) or not isinstance(limit, int)
            or not 1 <= limit <= MAX_ANALYSE_EVENTS):
        raise ValueError(
            f"limit must be a whole number from 1 to "
            f"{MAX_ANALYSE_EVENTS}")
    events = store.query(
        instance_id=instance_id, exercise_id=exercise_id, limit=limit
    )
    catalogue = _load_catalogue(catalogue_path)
    notes: list[str] = []
    if not ai_enabled:
        result = {
            "source": "rule_based",
            "analysis": RuleBasedAnalyser().analyse(events),
            "model_errors": [],
        }
        notes.append("AI is disabled; rule-based analysis only.")
    elif model_client is None:
        result = analyse_with_fallback(events, catalogue=catalogue)
        notes.append(
            "No local model is configured; rule-based analysis only."
        )
    else:
        result = analyse_with_fallback(
            events, catalogue=catalogue, model_client=model_client
        )
        if result["source"] != "model":
            notes.append(
                "Model output was unavailable or invalid; "
                "fell back to rule-based analysis."
            )
    # Defence in depth: every cited evidence ID must exist in the
    # store, not merely in the slice of events handed to the model.
    cited = result["analysis"].get("evidence_event_ids", [])
    if not isinstance(cited, list):
        cited = [cited]
    unknown = [
        event_id
        for event_id in cited
        if not isinstance(event_id, str)
        or store.get_event(event_id) is None
    ]
    if unknown:
        result = {
            "source": "rule_based",
            "analysis": RuleBasedAnalyser().analyse(events),
            "model_errors": [
                f"evidence_event_ids: {event_id!r} is not in the event store"
                for event_id in unknown
            ],
        }
        notes.append(
            "Analysis cited evidence that is not in the store; "
            "fell back to rule-based analysis."
        )
    return {
        "instance_id": instance_id,
        "exercise_id": exercise_id,
        "event_count": len(events),
        "ai_enabled": bool(ai_enabled),
        "source": result["source"],
        "analysis": result["analysis"],
        "model_errors": result["model_errors"],
        "notes": notes,
        # Honest labelling: only claim synthetic when every event
        # analysed is marked synthetic. Lab records must never be
        # reported as synthetic (or vice versa) by default.
        "synthetic_only": bool(events) and all(
            isinstance(e, dict) and e.get("synthetic") is True
            for e in events),
        "synthetic_event_count": sum(
            1 for e in events
            if isinstance(e, dict) and e.get("synthetic") is True),
    }


_SEVERITY_PRIORITY = {
    "critical": "P1",
    "high": "P2",
    "medium": "P3",
    "low": "P4",
    "info": "P5",
}
_CATEGORY_KEYWORDS = (
    ("authentication", ("auth", "login", "password", "credential")),
    ("network", ("network", "dns", "http", "scan", "connection", "traffic")),
    ("file_integrity", ("file", "integrity", "registry")),
    ("malware", ("malware", "virus", "trojan", "ransom")),
    ("process", ("process", "execution", "powershell", "command")),
)


def _rule_classification(alert: dict) -> dict:
    text = " ".join(
        str(alert.get(field, ""))
        for field in ("title", "summary", "event_type", "source")
    ).lower()
    category = "other"
    for name, keywords in _CATEGORY_KEYWORDS:
        if any(keyword in text for keyword in keywords):
            category = name
            break
    severity = str(alert.get("severity") or "info").lower()
    if severity not in _SEVERITY_PRIORITY:
        severity = "info"
    return {
        "category": category,
        "severity": severity,
        "priority": _SEVERITY_PRIORITY[severity],
        "source": "rule_based",
    }


def _rule_recommendations(alert: dict, classification: dict) -> list[str]:
    steps = [
        "Confirm the alert belongs to the approved exercise.",
        "Check the cited evidence events before acting.",
    ]
    if classification.get("category") == "authentication":
        steps.append("Check whether any login succeeded after the failures.")
    if classification.get("category") == "network":
        steps.append("Compare with victim endpoint events for the same period.")
    if alert.get("severity") in ("high", "critical"):
        steps.append("Open an incident and assign an analyst.")
    steps.append("Ask a human to approve any response before acting.")
    return steps


def classify_and_recommend(alert: dict) -> dict:
    """Classify one alert and suggest next steps (never executes)."""
    if not isinstance(alert, dict):
        raise ValueError("alert must be an object")
    classification: Any = None
    recommendations: Any = None
    source = "rule_based"
    automation_error: str | None = None
    try:
        from . import automation  # part A module; may not exist yet
    except ImportError:
        automation = None  # type: ignore[assignment]
    if automation is not None:
        try:
            classification = automation.classify_alert(alert)
            recommendations = automation.recommendations_for(alert)
            source = "automation"
        except Exception as exc:
            # Never silent: the caller sees that automation failed
            # and rule-based output was substituted.
            automation_error = f"{type(exc).__name__}: {exc}"
            classification = None
            recommendations = None
    if not isinstance(classification, dict):
        classification = _rule_classification(alert)
        source = "rule_based"
    if isinstance(recommendations, list):
        cleaned = []
        for item in recommendations[:50]:
            if isinstance(item, str):
                text = item.strip()
            elif isinstance(item, dict):
                text = str(
                    item.get("title") or item.get("recommendation")
                    or item.get("action") or item.get("detail") or ""
                ).strip()
            else:
                continue
            if text:
                cleaned.append(text[:500])
        recommendations = cleaned
    if not isinstance(recommendations, list) or not recommendations:
        recommendations = _rule_recommendations(alert, classification)
        if source == "automation":
            source = "automation+rule_based"
    return {
        "alert_id": alert.get("alert_id") or alert.get("event_id"),
        "classification": classification,
        "recommendations": recommendations,
        "source": source,
        "automation_error": automation_error,
    }


def evaluate(cases_path: str | Path | None = None) -> dict:
    """Score the rule-based analyser on labelled synthetic cases."""
    path = Path(cases_path) if cases_path else DEFAULT_CASES_PATH
    cases: list[dict] = _BUILTIN_CASES
    source = "built_in_synthetic"
    if path.exists():
        # A present-but-malformed cases file is an error, never a
        # silent fall-back to the built-in cases (which would
        # report metrics for data the operator did not supply).
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(
                f"labelled cases file {path} is unreadable: {exc}"
            ) from None
        loaded = data.get("cases") if isinstance(data, dict) else data
        if not isinstance(loaded, list) or not loaded:
            raise ValueError(
                f"labelled cases file {path} contains no cases list")
        if len(loaded) > MAX_EVAL_CASES:
            raise ValueError(
                f"labelled cases file has more than {MAX_EVAL_CASES} "
                "cases")
        cases = loaded
        source = str(path)
    elif cases_path:
        raise ValueError(f"labelled cases file not found: {path}")
    for index, case in enumerate(cases):
        if not isinstance(case, dict):
            raise ValueError(f"cases[{index}] must be an object")
        if case.get("label") not in ("alert", "no_alert"):
            raise ValueError(
                f"cases[{index}].label must be 'alert' or 'no_alert'")
        event_types = case.get("event_types", [])
        if (not isinstance(event_types, list)
                or len(event_types) > MAX_EVAL_EVENTS_PER_CASE
                or not all(isinstance(t, str) for t in event_types)):
            raise ValueError(
                f"cases[{index}].event_types must be a list of at "
                f"most {MAX_EVAL_EVENTS_PER_CASE} event-type texts")
    analyser = RuleBasedAnalyser()
    scored = []
    for case in cases:
        events = [
            {
                "event_id": f"{case.get('case_id', 'CASE')}-EVT-{index}",
                "kind": "endpoint_event",
                "event_type": event_type,
                "severity": "info",
            }
            for index, event_type in enumerate(case.get("event_types", []))
        ]
        analysis = analyser.analyse(events)
        prediction = (
            "alert"
            if analysis["severity"] in ("medium", "high", "critical")
            else "no_alert"
        )
        scored.append(
            {
                "case_id": case.get("case_id"),
                "label": case.get("label"),
                "prediction": prediction,
            }
        )
    metrics = evaluate_predictions(scored)
    # Undefined rates are explicit: precision has no denominator
    # when nothing was predicted as an alert, recall none when no
    # case is labelled alert. None alone is too easy to render
    # as 0% or 100% downstream.
    predicted_alerts = metrics["true_positives"] + metrics["false_alerts"]
    actual_alerts = metrics["true_positives"] + metrics["missed_alerts"]
    metrics = {
        **metrics,
        "precision_defined": predicted_alerts > 0,
        "precision_undefined_reason": (
            None if predicted_alerts else
            "precision is undefined: no case was predicted as an "
            "alert, so there is no denominator"),
        "recall_defined": actual_alerts > 0,
        "recall_undefined_reason": (
            None if actual_alerts else
            "recall is undefined: no case is labelled alert, so "
            "there is no denominator"),
        "predicted_alerts": predicted_alerts,
        "actual_alerts": actual_alerts,
    }
    return {
        **metrics,
        "source": source,
        "analyser": "rule_based",
        "note": (
            "Synthetic labelled cases only; these numbers say nothing "
            "about real attack detection."
        ),
    }


def simulation_suggestions(
    catalogue_path: str | Path | None = None,
) -> list[dict]:
    """Approved catalogue entries only; nothing live is suggested."""
    catalogue = _load_catalogue(catalogue_path)
    suggestions = []
    for entry_id in catalogue.ids():
        entry = catalogue.get(entry_id)
        if entry is not None and entry.get("live_allowed") is False:
            suggestions.append(entry)
    return suggestions


def twin_context_pack(entity_id: str, graph, evidence_ids=()) -> dict:
    """Evidence-grounded twin context for optional AI analysis.

    Contains only recorded graph neighbourhood and evidence IDs.
    The core twin works without this; no execution privilege is
    granted to any model consuming the pack.
    """
    neighbourhood = graph.neighbours(entity_id, depth=2, limit=100)
    return {
        "entity_id": entity_id,
        "neighbourhood": neighbourhood,
        "evidence_ids": [str(e) for e in list(evidence_ids)[:200]],
        "provenance": "recorded twin state; inferred relationships "
                      "remain labelled inferred",
        "execution": "none: analysis only, human authorization "
                     "required for any action",
    }


def rank_recommendations(recommendations) -> list[dict]:
    """Rank defensive recommendations with explanation/confidence.

    Deterministic rule-based ranking (severity weight x confidence);
    works with no AI model. Each item keeps its evidence and the
    human-approval requirement.
    """
    weights = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    ranked = []
    for rec in list(recommendations or [])[:1000]:
        if not isinstance(rec, dict):
            continue
        severity = str(rec.get("severity") or "medium").lower()
        confidence = rec.get("confidence")
        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            confidence = 0.5
        if isinstance(rec.get("confidence"), bool) \
                or not math.isfinite(confidence):
            # NaN previously clamped to 1.0 (full confidence).
            confidence = 0.5
        confidence = max(0.0, min(1.0, confidence))
        score = weights.get(severity, 2) * confidence
        ranked.append({
            **rec,
            "confidence": confidence,
            "rank_score": round(score, 4),
            "explanation": (
                f"severity {severity} x confidence {confidence:.2f}"),
            "approval_required": True,
            "execution": "manual/recorded only",
        })
    ranked.sort(key=lambda r: (-r["rank_score"],
                               str(r.get("title") or "")))
    return ranked
