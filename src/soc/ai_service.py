"""AI service layer: local model client plus safe analysis helpers.

This is the only module allowed to import ``http.client``, and it may
only talk to a model running on this machine or the private lab
network. Public endpoints and ordinary hostnames are refused at
construction time, before any connection is attempted, so lab data
cannot be sent to an external AI service by misconfiguration.

Everything degrades to the deterministic rule-based analyser from
:mod:`soc.ai.analysis`: no model, a failed model, invalid model
output or AI switched off all still produce a checked result, with a
note saying which path was taken. Model output is untrusted input.
"""

from __future__ import annotations

import http.client
import ipaddress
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


def _check_local_host(host: str) -> str:
    """Return the host to connect to, or refuse non-local endpoints."""
    if host.lower() == "localhost":
        return "127.0.0.1"
    text = host[1:-1] if host.startswith("[") else host
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise ModelEndpointError(
            f"model endpoint host {host!r} is a hostname; only "
            "'localhost' or a loopback/private IP address is allowed, "
            "so lab data cannot leave the range"
        ) from None
    if not (address.is_loopback or address.is_private):
        raise ModelEndpointError(
            f"model endpoint {host!r} is a public address; only "
            "loopback or private lab addresses are allowed"
        )
    return text


class LocalHTTPModelClient:
    """POST JSON to a local model server; parse its JSON reply.

    Implements the ``LocalModelClient`` protocol from
    :mod:`soc.ai.analysis`. Construction refuses any endpoint that is
    not loopback/private. ``analyse`` raises on transport errors,
    timeouts, non-200 replies and non-JSON replies; callers are
    expected to fall back to the rule-based analyser.
    """

    def __init__(self, endpoint: str, timeout: float = 5) -> None:
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise ModelEndpointError("model endpoint must be non-empty text")
        match = _ENDPOINT_RE.match(endpoint.strip())
        if match is None:
            raise ModelEndpointError(
                f"model endpoint {endpoint!r} is not a valid http URL"
            )
        if match.group("scheme").lower() != "http":
            raise ModelEndpointError(
                "model endpoint must use plain http on the local/lab "
                "network; other schemes are refused"
            )
        self.host = _check_local_host(match.group("host"))
        port_text = match.group("port")
        self.port = int(port_text) if port_text else 80
        if not 1 <= self.port <= 65535:
            raise ModelEndpointError(f"model endpoint port {self.port} is invalid")
        self.path = match.group("path") or "/analyse"
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool):
            raise ModelEndpointError("timeout must be a number of seconds")
        if timeout <= 0:
            raise ModelEndpointError("timeout must be more than zero seconds")
        self.timeout = float(timeout)
        self.endpoint = endpoint.strip()

    def analyse(self, request: dict) -> dict:
        body = json.dumps(request).encode("utf-8")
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
            raw = response.read()
        except OSError as exc:
            raise RuntimeError(f"local model request failed: {exc}") from None
        finally:
            connection.close()
        if response.status != 200:
            raise RuntimeError(
                f"local model returned HTTP {response.status}, not 200"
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
    unknown = [
        event_id
        for event_id in cited
        if isinstance(event_id, str) and store.get_event(event_id) is None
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
        "synthetic_only": True,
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
    severity = alert.get("severity", "info")
    return {
        "category": category,
        "severity": severity,
        "priority": _SEVERITY_PRIORITY.get(severity, "P5"),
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
    try:
        from . import automation  # part A module; may not exist yet
    except ImportError:
        automation = None  # type: ignore[assignment]
    if automation is not None:
        try:
            classification = automation.classify_alert(alert)
            recommendations = automation.recommendations_for(alert)
            source = "automation"
        except Exception:
            classification = None
            recommendations = None
    if not isinstance(classification, dict):
        classification = _rule_classification(alert)
        source = "rule_based"
    if not isinstance(recommendations, list) or not all(
        isinstance(item, str) for item in recommendations
    ):
        recommendations = _rule_recommendations(alert, classification)
        if source == "automation":
            source = "automation+rule_based"
    return {
        "alert_id": alert.get("alert_id") or alert.get("event_id"),
        "classification": classification,
        "recommendations": recommendations,
        "source": source,
    }


def evaluate(cases_path: str | Path | None = None) -> dict:
    """Score the rule-based analyser on labelled synthetic cases."""
    path = Path(cases_path) if cases_path else DEFAULT_CASES_PATH
    cases: list[dict] = _BUILTIN_CASES
    source = "built_in_synthetic"
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        loaded = data.get("cases") if isinstance(data, dict) else data
        if isinstance(loaded, list) and loaded:
            cases = loaded
            source = str(path)
    elif cases_path:
        raise ValueError(f"labelled cases file not found: {path}")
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
