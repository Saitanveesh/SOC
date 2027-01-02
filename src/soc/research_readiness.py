"""Repeatable laboratory experiment workflows (readiness definitions).

Each workflow is an instructor-approved, bounded test definition for
registered laboratory systems. Definitions only: nothing here runs a
test, touches a target, or produces results. Development fixtures
verify software only and are never laboratory results.
"""

from __future__ import annotations

_COMMON_GATES = (
    "instructor approval recorded",
    "registered laboratory system only",
    "network isolation verified before start",
    "emergency stop available",
    "evidence preserved with hashes",
    "ground truth recorded independently",
)

_WORKFLOWS = (
    ("authentication_security", "Authentication security",
     "Failed and successful login behaviour on a registered victim.",
     ("endpoint authentication log", "alert", "incident record")),
    ("endpoint_monitoring", "Endpoint monitoring",
     "Endpoint agent visibility of process, file and service activity.",
     ("endpoint telemetry", "agent health", "detection result")),
    ("network_monitoring", "Network security monitoring",
     "Network sensor visibility of controlled internal traffic.",
     ("network telemetry", "flow records", "detection result")),
    ("file_integrity", "File integrity",
     "Change detection on a registered training document.",
     ("file integrity event", "hash before and after", "alert")),
    ("configuration_change", "Security configuration changes",
     "Detection of an approved configuration change and its drift.",
     ("configuration record", "twin drift result", "alert")),
    ("incident_investigation", "Incident investigation",
     "Analyst investigation using evidence-linked records.",
     ("incident timeline", "evidence references", "decision record")),
    ("defensive_validation", "Defensive control validation",
     "Approved defensive action, then retest of the same scenario.",
     ("recommendation", "authorized response", "retest result")),
    ("monitoring_availability", "Monitoring availability",
     "Behaviour when a monitoring source disconnects and recovers.",
     ("health status", "missing telemetry record", "recovery record")),
    ("state_synchronization", "Infrastructure state synchronization",
     "Digital Twin state compared with independently verified records.",
     ("reference snapshot", "twin state", "accuracy measurement")),
    ("recovery_retest", "Recovery and retesting",
     "Snapshot restoration, service recovery and repeated test.",
     ("recovery record", "recovery time", "retest result")),
)


def list_workflows() -> list[dict]:
    """All readiness workflows with gates and expected evidence."""
    return [
        {
            "id": workflow_id,
            "title": title,
            "objective": objective,
            "expected_evidence": list(evidence),
            "gates": list(_COMMON_GATES),
            "configurations": ["A", "B"],
            "status": "ready_for_laboratory",
            "data_origin": "definition",
            "note": "Definition only. No result exists until the "
                    "workflow runs in the laboratory.",
        }
        for workflow_id, title, objective, evidence in _WORKFLOWS
    ]


def get_workflow(workflow_id: str) -> dict | None:
    for workflow in list_workflows():
        if workflow["id"] == workflow_id:
            return workflow
    return None
