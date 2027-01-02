"""Faculty tools: students, assignments, rubric results and reports.

A faculty member keeps a class list, assigns a non-destructive
exercise pack to a class group or to named students, records rubric
scores after the exercise, and reads class or student reports as
data, Markdown or CSV. Student records can be linked to platform
login accounts with the ``student`` role when a platform object and
a password are supplied; otherwise the record is kept on its own
(for example after a bulk CSV import, before accounts are issued).

Authorization is decided by the caller (the API layer) using the
helper functions here: only ``faculty`` and ``admin`` manage, a
student may view only their own record. This module never checks
who is calling; it only answers the helper questions.

Everything is local and offline, standard library only. All data in
tests and examples is fictional.
"""

from __future__ import annotations

import csv
import io
import json
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MANAGER_ROLES = ("faculty", "admin")

# Default rubric, 100 points in total. Assignments may supply their
# own list of {"criterion": ..., "max_points": ...} instead.
DEFAULT_RUBRIC = (
    {"criterion": "detection", "max_points": 25},
    {"criterion": "investigation", "max_points": 25},
    {"criterion": "remediation", "max_points": 20},
    {"criterion": "report", "max_points": 20},
    {"criterion": "time", "max_points": 10},
)

_USERNAME = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_MAX_TEXT = 2000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS faculty_students (
    username TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    class_group TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS faculty_assignments (
    assignment_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    exercise_pack_id TEXT NOT NULL,
    class_group TEXT NOT NULL DEFAULT '',
    student_usernames_json TEXT NOT NULL DEFAULT '[]',
    due_at TEXT,
    rubric_json TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS faculty_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assignment_id TEXT NOT NULL,
    student_username TEXT NOT NULL,
    scores_json TEXT NOT NULL,
    total REAL NOT NULL,
    max_total REAL NOT NULL,
    assessor TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    exercise_id TEXT NOT NULL DEFAULT '',
    recorded_at TEXT NOT NULL,
    UNIQUE (assignment_id, student_username)
);
CREATE INDEX IF NOT EXISTS idx_faculty_results_student
    ON faculty_results (student_username);
CREATE INDEX IF NOT EXISTS idx_faculty_results_assignment
    ON faculty_results (assignment_id);
CREATE TABLE IF NOT EXISTS faculty_training_assignments (
    assignment_id TEXT PRIMARY KEY,
    track_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    difficulty TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'individual',
    groups_json TEXT NOT NULL DEFAULT '[]',
    objectives_json TEXT NOT NULL DEFAULT '[]',
    exercise_id TEXT NOT NULL DEFAULT '',
    replay_ref_json TEXT NOT NULL DEFAULT 'null',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS faculty_evidence (
    submission_id TEXT PRIMARY KEY,
    assignment_id TEXT NOT NULL,
    student_username TEXT NOT NULL,
    group_id TEXT NOT NULL DEFAULT '',
    evidence_type TEXT NOT NULL DEFAULT 'note',
    title TEXT NOT NULL,
    reference TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    review_state TEXT NOT NULL DEFAULT 'submitted',
    reviewer TEXT NOT NULL DEFAULT '',
    review_notes TEXT NOT NULL DEFAULT '',
    submitted_at TEXT NOT NULL,
    reviewed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_faculty_evidence_student
    ON faculty_evidence (student_username);
CREATE INDEX IF NOT EXISTS idx_faculty_evidence_assignment
    ON faculty_evidence (assignment_id);
CREATE TABLE IF NOT EXISTS faculty_evaluations (
    assignment_id TEXT NOT NULL,
    student_username TEXT NOT NULL,
    true_detections INTEGER NOT NULL DEFAULT 0,
    missed_detections INTEGER NOT NULL DEFAULT 0,
    false_alarms INTEGER NOT NULL DEFAULT 0,
    detection_json TEXT NOT NULL,
    response_time_seconds REAL,
    target_response_seconds REAL,
    response_json TEXT NOT NULL,
    evaluator TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    exercise_id TEXT NOT NULL DEFAULT '',
    replay_ref_json TEXT NOT NULL DEFAULT 'null',
    evaluated_at TEXT NOT NULL,
    PRIMARY KEY (assignment_id, student_username)
);
"""


# -- authorization helpers (enforced by the caller) ---------------------


def can_manage(actor_role: Any) -> bool:
    """True when the role may manage students, assignments, results."""
    return actor_role in MANAGER_ROLES


def can_view_student(
    actor_role: Any, actor_username: Any, student_username: Any
) -> bool:
    """True for faculty/admin, or a student viewing their own record."""
    if can_manage(actor_role):
        return True
    return (
        actor_role == "student"
        and isinstance(actor_username, str)
        and actor_username != ""
        and actor_username == student_username
    )


def can_view_class(actor_role: Any) -> bool:
    """Class-wide reports are for faculty/admin only."""
    return can_manage(actor_role)


# -- small validation helpers --------------------------------------------


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _text(value: Any, field: str, *, required: bool = True) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    value = value.strip()
    if required and not value:
        raise ValueError(f"{field} must not be empty")
    if len(value) > _MAX_TEXT:
        raise ValueError(f"{field} is too long (over {_MAX_TEXT} characters)")
    return value


def _username(value: Any) -> str:
    value = _text(value, "username")
    if not _USERNAME.match(value):
        raise ValueError(
            "username may use letters, digits, dots, dashes and "
            "underscores (up to 64 characters)"
        )
    return value


def _clean_rubric(rubric: Any) -> list[dict]:
    if rubric is None:
        return [dict(item) for item in DEFAULT_RUBRIC]
    if not isinstance(rubric, (list, tuple)) or not rubric:
        raise ValueError("rubric must be a non-empty list of criteria")
    cleaned: list[dict] = []
    seen: set[str] = set()
    for item in rubric:
        if not isinstance(item, dict):
            raise ValueError(
                "each rubric item must be an object with criterion "
                "and max_points"
            )
        criterion = _text(item.get("criterion"), "criterion")
        if criterion in seen:
            raise ValueError(f"rubric criterion {criterion!r} is repeated")
        seen.add(criterion)
        max_points = item.get("max_points")
        if (
            isinstance(max_points, bool)
            or not isinstance(max_points, (int, float))
            or not 0 < max_points <= 1000
        ):
            raise ValueError(
                f"max_points for {criterion!r} must be a number "
                "above 0 and at most 1000"
            )
        cleaned.append(
            {"criterion": criterion, "max_points": max_points}
        )
    return cleaned


def _clean_due_at(value: Any) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str):
        try:
            moment = datetime.fromisoformat(value.strip())
        except ValueError:
            raise ValueError(
                "due_at must be an ISO date or datetime, "
                "for example 2027-02-01 or 2027-02-01T17:00:00+00:00"
            ) from None
    else:
        raise ValueError("due_at must be an ISO date or datetime")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.isoformat()


def _number(value: Any) -> float:
    return int(value) if float(value).is_integer() else round(float(value), 2)


def _csv_safe(value):
    text = str(value or "")
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


# -- learning tracks ---------------------------------------------------------
#
# Seven role tracks. Each has objectives, three modules (one per
# difficulty level) and investigation tasks. Every task carries
# teaching notes -- why it matters, how to approach it, what
# evidence to collect and how to respond -- so a student learns the
# reasoning, not only the clicks. All work stays inside the lab:
# preapproved benign simulations, replay and faculty-approved
# exercises only. The red-team track teaches authorised assessment
# planning and detection validation; it contains no exploit,
# persistence or evasion instructions.

DIFFICULTY_LEVELS = ("foundation", "intermediate", "advanced")
ASSIGNMENT_MODES = ("individual", "group")
REVIEW_STATES = ("submitted", "under_review", "accepted",
                 "needs_revision", "rejected")
# Faculty review flow: a submission is picked up, then decided.
# needs_revision/rejected are terminal for that record; the student
# submits a new evidence record instead of editing history.
_REVIEW_TRANSITIONS = {
    "submitted": ("under_review", "accepted", "needs_revision",
                  "rejected"),
    "under_review": ("accepted", "needs_revision", "rejected"),
    "accepted": (),
    "needs_revision": (),
    "rejected": (),
}
EVIDENCE_TYPES = ("note", "log_excerpt", "screenshot_reference",
                  "report", "timeline", "query", "other")


def _task(task_id, title, prompt, why, how, evidence, response):
    return {
        "task_id": task_id, "title": title, "prompt": prompt,
        "teaching_notes": {
            "why": why, "how": how,
            "evidence": list(evidence), "response": response,
        },
        "expected_evidence": list(evidence),
    }


def _module(module_id, title, level, objectives, tasks):
    return {
        "module_id": module_id, "title": title, "level": level,
        "objectives": list(objectives), "tasks": list(tasks),
    }


def _track(track_id, title, role, description, objectives, modules):
    return {
        "track_id": track_id, "title": title, "role": role,
        "description": description, "objectives": list(objectives),
        "difficulty_levels": list(DIFFICULTY_LEVELS),
        "modules": list(modules),
    }


LEARNING_TRACKS = (
    _track(
        "soc-analyst", "SOC Analyst", "soc_analyst",
        "Triage alerts, separate real incidents from noise and "
        "write a clear first report.",
        ["Triage an alert queue by severity and confidence",
         "Correlate endpoint and network evidence for one incident",
         "Escalate with a timeline another analyst can act on"],
        [
            _module("soc-foundation", "Alert triage basics",
                    "foundation",
                    ["Read an alert and find its evidence",
                     "Tell a repeated-failure pattern from one typo"],
                    [_task(
                        "soc-f1", "Repeated failed logons",
                        "Review the failed-logon exercise alerts and "
                        "decide whether they are one incident.",
                        "Password guessing and a forgotten password "
                        "look alike at first; the pattern over time "
                        "and across accounts is what separates them.",
                        "Group failures by account and source, check "
                        "whether any logon then succeeded, and note "
                        "the first and last timestamps before "
                        "deciding.",
                        ["alert ids reviewed", "per-account failure "
                         "counts", "any successful logon after the "
                         "failures"],
                        "Escalate as one incident if failures span "
                        "accounts or end in a success; otherwise "
                        "close with the benign explanation recorded.")]),
            _module("soc-intermediate", "Correlation and scoping",
                    "intermediate",
                    ["Join endpoint, DNS and HTTP evidence",
                     "State which roles are affected and which are not"],
                    [_task(
                        "soc-i1", "Scope the affected roles",
                        "For a correlated network+endpoint alert, list "
                        "affected and unaffected roles with proof.",
                        "An unscoped incident wastes response effort "
                        "and can miss the one host that matters.",
                        "Start from the alert evidence, pivot on "
                        "timestamps and role names, and record a "
                        "negative check for each role you clear.",
                        ["timeline with timestamps", "affected role "
                         "list", "negative checks for cleared roles"],
                        "Hand over the scoped list; do not claim a "
                        "role is clean without the check that shows it.")]),
            _module("soc-advanced", "Detection quality review",
                    "advanced",
                    ["Measure false positives on labelled replay",
                     "Propose a rule change with evidence"],
                    [_task(
                        "soc-a1", "Tune without going blind",
                        "Using labelled replay results, propose one "
                        "threshold change and predict its effect.",
                        "Raising a threshold cuts noise but can hide "
                        "slow attacks; the trade-off must be measured, "
                        "not felt.",
                        "Compare precision and recall before/after on "
                        "the same labelled dataset and state what "
                        "would be missed.",
                        ["before/after precision and recall",
                         "dataset label (lab or synthetic)",
                         "examples that change outcome"],
                        "Recommend the change only with both numbers; "
                        "faculty approves any live rule change.")]),
        ]),
    _track(
        "red-team-assessor", "Red Team Assessor", "red_team_assessor",
        "Plan authorised assessments and validate that detections "
        "fire, using only preapproved benign simulations and replay.",
        ["Write an assessment plan with scope and stop conditions",
         "Map a benign simulation to the detection it should trigger",
         "Report coverage gaps without overstating them"],
        [
            _module("red-foundation", "Authorisation and scope",
                    "foundation",
                    ["State scope, roles and stop conditions",
                     "Pick a catalogue simulation for a technique"],
                    [_task(
                        "red-f1", "Assessment plan on paper",
                        "Draft a plan for one catalogue simulation: "
                        "scope, timing, expected alert, stop rule.",
                        "Authorisation and stop conditions are what "
                        "make assessment different from an attack.",
                        "Use role names only, name the faculty "
                        "approver, and write the expected detection "
                        "before anything runs.",
                        ["written plan", "expected alert/rule",
                         "stop conditions"],
                        "No plan, no run: faculty approval comes "
                        "first, and the plan is the evidence.")]),
            _module("red-intermediate", "Detection validation",
                    "intermediate",
                    ["Run an approved simulation and check the alert",
                     "Record time from event to alert"],
                    [_task(
                        "red-i1", "Did the detection fire?",
                        "After an approved benign simulation, verify "
                        "the expected alert and measure detection time.",
                        "A control that exists on paper but never "
                        "fires gives false confidence.",
                        "Compare event and alert timestamps from the "
                        "exercise record; check the alert evidence "
                        "points at the right role.",
                        ["exercise id", "event and alert timestamps",
                         "detection time in seconds"],
                        "Report fired / did-not-fire plainly; a miss "
                        "is a finding, not a failure to hide.")]),
            _module("red-advanced", "Coverage gap analysis",
                    "advanced",
                    ["Roll results up by technique",
                     "Separate untested from tested-and-missed"],
                    [_task(
                        "red-a1", "Coverage statement",
                        "Summarise validation results by technique, "
                        "labelling lab vs synthetic data.",
                        "Mixing synthetic replay results with lab "
                        "results overstates real coverage.",
                        "Group by technique, keep the data label on "
                        "every number, and list untested techniques "
                        "as unknown, not covered.",
                        ["per-technique table with data label",
                         "untested list", "missed detections"],
                        "Recommend the next validation by risk; do "
                        "not claim coverage that was never tested.")]),
        ]),
    _track(
        "blue-team-defender", "Blue Team Defender",
        "blue_team_defender",
        "Harden the lab roles, watch them, and prove a fix worked "
        "by retest.",
        ["Apply a hardening change safely",
         "Monitor for the behaviour the change should stop",
         "Retest and record before/after evidence"],
        [
            _module("blue-foundation", "Hardening basics",
                    "foundation",
                    ["Explain one control and what it blocks",
                     "Record the before state"],
                    [_task(
                        "blue-f1", "One control, recorded",
                        "Pick one account or service control, record "
                        "the before state, apply it with approval.",
                        "Without a before state nobody can prove the "
                        "change did anything.",
                        "Screenshot-reference or note the setting, "
                        "change one thing at a time, note the time.",
                        ["before-state note", "change made and time",
                         "approver"],
                        "If the service breaks, roll back first and "
                        "report; availability is part of defence.")]),
            _module("blue-intermediate", "Monitoring and response",
                    "intermediate",
                    ["Watch the right logs after a change",
                     "Respond to a simulated alert end to end"],
                    [_task(
                        "blue-i1", "Respond and contain (simulated)",
                        "Work a simulated alert: confirm, scope, "
                        "contain on paper, report.",
                        "Containment order matters: evidence first, "
                        "then isolate, or the trail is destroyed.",
                        "Preserve the alert evidence, list affected "
                        "roles, state the containment you would apply "
                        "and its side effects.",
                        ["preserved evidence references",
                         "containment decision and side effects",
                         "timeline"],
                        "Escalate anything beyond the exercise scope "
                        "to faculty instead of improvising.")]),
            _module("blue-advanced", "Retest and control effectiveness",
                    "advanced",
                    ["Retest a fixed weakness",
                     "Compute control effectiveness honestly"],
                    [_task(
                        "blue-a1", "Prove the fix",
                        "Retest the earlier weakness and compute "
                        "effective/tested for your controls.",
                        "A fix that was never retested is a hope; an "
                        "untested control is unknown, not effective.",
                        "Repeat the approved simulation, compare "
                        "alerts before/after, and report untested "
                        "controls as undefined.",
                        ["retest exercise id", "before/after alerts",
                         "effectiveness with tested count"],
                        "Close the finding only on retest evidence.")]),
        ]),
    _track(
        "forensics", "Forensics", "forensics",
        "Preserve evidence, rebuild a timeline and say only what "
        "the evidence supports.",
        ["Preserve evidence without altering it",
         "Build a defensible timeline from logs",
         "Separate observed facts from inference"],
        [
            _module("for-foundation", "Evidence handling",
                    "foundation",
                    ["Record source, time and hash of evidence",
                     "Keep a chain-of-custody note"],
                    [_task(
                        "for-f1", "Intake one evidence item",
                        "Log one log excerpt: source role, time "
                        "range, who collected it, its hash.",
                        "Evidence nobody can trace back to a source "
                        "cannot support a conclusion.",
                        "Copy, never edit the original; hash the copy "
                        "and record the collection details at once.",
                        ["custody note", "SHA-256 of the copy",
                         "source and time range"],
                        "If the hash later differs, say so and stop "
                        "using that copy.")]),
            _module("for-intermediate", "Timeline reconstruction",
                    "intermediate",
                    ["Merge endpoint and network events in time order",
                     "Mark gaps in the timeline"],
                    [_task(
                        "for-i1", "Rebuild the sequence",
                        "Order the exercise events into one timeline "
                        "and mark what is missing.",
                        "Sequence is how cause is argued; a gap "
                        "hidden inside a smooth story misleads.",
                        "Sort by timestamp, check clock offsets "
                        "between roles, and label inferred steps as "
                        "inferred.",
                        ["ordered timeline", "gap list",
                         "observed vs inferred labels"],
                        "Present the timeline with its gaps; do not "
                        "fill gaps with guesses.")]),
            _module("for-advanced", "Reconstruction accuracy",
                    "advanced",
                    ["Score a reconstruction against ground truth",
                     "Report precision and recall of edges"],
                    [_task(
                        "for-a1", "Score your reconstruction",
                        "Compare your reconstructed path with the "
                        "exercise ground truth and score it.",
                        "A plausible story can still be wrong; "
                        "scoring shows which links were invented.",
                        "List found vs true edges, compute precision "
                        "and recall, and name the extra edges.",
                        ["found/true edge lists", "precision and "
                         "recall", "extra and missing edges"],
                        "Report the score with its data label; "
                        "inferred edges stay labelled inferred.")]),
        ]),
    _track(
        "network-security", "Network Security", "network_security",
        "Read sensor and DNS/HTTP evidence and correlate it with "
        "endpoint events.",
        ["Explain what the network sensor can and cannot see",
         "Investigate DNS and HTTP training-app alerts",
         "Correlate network and endpoint evidence by time"],
        [
            _module("net-foundation", "Sensor basics", "foundation",
                    ["Read a network alert and its fields",
                     "Name the blind spots of one sensor"],
                    [_task(
                        "net-f1", "Read one network alert",
                        "Explain a sensor alert: source role, "
                        "destination role, why it fired.",
                        "A network alert without endpoint context "
                        "rarely proves compromise by itself.",
                        "Extract the fields, then find the matching "
                        "endpoint event in the same time window.",
                        ["alert fields explained", "matching endpoint "
                         "event or its absence"],
                        "Escalate with both sides of the evidence, "
                        "or state that one side is missing.")]),
            _module("net-intermediate", "DNS and HTTP investigation",
                    "intermediate",
                    ["Investigate internal DNS anomalies",
                     "Review training-app HTTP alerts"],
                    [_task(
                        "net-i1", "DNS anomaly or noise?",
                        "Work the DNS exercise: which lookups are "
                        "anomalous and why?",
                        "Rare lookups can be updates or tunnelling "
                        "shapes; frequency and destination decide.",
                        "Group lookups by host and domain, check "
                        "first-seen times and query volume.",
                        ["per-host lookup counts", "first-seen "
                         "domains", "verdict with reasons"],
                        "Block nothing on suspicion alone in the "
                        "exercise; recommend with evidence.")]),
            _module("net-advanced", "Segmentation reasoning",
                    "advanced",
                    ["Reason about role-to-role paths",
                     "Propose a segmentation change and its cost"],
                    [_task(
                        "net-a1", "Which paths should exist?",
                        "From the twin/topology, list role paths that "
                        "should not exist and why.",
                        "Every allowed path is a possible movement "
                        "route; removing one can also break teaching.",
                        "Compare observed edges with the intended "
                        "design and state the teaching impact of "
                        "closing each extra path.",
                        ["extra path list", "intended design reference",
                         "impact note per path"],
                        "Propose, do not apply: network changes need "
                        "faculty approval.")]),
        ]),
    _track(
        "incident-response", "Incident Response",
        "incident_response",
        "Run an incident from declaration to recovery and lessons "
        "learned, inside exercise scope.",
        ["Declare and scope an incident",
         "Contain, eradicate and recover in order",
         "Measure response and recovery times"],
        [
            _module("ir-foundation", "Declaration and triage",
                    "foundation",
                    ["Decide incident vs event",
                     "Open an incident record with roles and times"],
                    [_task(
                        "ir-f1", "Declare it properly",
                        "Turn an alert into an incident record: "
                        "severity, affected roles, first timestamps.",
                        "Undeclared incidents get uncoordinated "
                        "responses and lost timestamps.",
                        "Record detection time at declaration; later "
                        "response-time measurement depends on it.",
                        ["incident record", "severity with reasons",
                         "detection timestamp"],
                        "Declare early and downgrade later if the "
                        "evidence says so.")]),
            _module("ir-intermediate", "Containment decisions",
                    "intermediate",
                    ["Choose containment with side effects stated",
                     "Keep evidence while containing"],
                    [_task(
                        "ir-i1", "Contain without destroying evidence",
                        "Propose containment for the exercise "
                        "incident and state what it breaks.",
                        "The fastest containment can erase the "
                        "evidence needed to know the full scope.",
                        "Preserve logs first, prefer reversible "
                        "containment, and note who approves it.",
                        ["preserved evidence list", "containment "
                         "choice and side effects", "approver"],
                        "Escalate destructive options to faculty; "
                        "never wipe a victim to end an exercise.")]),
            _module("ir-advanced", "Recovery and lessons",
                    "advanced",
                    ["Recover from snapshot and verify",
                     "Compute MTTR and recovery time from records"],
                    [_task(
                        "ir-a1", "Recover, verify, measure",
                        "After recovery, verify clean state and "
                        "compute response/recovery times.",
                        "Recovery without verification can restore "
                        "the problem; unmeasured response cannot "
                        "improve.",
                        "Check the expected clean signals, then use "
                        "recorded timestamps only for the times.",
                        ["verification checks", "MTTR and recovery "
                         "time with sample counts", "lessons list"],
                        "Close only after verification; report times "
                        "with their data label.")]),
        ]),
    _track(
        "researcher", "Researcher", "researcher",
        "Design a reproducible experiment, measure honestly and "
        "report undefined results as undefined.",
        ["Write a reproducible experiment configuration",
         "Compute precision/recall and timing metrics from records",
         "Label lab vs synthetic on every result"],
        [
            _module("res-foundation", "Reproducible setup",
                    "foundation",
                    ["Pin rule versions and dataset hash",
                     "State the research question and metric first"],
                    [_task(
                        "res-f1", "Pin the experiment",
                        "Record rule ids with versions, dataset hash "
                        "and parameters before measuring.",
                        "A result nobody can rerun is an anecdote.",
                        "Hash the dataset, write parameters down, and "
                        "decide the metric before seeing results.",
                        ["experiment config record", "dataset hash",
                         "metric definition"],
                        "If the config changes, it is a new "
                        "experiment, not a correction.")]),
            _module("res-intermediate", "Honest metrics",
                    "intermediate",
                    ["Compute rates with denominators shown",
                     "Report undefined rates as None with a reason"],
                    [_task(
                        "res-i1", "Metrics with denominators",
                        "Compute precision, recall, FP/FN rates and "
                        "MTTD/MTTR from supplied records.",
                        "A rate without its denominator, or 0.0 for "
                        "an undefined rate, misleads every reader.",
                        "Show counts beside rates; where a "
                        "denominator is zero, report undefined and "
                        "why.",
                        ["counts and rates together", "undefined "
                         "rates with reasons", "data label"],
                        "Never average away an undefined result or "
                        "replace it with zero.")]),
            _module("res-advanced", "Scalability and limits",
                    "advanced",
                    ["Measure resource use across sizes",
                     "State limits and threats to validity"],
                    [_task(
                        "res-a1", "Scale test with limits",
                        "Run the same measurement at increasing "
                        "sizes and report throughput and memory.",
                        "Small-input success says little about lab "
                        "scale; the limits section is part of the "
                        "result.",
                        "Keep config fixed, vary one size variable, "
                        "and record duration and memory per run.",
                        ["per-size duration/memory table",
                         "throughput per size", "limits section"],
                        "Claim only the sizes actually measured; "
                        "synthetic scale is not lab scale.")]),
        ]),
)

_TRACKS_BY_ID = {track["track_id"]: track for track in LEARNING_TRACKS}


def list_learning_tracks() -> list[dict]:
    """All seven tracks (deep copies; callers cannot edit the catalogue)."""
    return json.loads(json.dumps(LEARNING_TRACKS))


def get_learning_track(track_id: Any) -> dict | None:
    track = _TRACKS_BY_ID.get(track_id) if isinstance(track_id, str) \
        else None
    return json.loads(json.dumps(track)) if track else None


def _track_module(track: dict, module_id: Any) -> dict:
    for module in track["modules"]:
        if module["module_id"] == module_id:
            return module
    raise ValueError(
        f"module {module_id!r} is not in track {track['track_id']!r}; "
        "modules: " + ", ".join(m["module_id"] for m in track["modules"]))


def can_submit_evidence(actor_role: Any, actor_username: Any,
                        student_username: Any) -> bool:
    """Faculty/admin, or a student submitting only their own evidence."""
    return can_view_student(actor_role, actor_username, student_username)


def can_review_evidence(actor_role: Any) -> bool:
    """Only faculty/admin review evidence or record evaluations."""
    return can_manage(actor_role)


def _clean_text_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{field} must be a list of text items")
    cleaned = []
    for item in value:
        text = _text(item, field)
        if text not in cleaned:
            cleaned.append(text)
    return cleaned


def _clean_replay_ref(value: Any) -> dict | None:
    """Normalise a replay reference: text id or {replay_id, ...}."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, str):
        return {"replay_id": _text(value, "replay_ref"),
                "exercise_id": "", "instance_id": ""}
    if isinstance(value, dict):
        replay_id = _text(value.get("replay_id") or value.get("id"),
                          "replay_ref.replay_id")
        return {
            "replay_id": replay_id,
            "exercise_id": _text(value.get("exercise_id", ""),
                                 "replay_ref.exercise_id",
                                 required=False),
            "instance_id": _text(value.get("instance_id", ""),
                                 "replay_ref.instance_id",
                                 required=False),
        }
    raise ValueError(
        "replay_ref must be a replay id or an object with replay_id")


def _rate(numerator: float, denominator: float, reason: str) -> dict:
    """Rate with explicit undefined state (never a fake 0.0)."""
    if denominator == 0:
        return {"value": None, "numerator": numerator,
                "denominator": denominator,
                "undefined_reason": reason}
    return {"value": round(numerator / denominator, 4),
            "numerator": numerator, "denominator": denominator,
            "undefined_reason": None}



class FacultyService:
    """Students, assignments and rubric results in the local database.

    ``platform`` is optional: when given together with a password,
    :meth:`create_student` also creates the platform login account
    with role ``student``. ``packs_index_path`` points at the
    exercise-pack index used to validate pack ids; by default the
    repository copy at ``scenarios/packs/index.json`` is used when
    it can be read, and any non-empty pack id is accepted when it
    cannot (for example in a copied database without the repo).
    """

    def __init__(
        self,
        db_path: str | Path,
        platform: Any = None,
        packs_index_path: str | Path | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.platform = platform
        if packs_index_path is not None:
            self._packs_index = Path(packs_index_path)
        else:
            self._packs_index = (
                Path(__file__).resolve().parents[2]
                / "scenarios" / "packs" / "index.json"
            )
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.executescript(_SCHEMA)
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "FacultyService":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- exercise packs ---------------------------------------------------

    def known_exercise_packs(self) -> list[str]:
        """Pack ids from the index file, or [] when it cannot be read."""
        try:
            data = json.loads(self._packs_index.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        packs = data.get("packs") if isinstance(data, dict) else None
        if not isinstance(packs, list):
            return []
        return [
            pack["scenario_id"]
            for pack in packs
            if isinstance(pack, dict) and pack.get("scenario_id")
        ]

    def _check_pack(self, exercise_pack_id: Any) -> str:
        pack_id = _text(exercise_pack_id, "exercise_pack_id")
        known = self.known_exercise_packs()
        if known and pack_id not in known:
            raise ValueError(
                f"exercise_pack_id {pack_id!r} is not a known exercise "
                f"pack; known packs: {', '.join(known)}"
            )
        return pack_id

    # -- students -----------------------------------------------------------

    @staticmethod
    def _student_record(row: sqlite3.Row) -> dict:
        return {
            "username": row["username"],
            "display_name": row["display_name"],
            "class_group": row["class_group"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _get_student_row(self, username: str) -> sqlite3.Row | None:
        return self._db.execute(
            "SELECT * FROM faculty_students WHERE username = ?", (username,)
        ).fetchone()

    def create_student(
        self,
        username: str,
        display_name: str,
        class_group: str = "",
        *,
        password: str | None = None,
        strong_password: bool = False,
    ) -> dict:
        """Add a student; with platform + password, also the login.

        Without a password the student record is kept on its own and
        ``platform_user_created`` is False, so accounts can be issued
        later. If the platform account already exists with role
        ``student`` it is linked, not recreated.
        """
        username = _username(username)
        display_name = _text(display_name, "display_name")
        class_group = _text(class_group, "class_group", required=False)
        with self._lock:
            if self._get_student_row(username) is not None:
                raise ValueError(f"student {username!r} already exists")
            platform_created = False
            platform_linked = False
            if self.platform is not None:
                existing = {
                    user["username"]: user
                    for user in self.platform.list_users()
                }
                if username in existing:
                    if existing[username]["role"] != "student":
                        raise ValueError(
                            f"platform user {username!r} exists with role "
                            f"{existing[username]['role']!r}, not 'student'"
                        )
                    platform_linked = True
                elif password is not None:
                    self.platform.create_user(
                        username, password, "student",
                        strong_password=strong_password,
                    )
                    platform_created = True
                    platform_linked = True
            now = _now_text()
            with self._db:
                self._db.execute(
                    "INSERT INTO faculty_students (username, display_name, "
                    "class_group, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (username, display_name, class_group, now, now),
                )
            record = self.get_student(username)
            record["platform_user_created"] = platform_created
            record["platform_user_linked"] = platform_linked
            return record

    def get_student(self, username: str) -> dict | None:
        with self._lock:
            row = self._get_student_row(_username(username))
            return self._student_record(row) if row else None

    def list_students(self, class_group: str | None = None) -> list[dict]:
        with self._lock:
            if class_group:
                rows = self._db.execute(
                    "SELECT * FROM faculty_students WHERE class_group = ? "
                    "ORDER BY display_name, username",
                    (class_group,),
                ).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT * FROM faculty_students "
                    "ORDER BY class_group, display_name, username"
                ).fetchall()
            return [self._student_record(row) for row in rows]

    def update_student(self, username: str, fields: dict) -> dict:
        username = _username(username)
        if not isinstance(fields, dict):
            raise ValueError("fields must be an object")
        unknown = set(fields) - {"display_name", "class_group"}
        if unknown:
            raise ValueError(
                "unknown student field(s): " + ", ".join(sorted(unknown)))
        with self._lock:
            row = self._get_student_row(username)
            if row is None:
                raise ValueError(f"student {username!r} does not exist")
            display_name = (
                _text(fields["display_name"], "display_name")
                if "display_name" in fields else row["display_name"]
            )
            class_group = (
                _text(fields["class_group"], "class_group", required=False)
                if "class_group" in fields else row["class_group"]
            )
            with self._db:
                self._db.execute(
                    "UPDATE faculty_students SET display_name = ?, "
                    "class_group = ?, updated_at = ? WHERE username = ?",
                    (display_name, class_group, _now_text(), username),
                )
            return self.get_student(username)

    def delete_student(
        self, username: str, *, delete_platform_user: bool = False
    ) -> bool:
        """Remove a student record and their results.

        The platform login is removed only when asked, so deleting a
        class record cannot silently delete an account.
        """
        username = _username(username)
        with self._lock:
            with self._db:
                self._db.execute(
                    "DELETE FROM faculty_results WHERE student_username = ?",
                    (username,),
                )
                self._db.execute(
                    "DELETE FROM faculty_evidence "
                    "WHERE student_username = ?", (username,))
                self._db.execute(
                    "DELETE FROM faculty_evaluations "
                    "WHERE student_username = ?", (username,))
                cursor = self._db.execute(
                    "DELETE FROM faculty_students WHERE username = ?",
                    (username,),
                )
            removed = cursor.rowcount > 0
            if removed and delete_platform_user and self.platform is not None:
                self.platform.delete_user(username)
            return removed

    def import_students_csv(self, csv_text: str) -> dict:
        """Bulk-import students from CSV text.

        Expected header: ``username,display_name,class_group``
        (``class_group`` column optional). Existing or repeated
        usernames are skipped, bad rows are reported, and the import
        continues. No platform login accounts are created here;
        records only, until passwords are issued per student.
        """
        if not isinstance(csv_text, str) or not csv_text.strip():
            raise ValueError("csv_text must not be empty")
        reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff")))
        if reader.fieldnames is None:
            raise ValueError("CSV needs a header row")
        headers = [name.strip() for name in reader.fieldnames if name]
        if "username" not in headers or "display_name" not in headers:
            raise ValueError(
                "CSV header must include username and display_name "
                "(class_group is optional)"
            )
        report: dict[str, Any] = {
            "created": [],
            "skipped": [],
            "errors": [],
            "platform_users_created": 0,
        }
        seen: set[str] = set()
        for line, raw in enumerate(reader, start=2):
            row = {
                (key.strip() if key else key): (value or "").strip()
                for key, value in raw.items() if key
            }
            username = row.get("username", "")
            if not username and not row.get("display_name"):
                continue  # blank line
            try:
                username = _username(username)
                display_name = _text(row.get("display_name"), "display_name")
                class_group = _text(
                    row.get("class_group", ""), "class_group", required=False
                )
            except ValueError as exc:
                report["errors"].append(
                    {"row": line, "username": username, "reason": str(exc)}
                )
                continue
            if username in seen:
                report["skipped"].append({
                    "row": line, "username": username,
                    "reason": "duplicate username in the CSV file",
                })
                continue
            seen.add(username)
            with self._lock:
                if self._get_student_row(username) is not None:
                    report["skipped"].append({
                        "row": line, "username": username,
                        "reason": "student already exists",
                    })
                    continue
                now = _now_text()
                with self._db:
                    self._db.execute(
                        "INSERT INTO faculty_students (username, "
                        "display_name, class_group, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (username, display_name, class_group, now, now),
                    )
            report["created"].append(username)
        report["created_count"] = len(report["created"])
        report["skipped_count"] = len(report["skipped"])
        report["error_count"] = len(report["errors"])
        return report

    # -- assignments ---------------------------------------------------------

    @staticmethod
    def _assignment_record(row: sqlite3.Row) -> dict:
        rubric = json.loads(row["rubric_json"])
        return {
            "assignment_id": row["assignment_id"],
            "id": row["assignment_id"],
            "title": row["title"],
            "exercise_pack_id": row["exercise_pack_id"],
            "class_group": row["class_group"],
            "student_usernames": json.loads(row["student_usernames_json"]),
            "due_at": row["due_at"],
            "rubric": rubric,
            "max_total": _number(
                sum(item["max_points"] for item in rubric)
            ),
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _get_assignment_row(self, assignment_id: str) -> sqlite3.Row | None:
        return self._db.execute(
            "SELECT * FROM faculty_assignments WHERE assignment_id = ?",
            (assignment_id,),
        ).fetchone()

    def _clean_students(self, student_usernames: Any) -> list[str]:
        if student_usernames is None:
            return []
        if not isinstance(student_usernames, (list, tuple)):
            raise ValueError("student_usernames must be a list of usernames")
        cleaned: list[str] = []
        for name in student_usernames:
            name = _username(name)
            if name not in cleaned:
                cleaned.append(name)
        unknown = [
            name for name in cleaned if self._get_student_row(name) is None
        ]
        if unknown:
            raise ValueError(
                "unknown student username(s): " + ", ".join(unknown)
            )
        return cleaned

    def create_assignment(
        self,
        title: str,
        exercise_pack_id: str,
        *,
        assignment_id: str | None = None,
        class_group: str = "",
        student_usernames: list[str] | None = None,
        due_at: Any = None,
        rubric: list[dict] | None = None,
        created_by: str = "",
    ) -> dict:
        """Assign an exercise pack to a class group and/or students."""
        title = _text(title, "title")
        assignment_id = _text(
            assignment_id or "", "assignment_id", required=False
        ) or f"ASG-{uuid.uuid4().hex[:10].upper()}"
        class_group = _text(class_group, "class_group", required=False)
        with self._lock:
            pack_id = self._check_pack(exercise_pack_id)
            students = self._clean_students(student_usernames)
            if not class_group and not students:
                raise ValueError(
                    "an assignment needs a class_group, a list of "
                    "student_usernames, or both"
                )
            clean_rubric = _clean_rubric(rubric)
            clean_due = _clean_due_at(due_at)
            now = _now_text()
            try:
                with self._db:
                    self._db.execute(
                        "INSERT INTO faculty_assignments (assignment_id, "
                        "title, exercise_pack_id, class_group, "
                        "student_usernames_json, due_at, rubric_json, "
                        "created_by, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            assignment_id, title, pack_id, class_group,
                            json.dumps(students), clean_due,
                            json.dumps(clean_rubric),
                            _text(created_by, "created_by", required=False),
                            now, now,
                        ),
                    )
            except sqlite3.IntegrityError:
                raise ValueError(
                    f"assignment {assignment_id!r} already exists"
                ) from None
            return self.get_assignment(assignment_id)

    def get_assignment(self, assignment_id: str) -> dict | None:
        with self._lock:
            row = self._get_assignment_row(
                _text(assignment_id, "assignment_id")
            )
            return self._assignment_record(row) if row else None

    def list_assignments(
        self,
        class_group: str | None = None,
        student_username: str | None = None,
    ) -> list[dict]:
        """Assignments, optionally for one class or one student.

        A student's list covers assignments naming them directly and
        assignments for their class group.
        """
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM faculty_assignments "
                "ORDER BY due_at IS NULL, due_at, created_at, assignment_id"
            ).fetchall()
            records = [self._assignment_record(row) for row in rows]
            if class_group:
                records = [
                    item for item in records
                    if item["class_group"] == class_group
                ]
            if student_username:
                student = self.get_student(student_username)
                group = student["class_group"] if student else None
                records = [
                    item for item in records
                    if student_username in item["student_usernames"]
                    or (group and item["class_group"] == group)
                ]
            return records

    def update_assignment(self, assignment_id: str, fields: dict) -> dict:
        if not isinstance(fields, dict):
            raise ValueError("fields must be an object")
        unknown = set(fields) - {
            "title", "exercise_pack_id", "class_group",
            "student_usernames", "due_at", "rubric"}
        if unknown:
            raise ValueError(
                "unknown assignment field(s): "
                + ", ".join(sorted(unknown)))
        with self._lock:
            current = self.get_assignment(assignment_id)
            if current is None:
                raise ValueError(f"assignment {assignment_id!r} does not exist")
            merged = dict(current)
            for key in (
                "title", "exercise_pack_id", "class_group",
                "student_usernames", "due_at", "rubric",
            ):
                if key in fields:
                    merged[key] = fields[key]
            title = _text(merged["title"], "title")
            pack_id = self._check_pack(merged["exercise_pack_id"])
            class_group = _text(
                merged["class_group"], "class_group", required=False
            )
            students = self._clean_students(merged["student_usernames"])
            if not class_group and not students:
                raise ValueError(
                    "an assignment needs a class_group, a list of "
                    "student_usernames, or both"
                )
            with self._db:
                self._db.execute(
                    "UPDATE faculty_assignments SET title = ?, "
                    "exercise_pack_id = ?, class_group = ?, "
                    "student_usernames_json = ?, due_at = ?, "
                    "rubric_json = ?, updated_at = ? "
                    "WHERE assignment_id = ?",
                    (
                        title, pack_id, class_group, json.dumps(students),
                        _clean_due_at(merged["due_at"]),
                        json.dumps(_clean_rubric(merged["rubric"])),
                        _now_text(), assignment_id,
                    ),
                )
            return self.get_assignment(assignment_id)

    def delete_assignment(self, assignment_id: str) -> bool:
        with self._lock:
            with self._db:
                self._db.execute(
                    "DELETE FROM faculty_results WHERE assignment_id = ?",
                    (assignment_id,),
                )
                for table in ("faculty_evidence", "faculty_evaluations",
                              "faculty_training_assignments"):
                    self._db.execute(
                        f"DELETE FROM {table} WHERE assignment_id = ?",
                        (assignment_id,))
                cursor = self._db.execute(
                    "DELETE FROM faculty_assignments WHERE assignment_id = ?",
                    (assignment_id,),
                )
            return cursor.rowcount > 0

    def assigned_students(self, assignment_id: str) -> list[dict]:
        """Students an assignment applies to (class group + named)."""
        with self._lock:
            assignment = self.get_assignment(assignment_id)
            if assignment is None:
                raise ValueError(f"assignment {assignment_id!r} does not exist")
            usernames = list(assignment["student_usernames"])
            if assignment["class_group"]:
                for student in self.list_students(assignment["class_group"]):
                    if student["username"] not in usernames:
                        usernames.append(student["username"])
            students = [
                self.get_student(name) for name in usernames
            ]
            return sorted(
                (item for item in students if item),
                key=lambda item: (item["display_name"], item["username"]),
            )

    # -- results -------------------------------------------------------------

    @staticmethod
    def _result_record(row: sqlite3.Row) -> dict:
        total = row["total"]
        max_total = row["max_total"]
        return {
            "result_id": row["id"],
            "assignment_id": row["assignment_id"],
            "student_username": row["student_username"],
            "scores": json.loads(row["scores_json"]),
            "total": _number(total),
            "max_total": _number(max_total),
            "percentage": (
                round(100.0 * total / max_total, 1) if max_total else 0.0
            ),
            "assessor": row["assessor"],
            "notes": row["notes"],
            "exercise_id": row["exercise_id"],
            "recorded_at": row["recorded_at"],
        }

    def record_result(
        self,
        assignment_id: str,
        student_username: str,
        scores: dict,
        *,
        assessor: str = "",
        notes: str = "",
        exercise_id: str = "",
    ) -> dict:
        """Record (or replace) one student's rubric scores.

        Scores are checked against the assignment rubric: unknown
        criteria and scores above the maximum are refused, missing
        criteria count as 0. The student must be assigned.
        """
        student_username = _username(student_username)
        if not isinstance(scores, dict):
            raise ValueError("scores must be an object of criterion to points")
        with self._lock:
            assignment = self.get_assignment(assignment_id)
            if assignment is None:
                raise ValueError(f"assignment {assignment_id!r} does not exist")
            assigned = {
                item["username"]
                for item in self.assigned_students(assignment_id)
            }
            if student_username not in assigned:
                raise ValueError(
                    f"student {student_username!r} is not assigned to "
                    f"assignment {assignment_id!r}"
                )
            rubric = {
                item["criterion"]: item["max_points"]
                for item in assignment["rubric"]
            }
            unknown = [key for key in scores if key not in rubric]
            if unknown:
                raise ValueError(
                    "scores contain criteria not in the rubric: "
                    + ", ".join(sorted(str(key) for key in unknown))
                )
            cleaned: dict[str, float] = {}
            for criterion, max_points in rubric.items():
                value = scores.get(criterion, 0)
                if (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or not 0 <= value <= max_points
                ):
                    raise ValueError(
                        f"score for {criterion!r} must be a number "
                        f"from 0 to {max_points}"
                    )
                cleaned[criterion] = _number(value)
            total = sum(cleaned.values())
            max_total = sum(rubric.values())
            now = _now_text()
            with self._db:
                self._db.execute(
                    "INSERT INTO faculty_results (assignment_id, "
                    "student_username, scores_json, total, max_total, "
                    "assessor, notes, exercise_id, recorded_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(assignment_id, student_username) "
                    "DO UPDATE SET scores_json = excluded.scores_json, "
                    "total = excluded.total, "
                    "max_total = excluded.max_total, "
                    "assessor = excluded.assessor, "
                    "notes = excluded.notes, "
                    "exercise_id = excluded.exercise_id, "
                    "recorded_at = excluded.recorded_at",
                    (
                        assignment_id, student_username,
                        json.dumps(cleaned), total, max_total,
                        _text(assessor, "assessor", required=False),
                        _text(notes, "notes", required=False),
                        _text(exercise_id, "exercise_id", required=False),
                        now,
                    ),
                )
            return self.get_result(assignment_id, student_username)

    def get_result(
        self, assignment_id: str, student_username: str
    ) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM faculty_results WHERE assignment_id = ? "
                "AND student_username = ?",
                (assignment_id, student_username),
            ).fetchone()
            return self._result_record(row) if row else None

    def list_results(
        self,
        assignment_id: str | None = None,
        student_username: str | None = None,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[Any] = []
        if assignment_id:
            clauses.append("assignment_id = ?")
            params.append(assignment_id)
        if student_username:
            clauses.append("student_username = ?")
            params.append(student_username)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._db.execute(
                f"SELECT * FROM faculty_results {where} "
                "ORDER BY recorded_at, id",
                params,
            ).fetchall()
            return [self._result_record(row) for row in rows]

    def student_results(self, student_username: str) -> dict:
        """One student's own results and summary; nobody else's data."""
        student_username = _username(student_username)
        with self._lock:
            student = self.get_student(student_username)
            if student is None:
                raise ValueError(f"student {student_username!r} does not exist")
            assignments = {
                item["assignment_id"]: item
                for item in self.list_assignments(
                    student_username=student_username
                )
            }
            results = []
            for result in self.list_results(
                student_username=student_username
            ):
                assignment = assignments.get(result["assignment_id"])
                entry = dict(result)
                entry["title"] = (
                    assignment["title"] if assignment else ""
                )
                entry["exercise_pack_id"] = (
                    assignment["exercise_pack_id"] if assignment else ""
                )
                entry["due_at"] = (
                    assignment["due_at"] if assignment else None
                )
                results.append(entry)
            percentages = [item["percentage"] for item in results]
            return {
                "student": student,
                "results": results,
                "summary": {
                    "assignments_assigned": len(assignments),
                    "assignments_completed": len(results),
                    "completion_rate": (
                        round(len(results) / len(assignments), 3)
                        if assignments else 0.0
                    ),
                    "average_percentage": (
                        round(sum(percentages) / len(percentages), 1)
                        if percentages else None
                    ),
                },
            }

    # -- reports ---------------------------------------------------------------

    def _report_scope(
        self, class_group: str | None, assignment_id: str | None
    ) -> tuple[list[dict], list[dict]]:
        """(students, assignments) covered by a report request."""
        if assignment_id:
            assignment = self.get_assignment(assignment_id)
            if assignment is None:
                raise ValueError(f"assignment {assignment_id!r} does not exist")
            students = self.assigned_students(assignment_id)
            if class_group:
                students = [
                    item for item in students
                    if item["class_group"] == class_group
                ]
            return students, [assignment]
        if class_group:
            students = self.list_students(class_group)
            assignments = self.list_assignments(class_group=class_group)
            # Also include assignments naming these students directly.
            seen = {item["assignment_id"] for item in assignments}
            for student in students:
                for item in self.list_assignments(
                    student_username=student["username"]
                ):
                    if item["assignment_id"] not in seen:
                        seen.add(item["assignment_id"])
                        assignments.append(item)
            return students, assignments
        raise ValueError(
            "a report needs a class_group, an assignment_id, or both"
        )

    def class_report(
        self,
        class_group: str | None = None,
        assignment_id: str | None = None,
        *,
        include_ranking: bool = False,
    ) -> dict:
        """Completion, averages per criterion and per-student summary.

        Scope is one assignment, one class group, or both together.
        Ranking is included only when asked for.
        """
        with self._lock:
            students, assignments = self._report_scope(
                class_group, assignment_id
            )
            student_names = {item["username"] for item in students}
            assignment_ids = {item["assignment_id"] for item in assignments}
            # Expected pairs: who should have a result for what.
            expected: set[tuple[str, str]] = set()
            for assignment in assignments:
                for student in self.assigned_students(
                    assignment["assignment_id"]
                ):
                    if student["username"] in student_names:
                        expected.add(
                            (assignment["assignment_id"], student["username"])
                        )
            results = [
                item for item in self.list_results()
                if item["assignment_id"] in assignment_ids
                and item["student_username"] in student_names
            ]
            criterion_totals: dict[str, dict[str, float]] = {}
            rubric_max: dict[str, float] = {}
            for assignment in assignments:
                for item in assignment["rubric"]:
                    rubric_max[item["criterion"]] = max(
                        rubric_max.get(item["criterion"], 0),
                        item["max_points"],
                    )
            for result in results:
                assignment = next(
                    item for item in assignments
                    if item["assignment_id"] == result["assignment_id"]
                )
                maxima = {
                    item["criterion"]: item["max_points"]
                    for item in assignment["rubric"]
                }
                for criterion, score in result["scores"].items():
                    bucket = criterion_totals.setdefault(
                        criterion,
                        {"score": 0.0, "max": 0.0, "count": 0},
                    )
                    bucket["score"] += score
                    bucket["max"] += maxima.get(criterion, 0)
                    bucket["count"] += 1
            per_criterion = {}
            for criterion in sorted(criterion_totals):
                bucket = criterion_totals[criterion]
                per_criterion[criterion] = {
                    "average": round(bucket["score"] / bucket["count"], 2),
                    "max_points": _number(rubric_max.get(criterion, 0)),
                    "average_percentage": (
                        round(100.0 * bucket["score"] / bucket["max"], 1)
                        if bucket["max"] else 0.0
                    ),
                    "count": int(bucket["count"]),
                }
            per_student = []
            for student in students:
                own = [
                    item for item in results
                    if item["student_username"] == student["username"]
                ]
                own_expected = sum(
                    1 for _, name in expected
                    if name == student["username"]
                )
                percentages = [item["percentage"] for item in own]
                per_student.append({
                    "username": student["username"],
                    "display_name": student["display_name"],
                    "class_group": student["class_group"],
                    "assignments_assigned": own_expected,
                    "assignments_completed": len(own),
                    "average_percentage": (
                        round(sum(percentages) / len(percentages), 1)
                        if percentages else None
                    ),
                })
            percentages = [item["percentage"] for item in results]
            report: dict[str, Any] = {
                "class_group": class_group,
                "assignment_id": assignment_id,
                "students": len(students),
                "assignments": len(assignments),
                "expected_submissions": len(expected),
                "submitted": len(results),
                "completion_rate": (
                    round(len(results) / len(expected), 3)
                    if expected else 0.0
                ),
                "average_percentage": (
                    round(sum(percentages) / len(percentages), 1)
                    if percentages else None
                ),
                "per_criterion": per_criterion,
                "per_student": per_student,
            }
            if include_ranking:
                ranked = sorted(
                    (
                        item for item in per_student
                        if item["average_percentage"] is not None
                    ),
                    key=lambda item: (
                        -item["average_percentage"], item["username"]
                    ),
                )
                report["ranking"] = [
                    {
                        "rank": index + 1,
                        "username": item["username"],
                        "display_name": item["display_name"],
                        "average_percentage": item["average_percentage"],
                    }
                    for index, item in enumerate(ranked)
                ]
            return report

    def performance_report_markdown(
        self,
        class_group: str | None = None,
        assignment_id: str | None = None,
        *,
        include_ranking: bool = False,
    ) -> str:
        """The class report as a short Markdown document."""
        report = self.class_report(
            class_group, assignment_id, include_ranking=include_ranking
        )
        title_bits = []
        if assignment_id:
            assignment = self.get_assignment(assignment_id)
            title_bits.append(
                f"assignment {assignment['title']}" if assignment
                else f"assignment {assignment_id}"
            )
        if class_group:
            title_bits.append(f"class {class_group}")
        lines = [
            f"# Performance report: {' / '.join(title_bits)}",
            "",
            f"- Students: {report['students']}",
            f"- Assignments: {report['assignments']}",
            f"- Submitted: {report['submitted']} of "
            f"{report['expected_submissions']} "
            f"({report['completion_rate'] * 100:.0f}% complete)",
            "- Average score: "
            + (
                f"{report['average_percentage']}%"
                if report["average_percentage"] is not None
                else "no results yet"
            ),
            "",
            "## Average by criterion",
            "",
        ]
        if report["per_criterion"]:
            lines += [
                "| Criterion | Average | Maximum | Average % | Results |",
                "| --- | --- | --- | --- | --- |",
            ]
            for criterion, values in report["per_criterion"].items():
                lines.append(
                    f"| {criterion} | {values['average']} | "
                    f"{values['max_points']} | "
                    f"{values['average_percentage']}% | {values['count']} |"
                )
        else:
            lines.append("No results recorded yet.")
        lines += [
            "",
            "## Students",
            "",
            "| Student | Username | Completed | Assigned | Average % |",
            "| --- | --- | --- | --- | --- |",
        ]
        for item in report["per_student"]:
            average = (
                f"{item['average_percentage']}%"
                if item["average_percentage"] is not None else "-"
            )
            lines.append(
                f"| {item['display_name']} | {item['username']} | "
                f"{item['assignments_completed']} | "
                f"{item['assignments_assigned']} | {average} |"
            )
        if include_ranking and report.get("ranking"):
            lines += ["", "## Ranking", ""]
            for item in report["ranking"]:
                lines.append(
                    f"{item['rank']}. {item['display_name']} "
                    f"({item['username']}) - {item['average_percentage']}%"
                )
        lines.append("")
        return "\n".join(lines)

    def performance_report_csv(
        self,
        class_group: str | None = None,
        assignment_id: str | None = None,
    ) -> str:
        """One CSV row per recorded result, with a column per criterion."""
        with self._lock:
            students, assignments = self._report_scope(
                class_group, assignment_id
            )
            student_by_name = {item["username"]: item for item in students}
            assignment_by_id = {
                item["assignment_id"]: item for item in assignments
            }
            criteria: list[str] = []
            for assignment in assignments:
                for item in assignment["rubric"]:
                    if item["criterion"] not in criteria:
                        criteria.append(item["criterion"])
            results = [
                item for item in self.list_results()
                if item["assignment_id"] in assignment_by_id
                and item["student_username"] in student_by_name
            ]
            output = io.StringIO()
            writer = csv.writer(output, lineterminator="\n")
            writer.writerow([
                "username", "display_name", "class_group",
                "assignment_id", "assignment_title", "exercise_pack_id",
                "total", "max_total", "percentage", "assessor",
                "exercise_id", "recorded_at",
            ] + criteria)
            for result in sorted(
                results,
                key=lambda item: (
                    item["student_username"], item["assignment_id"]
                ),
            ):
                student = student_by_name[result["student_username"]]
                assignment = assignment_by_id[result["assignment_id"]]
                writer.writerow([
                    student["username"], _csv_safe(student["display_name"]),
                    student["class_group"], assignment["assignment_id"],
                    _csv_safe(assignment["title"]), assignment["exercise_pack_id"],
                    result["total"], result["max_total"],
                    result["percentage"], result["assessor"],
                    result["exercise_id"], result["recorded_at"],
                ] + [
                    result["scores"].get(criterion, "")
                    for criterion in criteria
                ])
            return output.getvalue()

    # -- learning tracks, training assignments, evidence, evaluation -------
    #
    # Additive layer over assignments/results above. A training
    # assignment is a normal assignment (so rubric results, class
    # reports and student isolation keep working) plus track/module
    # metadata, individual-or-group mode, exercise objectives and
    # an optional replay reference.

    def learning_tracks(self) -> list[dict]:
        return list_learning_tracks()

    def learning_track(self, track_id: str) -> dict:
        track = get_learning_track(track_id)
        if track is None:
            raise ValueError(
                f"unknown track {track_id!r}; tracks: "
                + ", ".join(t["track_id"] for t in LEARNING_TRACKS))
        return track

    def _training_row(self, assignment_id: str):
        return self._db.execute(
            "SELECT * FROM faculty_training_assignments "
            "WHERE assignment_id = ?", (assignment_id,)).fetchone()

    @staticmethod
    def _training_record(row, assignment: dict) -> dict:
        record = dict(assignment)
        record.update({
            "track_id": row["track_id"],
            "module_id": row["module_id"],
            "difficulty": row["difficulty"],
            "mode": row["mode"],
            "groups": json.loads(row["groups_json"]),
            "exercise_objectives": json.loads(row["objectives_json"]),
            "exercise_id": row["exercise_id"],
            "replay_ref": json.loads(row["replay_ref_json"]),
        })
        return record

    def _clean_groups(self, groups: Any, assigned: set[str]) -> list[dict]:
        if not isinstance(groups, (list, tuple)) or not groups:
            raise ValueError(
                "a group assignment needs groups: a non-empty list "
                "of {group_id, name, members}")
        cleaned, seen_groups, seen_members = [], set(), set()
        for index, group in enumerate(groups):
            if not isinstance(group, dict):
                raise ValueError(f"groups[{index}] must be an object")
            group_id = _text(group.get("group_id"), "group_id")
            if group_id in seen_groups:
                raise ValueError(f"group {group_id!r} is repeated")
            seen_groups.add(group_id)
            members = self._clean_students(group.get("members"))
            if not members:
                raise ValueError(f"group {group_id!r} has no members")
            for member in members:
                if member not in assigned:
                    raise ValueError(
                        f"group member {member!r} is not assigned to "
                        "this assignment")
                if member in seen_members:
                    raise ValueError(
                        f"student {member!r} is in more than one group")
                seen_members.add(member)
            cleaned.append({
                "group_id": group_id,
                "name": _text(group.get("name", group_id), "group name",
                              required=False) or group_id,
                "members": members,
            })
        return cleaned

    def create_training_assignment(
        self,
        title: str,
        exercise_pack_id: str,
        *,
        track_id: str,
        module_id: str,
        mode: str = "individual",
        groups: list[dict] | None = None,
        exercise_objectives: list[str] | None = None,
        exercise_id: str = "",
        replay_ref: Any = None,
        assignment_id: str | None = None,
        class_group: str = "",
        student_usernames: list[str] | None = None,
        due_at: Any = None,
        rubric: list[dict] | None = None,
        created_by: str = "",
    ) -> dict:
        """Assign a track module as individual or group work.

        Difficulty comes from the module. Objectives default to the
        module objectives when not supplied. Group members must be
        among the assigned students and in exactly one group.
        """
        track = self.learning_track(track_id)
        module = _track_module(track, module_id)
        if mode not in ASSIGNMENT_MODES:
            raise ValueError(
                "mode must be 'individual' or 'group'")
        objectives = _clean_text_list(
            exercise_objectives, "exercise_objectives") \
            or list(module["objectives"])
        clean_replay = _clean_replay_ref(replay_ref)
        with self._lock:
            assignment = self.create_assignment(
                title, exercise_pack_id,
                assignment_id=assignment_id, class_group=class_group,
                student_usernames=student_usernames, due_at=due_at,
                rubric=rubric, created_by=created_by)
            try:
                assigned = {
                    item["username"] for item in
                    self.assigned_students(assignment["assignment_id"])}
                clean_groups = (
                    self._clean_groups(groups, assigned)
                    if mode == "group" else [])
                if mode == "individual" and groups:
                    raise ValueError(
                        "groups are only for mode='group'")
                now = _now_text()
                with self._db:
                    self._db.execute(
                        "INSERT INTO faculty_training_assignments "
                        "(assignment_id, track_id, module_id, "
                        "difficulty, mode, groups_json, "
                        "objectives_json, exercise_id, "
                        "replay_ref_json, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (assignment["assignment_id"], track_id,
                         module_id, module["level"], mode,
                         json.dumps(clean_groups),
                         json.dumps(objectives),
                         _text(exercise_id, "exercise_id",
                               required=False),
                         json.dumps(clean_replay), now, now))
            except Exception:
                # Never leave a plain assignment behind a failed
                # training assignment.
                self.delete_assignment(assignment["assignment_id"])
                raise
            return self.get_training_assignment(
                assignment["assignment_id"])

    def get_training_assignment(self, assignment_id: str) -> dict | None:
        with self._lock:
            row = self._training_row(
                _text(assignment_id, "assignment_id"))
            if row is None:
                return None
            assignment = self.get_assignment(assignment_id)
            return self._training_record(row, assignment) \
                if assignment else None

    def list_training_assignments(
        self,
        *,
        track_id: str | None = None,
        student_username: str | None = None,
    ) -> list[dict]:
        """Training assignments; a student filter shows only their own."""
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM faculty_training_assignments "
                "ORDER BY created_at, assignment_id").fetchall()
            records = []
            for row in rows:
                assignment = self.get_assignment(row["assignment_id"])
                if assignment:
                    records.append(
                        self._training_record(row, assignment))
            if track_id:
                self.learning_track(track_id)  # validate
                records = [r for r in records
                           if r["track_id"] == track_id]
            if student_username:
                username = _username(student_username)
                student = self.get_student(username)
                group = student["class_group"] if student else None
                records = [
                    r for r in records
                    if username in r["student_usernames"]
                    or (group and r["class_group"] == group)
                    or any(username in g["members"]
                           for g in r["groups"])]
            return records

    def replay_reference(self, assignment_id: str) -> dict:
        """Replay link for an assignment; explicit None + reason if unset."""
        with self._lock:
            training = self.get_training_assignment(assignment_id)
            if training is None:
                raise ValueError(
                    f"training assignment {assignment_id!r} does not "
                    "exist")
            replay = training["replay_ref"]
            return {
                "assignment_id": assignment_id,
                "exercise_id": training["exercise_id"] or (
                    replay["exercise_id"] if replay else ""),
                "replay_ref": replay,
                "undefined_reason": None if replay else (
                    "no replay reference was recorded for this "
                    "assignment"),
            }

    # -- evidence submissions and faculty review ---------------------------

    @staticmethod
    def _evidence_record(row) -> dict:
        return {
            "submission_id": row["submission_id"],
            "assignment_id": row["assignment_id"],
            "student_username": row["student_username"],
            "group_id": row["group_id"],
            "evidence_type": row["evidence_type"],
            "title": row["title"],
            "reference": row["reference"],
            "summary": row["summary"],
            "sha256": row["sha256"],
            "review_state": row["review_state"],
            "reviewer": row["reviewer"],
            "review_notes": row["review_notes"],
            "submitted_at": row["submitted_at"],
            "reviewed_at": row["reviewed_at"],
        }

    def submit_evidence(
        self,
        assignment_id: str,
        student_username: str,
        *,
        title: str,
        evidence_type: str = "note",
        reference: str = "",
        summary: str = "",
        sha256: str = "",
        group_id: str = "",
    ) -> dict:
        """Record one evidence submission (own work or own group).

        The student must be assigned; for a group assignment the
        group must be theirs. Evidence itself stays where it is --
        this stores the reference, summary and optional hash.
        """
        student_username = _username(student_username)
        if evidence_type not in EVIDENCE_TYPES:
            raise ValueError(
                "evidence_type must be one of: "
                + ", ".join(EVIDENCE_TYPES))
        digest = _text(sha256, "sha256", required=False).lower()
        if digest and (len(digest) != 64 or any(
                ch not in "0123456789abcdef" for ch in digest)):
            raise ValueError("sha256 must be 64 hex characters")
        with self._lock:
            assignment = self.get_assignment(assignment_id)
            if assignment is None:
                raise ValueError(
                    f"assignment {assignment_id!r} does not exist")
            assigned = {item["username"] for item in
                        self.assigned_students(assignment_id)}
            if student_username not in assigned:
                raise ValueError(
                    f"student {student_username!r} is not assigned "
                    f"to assignment {assignment_id!r}")
            training = self.get_training_assignment(assignment_id)
            clean_group = _text(group_id, "group_id", required=False)
            if training and training["mode"] == "group":
                own = [g for g in training["groups"]
                       if student_username in g["members"]]
                if not own:
                    raise ValueError(
                        "student is assigned but in no group for "
                        "this group assignment")
                if clean_group and clean_group != own[0]["group_id"]:
                    raise ValueError(
                        "evidence can only be submitted for the "
                        "student's own group")
                clean_group = own[0]["group_id"]
            elif clean_group:
                raise ValueError(
                    "group_id is only for group assignments")
            submission_id = f"EVD-{uuid.uuid4().hex[:10].upper()}"
            with self._db:
                self._db.execute(
                    "INSERT INTO faculty_evidence "
                    "(submission_id, assignment_id, student_username, "
                    "group_id, evidence_type, title, reference, "
                    "summary, sha256, review_state, reviewer, "
                    "review_notes, submitted_at, reviewed_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'submitted', "
                    "'', '', ?, NULL)",
                    (submission_id, assignment_id, student_username,
                     clean_group, evidence_type,
                     _text(title, "title"),
                     _text(reference, "reference", required=False),
                     _text(summary, "summary", required=False),
                     digest, _now_text()))
            return self.get_evidence(submission_id)

    def get_evidence(self, submission_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM faculty_evidence "
                "WHERE submission_id = ?",
                (_text(submission_id, "submission_id"),)).fetchone()
            return self._evidence_record(row) if row else None

    def list_evidence(
        self,
        *,
        assignment_id: str | None = None,
        student_username: str | None = None,
        review_state: str | None = None,
    ) -> list[dict]:
        """Evidence records; a student filter returns only their own
        (plus their group's, which names them as submitter or member
        only through their own submissions -- group-mates' records
        are not leaked by a student filter)."""
        if review_state is not None and review_state not in REVIEW_STATES:
            raise ValueError(
                "review_state must be one of: "
                + ", ".join(REVIEW_STATES))
        clauses, params = [], []
        if assignment_id:
            clauses.append("assignment_id = ?")
            params.append(assignment_id)
        if student_username:
            clauses.append("student_username = ?")
            params.append(_username(student_username))
        if review_state:
            clauses.append("review_state = ?")
            params.append(review_state)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._db.execute(
                f"SELECT * FROM faculty_evidence {where} "
                "ORDER BY submitted_at, submission_id", params).fetchall()
            return [self._evidence_record(row) for row in rows]

    def review_evidence(
        self,
        submission_id: str,
        review_state: str,
        *,
        reviewer: str = "",
        notes: str = "",
    ) -> dict:
        """Move a submission through faculty review states.

        submitted -> under_review -> accepted / needs_revision /
        rejected (a direct decision from submitted is also allowed).
        Decided records are terminal; revision means a new submission.
        Caller enforces faculty/admin (see can_review_evidence).
        """
        if review_state not in REVIEW_STATES:
            raise ValueError(
                "review_state must be one of: "
                + ", ".join(REVIEW_STATES))
        with self._lock:
            current = self.get_evidence(submission_id)
            if current is None:
                raise ValueError(
                    f"evidence submission {submission_id!r} does not "
                    "exist")
            allowed = _REVIEW_TRANSITIONS[current["review_state"]]
            if review_state not in allowed:
                raise ValueError(
                    f"cannot move evidence from "
                    f"{current['review_state']!r} to {review_state!r}"
                    + (f"; allowed: {', '.join(allowed)}" if allowed
                       else "; decided records are terminal, the "
                            "student submits a new record"))
            with self._db:
                self._db.execute(
                    "UPDATE faculty_evidence SET review_state = ?, "
                    "reviewer = ?, review_notes = ?, reviewed_at = ? "
                    "WHERE submission_id = ?",
                    (review_state,
                     _text(reviewer, "reviewer", required=False),
                     _text(notes, "notes", required=False),
                     _now_text(), submission_id))
            return self.get_evidence(submission_id)

    # -- performance evaluation ----------------------------------------------

    @staticmethod
    def _evaluation_record(row) -> dict:
        return {
            "assignment_id": row["assignment_id"],
            "student_username": row["student_username"],
            "true_detections": row["true_detections"],
            "missed_detections": row["missed_detections"],
            "false_alarms": row["false_alarms"],
            "detection": json.loads(row["detection_json"]),
            "response_time_seconds": row["response_time_seconds"],
            "target_response_seconds": row["target_response_seconds"],
            "response": json.loads(row["response_json"]),
            "evaluator": row["evaluator"],
            "notes": row["notes"],
            "exercise_id": row["exercise_id"],
            "replay_ref": json.loads(row["replay_ref_json"]),
            "evaluated_at": row["evaluated_at"],
        }

    @staticmethod
    def _count_field(value: Any, field: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) \
                or value < 0:
            raise ValueError(f"{field} must be an integer >= 0")
        return value

    @staticmethod
    def _seconds_field(value: Any, field: str,
                       *, positive: bool = False) -> float | None:
        if value is None:
            return None
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)) \
                or value < 0 or (positive and value == 0):
            raise ValueError(
                f"{field} must be a number "
                + ("above 0" if positive else ">= 0"))
        return float(value)

    def record_performance_evaluation(
        self,
        assignment_id: str,
        student_username: str,
        *,
        true_detections: int = 0,
        missed_detections: int = 0,
        false_alarms: int = 0,
        response_time_seconds: float | None = None,
        target_response_seconds: float | None = None,
        evaluator: str = "",
        notes: str = "",
        exercise_id: str = "",
        replay_ref: Any = None,
    ) -> dict:
        """Evaluate detection accuracy and response time for a student.

        Detection precision/recall/F1 are computed from the supplied
        counts only; a zero denominator is None + reason, never a
        fake 0. Response is assessed against the target when both
        are supplied, and is explicitly not assessed otherwise.
        Re-recording replaces the previous evaluation.
        """
        student_username = _username(student_username)
        tp = self._count_field(true_detections, "true_detections")
        fn = self._count_field(missed_detections, "missed_detections")
        fp = self._count_field(false_alarms, "false_alarms")
        response_time = self._seconds_field(
            response_time_seconds, "response_time_seconds")
        target = self._seconds_field(
            target_response_seconds, "target_response_seconds",
            positive=True)
        precision = _rate(tp, tp + fp,
                          "no detections were claimed (true + false "
                          "= 0), so precision is undefined")
        recall = _rate(tp, tp + fn,
                       "nothing was there to detect (true + missed "
                       "= 0), so recall is undefined")
        if precision["value"] is None or recall["value"] is None:
            f1 = {"value": None, "undefined_reason":
                  "F1 needs precision and recall; at least one is "
                  "undefined"}
        elif precision["value"] + recall["value"] == 0:
            f1 = {"value": 0.0, "undefined_reason": None}
        else:
            p, r = precision["value"], recall["value"]
            f1 = {"value": round(2 * p * r / (p + r), 4),
                  "undefined_reason": None}
        detection = {"precision": precision, "recall": recall,
                     "f1": f1,
                     "accuracy": f1}  # headline = F1, labelled as such
        detection["accuracy_basis"] = (
            "F1 of precision and recall over supplied counts; "
            "true negatives are not recorded for students")
        if response_time is None or target is None:
            response = {
                "assessed": False, "within_target": None,
                "ratio_to_target": None, "band": None,
                "undefined_reason": (
                    "response time not recorded"
                    if response_time is None else
                    "no target response time set, so response "
                    "cannot be assessed against one"),
            }
        else:
            ratio = response_time / target
            response = {
                "assessed": True,
                "within_target": response_time <= target,
                "ratio_to_target": round(ratio, 4),
                "band": ("within_target" if ratio <= 1 else
                         "up_to_2x_target" if ratio <= 2 else
                         "over_2x_target"),
                "undefined_reason": None,
            }
        with self._lock:
            if self.get_assignment(assignment_id) is None:
                raise ValueError(
                    f"assignment {assignment_id!r} does not exist")
            assigned = {item["username"] for item in
                        self.assigned_students(assignment_id)}
            if student_username not in assigned:
                raise ValueError(
                    f"student {student_username!r} is not assigned "
                    f"to assignment {assignment_id!r}")
            clean_replay = _clean_replay_ref(replay_ref)
            if clean_replay is None:
                training = self.get_training_assignment(assignment_id)
                if training:
                    clean_replay = training["replay_ref"]
            with self._db:
                self._db.execute(
                    "INSERT INTO faculty_evaluations "
                    "(assignment_id, student_username, "
                    "true_detections, missed_detections, "
                    "false_alarms, detection_json, "
                    "response_time_seconds, target_response_seconds, "
                    "response_json, evaluator, notes, exercise_id, "
                    "replay_ref_json, evaluated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(assignment_id, student_username) "
                    "DO UPDATE SET "
                    "true_detections = excluded.true_detections, "
                    "missed_detections = excluded.missed_detections, "
                    "false_alarms = excluded.false_alarms, "
                    "detection_json = excluded.detection_json, "
                    "response_time_seconds = "
                    "excluded.response_time_seconds, "
                    "target_response_seconds = "
                    "excluded.target_response_seconds, "
                    "response_json = excluded.response_json, "
                    "evaluator = excluded.evaluator, "
                    "notes = excluded.notes, "
                    "exercise_id = excluded.exercise_id, "
                    "replay_ref_json = excluded.replay_ref_json, "
                    "evaluated_at = excluded.evaluated_at",
                    (assignment_id, student_username, tp, fn, fp,
                     json.dumps(detection), response_time, target,
                     json.dumps(response),
                     _text(evaluator, "evaluator", required=False),
                     _text(notes, "notes", required=False),
                     _text(exercise_id, "exercise_id", required=False),
                     json.dumps(clean_replay), _now_text()))
            return self.get_performance_evaluation(
                assignment_id, student_username)

    def get_performance_evaluation(
        self, assignment_id: str, student_username: str
    ) -> dict | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM faculty_evaluations "
                "WHERE assignment_id = ? AND student_username = ?",
                (assignment_id, _username(student_username))).fetchone()
            return self._evaluation_record(row) if row else None

    def list_performance_evaluations(
        self,
        *,
        assignment_id: str | None = None,
        student_username: str | None = None,
    ) -> list[dict]:
        clauses, params = [], []
        if assignment_id:
            clauses.append("assignment_id = ?")
            params.append(assignment_id)
        if student_username:
            clauses.append("student_username = ?")
            params.append(_username(student_username))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._db.execute(
                f"SELECT * FROM faculty_evaluations {where} "
                "ORDER BY evaluated_at, assignment_id", params).fetchall()
            return [self._evaluation_record(row) for row in rows]

    # -- student performance report --------------------------------------------

    def student_performance_report(self, student_username: str) -> dict:
        """One student's full report; nobody else's data in it.

        Rubric results and summary (as student_results), training
        assignments with track/objectives/replay, evidence by
        review state, and detection/response evaluation aggregates.
        Averages over no defined values are None + reason.
        """
        student_username = _username(student_username)
        with self._lock:
            base = self.student_results(student_username)
            training = self.list_training_assignments(
                student_username=student_username)
            evidence = self.list_evidence(
                student_username=student_username)
            evaluations = self.list_performance_evaluations(
                student_username=student_username)
            by_state = {state: 0 for state in REVIEW_STATES}
            for item in evidence:
                by_state[item["review_state"]] += 1
            f1_values = [e["detection"]["f1"]["value"]
                         for e in evaluations
                         if e["detection"]["f1"]["value"] is not None]
            response_times = [e["response_time_seconds"]
                              for e in evaluations
                              if e["response_time_seconds"] is not None]
            assessed = [e for e in evaluations
                        if e["response"]["assessed"]]
            within = sum(1 for e in assessed
                         if e["response"]["within_target"])
            tracks_seen = sorted({t["track_id"] for t in training})
            return {
                "student": base["student"],
                "summary": base["summary"],
                "results": base["results"],
                "tracks": tracks_seen,
                "training_assignments": [
                    {
                        "assignment_id": t["assignment_id"],
                        "title": t["title"],
                        "track_id": t["track_id"],
                        "module_id": t["module_id"],
                        "difficulty": t["difficulty"],
                        "mode": t["mode"],
                        # Own group only, without naming group-mates:
                        # a student report carries no other student.
                        "groups": [
                            {"group_id": g["group_id"],
                             "name": g["name"],
                             "member_count": len(g["members"])}
                            for g in t["groups"]
                            if student_username in g["members"]],
                        "exercise_objectives":
                            t["exercise_objectives"],
                        "exercise_pack_id": t["exercise_pack_id"],
                        "exercise_id": t["exercise_id"],
                        "replay_ref": t["replay_ref"],
                        "due_at": t["due_at"],
                    } for t in training],
                "evidence": {
                    "total": len(evidence),
                    "by_review_state": by_state,
                    "submissions": evidence,
                },
                "evaluations": evaluations,
                "performance": {
                    "evaluations_recorded": len(evaluations),
                    "mean_detection_f1": (
                        {"value": round(
                            sum(f1_values) / len(f1_values), 4),
                         "sample_count": len(f1_values),
                         "undefined_reason": None}
                        if f1_values else
                        {"value": None, "sample_count": 0,
                         "undefined_reason":
                             "no evaluation with a defined "
                             "detection F1 yet"}),
                    "mean_response_time_seconds": (
                        {"value": round(
                            sum(response_times) / len(response_times), 4),
                         "sample_count": len(response_times),
                         "undefined_reason": None}
                        if response_times else
                        {"value": None, "sample_count": 0,
                         "undefined_reason":
                             "no response times recorded yet"}),
                    "within_target_rate": _rate(
                        within, len(assessed),
                        "no response was assessed against a target "
                        "yet"),
                },
            }

    def student_performance_report_markdown(
        self, student_username: str
    ) -> str:
        report = self.student_performance_report(student_username)
        student = report["student"]
        perf = report["performance"]

        def show(metric, suffix=""):
            if metric["value"] is None:
                return f"not measurable ({metric['undefined_reason']})"
            return f"{metric['value']}{suffix}"

        lines = [
            f"# Student performance report: {student['display_name']} "
            f"({student['username']})",
            "",
            f"- Class group: {student['class_group'] or '-'}",
            f"- Tracks: {', '.join(report['tracks']) or 'none yet'}",
            f"- Assignments completed: "
            f"{report['summary']['assignments_completed']} of "
            f"{report['summary']['assignments_assigned']}",
            f"- Mean detection F1: {show(perf['mean_detection_f1'])}",
            f"- Mean response time: "
            f"{show(perf['mean_response_time_seconds'], ' seconds')}",
            f"- Within-target rate: {show(perf['within_target_rate'])}",
            f"- Evidence submissions: {report['evidence']['total']} "
            f"({report['evidence']['by_review_state']})",
            "",
            "## Training assignments",
            "",
        ]
        if report["training_assignments"]:
            for item in report["training_assignments"]:
                replay = item["replay_ref"]["replay_id"] \
                    if item["replay_ref"] else "none recorded"
                lines.append(
                    f"- {item['title']} [{item['track_id']}/"
                    f"{item['module_id']}, {item['difficulty']}, "
                    f"{item['mode']}] replay: {replay}")
                for objective in item["exercise_objectives"]:
                    lines.append(f"  - Objective: {objective}")
        else:
            lines.append("No training assignments yet.")
        lines.append("")
        return "\n".join(lines)


    # Friendly alias: the CSV export of the same report.
    export_csv = performance_report_csv
