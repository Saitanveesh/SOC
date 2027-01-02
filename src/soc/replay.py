"""Read-only incident and exercise replay (digital twin part C).

A replay is a deterministic, frame-by-frame view of records that are
already stored: endpoint and network events, alerts, incidents,
evidence registrations, audit entries and blue-team responses. It is
for teaching, investigation and after-action review.

Replay executes NOTHING. Building a replay never runs a command,
never contacts a host, never changes an incident and never writes to
the event store or the platform. It only reads records the caller
already holds and returns plain JSON-compatible dicts. The one write
in this module is :class:`ReplayAnnotations`, which stores a person's
own notes about a replay in its own small table; annotating a replay
still executes nothing.

Honesty rules:

- Every frame carries ``provenance``: ``observed`` for events and
  alerts a monitoring tool recorded, ``recorded`` for human or system
  records (incidents, evidence, audit, responses). Nothing here is
  inferred, and nothing inferred is ever presented as confirmed.
- ``active_edges`` only accumulate ``network_event`` records that were
  actually stored, and an edge expires ``active_edge_window_seconds``
  after its last-seen time. A missing edge means "not observed", not
  "did not happen".
- ``before`` is the accumulated state at the window start (records
  before ``since`` included), never a blanket empty state when
  earlier records exist.
- Incident status is as-of the frame time: from recorded history
  when available, otherwise the opening frame is labelled
  ``unknown_at_time`` with the current status kept separate --
  today's status is never back-dated to the opening frame.
- The same stored input always produces the same ``replay_id`` and
  the same ``consistency_hash``. ``generated_at`` is reported for the
  reader but is excluded from the hash.
- Role names are used everywhere, never fixed computer numbers or
  real lab addresses.

Student isolation: :func:`can_view_replay` is a helper for the API
layer, in the same style as ``soc.faculty``. This module never checks
who is calling; the API must call the helper (and enforce annotation
rules) before returning a replay.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Frame kinds, in the order frames of the same timestamp are shown:
# what was seen first, then the alert, the incident opened for it,
# evidence registered, audit entries, and blue-team responses last
# (a response reacts to what came before it).
FRAME_KINDS = ("event", "alert", "incident", "evidence", "audit", "response")
_KIND_ORDER = {kind: rank for rank, kind in enumerate(FRAME_KINDS)}

# Platform login roles (see soc.platform.USER_ROLES). Kept as a local
# copy so this module does not need the platform to be importable.
USER_ROLES = ("admin", "analyst", "viewer", "faculty", "student")
# Roles that may view any replay. Students are restricted to their
# own assigned exercises; see can_view_replay.
STAFF_ROLES = ("admin", "faculty", "analyst", "viewer")

MAX_NOTE_LENGTH = 2000
_PAGE_SIZE = 1000
_AUDIT_LIMIT = 1000

EXECUTES = "nothing - read-only replay"


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be non-empty text")
    return value.strip()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _empty_state() -> dict:
    return {
        "events_so_far": 0,
        "alerts_so_far": 0,
        "open_incidents": 0,
        "unknown_status_incidents": 0,
        "affected_roles": [],
        "last_seen_by_role": {},
        "active_edges": [],
    }


# -- reading stored records ----------------------------------------------
#
# ``store`` is normally a soc.storage.EventStore. A plain list of
# record dicts is also accepted (tests, synthetic data, scaling runs),
# including incident dicts mixed in with event dicts. ``platform`` is
# normally a soc.platform.Platform; a plain dict with "audit" and/or
# "evidence" lists is also accepted. An object with list_responses
# (for example soc.exercises.ExerciseManager) passed as ``platform``
# contributes blue-team response frames for the exercise.


def _records_from_store(store: Any, instance_id: str,
                        exercise_id: str | None) -> tuple[list[dict], list[dict]]:
    """Return (event records, incident records) matching the filters."""
    if store is None:
        return [], []
    if isinstance(store, (list, tuple)):
        records = [r for r in store if isinstance(r, dict)]
        events = [r for r in records if r.get("kind") != "incident"]
        incidents = [r for r in records if r.get("kind") == "incident"]
    elif hasattr(store, "query"):
        events = []
        offset = 0
        while True:
            batch = store.query(
                instance_id=instance_id,
                exercise_id=exercise_id,
                limit=_PAGE_SIZE,
                offset=offset,
            )
            events.extend(batch)
            if len(batch) < _PAGE_SIZE:
                break
            offset += len(batch)
        incidents = []
        if hasattr(store, "list_incidents"):
            incidents = store.list_incidents(exercise_id=exercise_id)
    else:
        raise ValueError(
            "store must be an EventStore, a list of records, or None"
        )
    events = [
        r for r in events
        if r.get("instance_id") in (None, instance_id)
        and (exercise_id is None or r.get("exercise_id") == exercise_id)
    ]
    incidents = [
        r for r in incidents
        if r.get("instance_id") in (None, instance_id)
        and (exercise_id is None or r.get("exercise_id") == exercise_id)
    ]
    return events, incidents


def _evidence_from(platform: Any, instance_id: str,
                   exercise_id: str | None,
                   incident_id: str | None) -> list[dict]:
    if platform is None:
        return []
    if isinstance(platform, dict):
        records = platform.get("evidence") or []
    elif hasattr(platform, "list_evidence"):
        try:
            records = platform.list_evidence(
                instance_id=instance_id,
                exercise_id=exercise_id,
                incident_id=incident_id,
            )
        except TypeError:
            records = platform.list_evidence()
    else:
        return []
    return [
        r for r in records if isinstance(r, dict)
        and r.get("instance_id") in (None, "", instance_id)
        and (exercise_id is None
             or r.get("exercise_id") in (None, "", exercise_id))
        and (incident_id is None
             or r.get("incident_id") in (None, "", incident_id))
    ]


def _audit_from(platform: Any) -> list[dict]:
    if platform is None:
        return []
    if isinstance(platform, dict):
        records = platform.get("audit") or []
    elif hasattr(platform, "list_audit"):
        try:
            records = platform.list_audit(limit=_AUDIT_LIMIT)
        except TypeError:
            records = platform.list_audit()
    else:
        return []
    return [r for r in records if isinstance(r, dict)]


def _responses_from(platform: Any, exercise_id: str | None) -> list[dict]:
    if platform is None or not exercise_id:
        return []
    if isinstance(platform, dict):
        records = platform.get("responses") or []
        return [
            r for r in records if isinstance(r, dict)
            and r.get("exercise_id") in (None, "", exercise_id)
        ]
    if hasattr(platform, "list_responses"):
        try:
            records = platform.list_responses(exercise_id)
        except (TypeError, ValueError):
            return []
        return [r for r in records if isinstance(r, dict)]
    return []


# -- frame building -------------------------------------------------------


def _frame(timestamp: Any, kind: str, title: str, summary: str,
           severity: Any, roles: list[str], record_id: Any,
           provenance: str, **extra: Any) -> dict:
    frame = {
        "index": -1,  # filled in after sorting
        "timestamp": timestamp,
        "kind": kind,
        "title": title,
        "summary": summary,
        "severity": severity,
        "role": roles[0] if roles else None,
        "roles": list(roles),
        "record_id": record_id,
        "provenance": provenance,
        "active_edges": [],
        "state_summary": {},
    }
    frame.update(extra)
    return frame


def _event_frame(record: dict) -> dict:
    kind = record.get("kind")
    if kind == "security_alert":
        return _frame(
            record.get("timestamp"), "alert",
            record.get("title") or "Security alert",
            record.get("title") or "",
            record.get("severity"), [],
            record.get("alert_id"), "observed",
            source=record.get("source"),
            status=record.get("status"),
            evidence_event_ids=list(record.get("evidence_event_ids") or []),
            exercise_id=record.get("exercise_id"),
            instance_id=record.get("instance_id"),
        )
    if kind == "network_event":
        roles = [r for r in (record.get("source_role"),
                             record.get("destination_role")) if r]
        detail = (
            f"{record.get('source_role')} to "
            f"{record.get('destination_role')} "
            f"({record.get('protocol')}"
            + (f" port {record['destination_port']}"
               if record.get("destination_port") is not None else "")
            + ")"
        )
        return _frame(
            record.get("timestamp"), "event",
            record.get("summary") or "Network event",
            f"{record.get('summary') or ''} [{detail}]".strip(),
            record.get("severity"), roles,
            record.get("event_id"), "observed",
            source=record.get("source"),
            event_type="network_event",
            source_role=record.get("source_role"),
            destination_role=record.get("destination_role"),
            exercise_id=record.get("exercise_id"),
            instance_id=record.get("instance_id"),
        )
    # endpoint_event and anything else stored as an event record.
    role = record.get("role")
    return _frame(
        record.get("timestamp"), "event",
        record.get("summary") or "Endpoint event",
        record.get("summary") or "",
        record.get("severity"), [role] if role else [],
        record.get("event_id"), "observed",
        source=record.get("source"),
        event_type=record.get("event_type") or kind,
        exercise_id=record.get("exercise_id"),
        instance_id=record.get("instance_id"),
    )


def _incident_frames(incident: dict) -> list[dict]:
    """Frames for an incident with status as-of each frame time.

    With a recorded ``history``/``status_history`` list, each entry
    becomes a frame carrying the status recorded then. Without
    history, only the current status is known: if ``updated_at``
    differs from ``created_at`` the opening status is honestly
    ``unknown_at_time`` (current status in ``current_status``) and
    a response frame at ``updated_at`` carries the current status
    as of that update. If never updated, the current status is the
    status since creation.
    """
    history = incident.get("history") or incident.get("status_history")
    if isinstance(history, list) and history:
        entries = [h for h in history if isinstance(h, dict)]
        entries.sort(key=lambda h: _parse_time(
            h.get("timestamp") or h.get("created_at") or h.get("at"))
            or datetime.max.replace(tzinfo=timezone.utc))
        frames = []
        for index, entry in enumerate(entries):
            status = entry.get("status") or "unknown_at_time"
            frames.append(_frame(
                entry.get("timestamp") or entry.get("created_at")
                or entry.get("at")
                or incident.get("created_at"),
                "incident" if index == 0 else "response",
                incident.get("summary") or "Incident opened"
                if index == 0 else f"Incident status: {status}",
                entry.get("note") or entry.get("summary")
                or incident.get("summary") or "",
                None, ["blue_team"],
                incident.get("incident_id"), "recorded",
                status=status,
                status_as_of="recorded_history",
                current_status=incident.get("status"),
                alert_id=incident.get("alert_id"),
                assigned_to=entry.get("assigned_to")
                or incident.get("assigned_to"),
                exercise_id=incident.get("exercise_id"),
                instance_id=incident.get("instance_id"),
            ))
        return frames
    created = incident.get("created_at") or incident.get("timestamp")
    updated = incident.get("updated_at")
    changed = bool(updated and created and updated != created)
    opening_status = "unknown_at_time" if changed else incident.get("status")
    frames = [_frame(
        created,
        "incident",
        incident.get("summary") or "Incident opened",
        incident.get("summary") or "",
        None, ["blue_team"],
        incident.get("incident_id"), "recorded",
        status=opening_status,
        status_as_of=("unknown_at_time" if changed
                      else "current_status_never_updated"),
        current_status=incident.get("status"),
        alert_id=incident.get("alert_id"),
        assigned_to=incident.get("assigned_to"),
        exercise_id=incident.get("exercise_id"),
        instance_id=incident.get("instance_id"),
    )]
    if changed:
        status = incident.get("status") or "updated"
        summary = f"Incident status is now {status}."
        if incident.get("resolution"):
            summary += f" Resolution: {incident['resolution']}"
        if incident.get("assigned_to"):
            summary += f" Assigned to {incident['assigned_to']}."
        frames.append(_frame(
            updated, "response",
            f"Blue-team response: incident {status}",
            summary,
            None, ["blue_team"],
            incident.get("incident_id"), "recorded",
            status=status,
            status_as_of="current_status_at_last_update",
            current_status=incident.get("status"),
            alert_id=incident.get("alert_id"),
            exercise_id=incident.get("exercise_id"),
            instance_id=incident.get("instance_id"),
        ))
    return frames


def build_replay(
    store: Any = None,
    platform: Any = None,
    instance_id: str = "PTI-01",
    exercise_id: str | None = None,
    incident_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    active_edge_window_seconds: float | None = 900,
    now: Any = None,
) -> dict:
    """Build a read-only replay from stored records. Executes nothing.

    ``store`` is an EventStore (or a list of record dicts, or None);
    ``platform`` is a Platform (or a dict with ``audit``/``evidence``/
    ``responses`` lists, or an object with ``list_responses``, or
    None). ``since``/``until`` are ISO 8601 timestamps; frames outside
    the window are left out. When ``incident_id`` is given the replay
    is narrowed to that incident, its alert, the alert's evidence
    events, evidence registered for the incident, and audit entries
    that mention it.

    Audit entries carry no exercise or instance of their own, so an
    audit entry is included only when its action, target or detail
    mentions the exercise, the instance, the incident, or a known
    incident/evidence ID in this replay. This keeps one exercise's
    replay from showing another exercise's audit trail.

    Each frame's ``state_summary`` is the state after that frame:
    events and alerts so far, incidents still open (status open or
    investigating as of that frame), ``affected_roles`` and
    ``last_seen_by_role``. ``before`` is the state accumulated from
    records before ``since`` (edges expired as of the window
    start), ``after`` is the final state. Active edges expire
    ``active_edge_window_seconds`` after last seen (None disables
    expiry).
    """
    instance_id = _text(instance_id, "instance_id")
    for field, value in (("exercise_id", exercise_id),
                         ("incident_id", incident_id)):
        if value is not None:
            _text(value, field)
    since_at = _parse_time(since) if since is not None else None
    until_at = _parse_time(until) if until is not None else None
    if since is not None and since_at is None:
        raise ValueError("since must be an ISO 8601 timestamp")
    if until is not None and until_at is None:
        raise ValueError("until must be an ISO 8601 timestamp")
    if since_at and until_at and since_at > until_at:
        raise ValueError("since must not be after until")
    if active_edge_window_seconds is not None and (
            isinstance(active_edge_window_seconds, bool)
            or not isinstance(active_edge_window_seconds, (int, float))
            or active_edge_window_seconds <= 0):
        raise ValueError(
            "active_edge_window_seconds must be positive or None")

    notes: list[str] = []
    moment = _parse_time(now) if isinstance(now, str) else (
        now if isinstance(now, datetime)
        else datetime.now(timezone.utc))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    events, incidents = _records_from_store(store, instance_id, exercise_id)
    evidence = _evidence_from(platform, instance_id, exercise_id, incident_id)
    audit = _audit_from(platform)
    responses = _responses_from(platform, exercise_id)
    if store is None:
        notes.append("No event store was supplied; no events or "
                     "incidents are shown.")
    if platform is None:
        notes.append("No platform was supplied; no evidence or audit "
                     "entries are shown.")

    if incident_id is not None:
        chosen = [i for i in incidents
                  if i.get("incident_id") == incident_id]
        if not chosen:
            raise ValueError(
                f"incident {incident_id!r} was not found for instance "
                f"{instance_id!r}"
                + (f" and exercise {exercise_id!r}" if exercise_id else "")
            )
        incidents = chosen
        alert_ids = {i.get("alert_id") for i in incidents}
        evidence_ids: set[str] = set()
        for record in events:
            if record.get("alert_id") in alert_ids:
                evidence_ids.update(record.get("evidence_event_ids") or [])
        events = [
            r for r in events
            if r.get("alert_id") in alert_ids
            or r.get("event_id") in evidence_ids
        ]
        evidence = [r for r in evidence
                    if r.get("incident_id") == incident_id]
        notes.append(
            "Narrowed to one incident: its alert, the alert's evidence "
            "events, its registered evidence and audit entries that "
            "mention it."
        )

    frames: list[dict] = []
    for record in events:
        if record.get("kind") in ("endpoint_event", "network_event",
                                  "security_alert"):
            frames.append(_event_frame(record))
    for incident in incidents:
        frames.extend(_incident_frames(incident))
    for record in evidence:
        frames.append(_frame(
            record.get("registered_at") or record.get("timestamp"),
            "evidence",
            record.get("name") or "Evidence registered",
            record.get("description") or record.get("name") or "",
            None, ["blue_team"],
            record.get("evidence_id") or record.get("id"), "recorded",
            status="registered",
            registered_by=record.get("registered_by"),
            exercise_id=record.get("exercise_id") or exercise_id,
            instance_id=record.get("instance_id") or instance_id,
        ))
    known_ids = (
        {i.get("incident_id") for i in incidents}
        | {r.get("evidence_id") or r.get("id") for r in evidence}
    )
    needles = [n for n in (exercise_id, instance_id, incident_id) if n]
    audit_shown = 0
    for entry in audit:
        haystack = " ".join(
            str(entry.get(field) or "")
            for field in ("action", "target", "detail")
        )
        if not any(needle in haystack for needle in needles) and not any(
            known and str(known) in haystack for known in known_ids
        ):
            continue
        audit_shown += 1
        action = str(entry.get("action") or "")
        # A recorded blue-team response action is shown as a response;
        # every other audit entry stays an audit frame.
        kind = "response" if "response" in action.lower() else "audit"
        frames.append(_frame(
            entry.get("timestamp"), kind,
            f"{entry.get('actor') or 'system'} {action}".strip(),
            " ".join(str(entry.get(field) or "") for field in
                     ("target", "result", "detail")).strip(),
            None, ["blue_team"],
            entry.get("id"), "recorded",
            actor=entry.get("actor"),
            action=action,
            status=entry.get("result"),
            exercise_id=exercise_id,
            instance_id=instance_id,
        ))
    if audit and audit_shown == 0:
        notes.append(
            "Audit entries exist but none mention this exercise, "
            "instance or incident, so none are shown."
        )
    for record in responses:
        frames.append(_frame(
            record.get("created_at") or record.get("timestamp"),
            "response",
            record.get("summary") or "Blue-team response",
            record.get("summary") or "",
            None, ["blue_team"],
            record.get("response_id") or record.get("id"), "recorded",
            actor=record.get("author") or record.get("actor"),
            exercise_id=record.get("exercise_id") or exercise_id,
            instance_id=instance_id,
        ))

    # Future-dated frames are clock skew, never observed present
    # state. They stay in the replay (the record exists) labelled
    # unknown, and do not create active edges.
    future_frames = 0
    for frame in frames:
        stamp = _parse_time(frame.get("timestamp"))
        if stamp is not None and (stamp - moment).total_seconds() > 300:
            frame["provenance"] = "unknown"
            frame["clock_skew"] = True
            future_frames += 1
    if future_frames:
        notes.append(
            f"{future_frames} frame(s) are future-dated (clock "
            "skew) and labelled unknown, not observed.")

    # Time window filter. Frames with no readable timestamp are kept
    # only when no window was asked for; they sort last.
    windowed: list[dict] = []
    pre_window: list[dict] = []
    undated = 0
    for frame in frames:
        moment = _parse_time(frame.get("timestamp"))
        if moment is None:
            undated += 1
            if since_at is None and until_at is None:
                windowed.append(frame)
            continue
        if since_at and moment < since_at:
            pre_window.append(frame)
            continue
        if until_at and moment > until_at:
            continue
        windowed.append(frame)
    if undated:
        notes.append(
            f"{undated} frame(s) had no readable timestamp"
            + (" and were left out of the time window."
               if since_at or until_at else "; they are shown last.")
        )
    frames = windowed

    def sort_key(frame):
        return (
            _parse_time(frame.get("timestamp"))
            or datetime.max.replace(tzinfo=timezone.utc),
            _KIND_ORDER.get(frame["kind"], len(FRAME_KINDS)),
            str(frame.get("record_id")),
            frame["title"],
        )

    frames.sort(key=sort_key)
    pre_window.sort(key=sort_key)

    # Accumulate visible state. Edges only ever come from observed
    # network events and expire after the active-edge window.
    state = {
        "events": 0, "alerts": 0,
        "incident_status": {}, "affected": set(),
        "last_seen": {}, "edges": {},
    }

    def active_edges_at(moment):
        result = []
        for key in sorted(state["edges"]):
            edge = state["edges"][key]
            last = _parse_time(edge.get("last_seen"))
            if (moment is not None and last is not None
                    and active_edge_window_seconds is not None
                    and (moment - last).total_seconds()
                    > active_edge_window_seconds):
                continue  # expired: last_seen + window has passed
            result.append(dict(edge))
        return result

    def snapshot(moment):
        statuses = state["incident_status"].values()
        return {
            "events_so_far": state["events"],
            "alerts_so_far": state["alerts"],
            "open_incidents": sum(
                1 for status in statuses
                if status in ("open", "investigating")),
            "unknown_status_incidents": sum(
                1 for status in statuses
                if status == "unknown_at_time"),
            "affected_roles": sorted(state["affected"]),
            "last_seen_by_role": dict(sorted(state["last_seen"].items())),
            "active_edges": active_edges_at(moment),
        }

    def apply(frame):
        if frame["kind"] == "event":
            state["events"] += 1
            if frame.get("event_type") == "network_event" \
                    and not frame.get("clock_skew"):
                source = frame.get("source_role")
                target = frame.get("destination_role")
                if source and target:
                    key = (source, target)
                    edge = state["edges"].get(key)
                    if edge is None:
                        edge = {
                            "source_role": source,
                            "target_role": target,
                            "provenance": "observed",
                            "count": 0,
                            "first_seen": frame.get("timestamp"),
                            "last_seen": frame.get("timestamp"),
                        }
                        state["edges"][key] = edge
                    edge["count"] += 1
                    edge["last_seen"] = frame.get("timestamp")
                    state["affected"].add(target)
            elif frame.get("role"):
                state["affected"].add(frame["role"])
        elif frame["kind"] == "alert":
            state["alerts"] += 1
        elif frame["kind"] in ("incident", "response"):
            if frame.get("status") and frame.get("record_id") is not None:
                # Only incident records change the open count; audit
                # responses carry a result, not an incident status.
                if frame["kind"] == "incident" or frame.get("alert_id"):
                    state["incident_status"][frame["record_id"]] = \
                        frame["status"]
        for role in frame["roles"]:
            if frame.get("timestamp") is not None:
                state["last_seen"][role] = frame["timestamp"]

    # Before = state at the window start, from pre-window records.
    for frame in pre_window:
        apply(frame)
    before = snapshot(since_at)
    if pre_window:
        notes.append(
            f"{len(pre_window)} record(s) before the window start "
            "are reflected in the before state, not shown as frames.")

    for index, frame in enumerate(frames):
        frame["index"] = index
        apply(frame)
        moment = _parse_time(frame.get("timestamp"))
        summary = snapshot(moment)
        frame["active_edges"] = summary.pop("active_edges")
        frame["state_summary"] = summary

    if frames:
        after = dict(frames[-1]["state_summary"])
        after["active_edges"] = deepcopy(frames[-1]["active_edges"])
    elif pre_window:
        after = deepcopy(before)
        notes.append("No stored records matched inside the window; "
                     "the after state equals the before state.")
    else:
        after = _empty_state()
        notes.append("No stored records matched; the replay is empty. "
                     "Nothing was invented to fill it.")

    replay = {
        "replay_id": "",
        "instance_id": instance_id,
        "exercise_id": exercise_id,
        "incident_id": incident_id,
        "window": {
            "since": since,
            "until": until,
            "first_frame_at": frames[0]["timestamp"] if frames else None,
            "last_frame_at": frames[-1]["timestamp"] if frames else None,
        },
        "frame_count": len(frames),
        "active_edge_window_seconds": active_edge_window_seconds,
        "frames": frames,
        "before": before,
        "after": after,
        "consistency_hash": "",
        "source_notes": notes,
        "executes": EXECUTES,
        "generated_at": _now_text(),
    }
    identity = {
        "instance_id": instance_id,
        "exercise_id": exercise_id,
        "incident_id": incident_id,
        "since": since,
        "until": until,
        "active_edge_window_seconds": active_edge_window_seconds,
        "frames": [
            [f["timestamp"], f["kind"], f["record_id"]] for f in frames
        ],
    }
    replay["replay_id"] = "RPL-" + hashlib.sha256(
        _canonical(identity).encode()
    ).hexdigest()[:16].upper()
    hashed = {
        key: value for key, value in replay.items()
        if key not in ("generated_at", "consistency_hash")
    }
    replay["consistency_hash"] = hashlib.sha256(
        _canonical(hashed).encode()
    ).hexdigest()
    return replay


def _frames_of(replay: Any) -> list[dict]:
    if not isinstance(replay, dict) or not isinstance(
        replay.get("frames"), list
    ):
        raise ValueError("replay must be a dict from build_replay")
    return replay["frames"]


def frame_at(replay: dict, index: int) -> dict:
    """Return a copy of one frame; IndexError when out of bounds."""
    frames = _frames_of(replay)
    if not isinstance(index, int) or isinstance(index, bool):
        raise ValueError("index must be a whole number")
    if not 0 <= index < len(frames):
        raise IndexError(
            f"frame index {index} is out of range; the replay has "
            f"{len(frames)} frame(s)"
        )
    return deepcopy(frames[index])


def replay_slice(replay: dict, start: int | None = None,
                 end: int | None = None) -> list[dict]:
    """Return copies of frames[start:end] (normal list slice rules)."""
    frames = _frames_of(replay)
    for field, value in (("start", start), ("end", end)):
        if value is not None and (
            not isinstance(value, int) or isinstance(value, bool)
        ):
            raise ValueError(f"{field} must be a whole number or None")
    return deepcopy(frames[start:end])


def attach_annotations(replay: dict, annotations: list[dict]) -> dict:
    """Return a copy of the replay with notes attached to their frames.

    The original replay (and its consistency hash) is unchanged; notes
    are a reader's layer on top, not part of the recorded evidence.
    """
    result = deepcopy(replay)
    frames = _frames_of(result)
    for frame in frames:
        frame["annotations"] = []
    for note in annotations or []:
        if not isinstance(note, dict):
            continue
        index = note.get("frame_index")
        if isinstance(index, int) and 0 <= index < len(frames):
            frames[index]["annotations"].append(deepcopy(note))
    return result


# -- annotations ----------------------------------------------------------

_ANNOTATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS replay_annotations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    replay_id TEXT NOT NULL,
    frame_index INTEGER NOT NULL,
    author TEXT NOT NULL,
    author_role TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    exercise_id TEXT,
    student_username TEXT
);
CREATE INDEX IF NOT EXISTS idx_replay_annotations_replay
    ON replay_annotations (replay_id, frame_index, id);
"""


class ReplayAnnotations:
    """A person's notes on replay frames, in their own small table.

    Faculty annotate replays for teaching; the API layer decides who
    may add or read notes (faculty/admin manage, a student may only
    touch notes linked to their own username). This class stores
    ``student_username`` when a note belongs to a student so that
    check can be made, but it does not itself authorize anyone.
    Annotating executes nothing and never changes the replay.
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        with self._lock:
            self._db.executescript(_ANNOTATION_SCHEMA)
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "ReplayAnnotations":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def add(
        self,
        replay_id: str,
        frame_index: int,
        author: str,
        author_role: str,
        note: str,
        exercise_id: str | None = None,
        student_username: str | None = None,
    ) -> dict:
        """Store one note and return it. Plain-English validation."""
        replay_id = _text(replay_id, "replay_id")
        author = _text(author, "author")
        author_role = _text(author_role, "author_role")
        if author_role not in USER_ROLES:
            raise ValueError(
                f"author_role must be one of {', '.join(USER_ROLES)}"
            )
        note = _text(note, "note")
        if len(note) > MAX_NOTE_LENGTH:
            raise ValueError(
                f"note is too long (over {MAX_NOTE_LENGTH} characters)"
            )
        if not isinstance(frame_index, int) or isinstance(frame_index, bool) \
                or frame_index < 0:
            raise ValueError("frame_index must be a whole number, 0 or more")
        if exercise_id is not None:
            exercise_id = _text(exercise_id, "exercise_id")
        if student_username is not None:
            student_username = _text(student_username, "student_username")
        created_at = _now_text()
        with self._lock:
            with self._db:
                cursor = self._db.execute(
                    "INSERT INTO replay_annotations (replay_id, "
                    "frame_index, author, author_role, note, created_at, "
                    "exercise_id, student_username) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (replay_id, frame_index, author, author_role, note,
                     created_at, exercise_id, student_username),
                )
            row = self._db.execute(
                "SELECT * FROM replay_annotations WHERE id = ?",
                (cursor.lastrowid,),
            ).fetchone()
        return dict(row)

    def list(self, replay_id: str) -> list[dict]:
        """Notes for one replay, by frame then time added."""
        replay_id = _text(replay_id, "replay_id")
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM replay_annotations WHERE replay_id = ? "
                "ORDER BY frame_index, created_at, id",
                (replay_id,),
            ).fetchall()
        return [dict(row) for row in rows]


# -- student isolation helper ----------------------------------------------


def can_view_replay(
    actor_role: Any,
    actor_username: Any,
    replay: Any,
    assignments: Any = None,
) -> bool:
    """True when this actor may view this replay. Enforced by the API.

    ``admin``, ``faculty``, ``analyst`` and ``viewer`` may view any
    replay. A ``student`` may view a replay only when an assignment or
    result in ``assignments`` links their username to the replay's
    exercise: the item names the student (``student_usernames`` list
    or ``student_username``) and names the exercise (``exercise_id``,
    or ``exercise_pack_id`` equal to the replay's exercise or its
    ``exercise_pack_id`` when present). A replay with no exercise, a
    student with no matching assignment, and every unknown role are
    refused.

    Class-group assignments must be expanded by the caller first (for
    example with ``FacultyService.assigned_students``): this helper
    cannot see class membership, so a bare ``class_group`` never
    grants access. That fails closed, which is the safe direction for
    student isolation.
    """
    if actor_role in STAFF_ROLES:
        return True
    if actor_role != "student":
        return False
    if not isinstance(actor_username, str) or not actor_username:
        return False
    if not isinstance(replay, dict):
        return False
    exercise_id = replay.get("exercise_id")
    pack_id = replay.get("exercise_pack_id")
    if not exercise_id and not pack_id:
        return False
    if not isinstance(assignments, (list, tuple)):
        return False
    for item in assignments:
        if not isinstance(item, dict):
            continue
        names = item.get("student_usernames")
        named = (
            item.get("student_username") == actor_username
            or (isinstance(names, (list, tuple))
                and actor_username in names)
        )
        if not named:
            continue
        item_exercise = item.get("exercise_id")
        item_pack = item.get("exercise_pack_id")
        if exercise_id and item_exercise == exercise_id:
            return True
        if exercise_id and item_pack == exercise_id:
            return True
        if pack_id and item_pack == pack_id:
            return True
        if pack_id and item_exercise == pack_id:
            return True
    return False


def verify_replay(replay: dict, *, store: Any = None,
                  platform: Any = None, now: Any = None) -> dict:
    """Verify a replay's internal consistency (and optionally rebuild).

    Recomputes the consistency hash and replay id from the body,
    checks frame indices/order and that state counters never go
    backwards, and that active edges are observed and not
    future-dated. With ``store``/``platform`` supplied, rebuilds the
    replay from the same window and compares hashes -- the
    historical-reconstruction check. Executes nothing.
    """
    frames = _frames_of(replay)
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str,
              offenders: list | None = None) -> None:
        checks.append({"check": name, "passed": bool(ok),
                       "detail": detail, "offenders": offenders or []})

    hashed = {k: v for k, v in replay.items()
              if k not in ("generated_at", "consistency_hash")}
    recomputed = hashlib.sha256(
        _canonical(hashed).encode()).hexdigest()
    check("consistency_hash",
          recomputed == replay.get("consistency_hash"),
          "body hashes to the recorded consistency_hash")
    window = replay.get("window") or {}
    identity = {
        "instance_id": replay.get("instance_id"),
        "exercise_id": replay.get("exercise_id"),
        "incident_id": replay.get("incident_id"),
        "since": window.get("since"), "until": window.get("until"),
        "active_edge_window_seconds": replay.get(
            "active_edge_window_seconds", 900),
        "frames": [[f.get("timestamp"), f.get("kind"),
                    f.get("record_id")] for f in frames],
    }
    expected_id = "RPL-" + hashlib.sha256(
        _canonical(identity).encode()).hexdigest()[:16].upper()
    check("replay_id", expected_id == replay.get("replay_id"),
          "replay_id recomputes from identity + frame list")
    check("frame_count", replay.get("frame_count") == len(frames),
          "frame_count matches the frames list")
    check("frame_indices",
          [f.get("index") for f in frames] == list(range(len(frames))),
          "frame indices are 0..n-1 in order")
    stamps = [_parse_time(f.get("timestamp")) for f in frames]
    dated = [s for s in stamps if s is not None]
    check("frames_sorted", dated == sorted(dated),
          "dated frames are in time order")
    backwards = []
    previous = {"events_so_far": 0, "alerts_so_far": 0}
    for frame in frames:
        summary = frame.get("state_summary") or {}
        for key in previous:
            if summary.get(key, 0) < previous[key]:
                backwards.append(frame.get("index"))
            previous[key] = max(previous[key], summary.get(key, 0))
    check("state_counters_monotonic", not backwards,
          "events/alerts so far never decrease", backwards)
    moment = _parse_time(now) if isinstance(now, str) else (
        now if isinstance(now, datetime)
        else datetime.now(timezone.utc))
    bad_edges = []
    for frame in frames:
        for edge in frame.get("active_edges") or []:
            stamp = _parse_time(edge.get("last_seen"))
            if edge.get("provenance") != "observed" or (
                    stamp is not None
                    and (stamp - moment).total_seconds() > 300):
                bad_edges.append(
                    f"{edge.get('source_role')}->{edge.get('target_role')}")
    check("active_edges_observed", not bad_edges,
          "active edges are observed and not future-dated", bad_edges)
    future_observed = [
        f.get("record_id") for f in frames
        if _parse_time(f.get("timestamp")) is not None
        and (_parse_time(f.get("timestamp")) - moment).total_seconds()
        > 300 and f.get("provenance") == "observed"]
    check("future_frames_not_observed", not future_observed,
          "future-dated frames are labelled unknown/clock skew",
          future_observed)
    rebuilt_hash = None
    if store is not None or platform is not None:
        rebuilt = build_replay(
            store=store, platform=platform,
            instance_id=replay.get("instance_id") or "PTI-01",
            exercise_id=replay.get("exercise_id"),
            incident_id=replay.get("incident_id"),
            since=window.get("since"), until=window.get("until"),
            active_edge_window_seconds=replay.get(
                "active_edge_window_seconds", 900),
            now=now)
        rebuilt_hash = rebuilt["consistency_hash"]
        check("rebuild_matches",
              rebuilt_hash == replay.get("consistency_hash"),
              "rebuilding from the supplied records reproduces "
              "the same consistency hash")
    return {
        "verified": all(c["passed"] for c in checks),
        "checks": checks,
        "passed": sum(1 for c in checks if c["passed"]),
        "failed": sum(1 for c in checks if not c["passed"]),
        "recomputed_hash": recomputed,
        "rebuilt_hash": rebuilt_hash,
        "basis": "consistency of the replay body"
                 + (" and rebuild from supplied records"
                    if rebuilt_hash else
                    "; supply store/platform to also verify the "
                    "reconstruction against its records"),
    }


def state_at_time(replay: dict, timestamp: Any) -> dict:
    """Historical state as of a moment: last frame at or before it.

    Before the first frame this is the replay's ``before`` state;
    the basis says which. No state is interpolated or invented
    between frames.
    """
    frames = _frames_of(replay)
    moment = _parse_time(timestamp) if isinstance(timestamp, str) \
        else timestamp
    if not isinstance(moment, datetime):
        raise ValueError("timestamp must be ISO 8601 text or datetime")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    chosen = None
    for frame in frames:
        stamp = _parse_time(frame.get("timestamp"))
        if stamp is not None and stamp <= moment:
            chosen = frame
        elif stamp is not None and stamp > moment:
            break
    if chosen is None:
        return {"timestamp": moment.isoformat(),
                "state": deepcopy(replay.get("before") or _empty_state()),
                "frame_index": None,
                "basis": "before the first frame; accumulated "
                         "pre-window state, not an empty invention"}
    state = deepcopy(chosen.get("state_summary") or {})
    state["active_edges"] = deepcopy(chosen.get("active_edges") or [])
    return {"timestamp": moment.isoformat(), "state": state,
            "frame_index": chosen.get("index"),
            "frame_timestamp": chosen.get("timestamp"),
            "basis": "state after the last frame at or before the "
                     "requested time; nothing interpolated"}
