"""Incident reconstruction from stored records only.

This module rebuilds what can be shown about an incident or exercise
window from events, alerts, incidents, evidence records and audit
entries that are already stored. It probes nothing and changes
nothing.

Two kinds of relationship are kept strictly apart:

- ``confirmed`` / ``observed``: a stored network event names both
  roles, or a stored alert cites a stored event as evidence.
- ``inferred``: events on different roles happened close together in
  time, or the same user appears on different roles. This is a
  reasoned guess with the basis written down. An inferred
  relationship is never labelled confirmed.

MITRE techniques named in a detection alert title are
``confirmed-from-alert``. Techniques guessed from event words are
``inferred``. Missing telemetry is reported plainly: if no endpoint,
network or monitor-health records exist in the window, that gap is
listed instead of being filled in.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from .detection import MITRE_TECHNIQUES

_TECHNIQUE_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")

# Conservative word-to-technique guesses. These are always labelled
# inferred; a keyword alone does not confirm a technique.
_KEYWORD_TECHNIQUES = (
    (("authentication_failure", "failed login", "login failure",
      "brute force", "password guessing"), "T1110"),
    (("powershell",), "T1059.001"),
    (("windows command shell", "cmd.exe", "command_shell"), "T1059.003"),
    (("port_scan", "port scan", "network scan", "service scan"), "T1046"),
    (("account_create", "account created", "user created",
      "create account"), "T1136"),
    (("service_create", "service created", "new service"), "T1543"),
    (("dns_query", "dns query", "dns tunnel"), "T1071.004"),
    (("file_download", "tool transfer", "ingress tool"), "T1105"),
    (("valid account", "successful login after failures"), "T1078"),
    (("defense evasion", "impair defenses", "log cleared",
      "audit log cleared"), "T1562"),
    (("remote service", "lateral movement", "remote logon"), "T1021"),
    (("data encrypted", "ransomware", "encryption for impact"), "T1486"),
)

_ENDPOINT_SOURCES = ("wazuh", "sysmon", "linux")
_NETWORK_SOURCES = ("suricata", "zeek")
_PROXIMITY_SECONDS = 600  # 10 minutes
_SAME_USER_SECONDS = 3600  # same user across roles within one hour


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _clean_role(value: Any) -> str:
    if not isinstance(value, str):
        return "unknown"
    role = value.strip().lower().replace("-", "_").replace(" ", "_")
    return role or "unknown"


def _record_id(record: dict) -> str | None:
    return record.get("event_id") or record.get("alert_id") or record.get("id")


def _in_window(stamp: Any, since: datetime | None,
               until: datetime | None) -> bool:
    moment = _parse_time(stamp)
    if moment is None:
        return since is None and until is None
    if since is not None and moment < since:
        return False
    if until is not None and moment > until:
        return False
    return True


def _records_from(store: Any, instance_id: str, exercise_id: str | None,
                  since: str | None, until: str | None) -> list[dict]:
    if store is None:
        return []
    if isinstance(store, (list, tuple)):
        since_m, until_m = _parse_time(since), _parse_time(until)
        return [
            r for r in store if isinstance(r, dict)
            and r.get("instance_id", instance_id) == instance_id
            and (exercise_id is None
                 or r.get("exercise_id", exercise_id) == exercise_id)
            and _in_window(r.get("timestamp"), since_m, until_m)
        ]
    if hasattr(store, "query"):
        records, offset = [], 0
        while True:
            page = store.query(
                instance_id=instance_id, exercise_id=exercise_id,
                since=since, until=until, limit=1000, offset=offset)
            records.extend(page)
            if len(page) < 1000:
                return records
            offset += 1000
    raise ValueError("store must be an EventStore, a list of records, or None")


def _incident_from(store: Any, incident_id: str | None,
                   exercise_id: str | None) -> tuple[dict | None, list[dict]]:
    incidents: list[dict] = []
    if isinstance(store, (list, tuple)):
        incidents = [r for r in store if isinstance(r, dict)
                     and r.get("kind") == "incident"
                     and (exercise_id is None
                          or r.get("exercise_id", exercise_id) == exercise_id)]
    elif store is not None and hasattr(store, "list_incidents"):
        try:
            incidents = store.list_incidents(exercise_id=exercise_id)
        except TypeError:
            incidents = store.list_incidents()
    if incident_id is None:
        return None, incidents
    if store is not None and hasattr(store, "get_incident"):
        incident = store.get_incident(incident_id)
        if incident is not None:
            return incident, incidents
    for incident in incidents:
        if incident.get("incident_id") == incident_id:
            return incident, incidents
    return None, incidents


def _evidence_from(platform: Any, instance_id: str,
                   exercise_id: str | None,
                   incident_id: str | None) -> list[dict]:
    if platform is None:
        return []
    if isinstance(platform, (list, tuple)):
        return [e for e in platform if isinstance(e, dict)]
    if not hasattr(platform, "list_evidence"):
        return []
    try:
        records = platform.list_evidence(
            instance_id=instance_id, exercise_id=exercise_id,
            incident_id=incident_id)
    except TypeError:
        records = platform.list_evidence()
    result = []
    for record in records:
        if not isinstance(record, dict):
            continue
        entry = dict(record)
        evidence_id = entry.get("evidence_id") or entry.get("id")
        entry["evidence_id"] = evidence_id
        # Integrity: content is stored outside the database, so the
        # hash cannot be checked here. platform.verify_evidence needs
        # the content and writes a custody entry, so it is not called
        # from this read-only path. Report what is actually known.
        if entry.get("integrity_status"):
            entry["integrity_status"] = entry["integrity_status"]
            entry["integrity_detail"] = "status recorded on the evidence record"
        elif entry.get("sha256"):
            entry["integrity_status"] = "unknown"
            entry["integrity_detail"] = (
                "a SHA-256 hash is registered, but the evidence content "
                "was not provided here, so the hash was not checked")
        else:
            entry["integrity_status"] = "unknown"
            entry["integrity_detail"] = "no hash is registered for this evidence"
        entry["integrity_provenance"] = "unknown"
        if hasattr(platform, "evidence_custody") and evidence_id:
            try:
                custody = platform.evidence_custody(evidence_id)
            except Exception:
                custody = []
            entry["custody_count"] = len(custody)
            entry["custody_recorded"] = bool(custody)
        entry["provenance"] = "configured"
        result.append(entry)
    return result


def _audit_from(platform: Any, since: datetime | None, until: datetime | None,
                markers: set[str]) -> list[dict]:
    if platform is None or not hasattr(platform, "list_audit"):
        return []
    try:
        entries = platform.list_audit(limit=1000)
    except TypeError:
        entries = platform.list_audit()
    result = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if not _in_window(entry.get("timestamp"), since, until):
            continue
        if markers:
            text = " ".join(str(entry.get(k) or "") for k in
                            ("action", "target", "detail"))
            if not any(marker and marker in text for marker in markers):
                continue
        result.append({**entry, "provenance": "observed"})
    return result


def _roles_of(record: dict) -> list[str]:
    if record.get("kind") == "endpoint_event":
        return [_clean_role(record.get("role"))]
    if record.get("kind") == "network_event":
        return [_clean_role(record.get("source_role")),
                _clean_role(record.get("destination_role"))]
    if record.get("role"):
        return [_clean_role(record.get("role"))]
    return []


def reconstruct(
    store: Any = None,
    platform: Any = None,
    instance_id: str = "PTI-01",
    exercise_id: str | None = None,
    incident_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    twin: dict | None = None,
    now: Any = None,
) -> dict:
    """Reconstruct an incident or exercise window from stored records."""
    if not isinstance(instance_id, str) or not instance_id.strip():
        raise ValueError("instance_id must be non-empty text")
    since_m, until_m = _parse_time(since), _parse_time(until)
    moment = _parse_time(now) or datetime.now(timezone.utc)

    def is_future(value) -> bool:
        parsed = _parse_time(value)
        return parsed is not None and parsed > moment

    if since is not None and since_m is None:
        raise ValueError("since must be an ISO 8601 timestamp")
    if until is not None and until_m is None:
        raise ValueError("until must be an ISO 8601 timestamp")
    if since_m and until_m and since_m > until_m:
        raise ValueError("since must not be after until")

    incident, incidents = _incident_from(store, incident_id, exercise_id)
    if incident is not None and exercise_id is None:
        exercise_id = incident.get("exercise_id")
    records = _records_from(store, instance_id, exercise_id, since, until)
    notes: list[str] = []

    # The incident's own alert belongs in the story even if the
    # caller's window starts after it.
    if incident is not None and incident.get("alert_id"):
        known_ids = {_record_id(r) for r in records}
        if incident["alert_id"] not in known_ids and hasattr(store, "get_event"):
            alert = store.get_event(incident["alert_id"])
            if alert is not None:
                records.append(alert)
                notes.append(
                    "The incident alert was added even though it falls "
                    "outside the requested window.")
    if incident_id is not None and incident is None:
        notes.append(
            f"Incident {incident_id} was not found in the store; the "
            "reconstruction covers the window only.")

    records.sort(key=lambda r: (
        _parse_time(r.get("timestamp")) is None,
        _parse_time(r.get("timestamp")) or moment,
        str(_record_id(r) or "")))
    by_id = {_record_id(r): r for r in records if _record_id(r)}
    events = [r for r in records if r.get("kind") in
              ("endpoint_event", "network_event")]
    alerts = [r for r in records if r.get("kind") == "security_alert"]
    health_records = [r for r in records if r.get("kind") == "monitoring_health"]

    evidence = _evidence_from(platform, instance_id, exercise_id, incident_id)
    markers = {m for m in (incident_id, exercise_id) if m}
    markers.update(str(e.get("evidence_id")) for e in evidence if e.get("evidence_id"))
    if incident is not None and incident.get("alert_id"):
        markers.add(str(incident["alert_id"]))
    audit = _audit_from(platform, since_m, until_m, markers)

    # -- timeline ---------------------------------------------------
    timeline: list[dict] = []
    for record in records:
        kind = record.get("kind")
        timeline.append({
            "timestamp": record.get("timestamp"),
            "id": _record_id(record),
            "kind": kind,
            "type": kind,
            "title": record.get("title") or record.get("summary") or kind,
            "summary": record.get("summary") or record.get("title") or "",
            "event_type": record.get("event_type"),
            "roles": _roles_of(record),
            "role": (_roles_of(record) or [None])[0],
            "severity": record.get("severity"),
            "source": record.get("source"),
            "user": record.get("user"),
            "provenance": ("unknown" if is_future(record.get("timestamp"))
                           else "observed"),
            "confidence": ("low" if is_future(record.get("timestamp"))
                           else "high"),
            "clock_skew": is_future(record.get("timestamp")),
            "basis": ("future-dated stored record; clock skew, not "
                      "observed" if is_future(record.get("timestamp"))
                      else "stored record"),
        })
    for item in incidents:
        if incident_id is not None and item.get("incident_id") != incident_id:
            continue
        stamp = item.get("created_at") or item.get("timestamp")
        if not _in_window(stamp, since_m, until_m):
            continue
        timeline.append({
            "timestamp": stamp, "id": item.get("incident_id"),
            "kind": "incident", "type": "incident",
            "title": item.get("summary") or "Incident opened",
            "summary": item.get("summary") or "",
            "event_type": None, "roles": [], "role": None,
            "severity": item.get("severity"), "source": None,
            "user": item.get("assigned_to"),
            "provenance": "observed", "confidence": "high",
            "basis": "stored incident record",
        })
    for item in evidence:
        timeline.append({
            "timestamp": item.get("registered_at"),
            "id": item.get("evidence_id"),
            "kind": "evidence", "type": "evidence",
            "title": f"Evidence registered: {item.get('name') or item.get('evidence_id')}",
            "summary": item.get("description") or "",
            "event_type": None, "roles": [], "role": None,
            "severity": None, "source": None,
            "user": item.get("registered_by"),
            "provenance": "configured", "confidence": "medium",
            "basis": "evidence registry record; content is stored outside",
        })
    for entry in audit:
        timeline.append({
            "timestamp": entry.get("timestamp"),
            "id": f"audit:{entry.get('id')}",
            "kind": "audit", "type": "audit",
            "title": f"{entry.get('actor')}: {entry.get('action')} "
                     f"{entry.get('target') or ''}".strip(),
            "summary": entry.get("detail") or "",
            "event_type": None, "roles": [], "role": None,
            "severity": None, "source": None, "user": entry.get("actor"),
            "provenance": "observed", "confidence": "high",
            "basis": "stored audit entry",
        })
    timeline.sort(key=lambda e: (
        _parse_time(e.get("timestamp")) is None,
        _parse_time(e.get("timestamp")) or moment,
        str(e.get("id") or "")))

    # -- affected nodes ----------------------------------------------
    twin_by_role: dict[str, list[dict]] = {}
    if isinstance(twin, dict):
        for node in twin.get("nodes", []):
            if isinstance(node, dict) and node.get("kind") != "segment":
                twin_by_role.setdefault(node.get("role", "unknown"), []).append(node)
    role_stats: dict[str, dict] = {}
    for record in events:
        for role in _roles_of(record):
            stats = role_stats.setdefault(role, {
                "count": 0, "first_seen": None, "last_seen": None,
                "sources": set(), "severities": set(),
                "future_count": 0})
            stats["count"] += 1
            stamp = record.get("timestamp")
            stamp_at = _parse_time(stamp)
            if stamp_at is not None and stamp_at > moment:
                stats["future_count"] += 1
            elif stamp_at is not None:
                if stats["first_seen"] is None or stamp_at < _parse_time(
                        stats["first_seen"]):
                    stats["first_seen"] = stamp
                if stats["last_seen"] is None or stamp_at > _parse_time(
                        stats["last_seen"]):
                    stats["last_seen"] = stamp
            if record.get("source"):
                stats["sources"].add(str(record["source"]))
            if record.get("severity"):
                stats["severities"].add(str(record["severity"]))
    nodes = []
    for role in sorted(role_stats):
        stats = role_stats[role]
        twin_nodes = twin_by_role.get(role, [])
        nodes.append({
            "id": twin_nodes[0]["id"] if len(twin_nodes) == 1 else f"role:{role}",
            "role": role,
            "label": (twin_nodes[0].get("label") if len(twin_nodes) == 1
                      else role.replace("_", " ")),
            "asset_id": (twin_nodes[0].get("asset_id")
                         if len(twin_nodes) == 1 else None),
            "provenance": ("unknown" if stats["last_seen"] is None
                           else "observed"),
            "confidence": ("low" if stats["last_seen"] is None
                           else "high" if len(twin_nodes) <= 1
                           else "medium"),
            "clock_skew": bool(stats["future_count"]),
            "scope": "role",
            "event_count": stats["count"],
            "first_seen": stats["first_seen"],
            "last_seen": stats["last_seen"],
            "sources": sorted(stats["sources"]),
            "severities": sorted(stats["severities"]),
            "basis": "stored events name this role",
            "unknown_fields": (
                [] if len(twin_nodes) == 1 else
                [{"field": "asset_identity",
                  "reason": ("no twin node matches this role" if not twin_nodes
                             else "several twin nodes share this role"),
                  "provenance": "unknown"}]),
        })

    # -- edges --------------------------------------------------------
    edges: list[dict] = []
    network_pairs: dict[tuple[str, str], dict] = {}
    for record in events:
        if record.get("kind") != "network_event":
            continue
        pair = (_clean_role(record.get("source_role")),
                _clean_role(record.get("destination_role")))
        bucket = network_pairs.setdefault(pair, {
            "count": 0, "event_ids": [], "ports": set(),
            "protocols": set(), "first_seen": None, "last_seen": None,
            "future_count": 0})
        bucket["count"] += 1
        if _record_id(record):
            bucket["event_ids"].append(_record_id(record))
        if isinstance(record.get("destination_port"), int):
            bucket["ports"].add(record["destination_port"])
        if record.get("protocol"):
            bucket["protocols"].add(str(record["protocol"]))
        stamp = record.get("timestamp")
        stamp_at = _parse_time(stamp)
        if stamp_at is not None and stamp_at > moment:
            bucket["future_count"] += 1
        elif stamp_at is not None:
            if bucket["first_seen"] is None or stamp_at < _parse_time(
                    bucket["first_seen"]):
                bucket["first_seen"] = stamp
            if bucket["last_seen"] is None or stamp_at > _parse_time(
                    bucket["last_seen"]):
                bucket["last_seen"] = stamp
    confirmed_pairs = set()
    for (source_role, dest_role), bucket in sorted(network_pairs.items()):
        future_only = bucket["last_seen"] is None and bucket["future_count"]
        if not future_only:
            confirmed_pairs.add((source_role, dest_role))
        edges.append({
            "id": f"role:{source_role}->role:{dest_role}",
            "source": f"role:{source_role}", "target": f"role:{dest_role}",
            "source_role": source_role, "target_role": dest_role,
            "kind": "network",
            "provenance": "unknown" if future_only else "observed",
            "confirmed": not future_only, "inferred": False,
            "confidence": "low" if future_only else "high",
            "clock_skew": bool(bucket["future_count"]),
            "scope": "role",
            "basis": f"{bucket['count']} stored network event(s) name "
                     "both roles",
            "event_ids": bucket["event_ids"],
            "evidence_event_ids": bucket["event_ids"],
            "count": bucket["count"],
            "ports": sorted(bucket["ports"]),
            "protocols": sorted(bucket["protocols"]),
            "first_seen": bucket["first_seen"],
            "last_seen": bucket["last_seen"],
        })

    uncertain: list[dict] = []
    for alert in alerts:
        for evidence_id in alert.get("evidence_event_ids") or []:
            event = by_id.get(evidence_id)
            if event is None:
                uncertain.append({
                    "id": f"{evidence_id}->{alert.get('alert_id')}",
                    "source": evidence_id, "target": alert.get("alert_id"),
                    "kind": "alert_evidence", "provenance": "unknown",
                    "confirmed": False, "inferred": False,
                    "confidence": "low",
                    "basis": "the alert cites this event, but the event "
                             "is not in the stored window, so the link "
                             "cannot be checked here",
                    "event_ids": [evidence_id],
                })
                continue
            for role in _roles_of(event):
                edges.append({
                    "id": f"role:{role}->{alert.get('alert_id')}",
                    "source": f"role:{role}", "target": alert.get("alert_id"),
                    "source_role": role, "target_role": None,
                    "kind": "alert_evidence", "provenance": "observed",
                    "confirmed": True, "inferred": False,
                    "confidence": "high",
                    "basis": f"alert cites stored event {evidence_id} "
                             f"on the {role} role as evidence",
                    "event_ids": [evidence_id],
                    "evidence_event_ids": [evidence_id],
                    "count": 1, "ports": [], "protocols": [],
                    "first_seen": event.get("timestamp"),
                    "last_seen": event.get("timestamp"),
                })

    # Inferred: endpoint events close in time on different roles, or
    # the same user on different roles. Aggregated by ordered role pair.
    endpoint = [r for r in events if r.get("kind") == "endpoint_event"
                and _parse_time(r.get("timestamp")) is not None]
    endpoint.sort(key=lambda r: _parse_time(r.get("timestamp")) or moment)
    inferred_pairs: dict[tuple[str, str], dict] = {}
    for index, first in enumerate(endpoint):
        first_role = _clean_role(first.get("role"))
        first_time = _parse_time(first.get("timestamp"))
        for second in endpoint[index + 1:index + 51]:
            second_time = _parse_time(second.get("timestamp"))
            gap = (second_time - first_time).total_seconds()
            if gap > _SAME_USER_SECONDS:
                break
            second_role = _clean_role(second.get("role"))
            if second_role == first_role:
                continue
            same_user = bool(first.get("user")) and first.get("user") == second.get("user")
            if gap > _PROXIMITY_SECONDS and not same_user:
                continue
            pair = (first_role, second_role)
            if pair in confirmed_pairs:
                continue
            bucket = inferred_pairs.setdefault(pair, {
                "count": 0, "event_ids": [], "same_user": False,
                "users": set(), "min_gap": None})
            bucket["count"] += 1
            for record in (first, second):
                rid = _record_id(record)
                if rid and rid not in bucket.get("_all_event_ids", set()):
                    bucket.setdefault("_all_event_ids", set()).add(rid)
                if rid and rid not in bucket["event_ids"] \
                        and len(bucket["event_ids"]) < 10:
                    bucket["event_ids"].append(rid)
            if same_user:
                bucket["same_user"] = True
                bucket["users"].add(str(first["user"]))
            if bucket["min_gap"] is None or gap < bucket["min_gap"]:
                bucket["min_gap"] = gap
    for (source_role, dest_role), bucket in sorted(inferred_pairs.items()):
        reasons = []
        if bucket["min_gap"] is not None and bucket["min_gap"] <= _PROXIMITY_SECONDS:
            reasons.append(
                f"endpoint events on both roles occurred within "
                f"{int(bucket['min_gap'])} seconds of each other")
        if bucket["same_user"]:
            reasons.append(
                "the same user appears on both roles: "
                + ", ".join(sorted(bucket["users"])))
        edge = {
            "id": f"inferred:role:{source_role}->role:{dest_role}",
            "source": f"role:{source_role}", "target": f"role:{dest_role}",
            "source_role": source_role, "target_role": dest_role,
            "kind": "inferred", "provenance": "inferred",
            "confirmed": False, "inferred": True,
            "confidence": "medium" if bucket["same_user"] or bucket["count"] >= 3
                          else "low",
            "basis": "; ".join(reasons)
                     + ". Timing and user matches suggest a link but do "
                       "not confirm one",
            "event_ids": bucket["event_ids"],
            "event_id_total": len(bucket.get("_all_event_ids", set())),
            "event_ids_truncated": len(
                bucket.get("_all_event_ids", set()))
            > len(bucket["event_ids"]),
            "evidence_event_ids": [],
            "count": bucket["count"], "ports": [], "protocols": [],
            "first_seen": None, "last_seen": None,
        }
        edges.append(edge)
        uncertain.append(edge)

    # -- MITRE --------------------------------------------------------
    mitre_by_id: dict[str, dict] = {}

    def add_mitre(technique: str, provenance: str, basis: str,
                  record_id: str | None, alert: bool) -> None:
        tactic, name = MITRE_TECHNIQUES.get(technique, (None, None))
        existing = mitre_by_id.get(technique)
        if existing is None:
            existing = {
                "technique_id": technique, "id": technique,
                "name": name, "tactic": tactic,
                "provenance": provenance,
                "confirmed": provenance == "confirmed-from-alert",
                "confidence": "high" if provenance == "confirmed-from-alert"
                              else "low",
                "basis": basis, "alert_ids": [], "event_ids": [],
                "count": 0,
            }
            mitre_by_id[technique] = existing
        elif provenance == "confirmed-from-alert" and not existing["confirmed"]:
            existing.update({
                "provenance": provenance, "confirmed": True,
                "confidence": "high", "basis": basis})
        existing["count"] += 1
        key = "alert_ids" if alert else "event_ids"
        if record_id and record_id not in existing[key]:
            existing[key].append(record_id)

    for alert in alerts:
        for technique in _TECHNIQUE_RE.findall(str(alert.get("title") or "")):
            add_mitre(
                technique, "confirmed-from-alert",
                f"detection alert {alert.get('alert_id')} names this "
                "technique in its title",
                alert.get("alert_id"), alert=True)
    for record in events:
        text = " ".join(str(record.get(k) or "") for k in
                        ("event_type", "summary", "title")).lower()
        for keywords, technique in _KEYWORD_TECHNIQUES:
            if any(keyword in text for keyword in keywords):
                add_mitre(
                    technique, "inferred",
                    f"event words match a conservative keyword for this "
                    f"technique ({record.get('event_type') or 'summary'}); "
                    "a keyword alone does not confirm it",
                    _record_id(record), alert=False)
    mitre = sorted(mitre_by_id.values(),
                   key=lambda m: (not m["confirmed"], m["technique_id"]))

    # -- missing telemetry ---------------------------------------------
    present_sources = {str(r.get("source")).lower() for r in records if r.get("source")}
    endpoint_roles = {_clean_role(r.get("role")) for r in events
                      if r.get("kind") == "endpoint_event"}
    victim_endpoint = [
        r for r in events if r.get("kind") == "endpoint_event"
        and _clean_role(r.get("role")) == "victim"
        and str(r.get("source") or "").lower() in _ENDPOINT_SOURCES]
    network_sensor = [
        r for r in events if r.get("kind") == "network_event"
        and str(r.get("source") or "").lower() in _NETWORK_SOURCES]
    twin_health_observed = False
    if isinstance(twin, dict):
        twin_health_observed = any(
            s.get("provenance") == "observed"
            for s in twin.get("services", []) if isinstance(s, dict))
    expectations = [
        {
            "role": "victim", "expected": "victim endpoint telemetry",
            "expected_sources": list(_ENDPOINT_SOURCES),
            "present": bool(victim_endpoint),
            "present_sources": sorted(
                {str(r.get("source")).lower() for r in victim_endpoint}),
            "detail": "endpoint events from wazuh, sysmon or linux on "
                      "the victim role",
        },
        {
            "role": "network", "expected": "network sensor telemetry",
            "expected_sources": list(_NETWORK_SOURCES),
            "present": bool(network_sensor),
            "present_sources": sorted(
                {str(r.get("source")).lower() for r in network_sensor}),
            "detail": "network events from suricata or zeek",
        },
        {
            "role": "monitor", "expected": "monitor health telemetry",
            "expected_sources": ["monitoring_health", "service health"],
            "present": bool(health_records) or twin_health_observed,
            "present_sources": (
                ["monitoring_health"] if health_records else []
            ) + (["service health"] if twin_health_observed else []),
            "detail": "a monitoring health record or an observed "
                      "service health check for the monitor",
        },
    ]
    if "monitor" in endpoint_roles or "monitor" in twin_by_role:
        monitor_endpoint = [
            r for r in events if r.get("kind") == "endpoint_event"
            and _clean_role(r.get("role")) == "monitor"
            and str(r.get("source") or "").lower() in _ENDPOINT_SOURCES]
        expectations.append({
            "role": "monitor", "expected": "monitor endpoint telemetry",
            "expected_sources": list(_ENDPOINT_SOURCES),
            "present": bool(monitor_endpoint),
            "present_sources": sorted(
                {str(r.get("source")).lower() for r in monitor_endpoint}),
            "detail": "endpoint events from wazuh, sysmon or linux on "
                      "the monitor role",
        })
    missing = []
    for expectation in expectations:
        if expectation["present"]:
            continue
        missing.append({
            **expectation,
            "status": "missing",
            "provenance": "unknown",
            "confidence": "high",
            "basis": "expected by the lab design (configured), but no "
                     "matching record is stored in this window; the "
                     "telemetry may be absent, delayed, or outside "
                     "the window",
        })
    if missing:
        notes.append(
            "Missing telemetry lowers confidence: absence of records "
            "is not proof that nothing happened.")
    if not records:
        notes.append(
            "No stored records fall in this window, so the timeline "
            "is empty. Nothing has been invented to fill it.")
    if uncertain:
        notes.append(
            "Inferred relationships are labelled inferred and are "
            "never confirmed links.")

    stamps = [r.get("timestamp") for r in records
              if _parse_time(r.get("timestamp")) is not None]
    stamps.sort(key=lambda v: _parse_time(v))
    summary = {
        "record_count": len(records),
        "event_count": len(events),
        "alert_count": len(alerts),
        "timeline_count": len(timeline),
        "affected_roles": sorted(role_stats),
        "confirmed_edge_count": sum(1 for e in edges if e["confirmed"]),
        "inferred_edge_count": sum(1 for e in edges if e["provenance"] == "inferred"),
        "uncertain_relationship_count": len(uncertain),
        "mitre_count": len(mitre),
        "mitre_confirmed_count": sum(1 for m in mitre if m["confirmed"]),
        "mitre_inferred_count": sum(1 for m in mitre if not m["confirmed"]),
        "evidence_count": len(evidence),
        "audit_count": len(audit),
        "missing_telemetry_count": len(missing),
        "present_sources": sorted(present_sources),
        "severity_counts": {
            severity: sum(1 for r in records if r.get("severity") == severity)
            for severity in sorted({str(r.get("severity")) for r in records
                                    if r.get("severity")})
        },
    }
    return {
        "instance_id": instance_id,
        "exercise_id": exercise_id,
        "incident": incident,
        "incident_id": incident_id,
        "window": {
            "since": since, "until": until,
            "first_event_at": stamps[0] if stamps else None,
            "last_event_at": stamps[-1] if stamps else None,
        },
        "timeline": timeline,
        "nodes": nodes,
        "affected_assets": nodes,
        "edges": edges,
        "mitre": mitre,
        "evidence": evidence,
        "missing_telemetry": missing,
        "expected_telemetry": expectations,
        "uncertain_relationships": uncertain,
        "summary": summary,
        "source_notes": notes,
    }


def reconstruction_markdown(report: dict) -> str:
    """Simple-English Markdown for a reconstruction report."""
    if not isinstance(report, dict):
        raise ValueError("report must be a reconstruction object")
    lines = ["# Incident reconstruction", ""]
    lines.append(f"- Instance: {report.get('instance_id') or 'unknown'}")
    lines.append(f"- Exercise: {report.get('exercise_id') or 'unknown'}")
    incident = report.get("incident") or {}
    lines.append(
        f"- Incident: {incident.get('incident_id') or report.get('incident_id') or 'none named'}")
    window = report.get("window") or {}
    lines.append(
        f"- Window: {window.get('since') or window.get('first_event_at') or 'unknown'}"
        f" to {window.get('until') or window.get('last_event_at') or 'unknown'}")
    summary = report.get("summary") or {}
    lines.append(
        f"- Records: {summary.get('record_count', 0)} "
        f"({summary.get('event_count', 0)} events, "
        f"{summary.get('alert_count', 0)} alerts)")
    lines.append("")

    lines.append("## Timeline (stored records)")
    timeline = report.get("timeline") or []
    if not timeline:
        lines.append("No stored records fall in this window.")
    for entry in timeline:
        roles = ", ".join(entry.get("roles") or []) or "no role recorded"
        lines.append(
            f"- {entry.get('timestamp') or 'time unknown'} "
            f"[{entry.get('kind')}] {entry.get('title')} "
            f"(roles: {roles}; provenance: {entry.get('provenance')})")
    lines.append("")

    lines.append("## Confirmed relationships (observed)")
    confirmed = [e for e in report.get("edges", []) if e.get("confirmed")]
    if not confirmed:
        lines.append("None. No stored record confirms a relationship.")
    for edge in confirmed:
        lines.append(
            f"- {edge.get('source')} -> {edge.get('target')}: "
            f"{edge.get('basis')}")
    lines.append("")

    lines.append("## Inferred relationships (not confirmed)")
    inferred = [e for e in report.get("uncertain_relationships", [])]
    if not inferred:
        lines.append("None.")
    for edge in inferred:
        lines.append(
            f"- INFERRED, not confirmed: {edge.get('source')} -> "
            f"{edge.get('target')} (confidence: {edge.get('confidence')}). "
            f"Basis: {edge.get('basis')}")
    lines.append("")

    lines.append("## MITRE techniques")
    if not report.get("mitre"):
        lines.append("None recorded or inferred.")
    for item in report.get("mitre", []):
        label = ("confirmed from alert" if item.get("confirmed")
                 else "INFERRED, not confirmed")
        name = item.get("name") or "name unknown"
        lines.append(
            f"- {item.get('technique_id')} {name} ({label}). "
            f"Basis: {item.get('basis')}")
    lines.append("")

    lines.append("## Evidence")
    if not report.get("evidence"):
        lines.append("No evidence records are linked to this window.")
    for item in report.get("evidence", []):
        lines.append(
            f"- {item.get('evidence_id')}: {item.get('name') or 'unnamed'}; "
            f"integrity: {item.get('integrity_status')} "
            f"({item.get('integrity_detail')})")
    lines.append("")

    lines.append("## Missing telemetry (unknown, not proof of safety)")
    if not report.get("missing_telemetry"):
        lines.append("No expected telemetry is missing in this window.")
    for item in report.get("missing_telemetry", []):
        lines.append(
            f"- Missing: {item.get('expected')} "
            f"(expected sources: {', '.join(item.get('expected_sources') or [])}). "
            f"{item.get('basis')}")
    lines.append("")

    if report.get("source_notes"):
        lines.append("## Notes")
        for note in report["source_notes"]:
            lines.append(f"- {note}")
        lines.append("")
    return "\n".join(lines)


def incident_visualization_data(report: dict) -> dict:
    """Affected nodes/edges of a reconstruction, ready to render.

    Nodes/edges come only from the reconstruction report (which
    itself comes only from stored records). Missing telemetry is
    returned as unavailable gaps, never as invented nodes. Edge
    styles distinguish observed, inferred-unconfirmed and unknown
    (including future-dated/clock-skew edges).
    """
    if not isinstance(report, dict):
        raise ValueError("report must be a reconstruction object")
    display = {"observed": "observed", "configured": "registered",
               "inferred": "inferred-unconfirmed",
               "stale": "outdated", "unknown": "unknown"}
    nodes = []
    for node in report.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        nodes.append({
            **node,
            "affected": True,
            "symbol": node.get("role") or "unknown",
            "provenance_display": display.get(
                str(node.get("provenance") or "unknown"), "unknown"),
        })
    edges = []
    for edge in report.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        label = display.get(str(edge.get("provenance") or "unknown"),
                            "unknown")
        edges.append({
            **edge,
            "incident_edge": True,
            "style": label,
            "provenance_display": label,
            # Inferred/unknown edges are never confirmed, whatever
            # a hand-built report claims.
            "confirmed": bool(edge.get("confirmed"))
            and edge.get("provenance") == "observed",
        })
    gaps = [{
        "role": item.get("role"), "expected": item.get("expected"),
        "status": "unavailable",
        "provenance_display": "unavailable",
        "basis": item.get("basis"),
    } for item in (report.get("missing_telemetry") or [])
        if isinstance(item, dict)]
    return {
        "incident_id": report.get("incident_id"),
        "nodes": nodes,
        "node_ids": [n.get("id") for n in nodes],
        "edges": edges,
        "affected_node_ids": [n.get("id") for n in nodes],
        "affected_roles": (report.get("summary") or {}).get(
            "affected_roles", []),
        "unavailable_gaps": gaps,
        "truncated": any(e.get("event_ids_truncated") for e in edges),
        "legend": {
            "edge_styles": {
                "observed": "solid: stored record names both roles",
                "registered": "dashed: configured only",
                "inferred-unconfirmed": "dotted: timing/user "
                                        "inference, not confirmed",
                "outdated": "faded: stale observation",
                "unavailable": "grey: telemetry missing",
                "unknown": "grey: cannot be checked here",
            },
        },
        "basis": "reconstruction report only; no node or edge "
                 "invented for missing telemetry",
    }


def verify_reconstruction(report: dict, *, now: Any = None) -> dict:
    """Check a reconstruction report for internal honesty.

    Verifies timeline ordering, that confirmed edges are observed
    with evidence ids, inferred edges are unconfirmed, future-dated
    entries are not labelled observed, and summary counts match the
    body. Returns per-check results; a failed check names the
    offending ids. This verifies the report, not the incident.
    """
    if not isinstance(report, dict):
        raise ValueError("report must be a reconstruction object")
    moment = _parse_time(now) or datetime.now(timezone.utc)
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str,
              offenders: list | None = None) -> None:
        checks.append({"check": name, "passed": bool(ok),
                       "detail": detail,
                       "offenders": offenders or []})

    timeline = [t for t in (report.get("timeline") or [])
                if isinstance(t, dict)]
    stamps = [_parse_time(t.get("timestamp")) for t in timeline]
    dated = [s for s in stamps if s is not None]
    check("timeline_sorted", dated == sorted(dated),
          "dated timeline entries are in time order")
    future_observed = [
        t.get("id") for t in timeline
        if _parse_time(t.get("timestamp")) is not None
        and _parse_time(t.get("timestamp")) > moment
        and t.get("provenance") == "observed"]
    check("future_not_observed", not future_observed,
          "future-dated entries are clock skew, not observed",
          future_observed)
    edges = [e for e in (report.get("edges") or [])
             if isinstance(e, dict)]
    bad_confirmed = [
        e.get("id") for e in edges if e.get("confirmed")
        and (e.get("provenance") != "observed"
             or not (e.get("evidence_event_ids")
                     or e.get("event_ids")))]
    check("confirmed_edges_evidenced", not bad_confirmed,
          "confirmed edges are observed and cite stored events",
          bad_confirmed)
    bad_inferred = [e.get("id") for e in edges
                    if e.get("provenance") == "inferred"
                    and e.get("confirmed")]
    check("inferred_never_confirmed", not bad_inferred,
          "inferred edges are unconfirmed", bad_inferred)
    summary = report.get("summary") or {}
    mismatches = []
    expected_counts = {
        "timeline_count": len(timeline),
        "confirmed_edge_count": sum(1 for e in edges
                                    if e.get("confirmed")),
        "inferred_edge_count": sum(
            1 for e in edges if e.get("provenance") == "inferred"),
        "missing_telemetry_count": len(
            report.get("missing_telemetry") or []),
    }
    for key, expected in expected_counts.items():
        if key in summary and summary[key] != expected:
            mismatches.append(
                f"{key}: summary {summary[key]} != body {expected}")
    check("summary_counts_match", not mismatches,
          "summary counts match the report body", mismatches)
    nodes = [n for n in (report.get("nodes") or [])
             if isinstance(n, dict)]
    bad_nodes = [n.get("id") for n in nodes
                 if n.get("provenance") == "observed"
                 and n.get("last_seen") is None]
    check("observed_nodes_have_last_seen", not bad_nodes,
          "observed affected nodes carry a last-seen time", bad_nodes)
    return {
        "verified": all(c["passed"] for c in checks),
        "checks": checks,
        "passed": sum(1 for c in checks if c["passed"]),
        "failed": sum(1 for c in checks if not c["passed"]),
        "basis": "internal consistency of the report only; this "
                 "does not prove the incident happened as shown",
    }
