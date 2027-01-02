"""Detection coverage: configured is not the same as validated.

For every technique in the bundled MITRE subset this module states
one status, with the evidence behind it kept separate:

- ``validated``: a clean labelled validation run measured true
  positives for the technique with no false positives or false
  negatives for that technique. An observed alert -- synthetic or
  not -- never validates a technique by itself; alerts are reported
  as evidence only. Synthetic validation validates rule logic on
  synthetic data, not live detection.
- ``telemetry_missing``: an enabled rule exists, but none of the
  telemetry sources that could feed it was ever observed in the
  supplied records. The rule is configured; it has nothing to see.
- ``configured``: an enabled rule exists and telemetry is present
  (or telemetry state is unknown because no records were
  supplied), but nothing has validated it yet.
- ``blind``: no enabled rule covers the technique.

Precedence when several apply: validated, then telemetry_missing,
then configured, then blind. The boolean flags ``configured``,
``validated`` and ``telemetry_missing`` on each matrix row keep
the full picture when the single status hides part of it (a
validated rule can still have missing live telemetry).

Telemetry sources listed for a technique are alternatives: any one
observed source is enough for the technique to have telemetry.
``missing_telemetry`` therefore lists the acceptable sources only
when none of them was observed. "Observed" means records with
that ``source`` exist in the supplied store/twin data. A service
registry entry saying a tool is configured is reported separately
as configured telemetry and never upgraded to observed; inferred
twin data is never treated as confirmed observation.

Inputs are plain dicts/objects read defensively: rules are rule
dicts, ``store`` is an event-store-like object, ``platform`` a
platform-like object, ``twin`` a plain twin dict (assets,
segments, services, records, coverage) and ``validation_run`` a
run dict from :mod:`soc.rule_validation`. Nothing here imports
the twin/posture modules, so this file works whether or not they
exist. Everything is local, offline, standard library only, and
uses role names only.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from statistics import mean
from typing import Any

from .detection import MITRE_TECHNIQUES
from .monitoring import ROLE_LABELS, humanize_code, source_label

# Technique -> telemetry sources that can feed a rule for it.
# Endpoint sources: wazuh, sysmon, linux. Network sources:
# suricata, zeek. Any one listed source observed is enough.
TECHNIQUE_TELEMETRY: dict[str, list[str]] = {
    "T1110": ["wazuh", "linux"],
    "T1078": ["wazuh", "linux"],
    "T1059": ["sysmon", "wazuh", "linux"],
    "T1059.001": ["sysmon", "wazuh"],
    "T1059.003": ["sysmon", "wazuh"],
    "T1105": ["zeek", "suricata", "wazuh"],
    "T1071": ["zeek", "suricata"],
    "T1071.001": ["zeek", "suricata"],
    "T1071.004": ["zeek", "suricata"],
    "T1048": ["zeek", "suricata"],
    "T1083": ["sysmon", "wazuh", "linux"],
    "T1005": ["sysmon", "wazuh", "linux"],
    "T1136": ["wazuh", "linux"],
    "T1543": ["sysmon", "wazuh", "linux"],
    "T1562": ["wazuh", "sysmon", "linux"],
    "T1497": ["sysmon", "wazuh"],
    "T1021": ["wazuh", "linux", "zeek"],
    "T1046": ["zeek", "suricata"],
    "T1190": ["suricata", "zeek", "wazuh"],
    "T1204": ["sysmon", "wazuh"],
    "T1486": ["sysmon", "wazuh", "linux"],
}

# Techniques deliberately left blind, with the honest reason. A
# gap reason explains a known blind spot; it never upgrades the
# status. Techniques not listed here get ``gap_reason`` None.
TECHNIQUE_GAP_REASONS: dict[str, str] = {
    "T1497": (
        "no normalized telemetry from the current parsers plausibly "
        "reports virtualization/sandbox evasion checks, so no "
        "built-in rule is claimed for it; it stays blind until a "
        "telemetry source actually reports such checks"
    ),
}

ENDPOINT_SOURCES = ("wazuh", "sysmon", "linux")
NETWORK_SOURCES = ("suricata", "zeek")
# A role whose newest endpoint record is older than this, relative
# to the newest record supplied, is reported stale rather than
# observed. Relative to supplied data (not wall clock) so results
# are deterministic for a given input.
STALE_AFTER_SECONDS = 24 * 3600
_STATUS_RANK = {"blind": 0, "telemetry_missing": 1, "configured": 2,
                "validated": 3}
_STATUS_LABELS = {
    "blind": "Blind (no enabled rule)",
    "telemetry_missing": "Telemetry missing",
    "configured": "Configured, not validated",
    "validated": "Validated",
    "observed": "Observed",
    "stale": "Stale",
    "unknown": "Unknown",
    "configured_not_observed": "Configured, not observed",
    "missing": "Missing",
}
_MITRE_IN_TITLE = re.compile(r"MITRE\s+(T\d{4}(?:\.\d{3})?)")
# Platform service registry name -> telemetry source it represents.
_SERVICE_SOURCE = {
    "wazuh-manager": "wazuh",
    "wazuh-indexer": "wazuh",
    "wazuh-dashboard": "wazuh",
    "wazuh": "wazuh",
    "suricata": "suricata",
    "zeek": "zeek",
    "sysmon": "sysmon",
    "linux": "linux",
}


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _dicts(value: Any) -> list[dict]:
    return [item for item in _as_list(value) if isinstance(item, dict)]


def _store_records(store: Any, instance_id: str,
                   exercise_id: str | None) -> tuple[list[dict], str | None]:
    """(records, error) for the instance from a store-like object.

    An unreadable store is reported, not read as "no records":
    that distinction decides whether telemetry is *missing* or
    merely *unknown*.
    """
    if store is None:
        return [], None
    records_after = getattr(store, "records_after", None)
    if callable(records_after):
        try:
            rows = records_after(
                0, instance_id=instance_id, exercise_id=exercise_id
            )
            return [record for _rowid, record in rows
                    if isinstance(record, dict)], None
        except TypeError:
            pass  # older store shape; fall through to query()
        except Exception as exc:
            return [], f"event store could not be read: {exc}"
    query = getattr(store, "query", None)
    if callable(query):
        records: list[dict] = []
        offset = 0
        try:
            while True:
                batch = query(
                    exercise_id=exercise_id, instance_id=instance_id,
                    limit=1000, offset=offset,
                )
                records.extend(r for r in batch if isinstance(r, dict))
                if len(batch) < 1000:
                    return records, None
                offset += len(batch)
        except Exception as exc:
            return [], f"event store could not be read: {exc}"
    return [], (
        "the supplied event store has no records_after() or query() "
        "method, so its records could not be read"
    )


def _twin_records(twin: dict) -> list[dict]:
    # Merge every list the twin carries (deduplicated by ID);
    # returning only the first non-empty list silently dropped
    # alerts that lived under a different key.
    merged: list[dict] = []
    seen: set = set()
    for key in ("records", "events", "alerts"):
        for record in _dicts(twin.get(key)):
            record_id = record.get("event_id") or record.get("alert_id")
            if record_id is not None:
                if record_id in seen:
                    continue
                seen.add(record_id)
            merged.append(record)
    return merged


def _twin_assets(twin: dict) -> list[dict]:
    for key in ("assets", "nodes", "machines", "hosts"):
        assets = _dicts(twin.get(key))
        if assets:
            return assets
    return []


def _twin_segments(twin: dict) -> list:
    for key in ("segments", "network_segments", "networks"):
        segments = _as_list(twin.get(key))
        if segments:
            return segments
    return []


def _platform_assets(platform: Any, instance_id: str) -> list[dict]:
    list_assets = getattr(platform, "list_assets", None)
    if not callable(list_assets):
        return []
    try:
        return _dicts(list_assets(instance_id))
    except TypeError:
        return _dicts(list_assets())


def _platform_services(platform: Any) -> list[dict]:
    list_services = getattr(platform, "list_services", None)
    if callable(list_services):
        return _dicts(list_services())
    return []


def _configured_sources(platform: Any, twin: dict) -> set[str]:
    """Telemetry sources a registry/twin says are set up.

    Configured is weaker than observed: a healthy service entry
    means the tool is believed running, not that records from it
    were seen here.
    """
    sources: set[str] = set()
    services = _platform_services(platform) + _dicts(twin.get("services"))
    for service in services:
        name = str(service.get("name") or "").strip().lower()
        source = _SERVICE_SOURCE.get(name)
        if not source:
            continue
        status = str(service.get("status") or "").strip().lower()
        if status in ("healthy", "running", "active", "up", "ok"):
            sources.add(source)
    for source in _as_list(twin.get("configured_telemetry")):
        if isinstance(source, str) and source.lower() in (
            ENDPOINT_SOURCES + NETWORK_SOURCES
        ):
            sources.add(source.lower())
    return sources


def _validation_techniques(validation_run: Any) -> dict[str, dict]:
    """Technique -> evidence from a *clean* validation run only.

    Clean for a technique means: at least one enabled rule measured
    true positives, and no rule for that technique measured a false
    positive or a false negative. A run with errors, or metrics that
    are not plain counts, validates nothing.
    """
    if not isinstance(validation_run, dict):
        return {}
    run = validation_run
    if isinstance(validation_run.get("run"), dict):
        run = validation_run["run"]
    if run.get("status") in ("error", "failed") or run.get("errors"):
        return {}
    per_rule = run.get("per_rule")
    if not isinstance(per_rule, dict):
        return {}
    by_technique: dict[str, dict] = {}
    for rule_id, metrics in per_rule.items():
        if not isinstance(metrics, dict):
            continue
        technique = metrics.get("technique")
        if technique not in MITRE_TECHNIQUES:
            continue
        counts = {}
        for key in ("tp", "fp", "fn"):
            value = metrics.get(key, 0)
            if not isinstance(value, int) or isinstance(value, bool) \
                    or value < 0:
                counts = None
                break
            counts[key] = value
        if counts is None:
            by_technique.setdefault(technique, {"clean": False})
            by_technique[technique]["clean"] = False
            continue
        entry = by_technique.setdefault(
            technique, {"rule_ids": [], "tp": 0, "clean": True})
        if counts["fp"] or counts["fn"]:
            entry["clean"] = False
        if counts["tp"] > 0 and metrics.get("enabled", True) is not False:
            entry["rule_ids"].append(rule_id)
            entry["tp"] += counts["tp"]
    return {technique: {"rule_ids": entry["rule_ids"], "tp": entry["tp"]}
            for technique, entry in by_technique.items()
            if entry.get("clean") and entry.get("tp", 0) > 0}


def _alert_technique(alert: dict, rule_technique: dict[str, str]) -> str | None:
    match = _MITRE_IN_TITLE.search(str(alert.get("title") or ""))
    if match and match.group(1) in MITRE_TECHNIQUES:
        return match.group(1)
    technique = alert.get("mitre_technique") or alert.get("technique")
    if technique in MITRE_TECHNIQUES:
        return technique
    return rule_technique.get(str(alert.get("source_event_id") or ""))


def _percent(part: int, total: int) -> float:
    return round(100.0 * part / total, 1) if total else 0.0


def _latency(records: list[dict]) -> dict:
    """Detection latency: alert creation minus event time.

    The alert's own ``timestamp`` is the event time (detection sets
    it to the last evidence event), so subtracting evidence times
    from it is tautologically zero and measures nothing. Latency is
    therefore ``created_at`` (or detected/inserted/recorded time)
    minus the newest evidence event time, from the stored records.
    Without a creation time the latency is unknown, not zero.
    """
    by_id = {}
    for record in records:
        record_id = record.get("event_id") or record.get("alert_id")
        if record_id:
            by_id[record_id] = record
    samples: list[float] = []
    invalid = 0
    unavailable = 0
    for record in records:
        if record.get("kind") != "security_alert":
            continue
        created = None
        for field in ("created_at", "detected_at", "inserted_at",
                      "recorded_at", "ingested_at"):
            created = _parse_time(record.get(field))
            if created is not None:
                break
        evidence_times = [
            _parse_time(by_id[event_id].get("timestamp"))
            for event_id in _as_list(record.get("evidence_event_ids"))
            if event_id in by_id
        ]
        evidence_times = [t for t in evidence_times if t is not None]
        event_time = max(evidence_times) if evidence_times else _parse_time(
            record.get("timestamp"))
        if created is None or event_time is None:
            unavailable += 1
            continue
        seconds = (created - event_time).total_seconds()
        if seconds < 0:
            invalid += 1
            continue
        samples.append(seconds)
    if not samples:
        return {
            "samples": 0,
            "mean_seconds": None,
            "p50": None,
            "p95": None,
            "invalid_samples": invalid,
            "unavailable_samples": unavailable,
            "note": (
                "no alert carries a creation/detection time separate "
                "from its event timestamp, so detection latency is "
                "unknown, not zero"
            ),
        }
    ordered = sorted(samples)

    def percentile(fraction: float) -> float:
        rank = max(1, int(fraction * len(ordered) + 0.999999))
        return ordered[min(rank, len(ordered)) - 1]

    return {
        "samples": len(samples),
        "mean_seconds": round(mean(samples), 3),
        "p50": percentile(0.50),
        "p95": percentile(0.95),
        "invalid_samples": invalid,
        "unavailable_samples": unavailable,
        "note": (
            "alert creation time minus newest evidence event time "
            "from the stored records"
        ),
    }


def _endpoint_coverage(assets: list[dict], records: list[dict],
                       reference: datetime | None) -> list[dict]:
    last_seen_by_role: dict[str, tuple[datetime, str]] = {}
    for record in records:
        if record.get("kind") != "endpoint_event":
            continue
        role = str(record.get("role") or "")
        moment = _parse_time(record.get("timestamp"))
        if not role or moment is None:
            continue
        current = last_seen_by_role.get(role)
        if current is None or moment > current[0]:
            last_seen_by_role[role] = (moment, str(record["timestamp"]))

    rows: list[dict] = []
    seen_roles: set[str] = set()
    for asset in assets:
        role = str(asset.get("role") or "unknown")
        seen_roles.add(role)
        seen = last_seen_by_role.get(role)
        asset_status = str(asset.get("status") or "unknown").lower()
        if seen is not None:
            stale = (
                reference is not None
                and (reference - seen[0]).total_seconds()
                > STALE_AFTER_SECONDS
            )
            agent_status = "stale" if stale else "observed"
            provenance = (
                f"endpoint_event records observed for role {role}"
                + ("; newest is over a day older than the newest "
                   "record supplied, so the agent may have stopped"
                   if stale else "")
            )
            last_seen: str | None = seen[1]
        elif asset_status in ("active", "planned"):
            agent_status = "configured"
            provenance = (
                "asset is registered but no endpoint_event records "
                f"for role {role} were supplied; agent presence is "
                "configured, not observed"
            )
            last_seen = None
        else:
            agent_status = "unknown"
            provenance = (
                f"asset status is {asset_status} and no "
                f"endpoint_event records for role {role} were "
                "supplied; agent state is unknown"
            )
            last_seen = None
        rows.append(
            {
                "asset_id": asset.get("asset_id") or asset.get("id"),
                "role": role,
                "name": asset.get("name"),
                "operating_system": (
                    asset.get("operating_system") or asset.get("os")
                    or "unknown"
                ),
                "asset_status": asset_status,
                "asset_status_label": _STATUS_LABELS.get(
                    asset_status, humanize_code(asset_status)),
                "agent_status": agent_status,
                "agent_status_label": _STATUS_LABELS.get(
                    agent_status, humanize_code(agent_status)),
                "role_label": ROLE_LABELS.get(role, humanize_code(role)),
                "system": role,
                "system_label": ROLE_LABELS.get(role, humanize_code(role)),
                "last_seen": last_seen,
                "synthetic": bool(asset.get("synthetic")),
                "provenance": provenance,
            }
        )
    # Roles seen in records but with no registered asset: report
    # the observation without inventing an asset for it.
    for role in sorted(set(last_seen_by_role) - seen_roles):
        moment, text = last_seen_by_role[role]
        stale = (
            reference is not None
            and (reference - moment).total_seconds() > STALE_AFTER_SECONDS
        )
        rows.append(
            {
                "asset_id": None,
                "role": role,
                "name": None,
                "operating_system": "unknown",
                "asset_status": "unknown",
                "asset_status_label": "Unknown",
                "agent_status": "stale" if stale else "observed",
                "agent_status_label": "Stale" if stale else "Observed",
                "role_label": ROLE_LABELS.get(role, humanize_code(role)),
                "system": role,
                "system_label": ROLE_LABELS.get(role, humanize_code(role)),
                "last_seen": text,
                "synthetic": False,
                "provenance": (
                    f"endpoint_event records observed for role {role} "
                    "but no asset is registered for that role"
                ),
            }
        )
    return rows


_ROLE_SEGMENTS = {
    "attacker": "exercise", "victim": "exercise",
    "monitor": "soc", "blue_team": "soc",
    "admin": "management", "management": "management",
    "firewall": "boundary",
}


def _segment_key(value: Any) -> str:
    text = str(value or "").strip().lower().replace("-", "_").replace(
        " ", "_")
    for suffix in ("_segment", "_network"):
        if text.endswith(suffix):
            text = text[: -len(suffix)]
    return text


def _record_segment_keys(record: dict) -> set[str]:
    """Segments a network record is actually scoped to.

    From explicit segment fields or the roles it names -- never
    from its sensor source alone, so one zeek record cannot mark
    every segment observed.
    """
    keys = set()
    for field in ("segment", "network_segment", "source_segment",
                  "destination_segment"):
        if record.get(field):
            keys.add(_segment_key(record[field]))
    for field in ("source_role", "destination_role", "role"):
        role = str(record.get(field) or "").strip().lower().replace(
            "-", "_").replace(" ", "_")
        if role in _ROLE_SEGMENTS:
            keys.add(_ROLE_SEGMENTS[role])
    return keys


def _network_coverage(twin: dict, records: list[dict],
                      configured_sources: set[str],
                      platform: Any) -> list[dict]:
    network_records = [
        r for r in records if r.get("kind") == "network_event"
    ]
    observed_sources = sorted(
        {str(r["source"]) for r in network_records if r.get("source")}
        & set(NETWORK_SOURCES)
    )
    last_seen = None
    moments = [
        (_parse_time(r.get("timestamp")), r.get("timestamp"))
        for r in network_records
    ]
    moments = [(m, t) for m, t in moments if m is not None]
    if moments:
        last_seen = max(moments)[1]

    segments = _twin_segments(twin)
    if segments:
        rows = []
        for segment in segments:
            if isinstance(segment, str):
                segment = {"name": segment}
            if not isinstance(segment, dict):
                continue
            name = (
                segment.get("name") or segment.get("segment")
                or segment.get("id") or "unnamed segment"
            )
            sensors = [
                str(s).lower()
                for s in _as_list(
                    segment.get("sensors") or segment.get("sources")
                )
                if isinstance(s, str)
            ]
            # Segment-scoped telemetry only: a record counts for
            # this segment only if it names this segment (field,
            # role mapping, member node or listed role).
            seg_keys = {_segment_key(name),
                        _segment_key(segment.get("id"))} - {""}
            member_ids = {str(v) for v in _as_list(segment.get("node_ids"))}
            seg_roles = {str(r).strip().lower().replace("-", "_")
                         for r in _as_list(segment.get("roles"))}
            now = datetime.now(timezone.utc)
            scoped = []
            for record in network_records:
                stamp = _parse_time(record.get("timestamp"))
                if stamp is not None and stamp > now:
                    continue  # future-dated: clock skew, not observed
                record_nodes = {str(record.get(f)) for f in (
                    "asset_id", "source_asset_id",
                    "destination_asset_id", "node_id") if record.get(f)}
                record_roles = {
                    str(record.get(f) or "").strip().lower().replace(
                        "-", "_")
                    for f in ("source_role", "destination_role", "role")}
                if (_record_segment_keys(record) & seg_keys
                        or record_nodes & member_ids
                        or record_roles & seg_roles):
                    scoped.append(record)
            scoped_sources = sorted(
                {str(r["source"]).lower() for r in scoped if r.get("source")}
                & set(NETWORK_SOURCES))
            matched = ([s for s in sensors if s in scoped_sources]
                       if sensors else scoped_sources)
            scoped_moments = [
                (_parse_time(r.get("timestamp")), r.get("timestamp"))
                for r in scoped]
            scoped_moments = [(m, t) for m, t in scoped_moments
                              if m is not None]
            segment_last_seen = (max(scoped_moments)[1]
                                 if scoped_moments else None)
            claimed = str(
                segment.get("sensor_status") or segment.get("status") or ""
            ).lower()
            provenance_claim = str(segment.get("provenance") or "")
            inferred = any(
                word in provenance_claim.lower()
                for word in ("infer", "assum", "expected", "planned")
            )
            if matched:
                sensor_status = "observed"
                provenance = (
                    "network_event records observed from "
                    + ", ".join(matched)
                    + f" scoped to segment {name}"
                )
                row_last_seen = segment_last_seen
            elif sensors or claimed in ("configured", "planned", "active"):
                sensor_status = "configured"
                provenance = (
                    f"segment {name} lists sensor(s) "
                    + (", ".join(sensors) or "unspecified")
                    + " but no network_event records scoped to this "
                    "segment were supplied; configured, not observed"
                    + ("; twin provenance was inferred and is not "
                       "treated as confirmed" if inferred else "")
                )
                row_last_seen = None
            else:
                sensor_status = "unknown"
                provenance = (
                    f"no sensor information or network records for "
                    f"segment {name}; sensor state is unknown"
                )
                row_last_seen = None
            rows.append(
                {
                    "segment": name,
                    "sensor_status": sensor_status,
                    "sensor_status_label": _STATUS_LABELS.get(
                        sensor_status, humanize_code(sensor_status)),
                    "observed_source_labels": [
                        source_label(x) for x in matched],
                    "sensors": sensors,
                    "observed_sources": matched,
                    "last_seen": row_last_seen,
                    "provenance": provenance,
                }
            )
        return rows

    if network_records:
        return [
            {
                "segment": "exercise-network",
                "sensor_status": "observed",
                "sensor_status_label": "Observed",
                "observed_source_labels": [
                    source_label(x) for x in observed_sources],
                "sensors": observed_sources,
                "observed_sources": observed_sources,
                "last_seen": last_seen,
                "provenance": (
                    "network_event records observed from "
                    + (", ".join(observed_sources) or "an unnamed source")
                ),
            }
        ]
    network_configured = sorted(
        configured_sources & set(NETWORK_SOURCES)
    )
    if platform is not None or network_configured:
        return [
            {
                "segment": "exercise-network",
                "sensor_status": (
                    "configured" if network_configured else "unknown"
                ),
                "sensor_status_label": (
                    "Configured, not observed"
                    if network_configured else "Unknown"),
                "observed_source_labels": [],
                "sensors": network_configured,
                "observed_sources": [],
                "last_seen": None,
                "provenance": (
                    "service registry lists "
                    + (", ".join(network_configured) or "no network sensor")
                    + " as configured, but no network_event records "
                    "were supplied; not observed"
                ),
            }
        ]
    return []


def analyze_coverage(
    rules: list[dict] | None = None,
    store: Any = None,
    platform: Any = None,
    instance_id: str = "PTI-01",
    exercise_id: str | None = None,
    validation_run: dict | None = None,
    twin: dict | None = None,
) -> dict:
    """Analyse detection coverage for one instance.

    ``rules`` defaults to any rule list inside ``twin`` and then to
    no rules (every technique blind, stated in the notes) rather
    than guessing a rule set. Telemetry is judged missing only
    when a source of record evidence was supplied (a store, or
    twin records/sources); with rules alone the telemetry state is
    ``unknown`` and configured techniques stay ``configured``.
    """
    twin = twin if isinstance(twin, dict) else {}
    if rules is None:
        rules = _dicts(twin.get("rules"))
    rules = _dicts(rules)

    records, store_error = _store_records(store, instance_id, exercise_id)
    twin_records = _twin_records(twin)
    if twin_records:
        known_ids = {
            r.get("event_id") or r.get("alert_id") for r in records
        }
        records = records + [
            r for r in twin_records
            if (r.get("event_id") or r.get("alert_id")) not in known_ids
        ]
    telemetry_known = (
        (store is not None and store_error is None)
        or bool(twin_records)
        or bool(
            _as_list(twin.get("observed_telemetry"))
            or _as_list(twin.get("telemetry_sources"))
        )
    )
    _now = datetime.now(timezone.utc)
    observed_sources = {
        str(r["source"]).lower()
        for r in records
        if isinstance(r.get("source"), str)
        and not (_parse_time(r.get("timestamp")) is not None
                 and _parse_time(r.get("timestamp")) > _now)
    } & set(ENDPOINT_SOURCES + NETWORK_SOURCES)
    for source in _as_list(
        twin.get("observed_telemetry") or twin.get("telemetry_sources")
    ):
        # Twin-claimed observed sources are accepted only when the
        # twin does not label them inferred; inferred is never
        # confirmed observation.
        provenance = str(twin.get("telemetry_provenance") or "").lower()
        if isinstance(source, str) and "infer" not in provenance:
            observed_sources.add(source.lower())
    observed_sources &= set(ENDPOINT_SOURCES + NETWORK_SOURCES)
    configured_sources = _configured_sources(platform, twin)

    enabled_by_technique: dict[str, list[str]] = {}
    disabled_by_technique: dict[str, list[str]] = {}
    rule_technique: dict[str, str] = {}
    for rule in rules:
        technique = rule.get("mitre_technique")
        rule_id = str(rule.get("rule_id") or "")
        if technique in MITRE_TECHNIQUES and rule_id:
            rule_technique[rule_id] = technique
            bucket = (
                enabled_by_technique
                if rule.get("enabled", True)
                else disabled_by_technique
            )
            bucket.setdefault(technique, []).append(rule_id)

    validated_by_validation = _validation_techniques(validation_run)
    observed_alerts: dict[str, dict] = {}
    for record in records:
        if record.get("kind") != "security_alert":
            continue
        technique = _alert_technique(record, rule_technique)
        if technique is None:
            continue
        entry = observed_alerts.setdefault(
            technique, {"alerts": 0, "synthetic_alerts": 0}
        )
        entry["alerts"] += 1
        if record.get("synthetic") is True:
            entry["synthetic_alerts"] += 1

    matrix: list[dict] = []
    for technique, (tactic, name) in MITRE_TECHNIQUES.items():
        required = list(TECHNIQUE_TELEMETRY[technique])
        available = [s for s in required if s in observed_sources]
        configured_here = [
            s for s in required if s in configured_sources
        ]
        configured_rules = sorted(enabled_by_technique.get(technique, []))
        is_configured = bool(configured_rules)
        if available:
            telemetry_state = "observed"
            missing: list[str] = []
        elif not telemetry_known:
            telemetry_state = "unknown"
            missing = list(required)
        elif configured_here:
            telemetry_state = "configured_not_observed"
            missing = list(required)
        else:
            telemetry_state = "missing"
            missing = list(required)
        telemetry_missing = bool(
            is_configured and telemetry_known and not available
        )

        validated_by = None
        evidence_basis = ""
        alert_info = observed_alerts.get(technique)
        if technique in validated_by_validation:
            validated_by = "validation"
            info = validated_by_validation[technique]
            evidence_basis = (
                f"clean labelled synthetic validation measured "
                f"{info['tp']} true positive(s) and no false "
                f"positives/negatives for "
                + ", ".join(sorted(info["rule_ids"]))
                + "; synthetic evidence, not live proof"
            )
        elif alert_info:
            # An alert (synthetic or not) is evidence a rule fired;
            # it is not a clean validation run and never validates.
            synthetic_note = (
                f" ({alert_info['synthetic_alerts']} marked synthetic)"
                if alert_info["synthetic_alerts"] else "")
            evidence_basis = (
                f"{alert_info['alerts']} detection alert(s) for this "
                f"technique in the supplied records{synthetic_note}; "
                "an alert alone does not validate the technique -- "
                "a clean labelled validation run is required")
        is_validated = validated_by is not None

        if is_validated:
            status = "validated"
        elif telemetry_missing:
            status = "telemetry_missing"
        elif is_configured:
            status = "configured"
        else:
            status = "blind"

        matrix.append(
            {
                "technique": technique,
                "tactic": tactic,
                "name": name,
                "status": status,
                "status_label": _STATUS_LABELS.get(status, humanize_code(status)),
                "category": tactic,
                "category_label": tactic,
                "configured": is_configured,
                "validated": is_validated,
                "telemetry_missing": telemetry_missing,
                "configured_rules": configured_rules,
                "disabled_rules": sorted(
                    disabled_by_technique.get(technique, [])
                ),
                "validated_by": validated_by,
                "observed_alerts": (alert_info or {}).get("alerts", 0),
                "synthetic_alerts": (alert_info or {}).get(
                    "synthetic_alerts", 0),
                "evidence_basis": evidence_basis or (
                    "enabled rule exists but no clean validation "
                    "evidence was supplied"
                    if is_configured
                    else "no enabled rule and no clean validation "
                    "evidence was supplied"
                ),
                "required_telemetry": required,
                "available_telemetry": available,
                "configured_telemetry": configured_here,
                "missing_telemetry": missing,
                "required_telemetry_labels": [
                    source_label(x) for x in required],
                "available_telemetry_labels": [
                    source_label(x) for x in available],
                "missing_telemetry_labels": [
                    source_label(x) for x in missing],
                "telemetry_state": telemetry_state,
                "telemetry_state_label": _STATUS_LABELS.get(
                    telemetry_state, humanize_code(telemetry_state)),
                "gap_reason": TECHNIQUE_GAP_REASONS.get(technique),
            }
        )

    total = len(matrix)
    status_counts = {
        status: sum(1 for row in matrix if row["status"] == status)
        for status in ("validated", "configured", "blind",
                       "telemetry_missing")
    }
    configured_total = sum(1 for row in matrix if row["configured"])
    summary = {
        "total": total,
        **status_counts,
        "configured_total": configured_total,
        "configured_percent": _percent(configured_total, total),
        "validated_percent": _percent(status_counts["validated"], total),
    }

    platform_assets = _platform_assets(platform, instance_id)
    assets = platform_assets or _twin_assets(twin)
    if platform_assets and _twin_assets(twin):
        # Merge twin assets the platform does not know, by ID/role.
        known = {
            (a.get("asset_id") or a.get("id"), a.get("role"))
            for a in assets
        }
        assets = assets + [
            a for a in _twin_assets(twin)
            if (a.get("asset_id") or a.get("id"), a.get("role"))
            not in known
        ]
    record_times = [
        _parse_time(r.get("timestamp")) for r in records
    ]
    record_times = [t for t in record_times if t is not None]
    reference = max(record_times) if record_times else None

    if isinstance(validation_run, dict) and isinstance(
        validation_run.get("totals"), dict
    ):
        totals = validation_run["totals"]
        fp_fn = {
            "status": "measured_on_synthetic_dataset",
            "false_positives": totals.get("fp"),
            "false_negatives": totals.get("fn"),
            "precision": totals.get("precision"),
            "recall": totals.get("recall"),
            "note": (
                "from the supplied labelled synthetic validation "
                "run; not a live false-alarm rate"
            ),
        }
    elif isinstance(validation_run, dict) and isinstance(
        (validation_run.get("run") or {}).get("totals"), dict
    ):
        totals = validation_run["run"]["totals"]
        fp_fn = {
            "status": "measured_on_synthetic_dataset",
            "false_positives": totals.get("fp"),
            "false_negatives": totals.get("fn"),
            "precision": totals.get("precision"),
            "recall": totals.get("recall"),
            "note": (
                "from the supplied labelled synthetic validation "
                "run; not a live false-alarm rate"
            ),
        }
    else:
        fp_fn = {
            "status": "unknown",
            "false_positives": None,
            "false_negatives": None,
            "precision": None,
            "recall": None,
            "note": (
                "no validation run was supplied, so false "
                "positives and false negatives are unknown, not zero"
            ),
        }

    notes = [
        "configured means an enabled rule exists; validated means "
        "a clean labelled validation run (true positives, no false "
        "positives/negatives for the technique); an observed alert "
        "alone never validates",
        "telemetry sources for a technique are alternatives: any "
        "one observed source is enough; missing_telemetry lists "
        "the acceptable sources only when none was observed",
        "status precedence: validated, then telemetry_missing, "
        "then configured, then blind; the configured/validated/"
        "telemetry_missing flags on each row keep the full picture",
        "summary configured/telemetry_missing/blind/validated are "
        "status counts; configured_percent counts every technique "
        "with an enabled rule, including validated ones",
    ]
    if store_error:
        notes.append(
            store_error + "; telemetry state is unknown rather than "
            "missing, and no technique was downgraded on absent "
            "evidence")
    if not telemetry_known:
        notes.append(
            "no event records were supplied, so telemetry state is "
            "unknown rather than missing; configured techniques "
            "were not downgraded on absent evidence"
        )
    if not rules:
        notes.append(
            "no rules were supplied, so every technique without "
            "clean validation evidence is blind; this states "
            "the input, not necessarily the lab"
        )
    if any(r.get("synthetic") is True for r in records):
        notes.append(
            "some supplied records are marked synthetic; coverage "
            "from them is synthetic evidence, not live proof"
        )

    return {
        "generated_at": _now_text(),
        "instance_id": instance_id,
        "exercise_id": exercise_id,
        "matrix": matrix,
        "summary": summary,
        "endpoint_coverage": _endpoint_coverage(
            assets, records, reference
        ),
        "network_coverage": _network_coverage(
            twin, records, configured_sources, platform
        ),
        "detection_latency": _latency(records),
        "false_positive": dict(fp_fn),
        "false_negative": dict(fp_fn),
        "observed_telemetry": sorted(observed_sources),
        "observed_telemetry_labels": [
            source_label(x) for x in sorted(observed_sources)],
        "configured_telemetry": sorted(configured_sources),
        "configured_telemetry_labels": [
            source_label(x) for x in sorted(configured_sources)],
        "data_quality": {
            "store_connected": store is not None and store_error is None,
            "store_error": store_error,
            "records_examined": len(records),
            "telemetry_known": telemetry_known,
        },
        "source_notes": notes,
    }


def _matrix_by_technique(analysis: Any, name: str) -> dict[str, dict]:
    if not isinstance(analysis, dict) or not isinstance(
        analysis.get("matrix"), list
    ):
        raise ValueError(f"{name} must be a coverage analysis with a matrix")
    return {
        row["technique"]: row
        for row in analysis["matrix"]
        if isinstance(row, dict) and row.get("technique")
    }


def compare_coverage(before: dict, after: dict) -> dict:
    """Compare two coverage analyses technique by technique.

    Status rank is blind < telemetry_missing < configured <
    validated. ``gained`` lists techniques whose rank rose,
    ``lost`` those whose rank fell, and ``changed`` every status
    change including both.
    """
    before_rows = _matrix_by_technique(before, "before")
    after_rows = _matrix_by_technique(after, "after")
    gained: list[dict] = []
    lost: list[dict] = []
    changed: list[dict] = []
    for technique in sorted(set(before_rows) | set(after_rows)):
        old_status = (before_rows.get(technique) or {}).get(
            "status", "blind"
        )
        new_status = (after_rows.get(technique) or {}).get(
            "status", "blind"
        )
        if old_status == new_status:
            continue
        entry = {
            "technique": technique,
            "before": old_status,
            "before_label": _STATUS_LABELS.get(
                old_status, humanize_code(old_status)),
            "after": new_status,
            "after_label": _STATUS_LABELS.get(
                new_status, humanize_code(new_status)),
        }
        changed.append(entry)
        if _STATUS_RANK.get(new_status, 0) > _STATUS_RANK.get(old_status, 0):
            gained.append(entry)
        else:
            lost.append(entry)
    before_summary = before.get("summary") or {}
    after_summary = after.get("summary") or {}

    def delta(key: str) -> float | None:
        if key in before_summary and key in after_summary:
            return round(
                float(after_summary[key]) - float(before_summary[key]), 1
            )
        return None

    return {
        "generated_at": _now_text(),
        "gained": gained,
        "lost": lost,
        "changed": changed,
        "summary": {
            "gained": len(gained),
            "lost": len(lost),
            "changed": len(changed),
            "validated_delta": delta("validated"),
            "configured_percent_delta": delta("configured_percent"),
            "validated_percent_delta": delta("validated_percent"),
            "before": before_summary,
            "after": after_summary,
        },
        "note": (
            "status rank blind < telemetry_missing < configured < "
            "validated; a gain in configured coverage is not "
            "validated coverage until a clean validation run "
            "backs it"
        ),
    }
