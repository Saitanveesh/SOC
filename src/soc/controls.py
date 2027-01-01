"""Security control checks: expected, observed, and honest unknowns.

Each check states what is expected, what was actually observed in
the supplied inputs, and a status of ``pass``, ``fail`` or
``unknown``. Missing input is ``unknown``, never a pass. Configured
is not observed: an agent or sensor that is only configured does
not pass a monitoring check, it is reported ``unknown`` with that
reason. A stale agent or sensor fails, because records show it was
there and then stopped.

Inputs are plain dicts/objects read defensively, in the shapes the
rest of the SOC already produces: coverage from
:mod:`soc.coverage`, twin state from :mod:`soc.twin`, lab config
as a ``LabConfig`` object or its ``to_dict()`` shape, a platform
object with ``has_demo_credentials()``, and ingestion status as the
per-source list (or health dict) from :mod:`soc.ingestion_service`.
Nothing here probes a machine or the network. Standard library
only, offline, role names only.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

# A heartbeat older than this is stale. Ingestion polls every few
# seconds by default, so fifteen minutes without a poll means the
# source is not keeping up, whatever its last state said.
HEARTBEAT_STALE_SECONDS = 900
# Sane session bounds: idle timeout between 5 minutes and 2 hours,
# absolute session length between 1 hour and 24 hours.
SESSION_IDLE_MINUTES = (5, 120)
SESSION_ABSOLUTE_HOURS = (1, 24)
_ENDPOINT_SOURCES = ("wazuh", "sysmon", "linux")
_NETWORK_SOURCES = ("suricata", "zeek")
_DOWN_STATES = ("down", "unavailable", "error", "failed", "stopped")


def _now_text(now: Any = None) -> str:
    moment = _parse_time(now)
    if moment is None and isinstance(now, datetime):
        moment = now
    if moment is None:
        moment = datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat()


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(
            tzinfo=timezone.utc)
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
    if isinstance(value, (list, tuple)):
        return list(value)
    return []


def _dicts(value: Any) -> list[dict]:
    return [item for item in _as_list(value) if isinstance(item, dict)]


def _slug(value: Any) -> str:
    text = re.sub(r"[^a-z0-9]+", "_", str(value or "unknown").lower())
    return text.strip("_") or "unknown"


def _get(container: Any, *path: str) -> Any:
    """Read a nested value from a dict or an object with attributes.

    Returns ``None`` when any step is absent, so callers can tell
    "not supplied" apart from a supplied empty value only where
    they check presence separately with :func:`_has`.
    """
    current = container
    for key in path:
        if current is None:
            return None
        if isinstance(current, dict):
            current = current.get(key)
        else:
            current = getattr(current, key, None)
    return current


def _has(container: Any, *path: str) -> bool:
    current = container
    for key in path:
        if current is None:
            return False
        if isinstance(current, dict):
            if key not in current:
                return False
            current = current[key]
        else:
            if not hasattr(current, key):
                return False
            current = getattr(current, key)
    return True


def _check(check_id: str, category: str, title: str, expected: str,
           observed: str, status: str, evidence: list[str],
           provenance: str) -> dict:
    return {
        "check_id": check_id,
        "category": category,
        "title": title,
        "expected": expected,
        "observed": observed,
        "status": status,
        "evidence": list(evidence),
        "provenance": provenance,
    }


def control_catalogue() -> list[dict]:
    """The check definitions this module can evaluate.

    Per-asset and per-segment checks use a ``<role>`` /
    ``<segment>`` placeholder in the check ID pattern.
    """
    rows = [
        ("endpoint_monitoring:<role>", "endpoint_monitoring",
         "Endpoint agent observed for the role",
         "endpoint records observed for every registered role"),
        ("network_monitoring:<segment>", "network_monitoring",
         "Network sensor observed for the segment",
         "network records observed for every segment"),
        ("authentication:mfa_required_roles", "authentication",
         "MFA required for named roles",
         "at least one role must use MFA (required in laboratory "
         "mode)"),
        ("authentication:demo_users_absent", "authentication",
         "No demo users with known passwords",
         "no account still uses a known demo password"),
        ("authentication:session_timeouts", "authentication",
         "Session timeouts set to sane values",
         "idle timeout 5-120 minutes and absolute session "
         "1-24 hours"),
        ("authentication:login_throttling", "authentication",
         "Login throttling present",
         "repeated failed logins are slowed or refused"),
        ("firewall:allowed_paths", "firewall",
         "Observed traffic stays on configured paths",
         "every observed role-to-role path is a configured "
         "allowed path"),
        ("firewall:isolation_attestation", "firewall",
         "Isolation attestation complete",
         "a named person has confirmed every isolation check "
         "(required in laboratory mode)"),
        ("logging:ingestion_sources_configured", "logging",
         "Ingestion sources configured",
         "at least one log ingestion source is configured "
         "(required in laboratory mode)"),
        ("logging:ingestion_heartbeat", "logging",
         "Ingestion heartbeat fresh",
         "every ingestion source polled recently and reports ok"),
        ("logging:retention_policy", "logging",
         "Retention policy set",
         "a retention policy exists for events, alerts and "
         "evidence"),
        ("logging:telemetry_sources_observed", "logging",
         "Endpoint and network telemetry observed",
         "at least one endpoint source and one network source "
         "observed in the records"),
    ]
    return [
        {
            "check_id": check_id,
            "category": category,
            "title": title,
            "expected": expected,
            "statuses": ["pass", "fail", "unknown"],
            "unknown_when": (
                "the input needed for this check was not supplied; "
                "unknown is never counted as a pass"
            ),
        }
        for check_id, category, title, expected in rows
    ]


def _monitoring_checks(category: str, rows: list[dict], *,
                       kind_label: str) -> list[dict]:
    """One check per coverage row; observed passes, stale fails."""
    checks = []
    for row in rows:
        if category == "endpoint_monitoring":
            label = str(row.get("role") or "unknown role")
            status_value = str(row.get("agent_status") or "unknown")
            check_id = f"endpoint_monitoring:{_slug(label)}"
            title = f"Endpoint agent observed for role {label}"
            expected = (
                f"endpoint records observed for role {label}")
        else:
            label = str(row.get("segment") or "unknown segment")
            status_value = str(row.get("sensor_status") or "unknown")
            check_id = f"network_monitoring:{_slug(label)}"
            title = f"Network sensor observed for segment {label}"
            expected = (
                f"network records observed for segment {label}")
        evidence = []
        if row.get("provenance"):
            evidence.append(str(row["provenance"]))
        if row.get("last_seen"):
            evidence.append(f"last seen: {row['last_seen']}")
        if status_value == "observed":
            status = "pass"
            observed = f"{kind_label} observed"
        elif status_value == "stale":
            status = "fail"
            observed = (
                f"{kind_label} was observed but is stale; it may "
                "have stopped")
        elif status_value == "configured":
            status = "unknown"
            observed = (
                f"{kind_label} configured, not observed; "
                "configured is not proof it runs")
            evidence.append("configured not observed")
        else:
            status = "unknown"
            observed = f"{kind_label} state is unknown"
        if not evidence:
            evidence.append(
                f"coverage reports {kind_label} status "
                f"{status_value!r} for {label}")
        checks.append(_check(
            check_id, category, title, expected, observed, status,
            evidence, status_value))
    return checks


def _endpoint_rows(coverage: Any, twin: Any,
                   platform: Any) -> list[dict]:
    rows = _dicts(_get(coverage, "endpoint_coverage"))
    if rows:
        return rows
    # Fall back to twin nodes: provenance already separates
    # observed/stale/configured/unknown honestly.
    nodes = _dicts(_get(twin, "nodes"))
    if nodes:
        return [
            {
                "role": node.get("role") or "unknown",
                "agent_status": node.get("provenance") or "unknown",
                "last_seen": node.get("last_seen"),
                "provenance": (
                    "twin node provenance is "
                    f"{node.get('provenance') or 'unknown'}; no "
                    "coverage analysis was supplied"),
            }
            for node in nodes
        ]
    list_assets = getattr(platform, "list_assets", None)
    if callable(list_assets):
        try:
            assets = _dicts(list_assets())
        except TypeError:
            try:
                assets = _dicts(list_assets("PTI-01"))
            except Exception:
                assets = []
        except Exception:
            assets = []
        if assets:
            return [
                {
                    "role": asset.get("role") or "unknown",
                    "agent_status": "unknown",
                    "last_seen": None,
                    "provenance": (
                        "asset is registered but no coverage or "
                        "records were supplied, so agent state is "
                        "unknown"),
                }
                for asset in assets
            ]
    return []


def _network_rows(coverage: Any, twin: Any) -> list[dict]:
    rows = _dicts(_get(coverage, "network_coverage"))
    if rows:
        return rows
    segments = _dicts(_get(twin, "segments"))
    if segments:
        return [
            {
                "segment": (
                    segment.get("label") or segment.get("id")
                    or "unknown segment"),
                "sensor_status": "unknown",
                "last_seen": None,
                "provenance": (
                    "twin lists the segment but no coverage "
                    "analysis was supplied, so sensor state is "
                    "unknown"),
            }
            for segment in segments
        ]
    return []


def _records_from(records: Any, store: Any) -> list[dict] | None:
    """Supplied records, or records read from a store-like object.

    ``None`` means no record evidence was supplied at all, which
    keeps telemetry state unknown instead of missing.
    """
    if records is not None:
        return _dicts(records)
    if store is None:
        return None
    records_after = getattr(store, "records_after", None)
    if callable(records_after):
        try:
            rows = records_after(0)
            return [r for _rowid, r in rows if isinstance(r, dict)]
        except Exception:
            pass
    query = getattr(store, "query", None)
    if callable(query):
        try:
            found: list[dict] = []
            offset = 0
            while True:
                batch = query(limit=1000, offset=offset)
                found.extend(r for r in batch if isinstance(r, dict))
                if len(batch) < 1000:
                    return found
                offset += len(batch)
        except Exception:
            return None
    return None


def _authentication_checks(config: Any, platform: Any,
                           laboratory: bool) -> list[dict]:
    checks = []

    # MFA required roles.
    if config is None:
        checks.append(_check(
            "authentication:mfa_required_roles", "authentication",
            "MFA required for named roles",
            "at least one role must use MFA",
            "no configuration was supplied, so MFA requirements "
            "are unknown",
            "unknown",
            ["config input was not supplied"], "unknown"))
    else:
        roles = [str(r) for r in _as_list(
            _get(config, "security", "mfa_required_roles")) if r]
        if roles:
            checks.append(_check(
                "authentication:mfa_required_roles", "authentication",
                "MFA required for named roles",
                "at least one role must use MFA",
                "MFA is required for role(s): " + ", ".join(roles),
                "pass",
                ["security.mfa_required_roles = "
                 + ", ".join(roles)],
                "configured"))
        elif laboratory:
            checks.append(_check(
                "authentication:mfa_required_roles", "authentication",
                "MFA required for named roles",
                "at least one role must use MFA in laboratory mode",
                "no role is configured to require MFA",
                "fail",
                ["security.mfa_required_roles is empty in "
                 "laboratory mode"],
                "configured"))
        else:
            checks.append(_check(
                "authentication:mfa_required_roles", "authentication",
                "MFA required for named roles",
                "at least one role must use MFA",
                "MFA is not configured for any role "
                "(development mode)",
                "unknown",
                ["security.mfa_required_roles is empty; not "
                 "configured in development mode"],
                "configured"))

    # Demo users.
    has_demo = getattr(platform, "has_demo_credentials", None)
    if platform is None or not callable(has_demo):
        checks.append(_check(
            "authentication:demo_users_absent", "authentication",
            "No demo users with known passwords",
            "no account still uses a known demo password",
            "no platform was supplied, so demo accounts are "
            "unknown",
            "unknown",
            ["platform input was not supplied"], "unknown"))
    else:
        try:
            demo_users = [str(u) for u in _as_list(has_demo())]
        except Exception as error:  # platform read failed; say so
            demo_users = None
            checks.append(_check(
                "authentication:demo_users_absent", "authentication",
                "No demo users with known passwords",
                "no account still uses a known demo password",
                "the platform check could not be read, so demo "
                "accounts are unknown",
                "unknown",
                [f"has_demo_credentials() failed: {error}"],
                "unknown"))
        if demo_users is not None:
            if not demo_users:
                checks.append(_check(
                    "authentication:demo_users_absent",
                    "authentication",
                    "No demo users with known passwords",
                    "no account still uses a known demo password",
                    "no demo credentials found",
                    "pass",
                    ["platform.has_demo_credentials() returned an "
                     "empty list"],
                    "observed"))
            elif laboratory:
                checks.append(_check(
                    "authentication:demo_users_absent",
                    "authentication",
                    "No demo users with known passwords",
                    "no account still uses a known demo password",
                    "demo user(s) still present in laboratory "
                    "mode: " + ", ".join(demo_users),
                    "fail",
                    ["platform.has_demo_credentials() returned: "
                     + ", ".join(demo_users)],
                    "observed"))
            else:
                checks.append(_check(
                    "authentication:demo_users_absent",
                    "authentication",
                    "No demo users with known passwords",
                    "no account still uses a known demo password",
                    "demo user(s) present (development mode, "
                    "labelled demo): " + ", ".join(demo_users),
                    "unknown",
                    ["platform.has_demo_credentials() returned: "
                     + ", ".join(demo_users)
                     + "; demo accounts are expected in "
                     "development and must be removed before "
                     "laboratory use"],
                    "observed"))

    # Session timeouts.
    idle = _get(config, "security", "session_idle_minutes")
    absolute = _get(config, "security", "session_absolute_hours")
    if config is None or idle is None or absolute is None:
        checks.append(_check(
            "authentication:session_timeouts", "authentication",
            "Session timeouts set to sane values",
            "idle timeout 5-120 minutes and absolute session "
            "1-24 hours",
            "session timeout values were not supplied",
            "unknown",
            ["security.session_idle_minutes / "
             "session_absolute_hours not supplied"],
            "unknown"))
    elif (isinstance(idle, (int, float))
          and not isinstance(idle, bool)
          and isinstance(absolute, (int, float))
          and not isinstance(absolute, bool)
          and SESSION_IDLE_MINUTES[0] <= idle
          <= SESSION_IDLE_MINUTES[1]
          and SESSION_ABSOLUTE_HOURS[0] <= absolute
          <= SESSION_ABSOLUTE_HOURS[1]):
        checks.append(_check(
            "authentication:session_timeouts", "authentication",
            "Session timeouts set to sane values",
            "idle timeout 5-120 minutes and absolute session "
            "1-24 hours",
            f"idle timeout {idle} minutes, absolute session "
            f"{absolute} hours",
            "pass",
            [f"security.session_idle_minutes = {idle}",
             f"security.session_absolute_hours = {absolute}"],
            "configured"))
    else:
        checks.append(_check(
            "authentication:session_timeouts", "authentication",
            "Session timeouts set to sane values",
            "idle timeout 5-120 minutes and absolute session "
            "1-24 hours",
            f"idle timeout {idle!r} minutes, absolute session "
            f"{absolute!r} hours; outside the sane bounds or "
            "not a number, so this needs a human decision",
            "unknown",
            [f"security.session_idle_minutes = {idle!r}",
             f"security.session_absolute_hours = {absolute!r}"],
            "configured"))

    # Login throttling is behaviour of the server code, cited
    # rather than live-tested here.
    checks.append(_check(
        "authentication:login_throttling", "authentication",
        "Login throttling present",
        "repeated failed logins are slowed or refused",
        "enforced in server code: after 10 failed logins in "
        "5 minutes the login is refused with HTTP 429",
        "pass",
        ["soc.server login handler counts failures per user "
         "over a 300 second window and refuses at 10 failures "
         "('too many failed logins; wait five minutes'); this "
         "is code behaviour, not a live test in this report"],
        "configured"))
    return checks


def _firewall_checks(twin: Any, config: Any,
                     laboratory: bool) -> list[dict]:
    checks = []
    edges = _dicts(_get(twin, "edges"))
    configured_pairs = set()
    observed_edges = []
    for edge in edges:
        if edge.get("inferred") or edge.get("kind") == "inferred":
            continue  # inferred is never confirmed traffic
        pair = (str(edge.get("source_role") or edge.get("source")
                    or "unknown"),
                str(edge.get("target_role") or edge.get("target")
                    or "unknown"))
        if edge.get("configured") or edge.get("kind") in (
                "configured", "configured_and_observed"):
            configured_pairs.add(pair)
        if edge.get("observed") or edge.get("kind") in (
                "observed", "configured_and_observed"):
            observed_edges.append((pair, edge))

    if twin is None or not edges:
        checks.append(_check(
            "firewall:allowed_paths", "firewall",
            "Observed traffic stays on configured paths",
            "every observed role-to-role path is a configured "
            "allowed path",
            "no twin edges were supplied, so observed paths are "
            "unknown",
            "unknown",
            ["twin input with edges was not supplied"], "unknown"))
    elif not configured_pairs:
        checks.append(_check(
            "firewall:allowed_paths", "firewall",
            "Observed traffic stays on configured paths",
            "every observed role-to-role path is a configured "
            "allowed path",
            "no configured allowed paths were supplied to "
            "compare against",
            "unknown",
            [f"twin has {len(edges)} edge(s) but none is a "
             "configured path"],
            "unknown"))
    elif not observed_edges:
        checks.append(_check(
            "firewall:allowed_paths", "firewall",
            "Observed traffic stays on configured paths",
            "every observed role-to-role path is a configured "
            "allowed path",
            "configured paths exist but no observed traffic was "
            "supplied; absence of traffic is not proof the "
            "firewall holds",
            "unknown",
            ["configured path(s): " + ", ".join(
                f"{a} -> {b}"
                for a, b in sorted(configured_pairs))],
            "configured"))
    else:
        violations = [
            pair for pair, _edge in observed_edges
            if pair not in configured_pairs
        ]
        if violations:
            listed = sorted(
                {f"{a} -> {b}" for a, b in violations})
            checks.append(_check(
                "firewall:allowed_paths", "firewall",
                "Observed traffic stays on configured paths",
                "every observed role-to-role path is a "
                "configured allowed path",
                "observed path(s) with no configured allowed "
                "path: " + ", ".join(listed),
                "fail",
                [f"observed edge {path} is not in the "
                 "configured allowed paths" for path in listed]
                + ["configured path(s): " + ", ".join(
                    f"{a} -> {b}"
                    for a, b in sorted(configured_pairs))],
                "observed"))
        else:
            checks.append(_check(
                "firewall:allowed_paths", "firewall",
                "Observed traffic stays on configured paths",
                "every observed role-to-role path is a "
                "configured allowed path",
                f"all {len(observed_edges)} observed path(s) "
                "are configured allowed paths",
                "pass",
                ["observed path(s): " + ", ".join(sorted(
                    {f"{a} -> {b}"
                     for (a, b), _e in observed_edges}))],
                "observed"))

    # Isolation attestation.
    if config is None or not _has(config, "isolation"):
        checks.append(_check(
            "firewall:isolation_attestation", "firewall",
            "Isolation attestation complete",
            "a named person has confirmed every isolation check",
            "no isolation attestation was supplied",
            "unknown",
            ["config isolation section was not supplied"],
            "unknown"))
    else:
        complete = _get(config, "isolation", "complete")
        if complete is None:
            problems_fn = _get(config, "isolation", "problems")
            if callable(problems_fn):
                complete = not problems_fn()
        verified_by = _get(config, "isolation", "verified_by")
        verified_at = _get(config, "isolation", "verified_at")
        evidence = [
            f"isolation.verified_by = {verified_by!r}",
            f"isolation.verified_at = {verified_at!r}",
        ]
        if complete is True:
            checks.append(_check(
                "firewall:isolation_attestation", "firewall",
                "Isolation attestation complete",
                "a named person has confirmed every isolation "
                "check",
                "isolation attestation is complete",
                "pass", evidence, "configured"))
        elif laboratory:
            checks.append(_check(
                "firewall:isolation_attestation", "firewall",
                "Isolation attestation complete",
                "a named person has confirmed every isolation "
                "check in laboratory mode",
                "isolation attestation is incomplete",
                "fail", evidence, "configured"))
        else:
            checks.append(_check(
                "firewall:isolation_attestation", "firewall",
                "Isolation attestation complete",
                "a named person has confirmed every isolation "
                "check",
                "isolation attestation is incomplete "
                "(development mode)",
                "unknown", evidence, "configured"))
    return checks


def _logging_checks(config: Any, laboratory: bool,
                    ingestion_status: Any, coverage: Any,
                    records: list[dict] | None,
                    moment: datetime) -> list[dict]:
    checks = []

    # Ingestion sources configured.
    if config is None:
        checks.append(_check(
            "logging:ingestion_sources_configured", "logging",
            "Ingestion sources configured",
            "at least one log ingestion source is configured",
            "no configuration was supplied, so ingestion "
            "sources are unknown",
            "unknown",
            ["config input was not supplied"], "unknown"))
    else:
        sources = _as_list(_get(config, "ingestion", "sources"))
        names = [
            str(_get(source, "name") or "unnamed source")
            for source in sources
        ]
        if sources:
            checks.append(_check(
                "logging:ingestion_sources_configured", "logging",
                "Ingestion sources configured",
                "at least one log ingestion source is configured",
                f"{len(sources)} ingestion source(s) configured: "
                + ", ".join(names),
                "pass",
                ["ingestion.sources = " + ", ".join(names)],
                "configured"))
        elif laboratory:
            checks.append(_check(
                "logging:ingestion_sources_configured", "logging",
                "Ingestion sources configured",
                "at least one log ingestion source is configured "
                "in laboratory mode",
                "no ingestion source is configured",
                "fail",
                ["ingestion.sources is empty in laboratory mode"],
                "configured"))
        else:
            checks.append(_check(
                "logging:ingestion_sources_configured", "logging",
                "Ingestion sources configured",
                "at least one log ingestion source is configured",
                "no ingestion source is configured "
                "(development mode)",
                "unknown",
                ["ingestion.sources is empty; not configured in "
                 "development mode"],
                "configured"))

    # Ingestion heartbeat.
    status_rows: list[dict] = []
    if isinstance(ingestion_status, dict):
        status_rows = _dicts(ingestion_status.get("sources"))
        if not status_rows and ingestion_status.get("status"):
            status_rows = [ingestion_status]
    elif ingestion_status is not None:
        status_rows = _dicts(ingestion_status)
    if ingestion_status is None or not status_rows:
        checks.append(_check(
            "logging:ingestion_heartbeat", "logging",
            "Ingestion heartbeat fresh",
            "every ingestion source polled recently and reports ok",
            "no ingestion status was supplied, so the heartbeat "
            "is unknown",
            "unknown",
            ["ingestion_status input was not supplied"], "unknown"))
    else:
        problems: list[str] = []
        unknowns: list[str] = []
        evidence: list[str] = []
        for row in status_rows:
            name = str(row.get("name") or "unnamed source")
            state = str(row.get("state") or row.get("status")
                        or "unknown").lower()
            last_poll = _parse_time(
                row.get("last_poll") or row.get("updated"))
            evidence.append(
                f"{name}: state {state}, last poll "
                f"{row.get('last_poll') or 'not recorded'}")
            if state in _DOWN_STATES:
                problems.append(f"{name} reports {state}")
            elif last_poll is not None and (
                    moment - last_poll).total_seconds() \
                    > HEARTBEAT_STALE_SECONDS:
                problems.append(
                    f"{name} last polled at "
                    f"{row.get('last_poll')}, over "
                    f"{HEARTBEAT_STALE_SECONDS} seconds ago")
            elif state in ("ok", "healthy") and last_poll is None:
                unknowns.append(
                    f"{name} reports {state} but no heartbeat "
                    "time was recorded")
            elif state not in ("ok", "healthy", "degraded"):
                unknowns.append(f"{name} state is {state}")
            elif state == "degraded":
                problems.append(f"{name} reports degraded")
        if problems:
            checks.append(_check(
                "logging:ingestion_heartbeat", "logging",
                "Ingestion heartbeat fresh",
                "every ingestion source polled recently and "
                "reports ok",
                "ingestion problem(s): " + "; ".join(problems),
                "fail", evidence, "observed"))
        elif unknowns:
            checks.append(_check(
                "logging:ingestion_heartbeat", "logging",
                "Ingestion heartbeat fresh",
                "every ingestion source polled recently and "
                "reports ok",
                "heartbeat cannot be confirmed: "
                + "; ".join(unknowns),
                "unknown", evidence, "observed"))
        else:
            checks.append(_check(
                "logging:ingestion_heartbeat", "logging",
                "Ingestion heartbeat fresh",
                "every ingestion source polled recently and "
                "reports ok",
                f"all {len(status_rows)} ingestion source(s) "
                "report ok with a fresh heartbeat",
                "pass", evidence, "observed"))

    # Retention policy: code defaults exist and refuse unsafe
    # values; cite them rather than inventing a lab policy.
    try:
        from .retention import DEFAULT_POLICY

        described = ", ".join(
            f"{kind} kept "
            + ("forever" if days is None else f"{days} days")
            for kind, days in sorted(DEFAULT_POLICY.items()))
        checks.append(_check(
            "logging:retention_policy", "logging",
            "Retention policy set",
            "a retention policy exists for events, alerts and "
            "evidence",
            "default retention policy is set in code",
            "pass",
            [f"soc.retention DEFAULT_POLICY: {described}",
             "evidence, audit and incidents are never "
             "auto-deleted; this is the code default, not proof "
             "archival has run"],
            "configured"))
    except Exception as error:
        checks.append(_check(
            "logging:retention_policy", "logging",
            "Retention policy set",
            "a retention policy exists for events, alerts and "
            "evidence",
            "the retention defaults could not be read",
            "unknown",
            [f"importing soc.retention failed: {error}"],
            "unknown"))

    # Telemetry sources observed.
    observed = {
        str(s).lower()
        for s in _as_list(_get(coverage, "observed_telemetry"))
    }
    telemetry_known = coverage is not None and _has(
        coverage, "observed_telemetry")
    if records is not None:
        telemetry_known = True
        observed |= {
            str(r["source"]).lower()
            for r in records if isinstance(r.get("source"), str)
        }
    endpoint_seen = sorted(observed & set(_ENDPOINT_SOURCES))
    network_seen = sorted(observed & set(_NETWORK_SOURCES))
    expected = ("at least one endpoint source and one network "
                "source observed in the records")
    if endpoint_seen and network_seen:
        checks.append(_check(
            "logging:telemetry_sources_observed", "logging",
            "Endpoint and network telemetry observed", expected,
            "endpoint source(s) observed: "
            + ", ".join(endpoint_seen)
            + "; network source(s) observed: "
            + ", ".join(network_seen),
            "pass",
            [f"observed telemetry: "
             f"{', '.join(sorted(observed)) or 'none'}"],
            "observed"))
    elif endpoint_seen or network_seen:
        missing = "network" if endpoint_seen else "endpoint"
        checks.append(_check(
            "logging:telemetry_sources_observed", "logging",
            "Endpoint and network telemetry observed", expected,
            f"only {'endpoint' if endpoint_seen else 'network'} "
            f"telemetry observed; no {missing} source was "
            "observed",
            "fail",
            [f"observed telemetry: "
             f"{', '.join(sorted(observed)) or 'none'}"],
            "observed"))
    elif telemetry_known:
        checks.append(_check(
            "logging:telemetry_sources_observed", "logging",
            "Endpoint and network telemetry observed", expected,
            "no endpoint or network telemetry source was "
            "observed in the supplied records",
            "fail",
            ["observed telemetry is empty in the supplied "
             "coverage/records"],
            "observed"))
    else:
        checks.append(_check(
            "logging:telemetry_sources_observed", "logging",
            "Endpoint and network telemetry observed", expected,
            "no coverage or records were supplied, so observed "
            "telemetry is unknown",
            "unknown",
            ["coverage/records input was not supplied"],
            "unknown"))
    return checks


def evaluate_controls(
    *,
    twin: Any = None,
    coverage: Any = None,
    platform: Any = None,
    store: Any = None,
    config: Any = None,
    mode: str = "development",
    ingestion_status: Any = None,
    records: Any = None,
    now: Any = None,
) -> dict:
    """Evaluate the control catalogue against supplied evidence.

    ``config`` may be a ``LabConfig`` object or its ``to_dict()``
    dict. Laboratory rules apply when either ``mode`` or the
    config itself says laboratory, so a laboratory config is
    never judged by development rules by mistake. Every check
    carries expected, observed, status and evidence; absent input
    gives ``unknown``.
    """
    moment = _parse_time(now) or datetime.now(timezone.utc)
    config_mode = _get(config, "mode")
    laboratory = mode == "laboratory" or config_mode == "laboratory"
    effective_mode = "laboratory" if laboratory else "development"
    record_rows = _records_from(records, store)

    checks: list[dict] = []

    endpoint_rows = _endpoint_rows(coverage, twin, platform)
    if endpoint_rows:
        checks.extend(_monitoring_checks(
            "endpoint_monitoring", endpoint_rows,
            kind_label="endpoint agent"))
    else:
        checks.append(_check(
            "endpoint_monitoring:unknown", "endpoint_monitoring",
            "Endpoint agent observed for each role",
            "endpoint records observed for every registered role",
            "no coverage, twin nodes or assets were supplied, "
            "so endpoint monitoring is unknown",
            "unknown",
            ["coverage/twin/platform asset input was not "
             "supplied"],
            "unknown"))

    network_rows = _network_rows(coverage, twin)
    if network_rows:
        checks.extend(_monitoring_checks(
            "network_monitoring", network_rows,
            kind_label="network sensor"))
    else:
        checks.append(_check(
            "network_monitoring:unknown", "network_monitoring",
            "Network sensor observed for each segment",
            "network records observed for every segment",
            "no coverage or twin segments were supplied, so "
            "network monitoring is unknown",
            "unknown",
            ["coverage/twin segment input was not supplied"],
            "unknown"))

    checks.extend(_authentication_checks(config, platform,
                                         laboratory))
    checks.extend(_firewall_checks(twin, config, laboratory))
    checks.extend(_logging_checks(
        config, laboratory, ingestion_status, coverage,
        record_rows, moment))

    counts = {
        status: sum(1 for c in checks if c["status"] == status)
        for status in ("pass", "fail", "unknown")
    }
    decided = counts["pass"] + counts["fail"]
    summary = {
        **counts,
        "total": len(checks),
        "effectiveness_percent": (
            round(100.0 * counts["pass"] / decided, 1)
            if decided else None),
    }
    notes = [
        "unknown means the input needed for the check was not "
        "supplied or the control is only configured; unknown is "
        "never counted as a pass",
        "effectiveness_percent is pass / (pass + fail); "
        "unknown checks are excluded, so read it together with "
        "the unknown count",
        "configured is not observed: a configured agent or "
        "sensor with no records is unknown, not passing",
    ]
    if laboratory and mode != "laboratory":
        notes.append(
            "laboratory rules were applied because the supplied "
            "config says laboratory mode")
    return {
        "generated_at": _now_text(moment),
        "mode": effective_mode,
        "checks": checks,
        "summary": summary,
        "notes": notes,
    }
