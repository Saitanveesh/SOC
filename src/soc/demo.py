"""Explicit demo seed: labelled synthetic data for trying the platform.

``seed_demo`` is the only way demo users are created, and only when a
person runs it on purpose (``python -m soc seed-demo``). The demo
passwords below are public, documented and worthless: change them or
delete the demo users before any real lab use. Passwords can be
overridden per user with the ``SOC_DEMO_ADMIN_PASSWORD``,
``SOC_DEMO_ANALYST_PASSWORD`` and ``SOC_DEMO_VIEWER_PASSWORD``
environment variables at seed time.

Everything seeded is marked synthetic/demo: settings carry
``demo_data=true``, assets use TEST-NET documentation addresses
(192.0.2.0/24), and events come from the committed synthetic samples
when present. Running the seed twice creates no duplicates.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

from .ingest import IngestContext, parse_log_text
from .server import load_domain

INSTANCE_ID = "PTI-01"
EXERCISE_ID = "EX-DEMO-001"
DEMO_USERS = (
    ("admin", "admin", "demo-admin-change-me", "SOC_DEMO_ADMIN_PASSWORD"),
    ("analyst", "analyst", "demo-analyst-change-me", "SOC_DEMO_ANALYST_PASSWORD"),
    ("viewer", "viewer", "demo-viewer-change-me", "SOC_DEMO_VIEWER_PASSWORD"),
)
DEMO_ASSETS = (
    {"name": "fictional-attacker-host", "role": "attacker",
     "address": "192.0.2.10", "operating_system": "Linux (demo)"},
    {"name": "fictional-windows-victim", "role": "victim",
     "address": "192.0.2.20", "operating_system": "Windows (demo)"},
    {"name": "fictional-monitor-host", "role": "monitor",
     "address": "192.0.2.30", "operating_system": "Linux (demo)"},
    {"name": "fictional-blue-team-host", "role": "blue_team",
     "address": "192.0.2.40", "operating_system": "Linux (demo)"},
)
DEMO_VMS = (
    {"name": "demo-windows-victim", "template": "windows-victim",
     "role": "victim", "os": "Windows"},
    {"name": "demo-monitor", "template": "monitor",
     "role": "monitor", "os": "Linux"},
)
_REPO_ROOT = Path(__file__).resolve().parents[2]
_SAMPLES = (
    ("wazuh", _REPO_ROOT / "monitoring" / "samples" / "wazuh.synthetic.jsonl"),
    ("suricata", _REPO_ROOT / "monitoring" / "samples" / "suricata.synthetic.jsonl"),
)


def _builtin_events() -> list[dict]:
    """Synthetic events used when the sample files are not present."""
    base = {
        "exercise_id": EXERCISE_ID,
        "instance_id": INSTANCE_ID,
        "synthetic": True,
        "source": "synthetic",
    }
    events = []
    for index in range(3):
        events.append({
            **base,
            "kind": "endpoint_event",
            "event_id": f"EVT-DEMO-AUTH-{index + 1}",
            "timestamp": f"2026-01-01T10:01:{index * 20:02d}+00:00",
            "role": "victim",
            "event_type": "authentication_failure",
            "summary": "Synthetic failed login for fictional employee account",
            "severity": "low",
        })
    events.append({
        **base,
        "kind": "network_event",
        "event_id": "EVT-DEMO-NET-1",
        "timestamp": "2026-01-01T10:02:00+00:00",
        "source_role": "attacker",
        "destination_role": "victim",
        "protocol": "tcp",
        "destination_port": 443,
        "summary": "Synthetic exercise traffic to training service",
        "severity": "high",
    })
    events.append({
        **base,
        "kind": "security_alert",
        "alert_id": "ALERT-DEMO-001",
        "timestamp": "2026-01-01T10:02:00+00:00",
        "title": "Synthetic repeated authentication failures",
        "severity": "high",
        "evidence_event_ids": ["EVT-DEMO-AUTH-1", "EVT-DEMO-AUTH-2",
                               "EVT-DEMO-AUTH-3"],
        "status": "open",
    })
    return events


def _find(items: list[dict], **match: Any) -> dict | None:
    for item in items:
        if all(item.get(key) == value for key, value in match.items()):
            return item
    return None


def seed_demo(db_path: str | Path) -> dict:
    """Seed labelled demo data into ``db_path``; safe to run twice."""
    domain = load_domain(db_path)
    platform = domain.platform
    created: dict[str, int] = {}

    # Users (explicit demo only; passwords documented above).
    existing_users = {u.get("username") for u in platform.list_users()}
    users_created = []
    for username, role, default_password, env_name in DEMO_USERS:
        if username in existing_users:
            continue
        password = os.environ.get(env_name) or default_password
        platform.create_user(username, password, role)
        users_created.append(username)
    created["users"] = len(users_created)

    # Settings label the whole database as demo data.
    platform.set_setting("demo_data", True)
    platform.set_setting("instance_id", INSTANCE_ID)
    platform.set_setting("ai_enabled", True)

    # Assets: one per role on TEST-NET documentation addresses.
    assets = list(platform.list_assets(INSTANCE_ID))
    assets_created = 0
    for spec in DEMO_ASSETS:
        if _find(assets, role=spec["role"], instance_id=INSTANCE_ID) or _find(
            assets, name=spec["name"]
        ):
            continue
        platform.create_asset({
            **spec,
            "instance_id": INSTANCE_ID,
            "synthetic": True,
            "demo": True,
        })
        assets_created += 1
    created["assets"] = assets_created
    assets = list(platform.list_assets(INSTANCE_ID))

    # VMs: Windows victim plus monitor, each with a baseline snapshot.
    vms = list(domain.vms.list_vms(INSTANCE_ID))
    vms_created = 0
    for spec in DEMO_VMS:
        vm = _find(vms, name=spec["name"])
        if vm is None:
            vm = domain.vms.create_vm(
                {**spec, "instance_id": INSTANCE_ID, "synthetic": True,
                 "demo": True},
                "demo-seed",
            )
            vms_created += 1
        vm_id = vm.get("id") or vm.get("vm_id")
        snapshots = list(domain.vms.list_snapshots(vm_id))
        if not _find(snapshots, name="clean-baseline"):
            domain.vms.create_snapshot(vm_id, "clean-baseline", "demo-seed")
    created["vms"] = vms_created

    # Exercise, left running so the demo opens on live-looking data.
    exercise = domain.exercises.get_exercise(EXERCISE_ID)
    if exercise is None:
        exercise = domain.exercises.create_exercise({
            "exercise_id": EXERCISE_ID,
            "id": EXERCISE_ID,
            "name": "Demo exercise: authentication failure replay",
            "title": "Demo exercise: authentication failure replay",
            "instance_id": INSTANCE_ID,
            "scenario_id": "SIM-001",
            "synthetic": True,
            "demo": True,
        })
        created["exercises"] = 1
    else:
        created["exercises"] = 0
    status = exercise.get("status")
    if status != "running":
        try:
            domain.exercises.start_exercise(EXERCISE_ID, True, "demo-seed")
        except Exception:
            pass  # already running/completed in the real manager

    # Events from the committed synthetic samples, else built-ins.
    # Fingerprint de-duplication makes re-seeding a no-op.
    try:
        role_map = platform.role_map(INSTANCE_ID)
    except Exception:
        role_map = {}
    if not role_map:
        role_map = {a["address"]: a["role"] for a in DEMO_ASSETS}
        role_map.update({a["name"]: a["role"] for a in DEMO_ASSETS})
    imported = duplicates = rejected = 0
    sample_files = [(fmt, path) for fmt, path in _SAMPLES if path.exists()]
    if sample_files:
        context = IngestContext(
            instance_id=INSTANCE_ID,
            exercise_id=EXERCISE_ID,
            role_map=role_map,
            synthetic=True,
        )
        for log_format, path in sample_files:
            parsed = parse_log_text(
                path.read_text(encoding="utf-8"), log_format, context
            )
            outcome = domain.store.insert_many(parsed.records)
            imported += outcome["imported"]
            duplicates += outcome["duplicates"]
            rejected += len(parsed.rejected) + len(outcome["rejected"])
    else:
        outcome = domain.store.insert_many(_builtin_events())
        imported += outcome["imported"]
        duplicates += outcome["duplicates"]
        rejected += len(outcome["rejected"])
    created["events_imported"] = imported

    correlation = None
    if domain.correlation is not None:
        try:
            correlation = domain.correlation(
                domain.store, INSTANCE_ID, EXERCISE_ID
            )
        except Exception as exc:
            correlation = {"error": str(exc)}

    # One incident on the first demo alert, if none exists yet.
    incidents = domain.store.list_incidents(exercise_id=EXERCISE_ID)
    created["incidents"] = 0
    if not incidents:
        alerts = domain.store.query(
            kind="security_alert", exercise_id=EXERCISE_ID, limit=1
        )
        if alerts:
            domain.store.create_incident(
                incident_id="INC-DEMO-001",
                exercise_id=EXERCISE_ID,
                instance_id=INSTANCE_ID,
                alert_id=alerts[0]["alert_id"],
                summary="Demo incident: investigate synthetic "
                        "authentication failures",
                assigned_to="analyst",
                synthetic=True,
            )
            created["incidents"] = 1

    # One labelled evidence item with a real hash of demo content.
    try:
        evidence = list(platform.list_evidence(exercise_id=EXERCISE_ID))
    except TypeError:
        evidence = list(platform.list_evidence())
    created["evidence"] = 0
    if not _find(evidence, name="demo-evidence-note.txt"):
        content = b"Synthetic demo evidence note. Not real lab data.\n"
        platform.register_evidence({
            "name": "demo-evidence-note.txt",
            "exercise_id": EXERCISE_ID,
            "instance_id": INSTANCE_ID,
            "sha256": hashlib.sha256(content).hexdigest(),
            "size_bytes": len(content),
            "synthetic": True,
            "demo": True,
        })
        created["evidence"] = 1

    try:
        platform.audit("demo-seed", "seed_demo", INSTANCE_ID, "success",
                       "labelled synthetic demo data")
    except Exception:
        pass

    stats = domain.store.stats()
    return {
        "db_path": str(db_path),
        "instance_id": INSTANCE_ID,
        "exercise_id": EXERCISE_ID,
        "demo_data": True,
        "synthetic": True,
        "created": created,
        "counts": {
            "users": len(platform.list_users()),
            "assets": len(assets),
            "vms": len(domain.vms.list_vms(INSTANCE_ID)),
            "exercises": len(domain.exercises.list_exercises(INSTANCE_ID)),
            "events": stats["total_events"],
            "alerts": stats["by_kind"].get("security_alert", 0),
            "incidents": len(domain.store.list_incidents(
                exercise_id=EXERCISE_ID)),
        },
        "import": {"imported": imported, "duplicates": duplicates,
                   "rejected": rejected},
        "correlation": correlation,
        "mock_services": domain.mock_services,
        "demo_credentials": [
            {"username": username, "role": role,
             "password": os.environ.get(env_name) or default_password}
            for username, role, default_password, env_name in DEMO_USERS
        ],
        "warning": "Demo passwords are public and documented; change "
                   "them or delete the demo users before real lab use.",
    }
